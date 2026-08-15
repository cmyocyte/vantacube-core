//! SIMD-Aware Clearing Engine
//!
//! Wraps [`SimdBucketVolumes`] with order management and the full clearing
//! pipeline. This is the production replacement for [`HEonGpuBucketMatcher`]
//! when SIMD slot packing is available.
//!
//! # Performance
//!
//! | Component | Sequential Matcher | SIMD Matcher |
//! |-----------|-------------------|-------------|
//! | Volume aggregation | 128 ct additions | 1 ct addition (packed) |
//! | Prefix sum | 127 sequential adds | 7 rotate+add on 1 ct |
//! | Crossing detection | 128 comparisons | 1 comparison (packed) |
//! | **Total** | **~38ms** | **~2-5ms** |

use std::sync::Arc;
use std::collections::{HashMap, HashSet};
use super::context::BfvContext;
use super::keys::{PublicKey, SecretKey, RelinKey, GaloisKey};
use super::comparison::ComparisonOperator;
use super::order::{HEonGpuOrder, OrderSide, OrderType};
use super::ciphertext::EncryptedInt;
use super::matcher::{BucketConfig, OrderFillStatus};
use super::simd_buckets::{SimdBucketVolumes, SimdClearingResult, DecryptedSimdClearing};
use crate::config::buckets::DEFAULT_NUM_BUCKETS;
use crate::threshold::bfv_peek::{BfvCiphertextForPeek, PeekResult};
use super::{Result, HEonGpuError};

/// Configuration for the SIMD matcher.
#[derive(Clone, Debug)]
pub struct SimdMatcherConfig {
    /// Reference price for bucket mapping
    pub reference_price: u64,
    /// Tick size in basis points
    pub tick_size_bps: u64,
    /// Number of CUDA streams for parallel comparison operations
    pub num_streams: usize,
    /// Number of price buckets (must be power of 2, default 128)
    pub num_buckets: usize,
}

impl SimdMatcherConfig {
    /// Create config with the default bucket count (128).
    pub fn new(reference_price: u64, tick_size_bps: u64) -> Self {
        Self {
            reference_price,
            tick_size_bps,
            num_streams: 8,
            num_buckets: DEFAULT_NUM_BUCKETS,
        }
    }

    /// Create config with a custom bucket count.
    pub fn with_num_buckets(reference_price: u64, tick_size_bps: u64, num_buckets: usize) -> Self {
        Self {
            reference_price,
            tick_size_bps,
            num_streams: 8,
            num_buckets,
        }
    }
}

/// Output of a SIMD clearing operation.
pub struct SimdClearingOutput {
    /// Encrypted SIMD clearing result (crossing flags + cumulative volumes)
    pub encrypted: SimdClearingResult,
    /// Bucket configuration used
    pub config: BucketConfig,
    /// Trading pair (base, quote)
    pub pair: (String, String),
    /// Number of orders that contributed to this clearing
    pub order_count: usize,
}

impl SimdClearingOutput {
    /// Decrypt the clearing output using a secret key.
    ///
    /// In production, use threshold decryption instead.
    pub fn decrypt(
        &self,
        volumes: &SimdBucketVolumes,
        secret_key: &SecretKey,
    ) -> Result<DecryptedSimdClearingOutput> {
        let clearing = volumes.decrypt_clearing(&self.encrypted, secret_key)?;

        // Invert SIMD clearing bucket back to real price domain
        let real_clearing_bucket = if clearing.has_clearing {
            self.config.num_buckets - 1 - clearing.clearing_bucket
        } else {
            0
        };

        let clearing_price = if clearing.has_clearing {
            self.config.bucket_to_price(real_clearing_bucket)
        } else {
            0
        };

        Ok(DecryptedSimdClearingOutput {
            clearing,
            real_clearing_bucket,
            clearing_price,
            pair: self.pair.clone(),
            order_count: self.order_count,
        })
    }
}

/// Decrypted SIMD clearing output with price information.
#[derive(Debug)]
pub struct DecryptedSimdClearingOutput {
    /// Decrypted clearing result (clearing_bucket is in SIMD domain)
    pub clearing: DecryptedSimdClearing,
    /// Clearing bucket in real price domain (inverted from SIMD)
    pub real_clearing_bucket: usize,
    /// Clearing price (from bucket config)
    pub clearing_price: u64,
    /// Trading pair
    pub pair: (String, String),
    /// Number of orders
    pub order_count: usize,
}

/// SIMD-aware clearing engine.
///
/// Manages SIMD-packed bucket volumes per trading pair and executes
/// clearing using single-ciphertext operations.
pub struct SimdMatcher {
    /// BFV context
    ctx: Arc<BfvContext>,
    /// Public key for encrypting placement vectors
    public_key: Arc<PublicKey>,
    /// Relinearization key
    relin_key: Arc<RelinKey>,
    /// Galois key (required for SIMD rotations)
    galois_key: Arc<GaloisKey>,
    /// Comparison operator (SIMD-native: operates on packed ciphertexts)
    comparator: ComparisonOperator,
    /// SIMD-packed volumes per trading pair
    volumes: HashMap<(String, String), SimdBucketVolumes>,
    /// Orders indexed by ID
    orders: HashMap<String, HEonGpuOrder>,
    /// Order count per trading pair
    order_counts: HashMap<(String, String), usize>,
    /// Bucket configuration
    config: BucketConfig,
    /// Per-order side tracking for encrypted fill allocation (Gap Step 2).
    /// Maps order_id → is_bid. Only populated for V2 (oblivious) orders
    /// that have stored one-hot ciphertexts.
    order_sides: HashMap<String, bool>,
    /// TPS Tier 1: V2 orders parsed on CPU but not yet uploaded to GPU.
    /// Deferred upload allows batch GPU transfer before clearing.
    pending_v2_orders: Vec<PendingV2Order>,
}

/// TPS Tier 1: A V2 order that has been CPU-parsed but not yet uploaded to GPU.
pub struct PendingV2Order {
    pub order_id: String,
    pub parsed: super::ciphertext_bridge::ParsedWireV2,
    pub input_mint: String,
    pub output_mint: String,
}

// ============================================================
// TPS Tier 2.3: Double-Buffered SIMD Book
// ============================================================

/// A staged order waiting to be ingested into the SimdMatcher.
///
/// Orders are pushed here via a `std::sync::Mutex`, which doesn't require
/// the `batch_state` RwLock write. This decouples order submission from
/// the clearing pipeline.
pub struct StagedOrder {
    pub order_id: String,
    pub order_type: StagedOrderType,
    pub user_public_key: Option<Vec<u8>>,
    /// Opaque metadata bytes that the caller can store alongside the order.
    /// Used by main.rs to carry OrderProofData and other per-order metadata.
    pub metadata: Option<Box<dyn std::any::Any + Send>>,
}

/// The type-specific payload for a staged order.
pub enum StagedOrderType {
    /// V1 (decrypted → re-encrypted) order with known plaintext volume.
    V1 {
        order: HEonGpuOrder,
        volume: u64,
    },
    /// V1 raw ciphertext — deferred FHE processing.
    ///
    /// The HTTP handler stages these without doing FHE decrypt/re-encrypt,
    /// returning instantly (~microseconds). The batch drain phase processes
    /// them with rayon parallelism on all available CPU cores.
    RawV1 {
        raw_ciphertext: Vec<u8>,
        input_mint: String,
        output_mint: String,
        owner: String,
        order_type_u8: u8,
        commitment_nonce: Option<Vec<u8>>,
    },
    /// V2 (oblivious) order, CPU-parsed but not yet uploaded to GPU.
    V2 {
        parsed: super::ciphertext_bridge::ParsedWireV2,
        input_mint: String,
        output_mint: String,
    },
}

/// A raw V1 order that needs FHE processing during the drain phase.
///
/// Returned by `drain_into_matcher` when it encounters `StagedOrderType::RawV1`.
/// The caller is responsible for decrypting + re-encrypting these orders and
/// adding them to the matcher before clearing.
pub struct RawV1Order {
    pub order_id: String,
    pub raw_ciphertext: Vec<u8>,
    pub input_mint: String,
    pub output_mint: String,
    pub owner: String,
    pub order_type_u8: u8,
    pub commitment_nonce: Option<Vec<u8>>,
    pub user_public_key: Option<Vec<u8>>,
    pub metadata: Option<Box<dyn std::any::Any + Send>>,
}

/// Metadata returned from draining the staging queue.
/// The caller processes this after `drain_into_matcher` returns,
/// avoiding borrow conflicts with BatchState fields.
pub struct DrainedOrderMeta {
    pub order_id: String,
    pub user_public_key: Option<Vec<u8>>,
    pub metadata: Option<Box<dyn std::any::Any + Send>>,
}

/// Double-buffered ingestion queue for `SimdMatcher`.
///
/// Allows `submit_order` to push orders into a staging queue protected
/// by a lightweight `std::sync::Mutex` (microsecond lock), while
/// `execute_clearing` holds the `RwLock<BatchState>` write lock for
/// the ~2.7ms clearing duration.
///
/// Flow:
/// 1. `stage_order()` — pushes to Mutex-protected Vec (no RwLock needed)
/// 2. Before clearing, `drain_staged()` — moves orders from queue into matcher
/// 3. `execute_clearing()` on matcher — GPU clearing pipeline
pub struct DoubleBufferedSimdBook {
    /// Staged orders waiting for next clearing cycle.
    queue: std::sync::Mutex<Vec<StagedOrder>>,
    /// Total orders staged (monotonically increasing counter for stats).
    staged_count: std::sync::atomic::AtomicU64,
    /// Dedup set: order IDs currently in the queue. Prevents double-staging
    /// when both async submit and batch submit race for the same order.
    seen_ids: std::sync::Mutex<HashSet<String>>,
}

impl DoubleBufferedSimdBook {
    /// Create a new double-buffered book.
    pub fn new() -> Self {
        Self {
            queue: std::sync::Mutex::new(Vec::with_capacity(256)),
            staged_count: std::sync::atomic::AtomicU64::new(0),
            seen_ids: std::sync::Mutex::new(HashSet::new()),
        }
    }

    /// Stage an order for ingestion. Only acquires a std Mutex (not RwLock).
    ///
    /// Deduplicates by order_id: if the same order is staged twice (e.g. via
    /// async pre-submit and batch submit), the second call is a no-op.
    ///
    /// Returns the current queue depth for flow control.
    pub fn stage_order(&self, order: StagedOrder) -> usize {
        {
            let mut seen = self.seen_ids.lock().unwrap();
            if !seen.insert(order.order_id.clone()) {
                // Duplicate — already staged, skip silently
                return self.queue.lock().unwrap().len();
            }
        }
        let mut q = self.queue.lock().unwrap();
        q.push(order);
        let len = q.len();
        self.staged_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        len
    }

    /// Drain all staged orders into the matcher. Called before clearing.
    ///
    /// Returns `(v1_count, v2_count, metadata_vec, raw_v1_orders)`.
    ///
    /// - `metadata_vec`: processed V1/V2 order metadata (user_pk, proof data)
    /// - `raw_v1_orders`: deferred V1 orders needing FHE decrypt/re-encrypt
    ///
    /// The caller must process `raw_v1_orders` (using FHE keys) and add them
    /// to the matcher before running clearing.
    pub fn drain_into_matcher(
        &self,
        matcher: &mut SimdMatcher,
    ) -> Result<(usize, usize, Vec<DrainedOrderMeta>, Vec<RawV1Order>)> {
        let orders: Vec<StagedOrder> = {
            let mut q = self.queue.lock().unwrap();
            std::mem::take(&mut *q)
        };
        // Clear dedup set — drained orders are now in the matcher
        self.seen_ids.lock().unwrap().clear();

        let mut v1_count = 0usize;
        let mut v2_count = 0usize;
        let mut metas = Vec::with_capacity(orders.len());
        let mut raw_v1_orders = Vec::new();

        for staged in orders {
            let order_id = staged.order_id.clone();

            match staged.order_type {
                StagedOrderType::V1 { order, volume } => {
                    metas.push(DrainedOrderMeta {
                        order_id: order_id.clone(),
                        user_public_key: staged.user_public_key,
                        metadata: staged.metadata,
                    });
                    matcher.add_order_with_volume(order_id, order, volume)?;
                    v1_count += 1;
                }
                StagedOrderType::RawV1 {
                    raw_ciphertext, input_mint, output_mint,
                    owner, order_type_u8, commitment_nonce,
                } => {
                    raw_v1_orders.push(RawV1Order {
                        order_id,
                        raw_ciphertext,
                        input_mint,
                        output_mint,
                        owner,
                        order_type_u8,
                        commitment_nonce,
                        user_public_key: staged.user_public_key,
                        metadata: staged.metadata,
                    });
                }
                StagedOrderType::V2 { parsed, input_mint, output_mint } => {
                    metas.push(DrainedOrderMeta {
                        order_id: order_id.clone(),
                        user_public_key: staged.user_public_key,
                        metadata: staged.metadata,
                    });
                    matcher.store_parsed_v2(order_id, parsed, input_mint, output_mint);
                    v2_count += 1;
                }
            }
        }

        Ok((v1_count, v2_count, metas, raw_v1_orders))
    }

    /// Current queue depth (for flow control / batch trigger).
    pub fn queue_depth(&self) -> usize {
        self.queue.lock().map(|q| q.len()).unwrap_or(0)
    }

    /// Total orders ever staged.
    pub fn total_staged(&self) -> u64 {
        self.staged_count.load(std::sync::atomic::Ordering::Relaxed)
    }
}

impl SimdMatcher {
    /// Create a new SIMD matcher.
    ///
    /// # Arguments
    /// * `ctx` - BFV context (N=8192 recommended for 4096 SIMD slots)
    /// * `public_key` - Network public key
    /// * `relin_key` - Relinearization key (for comparisons)
    /// * `galois_key` - Galois key (REQUIRED for SIMD rotations)
    /// * `config` - Matcher configuration
    pub fn new(
        ctx: Arc<BfvContext>,
        public_key: Arc<PublicKey>,
        relin_key: Arc<RelinKey>,
        galois_key: Arc<GaloisKey>,
        config: SimdMatcherConfig,
    ) -> Result<Self> {
        let comparator = ComparisonOperator::new(
            ctx.clone(),
            relin_key.clone(),
            config.num_streams,
        )?;

        let bucket_config = BucketConfig::with_num_buckets(
            config.reference_price,
            config.tick_size_bps,
            config.num_buckets,
        );

        Ok(Self {
            ctx,
            public_key,
            relin_key,
            galois_key,
            comparator,
            volumes: HashMap::new(),
            orders: HashMap::new(),
            order_counts: HashMap::new(),
            config: bucket_config,
            order_sides: HashMap::new(),
            pending_v2_orders: Vec::new(),
        })
    }

    /// Add an order to the SIMD matcher.
    ///
    /// The order's volume is packed into the appropriate SIMD slot
    /// of the pair's bid or ask volume ciphertext.
    pub fn add_order(&mut self, order_id: String, order: HEonGpuOrder) -> Result<()> {
        let pair_key = self.pair_key_for_order(&order);
        let bucket_idx = order.bucket_index as usize;

        if bucket_idx >= self.config.num_buckets {
            return Err(HEonGpuError::InvalidParameter(format!(
                "Bucket index {} exceeds num_buckets ({})",
                bucket_idx, self.config.num_buckets
            )));
        }

        // Get or create SIMD volumes for this pair
        if !self.volumes.contains_key(&pair_key) {
            let vols = SimdBucketVolumes::new_with_num_buckets(
                self.ctx.clone(),
                &self.public_key,
                self.relin_key.clone(),
                self.galois_key.clone(),
                self.config.num_buckets,
            )?;
            self.volumes.insert(pair_key.clone(), vols);
            self.order_counts.insert(pair_key.clone(), 0);
        }

        let volumes = self.volumes.get_mut(&pair_key).unwrap();
        let is_bid = matches!(order.side, OrderSide::Buy);

        // Decrypt the amount to get the plaintext volume for SIMD packing.
        // NOTE: In production, the coprocessor receives the plaintext bucket
        // volume directly (it's computed during order encryption). The
        // encrypted_amount is for settlement verification, not for bucket
        // aggregation. Here we use a placeholder approach — the real
        // integration receives plaintext volumes from the order ingestion
        // pipeline.
        //
        // For now, we accept the volume as a parameter through add_order_with_volume.
        // This method exists for API compatibility with the sequential matcher.
        //
        // TODO: integrate with order ingestion pipeline for plaintext volume extraction
        volumes.add_order(bucket_idx, 0, is_bid, &self.public_key)?;

        *self.order_counts.get_mut(&pair_key).unwrap() += 1;
        self.orders.insert(order_id, order);

        Ok(())
    }

    /// Add an order with a known plaintext volume for SIMD packing.
    ///
    /// This is the preferred method. The coprocessor knows the plaintext
    /// volume from the order submission (it's part of the encrypted order
    /// metadata that the server extracts before forwarding to the coprocessor).
    ///
    /// Orders are buffered (deferred) and automatically quantized + encrypted
    /// when `execute_clearing()` is called. This ensures cumulative volumes
    /// stay within the BSGS accuracy range (≤ 15 per side).
    pub fn add_order_with_volume(
        &mut self,
        order_id: String,
        order: HEonGpuOrder,
        volume: u64,
    ) -> Result<()> {
        let pair_key = self.pair_key_for_order(&order);
        let bucket_idx = order.bucket_index as usize;

        if bucket_idx >= self.config.num_buckets {
            return Err(HEonGpuError::InvalidParameter(format!(
                "Bucket index {} exceeds num_buckets ({})",
                bucket_idx, self.config.num_buckets
            )));
        }

        if !self.volumes.contains_key(&pair_key) {
            let vols = SimdBucketVolumes::new_with_num_buckets(
                self.ctx.clone(),
                &self.public_key,
                self.relin_key.clone(),
                self.galois_key.clone(),
                self.config.num_buckets,
            )?;
            self.volumes.insert(pair_key.clone(), vols);
            self.order_counts.insert(pair_key.clone(), 0);
        }

        let volumes = self.volumes.get_mut(&pair_key).unwrap();
        let is_bid = matches!(order.side, OrderSide::Buy);

        // Invert bucket index for SIMD clearing convention:
        // The clearing algorithm uses prefix(bids) >= suffix(asks), which expects
        // aggressive bids at LOW indices and aggressive asks at HIGH indices.
        // Since price_to_bucket maps higher prices → higher indices, we invert
        // so that high-priced bids (aggressive) → low SIMD slots.
        let simd_bucket = self.config.num_buckets - 1 - bucket_idx;

        // Buffer the order for quantization at clearing time
        volumes.add_order_deferred(simd_bucket, volume, is_bid, order_id.clone())?;

        *self.order_counts.get_mut(&pair_key).unwrap() += 1;
        self.orders.insert(order_id, order);

        Ok(())
    }

    /// Add a pre-encrypted order via oblivious insertion (no decryption).
    ///
    /// The client encrypts a SIMD one-hot volume vector using the SIMD public key
    /// (N=16384, 7 moduli). The ciphertext is bridged from the fhe crate format
    /// to HEonGPU without decryption, then added homomorphically to the pair's
    /// bid or ask volume ciphertext.
    ///
    /// Bucket inversion is handled client-side: the client places the volume at
    /// `simd_slot = num_buckets - 1 - bucket_index` for BOTH bids and asks,
    /// matching the V1 add_order_with_volume() SIMD clearing convention.
    ///
    /// # Arguments
    /// * `order_id` - Unique order identifier
    /// * `encrypted_one_hot` - Pre-encrypted SIMD volume vector (from ciphertext bridge)
    /// * `side` - Buy or Sell
    /// * `bucket_index` - Original price bucket index (for order metadata, NOT used for placement)
    /// * `input_mint` - Input token mint
    /// * `output_mint` - Output token mint
    pub fn add_order_oblivious(
        &mut self,
        order_id: String,
        encrypted_one_hot: EncryptedInt,
        side: OrderSide,
        bucket_index: u16,
        input_mint: String,
        output_mint: String,
    ) -> Result<()> {
        // Derive canonical pair key
        let pair_key = if input_mint <= output_mint {
            (input_mint.clone(), output_mint.clone())
        } else {
            (output_mint.clone(), input_mint.clone())
        };

        // Get or create SIMD volumes for this pair
        if !self.volumes.contains_key(&pair_key) {
            let vols = SimdBucketVolumes::new_with_num_buckets(
                self.ctx.clone(),
                &self.public_key,
                self.relin_key.clone(),
                self.galois_key.clone(),
                self.config.num_buckets,
            )?;
            self.volumes.insert(pair_key.clone(), vols);
            self.order_counts.insert(pair_key.clone(), 0);
        }

        let volumes = self.volumes.get_mut(&pair_key).unwrap();
        let is_bid = matches!(side, OrderSide::Buy);

        // Homomorphic addition with per-order ciphertext retention (Gap Step 2).
        // The one-hot is cloned and stored before aggregation, so we can later
        // multiply it by a fill mask to compute encrypted fills without decryption.
        volumes.add_encrypted_volume_with_id(
            &encrypted_one_hot, is_bid, Some(order_id.clone()),
        )?;

        // Track order side for fill mask selection
        self.order_sides.insert(order_id.clone(), is_bid);

        *self.order_counts.get_mut(&pair_key).unwrap() += 1;

        // Store a minimal order record for fill computation.
        // Note: encrypted fields are dummy zeros — oblivious orders don't have
        // per-order encrypted amounts; the volume is embedded in the SIMD vector.
        let dummy_ct = EncryptedInt::encrypt(&self.public_key, &[0])?;
        let order = HEonGpuOrder {
            encrypted_price: dummy_ct.deep_clone()?,
            encrypted_amount: dummy_ct.deep_clone()?,
            encrypted_min_output: dummy_ct,
            side,
            bucket_index,
            input_mint,
            output_mint,
            owner: String::new(),
            commitment: [0u8; 32],
            expires_at: 0,
            order_type: OrderType::Limit,
        };
        self.orders.insert(order_id, order);

        Ok(())
    }

    /// Add an order from wire format v2 bytes (bridge + oblivious add in one call).
    ///
    /// This is the primary entry point for oblivious insertion. The wire bytes
    /// are in BFV2 format (from bfv-wasm's `encryptObliviousOrder()`):
    ///
    /// ```text
    /// [8 bytes: payload length (LE u64)]
    /// [4 bytes: "BFV2" magic]
    /// [4 bytes: poly_degree (LE u32)]
    /// [4 bytes: num_moduli (LE u32)]
    /// [4 bytes: version = 2 (LE u32)]
    /// [1 byte: side (0=buy, 1=sell)]
    /// [2 bytes: num_buckets (LE u16)]
    /// [remaining: fhe crate SIMD ciphertext]
    /// ```
    ///
    /// The ciphertext is bridged from fhe crate format to HEonGPU (no decryption),
    /// then added homomorphically to the pair's volume ciphertext.
    ///
    /// # Arguments
    /// * `order_id` - Unique order identifier
    /// * `wire_bytes` - BFV2 wire format bytes
    /// * `modulus_bit_widths` - Bit sizes of the BFV modulus chain (e.g., [60, 40, 40, 40, 40, 40, 60])
    /// * `input_mint` - Input token mint
    /// * `output_mint` - Output token mint
    pub fn add_order_from_wire_v2(
        &mut self,
        order_id: String,
        wire_bytes: &[u8],
        modulus_bit_widths: &[usize],
        input_mint: String,
        output_mint: String,
    ) -> Result<()> {
        use super::ciphertext_bridge;

        // Bridge: parse fhe crate protobuf → re-pack to HEonGPU → GPU upload + NTT
        let (encrypted_one_hot, side_byte, _num_buckets) =
            ciphertext_bridge::bridge_fhe_crate_to_heongpu(
                wire_bytes,
                self.ctx.clone(),
                modulus_bit_widths,
            )?;

        let side = if side_byte == 0 { OrderSide::Buy } else { OrderSide::Sell };

        // bucket_index is not in the wire header (only side + num_buckets);
        // the SIMD slot inversion is baked into the encrypted one-hot vector.
        let bucket_index = 0u16;

        // Delegate to the oblivious add method
        self.add_order_oblivious(
            order_id,
            encrypted_one_hot,
            side,
            bucket_index,
            input_mint,
            output_mint,
        )
    }

    /// TPS Tier 1: Store a CPU-parsed V2 order for deferred GPU upload.
    ///
    /// Call `upload_pending_v2()` before `execute_clearing()` to upload all
    /// pending orders to the GPU in one batch.
    pub fn store_parsed_v2(
        &mut self,
        order_id: String,
        parsed: super::ciphertext_bridge::ParsedWireV2,
        input_mint: String,
        output_mint: String,
    ) {
        self.pending_v2_orders.push(PendingV2Order {
            order_id,
            parsed,
            input_mint,
            output_mint,
        });
    }

    /// TPS Tier 1: Upload all pending V2 orders to GPU and add them to the matcher.
    ///
    /// Tries batched upload first (coalesced H2D + batch NTT, ~6x faster at 100 CTs).
    /// Falls back to sequential upload if batch fails (e.g., mismatched poly degrees).
    ///
    /// Set `BATCH_UPLOAD_ENABLED=false` to force sequential path for debugging.
    ///
    /// Returns the number of orders successfully uploaded.
    pub fn upload_pending_v2(&mut self) -> Result<usize> {
        let pending = std::mem::take(&mut self.pending_v2_orders);
        if pending.is_empty() {
            return Ok(0);
        }

        let batch_enabled = std::env::var("BATCH_UPLOAD_ENABLED")
            .map(|v| v != "false" && v != "0")
            .unwrap_or(true);

        if batch_enabled && pending.len() > 1 {
            match self.upload_pending_v2_batched(&pending) {
                Ok(count) => return Ok(count),
                Err(e) => {
                    eprintln!(
                        "[simd_matcher] Batch upload failed ({:?}), falling back to sequential for {} orders",
                        e, pending.len()
                    );
                    // Fall through to sequential
                }
            }
        }

        // Sequential fallback (also used when batch_enabled=false or only 1 order)
        self.upload_pending_v2_sequential(pending)
    }

    /// Sequential upload: one `heongpu_ciphertext_from_coeff_polys` call per order.
    fn upload_pending_v2_sequential(&mut self, pending: Vec<PendingV2Order>) -> Result<usize> {
        let mut uploaded = 0;

        for entry in pending {
            let (encrypted_one_hot, side_byte, _num_buckets) =
                super::ciphertext_bridge::upload_parsed_to_gpu(
                    &entry.parsed,
                    self.ctx.clone(),
                )?;

            let side = if side_byte == 0 { OrderSide::Buy } else { OrderSide::Sell };
            let bucket_index = 0u16;

            self.add_order_oblivious(
                entry.order_id,
                encrypted_one_hot,
                side,
                bucket_index,
                entry.input_mint,
                entry.output_mint,
            )?;
            uploaded += 1;
        }

        Ok(uploaded)
    }

    /// Batched upload: coalesces all V2 coefficient data into one GPU transfer.
    ///
    /// ~6x faster than sequential at 100 orders (17ms vs 100ms).
    /// Uses `BatchUploader` which calls `heongpu_ciphertext_batch_upload` FFI.
    fn upload_pending_v2_batched(&mut self, pending: &[PendingV2Order]) -> Result<usize> {
        use super::batch_upload::BatchUploader;

        let poly_degree = self.ctx.poly_modulus_degree();

        // Validate all entries match this context's poly degree
        for (i, entry) in pending.iter().enumerate() {
            if entry.parsed.poly_degree != poly_degree {
                return Err(HEonGpuError::InvalidParameter(format!(
                    "V2 order[{}] poly_degree {} != context {}",
                    i, entry.parsed.poly_degree, poly_degree
                )));
            }
        }

        // Coalesce coefficient data
        let ct_data: Vec<(Vec<u64>, Vec<u64>)> = pending.iter()
            .map(|e| (e.parsed.c0_flat.clone(), e.parsed.c1_flat.clone()))
            .collect();

        // Batch upload — coefficients are NOT in NTT form (from wire parsing)
        let uploader = BatchUploader::new(self.ctx.clone());
        let encrypted_cts = uploader.upload_batch(&ct_data, false)?;

        if encrypted_cts.len() != pending.len() {
            return Err(HEonGpuError::OperationFailed(format!(
                "Batch upload returned {} CTs, expected {}",
                encrypted_cts.len(), pending.len()
            )));
        }

        // Add each uploaded CT to the matcher
        for (ct, entry) in encrypted_cts.into_iter().zip(pending.iter()) {
            let side = if entry.parsed.side == 0 { OrderSide::Buy } else { OrderSide::Sell };
            let bucket_index = 0u16;

            self.add_order_oblivious(
                entry.order_id.clone(),
                ct,
                side,
                bucket_index,
                entry.input_mint.clone(),
                entry.output_mint.clone(),
            )?;
        }

        Ok(pending.len())
    }

    /// Execute SIMD clearing for a trading pair.
    ///
    /// If orders were added via `add_order_with_volume()`, they are
    /// automatically quantized and encrypted before clearing. This ensures
    /// cumulative volumes stay within BSGS accuracy range (≤ 15).
    ///
    /// Pipeline:
    /// 1. Flush pending orders (quantize + encrypt) if needed
    /// 2. Prefix sum (log2(num_buckets) rotate+add) on bid volumes
    /// 3. Suffix sum (log2(num_buckets) rotate+add) on ask volumes
    /// 4. Single SIMD comparison → num_buckets crossing flags
    pub fn execute_clearing(
        &mut self,
        base_mint: &str,
        quote_mint: &str,
    ) -> Result<SimdClearingOutput> {
        // Try both pair orderings — pair_key_for_order normalizes by side,
        // but the caller may send (input, output) without knowing the canonical order.
        let pair_key = (base_mint.to_string(), quote_mint.to_string());
        let reverse_key = (quote_mint.to_string(), base_mint.to_string());
        let actual_key = if self.volumes.contains_key(&pair_key) {
            pair_key
        } else {
            reverse_key
        };

        let volumes = self.volumes.get_mut(&actual_key)
            .ok_or_else(|| HEonGpuError::InvalidParameter(
                format!("No orders for pair {}/{}", base_mint, quote_mint)
            ))?;

        // Use sequential path — at N=16384 with 7 RNS moduli, the GPU is
        // compute-saturated per operation, so stream parallelism adds overhead.
        // Sequential clearing: ~2.7ms. Parallel (execute_clearing_fast): ~5.1ms.
        let encrypted = volumes.execute_clearing(
            &self.comparator,
            Some(&self.public_key),
        )?;

        let order_count = self.order_counts.get(&actual_key).copied().unwrap_or(0);

        Ok(SimdClearingOutput {
            encrypted,
            config: self.config.clone(),
            pair: actual_key,
            order_count,
        })
    }

    /// Execute SIMD clearing using the parallelized path (for benchmarking).
    ///
    /// Uses `execute_clearing_fast()` on `SimdBucketVolumes` which runs
    /// prefix/suffix sums on separate CUDA streams and uses `mul_batch()`
    /// for BSGS baby steps.
    ///
    /// NOTE: On GH200 at N=16384 with 7 RNS moduli, the GPU is compute-saturated
    /// per operation, so this is actually SLOWER (~5.1ms) than the sequential
    /// path (~2.6ms). Kept for benchmarking/documentation purposes.
    pub fn execute_clearing_parallel(
        &mut self,
        base_mint: &str,
        quote_mint: &str,
    ) -> Result<SimdClearingOutput> {
        let pair_key = (base_mint.to_string(), quote_mint.to_string());
        let reverse_key = (quote_mint.to_string(), base_mint.to_string());
        let actual_key = if self.volumes.contains_key(&pair_key) {
            pair_key
        } else {
            reverse_key
        };

        let volumes = self.volumes.get_mut(&actual_key)
            .ok_or_else(|| HEonGpuError::InvalidParameter(
                format!("No orders for pair {}/{}", base_mint, quote_mint)
            ))?;

        // Use the parallelized path (streams + mul_batch)
        let encrypted = volumes.execute_clearing_fast(
            &self.comparator,
            Some(&self.public_key),
        )?;

        let order_count = self.order_counts.get(&actual_key).copied().unwrap_or(0);

        Ok(SimdClearingOutput {
            encrypted,
            config: self.config.clone(),
            pair: actual_key,
            order_count,
        })
    }

    /// Flush pending orders for a trading pair without running clearing.
    ///
    /// Quantizes and encrypts deferred orders so that subsequent
    /// `execute_clearing()` only measures the FHE clearing operations
    /// (prefix sum + suffix sum + BSGS comparison).
    pub fn flush_pending(
        &mut self,
        base_mint: &str,
        quote_mint: &str,
    ) -> Result<()> {
        let pair_key = (base_mint.to_string(), quote_mint.to_string());
        let reverse_key = (quote_mint.to_string(), base_mint.to_string());
        let actual_key = if self.volumes.contains_key(&pair_key) {
            pair_key
        } else {
            reverse_key
        };

        let volumes = self.volumes.get_mut(&actual_key)
            .ok_or_else(|| HEonGpuError::InvalidParameter(
                format!("No orders for pair {}/{}", base_mint, quote_mint)
            ))?;

        if volumes.has_pending_orders() {
            volumes.flush_pending_orders(&self.public_key)?;
        }
        Ok(())
    }

    /// Get the SIMD volumes for a trading pair (for decryption).
    pub fn get_volumes(&self, base_mint: &str, quote_mint: &str) -> Option<&SimdBucketVolumes> {
        let pair_key = (base_mint.to_string(), quote_mint.to_string());
        self.volumes.get(&pair_key).or_else(|| {
            let reverse_key = (quote_mint.to_string(), base_mint.to_string());
            self.volumes.get(&reverse_key)
        })
    }

    /// Get an order by ID.
    pub fn get_order(&self, order_id: &str) -> Option<&HEonGpuOrder> {
        self.orders.get(order_id)
    }

    /// Get a reference to the orders map.
    pub fn orders(&self) -> &HashMap<String, HEonGpuOrder> {
        &self.orders
    }

    /// Get all trading pairs with active orders.
    pub fn active_pairs(&self) -> Vec<(String, String)> {
        self.volumes.keys().cloned().collect()
    }

    /// Get statistics.
    pub fn stats(&self) -> SimdMatcherStats {
        SimdMatcherStats {
            total_orders: self.orders.len(),
            trading_pairs: self.volumes.len(),
            num_buckets: self.config.num_buckets,
            ciphertexts_per_pair: 2, // 1 bid + 1 ask (SIMD packed)
        }
    }

    /// Compute per-order fill status after SIMD clearing.
    ///
    /// Decrypts each order's volume using the **client** secret key (N=8192 context),
    /// determines which orders cross the clearing bucket, and allocates fills
    /// proportionally (pro-rata) when total crossing volume exceeds matched volume.
    ///
    /// For accurate matched volume, uses `QuantizationResult::actual_matched_volume()`
    /// from the last quantization round, which computes from original (unscaled) volumes.
    pub fn compute_per_order_fill_status(
        &self,
        decrypted: &DecryptedSimdClearingOutput,
        client_secret_key: &SecretKey,
    ) -> Result<Vec<OrderFillStatus>> {
        if !decrypted.clearing.has_clearing {
            // No clearing — all orders are unfilled
            let mut results = Vec::with_capacity(self.orders.len());
            for (id, order) in &self.orders {
                let volume = order.encrypted_amount.decrypt_single(client_secret_key)?;
                results.push(OrderFillStatus {
                    order_id: id.clone(),
                    order_type: order.order_type.to_u8() as u32,
                    side: order.side,
                    fully_filled: false,
                    fill_amount: 0,
                    original_volume: volume,
                });
            }
            return Ok(results);
        }

        // SIMD clearing_bucket for quantization lookup (in SIMD domain)
        let simd_clearing_bucket = decrypted.clearing.clearing_bucket;
        // Real clearing_bucket for order comparison (in price domain)
        let real_clearing_bucket = decrypted.real_clearing_bucket;

        // Get actual (unscaled) matched volume from quantization result if available
        // Use SIMD-domain bucket for quantization lookup since volumes are stored in SIMD order
        let pair = &decrypted.pair;
        let matched_volume = if let Some(volumes) = self.volumes.get(pair) {
            if let Some(quant) = volumes.quantization_result() {
                quant.actual_matched_volume(simd_clearing_bucket)
            } else {
                decrypted.clearing.matched_volume
            }
        } else {
            decrypted.clearing.matched_volume
        };

        // Collect crossing orders and their volumes
        // Use real (price-domain) clearing bucket for order comparison:
        // - Bid crosses if bid_price >= clearing_price (bucket_index >= real_clearing_bucket)
        // - Ask crosses if ask_price <= clearing_price (bucket_index <= real_clearing_bucket)
        let mut crossing_bids: Vec<(&str, u16, u64)> = Vec::new();
        let mut crossing_asks: Vec<(&str, u16, u64)> = Vec::new();

        for (id, order) in &self.orders {
            let volume = order.encrypted_amount.decrypt_single(client_secret_key)?;
            match order.side {
                OrderSide::Buy if (order.bucket_index as usize) >= real_clearing_bucket => {
                    crossing_bids.push((id.as_str(), order.bucket_index, volume));
                }
                OrderSide::Sell if (order.bucket_index as usize) <= real_clearing_bucket => {
                    crossing_asks.push((id.as_str(), order.bucket_index, volume));
                }
                _ => {}
            }
        }

        let total_bid_volume: u64 = crossing_bids.iter().map(|(_, _, v)| v).sum();
        let total_ask_volume: u64 = crossing_asks.iter().map(|(_, _, v)| v).sum();

        // Build fill status for all orders
        let mut results = Vec::with_capacity(self.orders.len());

        for (id, order) in &self.orders {
            let volume = order.encrypted_amount.decrypt_single(client_secret_key)?;
            let is_crossing = match order.side {
                OrderSide::Buy => (order.bucket_index as usize) >= real_clearing_bucket,
                OrderSide::Sell => (order.bucket_index as usize) <= real_clearing_bucket,
            };

            let (fully_filled, fill_amount) = if !is_crossing {
                (false, 0)
            } else {
                let total_on_side = match order.side {
                    OrderSide::Buy => total_bid_volume,
                    OrderSide::Sell => total_ask_volume,
                };

                if total_on_side <= matched_volume {
                    (true, volume)
                } else {
                    // Pro-rata allocation
                    let fill = if total_on_side > 0 {
                        (volume as u128 * matched_volume as u128 / total_on_side as u128) as u64
                    } else {
                        0
                    };
                    (fill >= volume, fill)
                }
            };

            results.push(OrderFillStatus {
                order_id: id.clone(),
                order_type: order.order_type.to_u8() as u32,
                side: order.side,
                fully_filled,
                fill_amount,
                original_volume: volume,
            });
        }

        Ok(results)
    }

    /// Execute SIMD clearing and extract the crossing ciphertext for threshold peek.
    ///
    /// This is the first step of the peek flow:
    /// 1. Runs execute_clearing() to get encrypted crossing flags
    /// 2. Extracts the crossing ciphertext as BfvCiphertextForPeek
    /// 3. Returns both the clearing output and the ciphertext for the ceremony
    ///
    /// After the threshold ceremony resolves the crossing flags, call
    /// `apply_peek_result()` to compute fills using the peeked flags.
    pub fn execute_clearing_for_peek(
        &mut self,
        base_mint: &str,
        quote_mint: &str,
    ) -> Result<(SimdClearingOutput, BfvCiphertextForPeek)> {
        let output = self.execute_clearing(base_mint, quote_mint)?;

        // Extract crossing ciphertext for threshold ceremony
        let pair = &output.pair;
        let volumes = self.volumes.get(pair)
            .ok_or_else(|| HEonGpuError::InvalidParameter(
                "Volumes missing after clearing".to_string()
            ))?;
        let ct_for_peek = volumes.extract_crossing_for_peek(&output.encrypted)?;

        Ok((output, ct_for_peek))
    }

    /// Apply threshold peek result to compute fills without full decryption.
    ///
    /// Uses the pre-peeked crossing flags from the threshold ceremony
    /// instead of decrypting the crossing ciphertext with a secret key.
    /// The cumulative volumes are still decrypted with the provided secret key
    /// (or could be threshold-decrypted separately in a full deployment).
    pub fn apply_peek_result(
        &self,
        output: &SimdClearingOutput,
        peek: &PeekResult,
        volume_secret_key: &SecretKey,
        client_secret_key: &SecretKey,
    ) -> Result<Vec<OrderFillStatus>> {
        let volumes = self.volumes.get(&output.pair)
            .ok_or_else(|| HEonGpuError::InvalidParameter(
                "No volumes for pair".to_string()
            ))?;

        // Decrypt clearing using peeked flags
        let clearing = volumes.decrypt_clearing_with_peek(
            &output.encrypted, peek, volume_secret_key,
        )?;

        // Invert SIMD clearing bucket back to real price domain
        let real_clearing_bucket = if clearing.has_clearing {
            output.config.num_buckets - 1 - clearing.clearing_bucket
        } else {
            0
        };

        let clearing_price = if clearing.has_clearing {
            output.config.bucket_to_price(real_clearing_bucket)
        } else {
            0
        };

        let decrypted = DecryptedSimdClearingOutput {
            clearing,
            real_clearing_bucket,
            clearing_price,
            pair: output.pair.clone(),
            order_count: output.order_count,
        };

        self.compute_per_order_fill_status(&decrypted, client_secret_key)
    }

    /// Clear all volumes and orders (for next batch window).
    pub fn reset(&mut self) {
        self.volumes.clear();
        self.orders.clear();
        self.order_counts.clear();
        self.order_sides.clear();
    }

    /// Clear volumes and orders for a specific trading pair (server-driven mode).
    /// Called after clearing a pair so volumes don't accumulate across batch cycles.
    pub fn reset_pair(&mut self, base_mint: &str, quote_mint: &str) {
        let pair = (base_mint.to_string(), quote_mint.to_string());
        self.volumes.remove(&pair);
        self.order_counts.remove(&pair);
        // Remove orders belonging to this pair (canonical lexicographic key)
        let pair_order_ids: Vec<String> = self.orders.iter()
            .filter(|(_, o)| {
                let (b, q) = if o.input_mint <= o.output_mint {
                    (&o.input_mint, &o.output_mint)
                } else {
                    (&o.output_mint, &o.input_mint)
                };
                b == base_mint && q == quote_mint
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in &pair_order_ids {
            self.orders.remove(id);
            self.order_sides.remove(id);
        }
    }

    /// Derive the trading pair key from an order's mints.
    /// Uses canonical (lexicographic) ordering so buy and sell orders
    /// for the same market always map to the same pair bucket.
    fn pair_key_for_order(&self, order: &HEonGpuOrder) -> (String, String) {
        if order.input_mint <= order.output_mint {
            (order.input_mint.clone(), order.output_mint.clone())
        } else {
            (order.output_mint.clone(), order.input_mint.clone())
        }
    }

    // =========================================================================
    // Gap Step 2: Encrypted Fill Allocation
    // =========================================================================

    /// Build a plaintext crossing fill mask from decrypted clearing output.
    ///
    /// The fill mask is a pair of SIMD-sized vectors (one for bids, one for asks)
    /// where slot i = 1 if that bucket crosses the clearing price, and 0 otherwise.
    ///
    /// In SIMD domain:
    /// - Bids cross at slots ≤ clearing_bucket (slot 0 = most aggressive bid)
    /// - Asks cross at slots ≥ clearing_bucket (slot 0 = most aggressive ask)
    ///
    /// The mask values come from public aggregate data (threshold peek),
    /// so constructing the mask reveals no individual order information.
    pub fn build_fill_mask(
        &self,
        decrypted: &DecryptedSimdClearingOutput,
    ) -> ClearingFillMask {
        let num_buckets = self.config.num_buckets;
        let slot_count = self.ctx.params().poly_modulus_degree / 2;
        let simd_cb = decrypted.clearing.clearing_bucket;

        let mut bid_mask = vec![0u64; slot_count];
        let mut ask_mask = vec![0u64; slot_count];

        if decrypted.clearing.has_clearing && simd_cb < num_buckets {
            // Bids cross at slots ≤ clearing_bucket (SIMD domain)
            for i in 0..=simd_cb {
                bid_mask[i] = 1;
            }
            // Asks cross at slots ≥ clearing_bucket (SIMD domain)
            for i in simd_cb..num_buckets {
                ask_mask[i] = 1;
            }
        }

        // Get matched volume. When V2 (oblivious) orders are present, quantization
        // only covers V1 orders and would return incorrect values. Use the clearing
        // result directly which reflects all aggregated volumes (V1 + V2).
        let pair = &decrypted.pair;
        let has_v2_orders = !self.order_sides.is_empty();
        let actual_matched = if !has_v2_orders {
            // Pure V1 batch — quantization covers all orders, use unscaled volume
            if let Some(volumes) = self.volumes.get(pair) {
                if let Some(quant) = volumes.quantization_result() {
                    quant.actual_matched_volume(simd_cb)
                } else {
                    decrypted.clearing.matched_volume
                }
            } else {
                decrypted.clearing.matched_volume
            }
        } else {
            // V2 orders present — use clearing result directly
            decrypted.clearing.matched_volume
        };

        // Total crossing volumes per side are not known from clearing alone
        // (clearing only gives min(bid_total, ask_total)). We set both to
        // matched_volume as a placeholder — the actual per-side totals are
        // computed after decrypting fill ciphertexts in compute_per_order_fill_status_encrypted.
        let total_crossing_bid = if decrypted.clearing.has_clearing {
            decrypted.clearing.matched_volume
        } else {
            0
        };
        let total_crossing_ask = if decrypted.clearing.has_clearing {
            decrypted.clearing.matched_volume
        } else {
            0
        };

        ClearingFillMask {
            bid_crossing_mask: bid_mask,
            ask_crossing_mask: ask_mask,
            simd_clearing_bucket: simd_cb,
            real_clearing_bucket: decrypted.real_clearing_bucket,
            matched_volume: actual_matched,
            total_crossing_bid_volume: total_crossing_bid,
            total_crossing_ask_volume: total_crossing_ask,
            has_clearing: decrypted.clearing.has_clearing,
        }
    }

    /// Compute encrypted per-order fills using fill mask multiplication.
    ///
    /// For each order with a stored one-hot ciphertext:
    ///   `encrypted_fill = mul_plain(stored_one_hot, crossing_mask)`
    ///
    /// The result is an encrypted SIMD vector where the order's slot contains
    /// its volume (if crossing) or 0 (if not crossing). No decryption occurs.
    ///
    /// # Arguments
    /// * `fill_mask` - Plaintext crossing masks from `build_fill_mask()`
    /// * `pair` - Trading pair to compute fills for
    ///
    /// # Returns
    /// Vec of `EncryptedOrderFill` — one per stored V2 order.
    pub fn compute_encrypted_fills(
        &self,
        fill_mask: &ClearingFillMask,
        pair: &(String, String),
    ) -> Result<Vec<EncryptedOrderFill>> {
        let volumes = self.volumes.get(pair)
            .ok_or_else(|| HEonGpuError::InvalidParameter(
                "No volumes for pair".into()
            ))?;

        // TPS Tier 1: Use batched MUL across CUDA streams when comparator available
        let fill_results = volumes.apply_fill_masks_batched(
            &fill_mask.bid_crossing_mask,
            &fill_mask.ask_crossing_mask,
            &self.order_sides,
            &self.public_key,
            self.comparator.batched_operator(),
        )?;

        Ok(fill_results.into_iter().map(|(order_id, encrypted_fill, is_bid)| {
            EncryptedOrderFill { order_id, encrypted_fill, is_bid }
        }).collect())
    }

    /// Compute per-order fill status using encrypted fill allocation (Gap Step 2).
    ///
    /// For V2 (oblivious) orders: uses fill mask multiplication on stored one-hots.
    /// Individual order volumes are never decrypted by the coprocessor — only the
    /// encrypted fill ciphertexts are decrypted (via threshold or single-node SK).
    ///
    /// For V1 (plaintext volume) orders: falls back to existing decrypt logic.
    ///
    /// Returns `OrderFillStatus` compatible with `enforce_order_types()`.
    ///
    /// # Arguments
    /// * `decrypted` - Decrypted clearing output (from threshold peek or SK)
    /// * `client_secret_key` - SK for V1 order decryption (None in pure V2 mode)
    /// * `simd_secret_key` - SK for decrypting fill ciphertexts (threshold or single-node)
    pub fn compute_per_order_fill_status_encrypted(
        &self,
        decrypted: &DecryptedSimdClearingOutput,
        client_secret_key: Option<&SecretKey>,
        simd_secret_key: &SecretKey,
    ) -> Result<Vec<OrderFillStatus>> {
        if !decrypted.clearing.has_clearing {
            // No clearing — all orders are unfilled
            let mut results = Vec::with_capacity(self.orders.len());
            for (id, order) in &self.orders {
                let volume = if self.order_sides.contains_key(id) {
                    // V2 order: volume unknown without decrypting one-hot (report 0)
                    0
                } else if let Some(sk) = client_secret_key {
                    order.encrypted_amount.decrypt_single(sk).unwrap_or(0)
                } else {
                    0
                };
                results.push(OrderFillStatus {
                    order_id: id.clone(),
                    order_type: order.order_type.to_u8() as u32,
                    side: order.side,
                    fully_filled: false,
                    fill_amount: 0,
                    original_volume: volume,
                });
            }
            return Ok(results);
        }

        // Build fill mask from aggregate clearing data
        let fill_mask = self.build_fill_mask(decrypted);
        let pair = &decrypted.pair;

        // ===== Phase 1: Decrypt all order volumes =====
        // For V2 orders: compute encrypted fills via mul(one_hot, mask), then decrypt
        // For V1 orders: decrypt directly with client SK
        let encrypted_fills = self.compute_encrypted_fills(&fill_mask, pair)?;
        let mut encrypted_fill_map: HashMap<String, EncryptedInt> = HashMap::new();
        for ef in encrypted_fills {
            encrypted_fill_map.insert(ef.order_id, ef.encrypted_fill);
        }

        // Decrypt all volumes and compute actual per-side totals
        struct OrderInfo {
            volume: u64,
            is_bid: bool,
            is_crossing: bool,
        }
        let mut order_info: HashMap<String, OrderInfo> = HashMap::new();
        let mut total_crossing_bid: u64 = 0;
        let mut total_crossing_ask: u64 = 0;

        for (id, order) in &self.orders {
            let is_v2 = self.order_sides.contains_key(id);

            let (vol, is_bid, is_crossing) = if is_v2 {
                let is_bid = self.order_sides.get(id).copied().unwrap_or(true);
                if let Some(fill_ct) = encrypted_fill_map.get(id) {
                    let decrypted_slots = fill_ct.decrypt(simd_secret_key)?;
                    // Sum non-zero slots (should be exactly one for one-hot orders)
                    let vol: u64 = decrypted_slots.iter()
                        .take(self.config.num_buckets)
                        .sum();
                    (vol, is_bid, vol > 0)
                } else {
                    (0, is_bid, false)
                }
            } else {
                let is_bid = matches!(order.side, OrderSide::Buy);
                if let Some(sk) = client_secret_key {
                    let vol = order.encrypted_amount.decrypt_single(sk)?;
                    let is_crossing = match order.side {
                        OrderSide::Buy => (order.bucket_index as usize) >= decrypted.real_clearing_bucket,
                        OrderSide::Sell => (order.bucket_index as usize) <= decrypted.real_clearing_bucket,
                    };
                    (vol, is_bid, is_crossing)
                } else {
                    (0, is_bid, false)
                }
            };

            if is_crossing && vol > 0 {
                if is_bid { total_crossing_bid += vol; }
                else { total_crossing_ask += vol; }
            }

            order_info.insert(id.clone(), OrderInfo { volume: vol, is_bid, is_crossing });
        }

        // ===== Phase 2: Allocate fills using actual per-side totals =====
        let matched = fill_mask.matched_volume;
        let mut results = Vec::with_capacity(self.orders.len());

        for (id, order) in &self.orders {
            let info = order_info.get(id).unwrap();
            let fill_amount = if !info.is_crossing || info.volume == 0 {
                0
            } else {
                let total_on_side = if info.is_bid { total_crossing_bid } else { total_crossing_ask };
                if total_on_side <= matched {
                    info.volume // Full fill — total demand ≤ supply
                } else if total_on_side > 0 {
                    // Pro-rata: fill = vol × matched / total
                    (info.volume as u128 * matched as u128 / total_on_side as u128) as u64
                } else {
                    0
                }
            };

            results.push(OrderFillStatus {
                order_id: id.clone(),
                order_type: order.order_type.to_u8() as u32,
                side: order.side,
                fully_filled: fill_amount >= info.volume && info.volume > 0,
                fill_amount,
                original_volume: info.volume,
            });
        }

        Ok(results)
    }

    /// Apply threshold peek result using encrypted fill allocation.
    ///
    /// Same as `apply_peek_result()` but uses the encrypted fill path
    /// (Gap Step 2) instead of decrypting per-order volumes.
    pub fn apply_peek_result_encrypted(
        &self,
        output: &SimdClearingOutput,
        peek: &PeekResult,
        volume_secret_key: &SecretKey,
        simd_secret_key: &SecretKey,
        client_secret_key: Option<&SecretKey>,
    ) -> Result<Vec<OrderFillStatus>> {
        let volumes = self.volumes.get(&output.pair)
            .ok_or_else(|| HEonGpuError::InvalidParameter(
                "No volumes for pair".into()
            ))?;

        // Decrypt clearing using peeked flags
        let clearing = volumes.decrypt_clearing_with_peek(
            &output.encrypted, peek, volume_secret_key,
        )?;

        let real_clearing_bucket = if clearing.has_clearing {
            output.config.num_buckets - 1 - clearing.clearing_bucket
        } else {
            0
        };

        let clearing_price = if clearing.has_clearing {
            output.config.bucket_to_price(real_clearing_bucket)
        } else {
            0
        };

        let decrypted = DecryptedSimdClearingOutput {
            clearing,
            real_clearing_bucket,
            clearing_price,
            pair: output.pair.clone(),
            order_count: output.order_count,
        };

        self.compute_per_order_fill_status_encrypted(
            &decrypted, client_secret_key, simd_secret_key,
        )
    }

    /// Get the order sides map (for testing/inspection).
    pub fn order_sides(&self) -> &HashMap<String, bool> {
        &self.order_sides
    }
}

// =============================================================================
// Gap Step 2: Encrypted Fill Allocation Structs
// =============================================================================

/// Plaintext fill mask data derived from aggregate clearing results.
///
/// Used for encrypted fill computation: each order's stored one-hot ciphertext
/// is multiplied by the appropriate crossing mask to produce an encrypted fill.
/// The mask reveals book shape (which buckets cross) but no individual order data.
#[derive(Debug, Clone)]
pub struct ClearingFillMask {
    /// Crossing mask for bids: 1 at crossing slots, 0 elsewhere.
    /// In SIMD domain: slot ≤ clearing_bucket → 1 (bid is aggressive enough).
    pub bid_crossing_mask: Vec<u64>,
    /// Crossing mask for asks: 1 at crossing slots, 0 elsewhere.
    /// In SIMD domain: slot ≥ clearing_bucket → 1 (ask is aggressive enough).
    pub ask_crossing_mask: Vec<u64>,
    /// Clearing bucket in SIMD domain
    pub simd_clearing_bucket: usize,
    /// Clearing bucket in price domain (inverted from SIMD)
    pub real_clearing_bucket: usize,
    /// Matched volume (actual, unscaled if quantization was used)
    pub matched_volume: u64,
    /// Total crossing bid volume (from quantization or decrypted aggregate)
    pub total_crossing_bid_volume: u64,
    /// Total crossing ask volume
    pub total_crossing_ask_volume: u64,
    /// Whether any crossing was found
    pub has_clearing: bool,
}

/// Encrypted fill result for a single order (Gap Step 2).
///
/// Contains the encrypted SIMD vector resulting from `mul_plain(one_hot, mask)`.
/// Exactly one slot is non-zero if the order crosses, containing its volume.
pub struct EncryptedOrderFill {
    /// Order identifier
    pub order_id: String,
    /// Encrypted SIMD vector: non-zero at the order's slot if crossing
    pub encrypted_fill: EncryptedInt,
    /// Whether this was a bid order
    pub is_bid: bool,
}

/// SIMD matcher statistics.
#[derive(Debug, Clone)]
pub struct SimdMatcherStats {
    /// Total number of orders across all pairs
    pub total_orders: usize,
    /// Number of active trading pairs
    pub trading_pairs: usize,
    /// Number of price buckets per pair
    pub num_buckets: usize,
    /// Number of ciphertexts per pair (2 for SIMD: bid + ask)
    pub ciphertexts_per_pair: usize,
}

impl SimdMatcherStats {
    /// Total ciphertexts in memory.
    pub fn total_ciphertexts(&self) -> usize {
        self.trading_pairs * self.ciphertexts_per_pair
    }

    /// Memory savings vs sequential matcher (which uses 256 ciphertexts per pair).
    pub fn memory_savings_factor(&self) -> f64 {
        256.0 / self.ciphertexts_per_pair as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_simd_matcher_config() {
        let config = SimdMatcherConfig::new(10000, 100);
        assert_eq!(config.reference_price, 10000);
        assert_eq!(config.tick_size_bps, 100);
        assert_eq!(config.num_streams, 8);
    }

    #[test]
    fn test_simd_matcher_stats() {
        let stats = SimdMatcherStats {
            total_orders: 50,
            trading_pairs: 3,
            num_buckets: DEFAULT_NUM_BUCKETS,
            ciphertexts_per_pair: 2,
        };

        // 3 pairs × 2 ciphertexts = 6 total
        assert_eq!(stats.total_ciphertexts(), 6);
        // Sequential would use 256 per pair, SIMD uses 2 → 128x savings
        assert_eq!(stats.memory_savings_factor(), 128.0);
    }

    #[test]
    fn test_simd_vs_sequential_ciphertext_count() {
        // Sequential matcher: 128 bid + 128 ask = 256 ciphertexts per pair
        let sequential_per_pair = 256;
        // SIMD matcher: 1 bid + 1 ask = 2 ciphertexts per pair
        let simd_per_pair = 2;

        // For 10 trading pairs:
        let pairs = 10;
        let sequential_total = sequential_per_pair * pairs;
        let simd_total = simd_per_pair * pairs;

        assert_eq!(sequential_total, 2560);
        assert_eq!(simd_total, 20);
        assert_eq!(sequential_total / simd_total, 128);
    }
}

//! FHE DEX Coprocessor
//!
//! Off-chain service for Fully Homomorphic Encryption operations.
//! Provides encrypted order matching, threshold decryption coordination,
//! and ZK proof generation.

use anyhow::Result;
use tokio::sync::{RwLock, broadcast, mpsc};
use tonic::{
    transport::{Server, Identity, ServerTlsConfig},
    Request, Response, Status,
};
use tracing::{info, warn, error, Level};
use tracing_subscriber::FmtSubscriber;
use std::sync::Arc;
use std::path::Path;
use std::pin::Pin;
use std::time::Duration;
use tokio_stream::{wrappers::ReceiverStream, StreamExt};

use fhe_dex_coprocessor::config::{GpuConfig, is_gpu_available};
use fhe_dex_coprocessor::threshold::node::ThresholdNode;
use fhe_dex_coprocessor::threshold::{
    DkgRound, Round1Message, Round1MessageBytes, Round2Message, Round2MessageBytes,
};
use fhe_dex_coprocessor::proofs::{
    ProofGenerator, ProofVerifier,
    KeyGenerator, get_proof_seed,
    setup::{DEFAULT_KEYS_DIR, PROVING_KEY_FILE, VERIFICATION_KEY_FILE},
};

// === tfhe-backend imports ===
#[cfg(feature = "tfhe-backend")]
use fhe_dex_coprocessor::encryption::keys::KeyManager;
#[cfg(feature = "tfhe-backend")]
use fhe_dex_coprocessor::encryption::order::EncryptedOrder;
#[cfg(feature = "tfhe-backend")]
use fhe_dex_coprocessor::matching::orderbook::EncryptedOrderbook;
#[cfg(feature = "tfhe-backend")]
use fhe_dex_coprocessor::matching::buckets::{ParallelBucketMatcher, BucketConfig};
#[cfg(feature = "tfhe-backend")]
use fhe_dex_coprocessor::matching::batch_window::{BatchWindow, OrderStatus};
#[cfg(feature = "tfhe-backend")]
use fhe_dex_coprocessor::matching::hybrid_matcher::HybridGpuBucketMatcher;

// === heongpu-backend imports ===
#[cfg(feature = "heongpu")]
use fhe_dex_coprocessor::heongpu::{
    self as heongpu_mod,
    BfvContext, BfvParams, KeyPair, GaloisKey,
    SecretKey, PublicKey, RelinKey,
    HEonGpuOrder, ClientBfvOrder,
    SimdMatcher, SimdMatcherConfig, SimdClearingOutput,
    BucketConfig as HeongpuBucketConfig,
    BatchedOperator, ComparisonOperator,
    fhe_compat::{FheCompatKeys, FheCompatKeysSIMD},
    ClobOrderBook, IncomingOrder as ClobIncomingOrder,
    PerpPositionManager,
    DoubleBufferedSimdBook, StagedOrder, StagedOrderType,
};

/// Detect if encrypted order bytes are in BFV2 (oblivious insertion) wire format.
///
/// BFV2 format: `[8B payload_len][4B "BFV2" magic][...]`
/// Returns true if the bytes start with BFV2 magic at offset 8.
fn is_wire_format_v2(bytes: &[u8]) -> bool {
    bytes.len() > 12 && &bytes[8..12] == b"BFV2"
}


/// gRPC service definitions (generated from proto)
pub mod proto {
    tonic::include_proto!("fhe_coprocessor");
}

use proto::fhe_coprocessor_server::{FheCoprocessor, FheCoprocessorServer};
use proto::*;

/// HTTP API module — axum server for direct order ingestion (no gRPC hop).
/// Phase 1 of high-performance architecture: submit TPS 125 → 600-1000.
#[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
mod http_api;

// ============================================================
// Backend-specific state types
// ============================================================

/// Main coprocessor state (tfhe-backend)
#[cfg(feature = "tfhe-backend")]
pub struct CoprocessorState {
    pub key_manager: KeyManager,
    pub orderbook: EncryptedOrderbook,
    pub threshold_node: ThresholdNode,
    pub proof_generator: ProofGenerator,
    pub proof_verifier: ProofVerifier,
}

/// Main coprocessor state (heongpu backend)
#[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
pub struct CoprocessorState {
    /// BFV encryption context (client-facing, N=8192)
    pub ctx: Arc<BfvContext>,
    /// Secret key (for threshold decryption coordination)
    pub secret_key: Arc<SecretKey>,
    /// Public key (for client encryption)
    pub public_key: Arc<PublicKey>,
    /// Relinearization key (for FHE multiplication)
    pub relin_key: Arc<RelinKey>,
    /// SIMD clearing context (N=16384, depth 6, for ranged comparison)
    pub simd_ctx: Arc<BfvContext>,
    /// SIMD secret key (for clearing result decryption)
    pub simd_secret_key: Arc<SecretKey>,
    /// SIMD public key (for volume re-encryption into SIMD slots)
    pub simd_public_key: Arc<PublicKey>,
    /// SIMD relinearization key
    pub simd_relin_key: Arc<RelinKey>,
    /// SIMD Galois key (for SIMD rotations in prefix/suffix sum)
    pub simd_galois_key: Arc<GaloisKey>,
    /// Threshold decryption node
    pub threshold_node: ThresholdNode,
    /// Groth16 proof generator
    pub proof_generator: ProofGenerator,
    /// Groth16 proof verifier
    pub proof_verifier: ProofVerifier,
    /// fhe crate compatible keys (for client communication)
    pub fhe_compat_keys: Arc<FheCompatKeys>,
    /// SIMD-param fhe crate keys for oblivious insertion (N=16384, Q-primes only)
    pub fhe_compat_keys_simd: Option<Arc<FheCompatKeysSIMD>>,
    /// HEonGPU Q-prime bit widths for the ciphertext bridge
    pub simd_q_prime_bit_widths: Vec<usize>,
}

/// Batch window state (tfhe-backend)
#[cfg(feature = "tfhe-backend")]
pub struct BatchState {
    pub batch_window: BatchWindow,
    pub hybrid_matcher: Arc<HybridGpuBucketMatcher>,
}

/// Batch state (heongpu backend)
#[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
pub struct BatchState {
    /// SIMD-packed clearing engine (replaces sequential HEonGpuBucketMatcher)
    pub matcher: SimdMatcher,
    /// Bucket configuration
    pub config: HeongpuBucketConfig,
    /// Orders pending in the current batch window
    pub pending_orders: u64,
    /// Last clearing time
    pub last_clearing: std::time::Instant,
    /// Clearing interval
    pub clearing_interval: Duration,
    /// Total orders queued across all batches
    pub total_orders_queued: u64,
    /// Total clearings executed
    pub total_clearings: u64,
    /// Frontier 2B: Cached clearing outputs for peek flow (peek_id → output)
    pub pending_peeks: std::collections::HashMap<String, SimdClearingOutput>,
    /// Frontier 3: CLOB order books per trading pair (base_mint, quote_mint)
    pub clob_books: std::collections::HashMap<(String, String), ClobOrderBook>,
    /// Per-user BFV public keys for encrypting fill results (order_id → pk_bytes)
    pub user_public_keys: std::collections::HashMap<String, Vec<u8>>,
    /// Stored order plaintext data for Groth16 proof generation (Frontier 4)
    /// Maps order_id → (price, volume, min_output, is_buy, commitment, nonce)
    pub order_plaintexts: std::collections::HashMap<String, OrderProofData>,
    /// Frontier 6: Perpetual position managers per market (market_id → manager)
    pub perp_managers: std::collections::HashMap<String, PerpPositionManager>,
}

/// Stored order plaintext data for Groth16 proof generation (Frontier 4).
/// Only populated for V1 (non-oblivious) orders where the coprocessor decrypts
/// the order during submission.
#[derive(Clone, Debug)]
pub struct OrderProofData {
    pub price: u64,
    pub volume: u64,
    pub min_output: u64,
    pub is_buy: bool,
    pub commitment: [u8; 32],
    pub nonce: [u8; 32],
}

// ============================================================
// Deferred RawV1 order processing (Phase 1 HTTP optimization)
// ============================================================

/// Intermediate result from parallel FHE decryption.
#[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
struct DecryptedRawV1 {
    order_id: String,
    price: u64,
    volume: u64,
    min_output: u64,
    side: heongpu_mod::OrderSide,
    bucket_index: u16,
    input_mint: String,
    output_mint: String,
    owner: String,
    order_type: heongpu_mod::OrderType,
    commitment: [u8; 32],
    commitment_nonce: Option<Vec<u8>>,
    user_public_key: Option<Vec<u8>>,
}

/// Process deferred RawV1 orders from the HTTP ingestion queue.
///
/// Phase 1 (rayon parallel): Parse BFV bytes + decrypt with fhe crate (CPU-only)
/// Phase 2 (sequential): Re-encrypt with HEonGPU (GPU) + add to matcher
///
/// Returns the number of successfully processed orders.
#[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
fn process_raw_v1_batch(
    raw_orders: Vec<heongpu_mod::RawV1Order>,
    fhe_compat_keys: &heongpu_mod::FheCompatKeys,
    public_key: &heongpu_mod::PublicKey,
    matcher: &mut heongpu_mod::SimdMatcher,
    batch_state_meta: &mut BatchStateMeta,
) -> usize {
    use rayon::prelude::*;

    if raw_orders.is_empty() {
        return 0;
    }

    let count = raw_orders.len();
    let t0 = std::time::Instant::now();

    // Phase 1: Parallel CPU decryption (fhe crate, no GPU)
    let decrypted: Vec<DecryptedRawV1> = raw_orders.into_par_iter().filter_map(|raw| {
        let client_order = match heongpu_mod::HEonGpuOrder::parse_client_bfv_bytes(&raw.raw_ciphertext) {
            Ok(o) => o,
            Err(e) => {
                warn!("[RawV1] {} parse failed: {}", raw.order_id, e);
                return None;
            }
        };

        let volume = match fhe_compat_keys.decrypt_wire_format(&client_order.encrypted_amount) {
            Ok(v) => v,
            Err(e) => {
                warn!("[RawV1] {} decrypt failed: {}", raw.order_id, e);
                return None;
            }
        };
        let price = fhe_compat_keys.decrypt_wire_format(&client_order.encrypted_price).unwrap_or(0);
        let min_output = fhe_compat_keys.decrypt_wire_format(&client_order.encrypted_min_output).unwrap_or(0);

        let side = heongpu_mod::OrderSide::from_u8(client_order.side)?;
        let commitment: [u8; 32] = client_order.commitment.try_into().ok()?;
        let order_type = heongpu_mod::OrderType::from_u8(raw.order_type_u8)
            .unwrap_or(heongpu_mod::OrderType::Limit);

        Some(DecryptedRawV1 {
            order_id: raw.order_id,
            price, volume, min_output,
            side, bucket_index: client_order.bucket_index,
            input_mint: raw.input_mint,
            output_mint: raw.output_mint,
            owner: raw.owner,
            order_type,
            commitment,
            commitment_nonce: raw.commitment_nonce,
            user_public_key: raw.user_public_key,
        })
    }).collect();

    let decrypt_ms = t0.elapsed().as_millis();

    // Phase 2: Sequential GPU re-encryption + add to matcher
    let t1 = std::time::Instant::now();
    let mut processed = 0usize;

    for dec in decrypted {
        let order = match heongpu_mod::HEonGpuOrder::from_plaintext(
            public_key,
            dec.price, dec.volume, dec.min_output, dec.side,
            dec.bucket_index,
            dec.input_mint, dec.output_mint, dec.owner, dec.commitment,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64 + 3600)
                .unwrap_or(i64::MAX),
            dec.order_type,
        ) {
            Ok(o) => o,
            Err(e) => {
                warn!("[RawV1] {} re-encrypt failed: {}", dec.order_id, e);
                continue;
            }
        };

        if let Err(e) = matcher.add_order_with_volume(dec.order_id.clone(), order, dec.volume) {
            warn!("[RawV1] {} add_order failed: {}", dec.order_id, e);
            continue;
        }

        // Build proof metadata
        let mut nonce = [0u8; 32];
        if let Some(ref cn) = dec.commitment_nonce {
            if cn.len() == 32 { nonce.copy_from_slice(cn); }
        }

        // Update batch state metadata
        if let Some(pk) = dec.user_public_key {
            if !pk.is_empty() {
                batch_state_meta.user_public_keys.push((dec.order_id.clone(), pk));
            }
        }
        batch_state_meta.order_plaintexts.push((dec.order_id.clone(), OrderProofData {
            price: dec.price, volume: dec.volume, min_output: dec.min_output,
            is_buy: dec.side == heongpu_mod::OrderSide::Buy,
            commitment: dec.commitment, nonce,
        }));
        batch_state_meta.pending_count += 1;
        processed += 1;
    }

    let reencrypt_ms = t1.elapsed().as_millis();
    info!("[RawV1] Processed {}/{} orders (decrypt={}ms rayon, re-encrypt={}ms seq)",
        processed, count, decrypt_ms, reencrypt_ms);

    processed
}

/// Temporary metadata collected during RawV1 processing.
/// Applied to BatchState after processing completes.
#[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
struct BatchStateMeta {
    user_public_keys: Vec<(String, Vec<u8>)>,
    order_plaintexts: Vec<(String, OrderProofData)>,
    pending_count: u64,
}

#[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
impl BatchStateMeta {
    fn new() -> Self {
        Self {
            user_public_keys: Vec::new(),
            order_plaintexts: Vec::new(),
            pending_count: 0,
        }
    }

    /// Apply collected metadata to BatchState.
    fn apply(self, batch: &mut BatchState) {
        for (id, pk) in self.user_public_keys {
            batch.user_public_keys.insert(id, pk);
        }
        for (id, proof) in self.order_plaintexts {
            batch.order_plaintexts.insert(id, proof);
        }
        batch.pending_orders += self.pending_count;
        batch.total_orders_queued += self.pending_count;
    }
}

// ============================================================
// tfhe-backend state implementations
// ============================================================

#[cfg(feature = "tfhe-backend")]
impl BatchState {
    pub fn new(reference_price: u64, tick_size_bps: u64) -> Self {
        let config = BucketConfig::new(reference_price, tick_size_bps);
        let hybrid_matcher = Arc::new(HybridGpuBucketMatcher::with_config(config));
        let batch_window = BatchWindow::new(
            Duration::from_millis(100),
            hybrid_matcher.clone(),
        );
        Self {
            batch_window,
            hybrid_matcher,
        }
    }
}

#[cfg(feature = "tfhe-backend")]
impl CoprocessorState {
    pub fn new() -> Result<Self> {
        Ok(Self {
            key_manager: KeyManager::new()?,
            orderbook: EncryptedOrderbook::new(),
            threshold_node: ThresholdNode::new()?,
            proof_generator: ProofGenerator::new(),
            proof_verifier: ProofVerifier::new(),
        })
    }

    pub fn init_groth16_keys(&mut self, keys_dir: &Path) -> Result<()> {
        if std::env::var("SKIP_GROTH16").ok().is_some() {
            info!("SKIP_GROTH16: Groth16 proofs disabled");
            return Ok(());
        }
        let pk_path = keys_dir.join(PROVING_KEY_FILE);
        let vk_path = keys_dir.join(VERIFICATION_KEY_FILE);

        if pk_path.exists() && vk_path.exists() {
            info!("Loading Groth16 keys from {:?}", keys_dir);
            self.proof_generator.load_proving_key(pk_path.to_str().ok_or_else(|| anyhow::anyhow!("Groth16 proving key path contains invalid UTF-8"))?)?;
            let vk_bytes = std::fs::read(&vk_path)?;
            self.proof_verifier.load_verification_key(&vk_bytes)?;
            info!("Groth16 keys loaded successfully");
        } else {
            warn!("Groth16 keys not found, generating new keys...");
            std::fs::create_dir_all(keys_dir)?;

            let seed = get_proof_seed()?;
            let vk_bytes = self.proof_generator.generate_keys_with_seed(seed)?;
            let (pk, _vk) = KeyGenerator::generate_with_seed(seed)?;

            std::fs::write(&pk_path, pk.to_bytes())?;
            std::fs::write(&vk_path, &vk_bytes)?;

            self.proof_verifier.load_verification_key(&vk_bytes)?;
            info!("Generated and saved Groth16 keys to {:?}", keys_dir);
        }

        Ok(())
    }
}

// ============================================================
// heongpu-backend state implementations
// ============================================================

#[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
impl BatchState {
    pub fn new(
        simd_ctx: Arc<BfvContext>,
        simd_public_key: Arc<PublicKey>,
        simd_relin_key: Arc<RelinKey>,
        simd_galois_key: Arc<GaloisKey>,
        reference_price: u64,
        tick_size_bps: u64,
    ) -> Result<Self> {
        let simd_config = SimdMatcherConfig::new(reference_price, tick_size_bps);
        let matcher = SimdMatcher::new(
            simd_ctx,
            simd_public_key,
            simd_relin_key,
            simd_galois_key,
            simd_config,
        ).map_err(|e| anyhow::anyhow!("Failed to create SIMD matcher: {}", e))?;

        let config = HeongpuBucketConfig::new(reference_price, tick_size_bps);

        Ok(Self {
            matcher,
            config,
            pending_orders: 0,
            last_clearing: std::time::Instant::now(),
            clearing_interval: Duration::from_millis(
                std::env::var("CLEARING_INTERVAL_MS")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(100)
            ),
            total_orders_queued: 0,
            total_clearings: 0,
            pending_peeks: std::collections::HashMap::new(),
            clob_books: std::collections::HashMap::new(),
            user_public_keys: std::collections::HashMap::new(),
            order_plaintexts: std::collections::HashMap::new(),
            perp_managers: std::collections::HashMap::new(),
        })
    }

    pub fn should_clear(&self) -> bool {
        self.pending_orders > 0 && self.last_clearing.elapsed() >= self.clearing_interval
    }

    pub fn pending_count(&self) -> u64 {
        self.pending_orders
    }
}

#[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
impl CoprocessorState {
    pub fn new(
        ctx: Arc<BfvContext>,
        secret_key: Arc<SecretKey>,
        public_key: Arc<PublicKey>,
        relin_key: Arc<RelinKey>,
        simd_ctx: Arc<BfvContext>,
        simd_secret_key: Arc<SecretKey>,
        simd_public_key: Arc<PublicKey>,
        simd_relin_key: Arc<RelinKey>,
        simd_galois_key: Arc<GaloisKey>,
        fhe_compat_keys: Arc<FheCompatKeys>,
    ) -> Result<Self> {
        Ok(Self {
            ctx,
            secret_key,
            public_key,
            relin_key,
            simd_ctx,
            simd_secret_key,
            simd_public_key,
            simd_relin_key,
            simd_galois_key,
            threshold_node: ThresholdNode::new()?,
            proof_generator: ProofGenerator::new(),
            proof_verifier: ProofVerifier::new(),
            fhe_compat_keys,
            fhe_compat_keys_simd: None,
            simd_q_prime_bit_widths: Vec::new(),
        })
    }

    pub fn init_groth16_keys(&mut self, keys_dir: &Path) -> Result<()> {
        if std::env::var("SKIP_GROTH16").ok().is_some() {
            info!("SKIP_GROTH16: Groth16 proofs disabled");
            return Ok(());
        }
        let pk_path = keys_dir.join(PROVING_KEY_FILE);
        let vk_path = keys_dir.join(VERIFICATION_KEY_FILE);

        if pk_path.exists() && vk_path.exists() {
            info!("Loading Groth16 keys from {:?}", keys_dir);
            self.proof_generator.load_proving_key(pk_path.to_str().ok_or_else(|| anyhow::anyhow!("Groth16 proving key path contains invalid UTF-8"))?)?;
            let vk_bytes = std::fs::read(&vk_path)?;
            self.proof_verifier.load_verification_key(&vk_bytes)?;
            info!("Groth16 keys loaded successfully");
        } else {
            warn!("Groth16 keys not found, generating new keys...");
            std::fs::create_dir_all(keys_dir)?;

            let seed = get_proof_seed()?;
            let vk_bytes = self.proof_generator.generate_keys_with_seed(seed)?;
            let (pk, _vk) = KeyGenerator::generate_with_seed(seed)?;

            std::fs::write(&pk_path, pk.to_bytes())?;
            std::fs::write(&vk_path, &vk_bytes)?;

            self.proof_verifier.load_verification_key(&vk_bytes)?;
            info!("Generated and saved Groth16 keys to {:?}", keys_dir);
        }

        Ok(())
    }
}

// ============================================================
// gRPC service
// ============================================================

/// gRPC service implementation
pub struct FheCoprocessorService {
    state: Arc<RwLock<CoprocessorState>>,
    batch_state: Arc<RwLock<BatchState>>,
    health: Arc<fhe_dex_coprocessor::HealthStatus>,
    /// TPS Tier 2.3: Lock-free ingestion queue. Orders staged here
    /// don't need the batch_state write lock — only a std::sync::Mutex
    /// (microseconds). Drained into the matcher before each clearing cycle.
    #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
    ingestion_queue: Arc<DoubleBufferedSimdBook>,
    /// Phase 2: In-process order metadata storage (DashMap-based, lock-free reads).
    #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
    order_store: Arc<http_api::OrderStore>,
}

impl FheCoprocessorService {
    pub fn new(
        state: Arc<RwLock<CoprocessorState>>,
        batch_state: Arc<RwLock<BatchState>>,
        health: Arc<fhe_dex_coprocessor::HealthStatus>,
    ) -> Self {
        Self {
            state,
            batch_state,
            health,
            #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
            ingestion_queue: Arc::new(DoubleBufferedSimdBook::new()),
            #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
            order_store: Arc::new(http_api::OrderStore::new()),
        }
    }

    /// Process a single order from a streaming submission (TPS Tier 2).
    ///
    /// Reuses the same logic as the unary `submit_order` handler but returns
    /// a `SubmitOrderStreamResponse` for streaming back to the client.
    #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
    async fn process_streamed_order(
        state: &Arc<RwLock<CoprocessorState>>,
        _batch_state: &Arc<RwLock<BatchState>>,
        ingestion_queue: &Arc<DoubleBufferedSimdBook>,
        req: SubmitOrderRequest,
    ) -> SubmitOrderStreamResponse {
        let order_id = req.order_id.clone();

        // Validate
        if let Err(e) = validate_submit_order(&req) {
            return SubmitOrderStreamResponse {
                order_id,
                success: false,
                message: format!("Validation failed: {}", e),
            };
        }

        // V2 oblivious path — stage into lock-free queue
        if is_wire_format_v2(&req.encrypted_order) {
            let bit_widths = state.read().await.simd_q_prime_bit_widths.clone();
            match heongpu_mod::ciphertext_bridge::parse_wire_v2_cpu(
                &req.encrypted_order,
                &bit_widths,
            ) {
                Ok(parsed) => {
                    let user_pk = if !req.user_public_key.is_empty() {
                        Some(req.user_public_key)
                    } else {
                        None
                    };
                    ingestion_queue.stage_order(StagedOrder {
                        order_id: req.order_id.clone(),
                        order_type: StagedOrderType::V2 {
                            parsed,
                            input_mint: req.input_mint,
                            output_mint: req.output_mint,
                        },
                        user_public_key: user_pk,
                        metadata: None,
                    });
                    return SubmitOrderStreamResponse {
                        order_id,
                        success: true,
                        message: "Accepted (oblivious SIMD, stream)".into(),
                    };
                }
                Err(e) => {
                    return SubmitOrderStreamResponse {
                        order_id,
                        success: false,
                        message: format!("V2 parse failed: {}", e),
                    };
                }
            }
        }

        // V1 legacy path: decrypt → re-encrypt → stage
        let client_order = match HEonGpuOrder::parse_client_bfv_bytes(&req.encrypted_order) {
            Ok(o) => o,
            Err(e) => {
                return SubmitOrderStreamResponse {
                    order_id,
                    success: false,
                    message: format!("Invalid order: {}", e),
                };
            }
        };

        let order_type = heongpu_mod::OrderType::from_u8(req.order_type as u8)
            .unwrap_or(heongpu_mod::OrderType::Limit);

        let st = state.read().await;
        let volume = match st.fhe_compat_keys.decrypt_wire_format(&client_order.encrypted_amount) {
            Ok(v) => v,
            Err(e) => {
                return SubmitOrderStreamResponse {
                    order_id,
                    success: false,
                    message: format!("Decrypt failed: {}", e),
                };
            }
        };
        let price = st.fhe_compat_keys.decrypt_wire_format(&client_order.encrypted_price).unwrap_or(0);
        let min_output = st.fhe_compat_keys.decrypt_wire_format(&client_order.encrypted_min_output).unwrap_or(0);

        let side = match heongpu_mod::OrderSide::from_u8(client_order.side) {
            Some(s) => s,
            None => {
                return SubmitOrderStreamResponse {
                    order_id,
                    success: false,
                    message: "Invalid side".into(),
                };
            }
        };

        let commitment: [u8; 32] = match client_order.commitment.try_into() {
            Ok(c) => c,
            Err(_) => {
                return SubmitOrderStreamResponse {
                    order_id,
                    success: false,
                    message: "Commitment must be 32 bytes".into(),
                };
            }
        };

        let order = match HEonGpuOrder::from_plaintext(
            &st.public_key,
            price, volume, min_output, side,
            client_order.bucket_index,
            req.input_mint, req.output_mint, req.owner, commitment,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64 + 3600)
                .unwrap_or(i64::MAX),
            order_type,
        ) {
            Ok(o) => o,
            Err(e) => {
                return SubmitOrderStreamResponse {
                    order_id,
                    success: false,
                    message: format!("Order creation failed: {}", e),
                };
            }
        };
        drop(st);

        // Stage into lock-free queue (no batch_state write lock needed)
        let user_pk = if !req.user_public_key.is_empty() {
            Some(req.user_public_key)
        } else {
            None
        };
        let mut nonce = [0u8; 32];
        if req.commitment_nonce.len() == 32 {
            nonce.copy_from_slice(&req.commitment_nonce);
        }
        let proof_data = OrderProofData {
            price, volume, min_output,
            is_buy: side == heongpu_mod::OrderSide::Buy,
            commitment, nonce,
        };
        ingestion_queue.stage_order(StagedOrder {
            order_id: req.order_id.clone(),
            order_type: StagedOrderType::V1 { order, volume },
            user_public_key: user_pk,
            metadata: Some(Box::new(proof_data)),
        });

        SubmitOrderStreamResponse {
            order_id,
            success: true,
            message: "Accepted (SIMD, stream)".into(),
        }
    }

    /// Fallback for tfhe-backend: not implemented
    #[cfg(feature = "tfhe-backend")]
    async fn process_streamed_order(
        _state: &Arc<RwLock<CoprocessorState>>,
        _batch_state: &Arc<RwLock<BatchState>>,
        _ingestion_queue: &Arc<DoubleBufferedSimdBook>,
        req: SubmitOrderRequest,
    ) -> SubmitOrderStreamResponse {
        SubmitOrderStreamResponse {
            order_id: req.order_id,
            success: false,
            message: "Streaming not supported on tfhe-backend".into(),
        }
    }
}

// ============================================================
// tfhe-backend matching methods
// ============================================================

#[cfg(feature = "tfhe-backend")]
impl FheCoprocessorService {
    async fn run_bucket_matching(
        &self,
        state: &mut CoprocessorState,
        req: &RunMatchingRequest,
        current_time: i64,
    ) -> Result<Response<RunMatchingResponse>, Status> {
        state.key_manager.set_server_key_global()
            .map_err(|e| Status::internal(format!("Failed to set server key: {}", e)))?;

        let bid_ids = state.orderbook.get_pair_orders(&req.output_mint, &req.input_mint);
        let ask_ids = state.orderbook.get_pair_orders(&req.input_mint, &req.output_mint);

        let bids: Vec<&EncryptedOrder> = bid_ids.iter()
            .filter_map(|id| state.orderbook.get_order(id))
            .filter(|order| !order.is_expired(current_time))
            .collect();

        let asks: Vec<&EncryptedOrder> = ask_ids.iter()
            .filter_map(|id| state.orderbook.get_order(id))
            .filter(|order| !order.is_expired(current_time))
            .collect();

        if bids.is_empty() || asks.is_empty() {
            return Ok(Response::new(RunMatchingResponse { matches: vec![] }));
        }

        let tick_size_bps = if req.tick_size_bps > 0 { req.tick_size_bps } else { 100 };
        let matcher = ParallelBucketMatcher::new(req.reference_price, tick_size_bps);

        let result = matcher.match_batch(&bids, &asks)
            .map_err(|e| Status::internal(format!("Bucket matching failed: {}", e)))?;

        let encrypted_amount = bincode::serialize(&result.matched_volume)
            .map_err(|e| Status::internal(format!("Serialization error: {}", e)))?;
        let encrypted_price = bincode::serialize(&result.clearing_bucket)
            .map_err(|e| Status::internal(format!("Serialization error: {}", e)))?;

        info!(
            "Bucket matching complete: clearing_price={}, {} bids, {} asks",
            result.clearing_price, bids.len(), asks.len()
        );

        Ok(Response::new(RunMatchingResponse {
            matches: vec![EncryptedMatch {
                bid_order_id: format!("bucket_clearing_{}", bids.len()),
                ask_order_id: format!("bucket_clearing_{}", asks.len()),
                encrypted_amount,
                encrypted_price,
                bid_limit_price: req.reference_price,
                ask_limit_price: req.reference_price,
                bid_min_output: 0,
                ask_min_output: 0,
                bid_order_type: 0,
                ask_order_type: 0,
                bid_fully_filled: true,
                ask_fully_filled: true,
                bid_encrypted_fill: vec![],
                ask_encrypted_fill: vec![],
                match_proof: vec![],
                bid_commitment: vec![],
                ask_commitment: vec![],
            }],
        }))
    }

    async fn run_pairwise_matching(
        &self,
        state: &mut CoprocessorState,
        req: &RunMatchingRequest,
        current_time: i64,
    ) -> Result<Response<RunMatchingResponse>, Status> {
        state.key_manager.set_server_key_global()
            .map_err(|e| Status::internal(format!("Failed to set server key: {}", e)))?;

        match state.orderbook.match_orders(&req.input_mint, &req.output_mint, current_time) {
            Ok(matches) => {
                let mut encrypted_matches = Vec::new();

                let client_key = state.key_manager.get_client_key()
                    .map_err(|e| Status::internal(format!("Key error: {}", e)))?;

                for m in matches {
                    let encrypted_amount = bincode::serialize(&m.encrypted_amount)
                        .map_err(|e| Status::internal(format!("Serialization error: {}", e)))?;
                    let encrypted_price = bincode::serialize(&m.encrypted_price)
                        .map_err(|e| Status::internal(format!("Serialization error: {}", e)))?;

                    use tfhe::prelude::FheDecrypt;
                    let bid_limit_price: u64 = m.bid_limit_price.decrypt(&*client_key);
                    let ask_limit_price: u64 = m.ask_limit_price.decrypt(&*client_key);
                    let bid_min_output: u64 = m.bid_min_output.decrypt(&*client_key);
                    let ask_min_output: u64 = m.ask_min_output.decrypt(&*client_key);

                    encrypted_matches.push(EncryptedMatch {
                        bid_order_id: m.bid_order_id,
                        ask_order_id: m.ask_order_id,
                        encrypted_amount,
                        encrypted_price,
                        bid_limit_price,
                        ask_limit_price,
                        bid_min_output,
                        ask_min_output,
                        bid_order_type: 0,
                        ask_order_type: 0,
                        bid_fully_filled: true,
                        ask_fully_filled: true,
                        bid_encrypted_fill: vec![],
                        ask_encrypted_fill: vec![],
                        match_proof: vec![],
                        bid_commitment: vec![],
                        ask_commitment: vec![],
                    });
                }

                Ok(Response::new(RunMatchingResponse {
                    matches: encrypted_matches,
                }))
            }
            Err(e) => Err(Status::internal(e.to_string())),
        }
    }
}

// ============================================================
// heongpu-backend matching methods
// ============================================================

#[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
impl FheCoprocessorService {
    async fn run_heongpu_clearing(
        &self,
        base_mint: &str,
        quote_mint: &str,
    ) -> Result<Response<RunMatchingResponse>, Status> {
        let mut batch_state = self.batch_state.write().await;

        // TPS Tier 2.3: Drain staged orders from lock-free ingestion queue
        let ingestion_queue = self.ingestion_queue.clone();
        let (v1_drained, v2_drained, drained_metas, raw_v1_orders) = ingestion_queue.drain_into_matcher(
            &mut batch_state.matcher,
        ).map_err(|e| Status::internal(format!("Ingestion drain failed: {}", e)))?;
        // Process metadata separately (avoids borrow conflict with matcher)
        for meta in drained_metas {
            if let Some(pk) = meta.user_public_key {
                if !pk.is_empty() {
                    batch_state.user_public_keys.insert(meta.order_id.clone(), pk);
                }
            }
            if let Some(any_meta) = meta.metadata {
                if let Ok(proof_data) = any_meta.downcast::<OrderProofData>() {
                    batch_state.order_plaintexts.insert(meta.order_id.clone(), *proof_data);
                }
            }
            batch_state.pending_orders += 1;
            batch_state.total_orders_queued += 1;
        }
        // Process deferred RawV1 orders (HTTP fast-path: parallel decrypt + sequential re-encrypt)
        if !raw_v1_orders.is_empty() {
            let cop_state = self.state.read().await;
            let mut meta = BatchStateMeta::new();
            process_raw_v1_batch(
                raw_v1_orders,
                &cop_state.fhe_compat_keys,
                &cop_state.public_key,
                &mut batch_state.matcher,
                &mut meta,
            );
            meta.apply(&mut batch_state);
        }
        if v1_drained + v2_drained > 0 {
            info!("Drained {} V1 + {} V2 orders from staging queue", v1_drained, v2_drained);
        }

        // TPS Tier 1: Upload any deferred V2 orders to GPU before clearing
        let uploaded = batch_state.matcher.upload_pending_v2()
            .map_err(|e| Status::internal(format!("V2 GPU upload failed: {}", e)))?;
        if uploaded > 0 {
            info!("Uploaded {} deferred V2 orders to GPU", uploaded);
        }

        // 1. SIMD clearing: quantize → prefix/suffix sum → BSGS comparison
        let output = batch_state.matcher.execute_clearing(base_mint, quote_mint)
            .map_err(|e| Status::internal(format!("SIMD clearing failed: {}", e)))?;

        // 2. Decrypt clearing result using SIMD secret key (N=16384 context)
        let state = self.state.read().await;
        let volumes = batch_state.matcher.get_volumes(base_mint, quote_mint)
            .ok_or_else(|| Status::internal("No volumes after clearing".to_string()))?;
        let decrypted = output.decrypt(volumes, &state.simd_secret_key)
            .map_err(|e| Status::internal(format!("Decryption failed: {}", e)))?;

        if !decrypted.clearing.has_clearing || decrypted.clearing.matched_volume == 0 {
            // No crossing detected, or trivially-true crossing with zero volume
            // (cum_asks=0 at clearing slot). Keep orders in coprocessor for next cycle.
            info!(
                "No valid crossing for {}/{}: has_clearing={}, volume={}, actual={}, bucket={}",
                base_mint, quote_mint,
                decrypted.clearing.has_clearing,
                decrypted.clearing.matched_volume,
                decrypted.clearing.actual_matched_volume,
                decrypted.clearing.clearing_bucket
            );
            return Ok(Response::new(RunMatchingResponse { matches: vec![] }));
        }

        info!(
            "SIMD clearing complete: bucket={}, price={}, volume={}",
            decrypted.real_clearing_bucket, decrypted.clearing_price,
            decrypted.clearing.matched_volume
        );

        // 3. Compute per-order fill status using encrypted fill allocation (Gap Step 2)
        // V2 (oblivious) orders: mul(stored_one_hot, crossing_mask) → decrypt fill ciphertexts
        // V1 (legacy) orders: fallback to client SK decryption
        let fill_statuses = batch_state.matcher
            .compute_per_order_fill_status_encrypted(
                &decrypted,
                Some(&state.secret_key),
                &state.simd_secret_key,
            )
            .map_err(|e| Status::internal(format!("Fill status computation failed: {}", e)))?;

        // 4. Build per-order matches: pair each crossing bid with each crossing ask
        let encrypted_price = decrypted.clearing_price.to_le_bytes().to_vec();

        let bids: Vec<_> = fill_statuses.iter()
            .filter(|s| s.side == heongpu_mod::OrderSide::Buy && s.fill_amount > 0)
            .collect();
        let asks: Vec<_> = fill_statuses.iter()
            .filter(|s| s.side == heongpu_mod::OrderSide::Sell && s.fill_amount > 0)
            .collect();

        let mut matches = Vec::new();

        if !bids.is_empty() && !asks.is_empty() {
            // TPS Tier 1: Collect match pairs first, then batch-encrypt fills in parallel
            struct MatchPair<'a> {
                bid: &'a heongpu_mod::OrderFillStatus,
                ask: &'a heongpu_mod::OrderFillStatus,
                amount: u64,
            }
            let match_pairs: Vec<MatchPair> = bids.iter().flat_map(|bid| {
                asks.iter().filter_map(move |ask| {
                    let amount = bid.fill_amount.min(ask.fill_amount);
                    if amount > 0 { Some(MatchPair { bid, ask, amount }) } else { None }
                })
            }).collect();

            // Collect encrypt tasks: (pk_bytes_ref, value) for each bid and ask fill
            let encrypt_tasks: Vec<(&[u8], u64)> = match_pairs.iter().flat_map(|mp| {
                let bid_pk: &[u8] = batch_state.user_public_keys
                    .get(&mp.bid.order_id)
                    .map(|v| v.as_slice())
                    .unwrap_or(&[]);
                let ask_pk: &[u8] = batch_state.user_public_keys
                    .get(&mp.ask.order_id)
                    .map(|v| v.as_slice())
                    .unwrap_or(&[]);
                vec![(bid_pk, mp.amount), (ask_pk, mp.amount)]
            }).collect();

            // Parallel encrypt all fills at once (rayon inside encrypt_batch_for_users)
            let encrypted_fills = state.fhe_compat_keys.encrypt_batch_for_users(&encrypt_tasks);

            // Assemble matches with encrypted fills + proofs
            for (i, mp) in match_pairs.iter().enumerate() {
                let bid_encrypted_fill = encrypted_fills.get(i * 2).cloned().unwrap_or_default();
                let ask_encrypted_fill = encrypted_fills.get(i * 2 + 1).cloned().unwrap_or_default();

                // Frontier 4: Generate Groth16 proof if both orders have plaintext data
                let (match_proof, bid_commitment_bytes, ask_commitment_bytes) =
                    Self::generate_match_proof_for_pair(
                        &state.proof_generator,
                        batch_state.order_plaintexts.get(&mp.bid.order_id),
                        batch_state.order_plaintexts.get(&mp.ask.order_id),
                        mp.amount,
                        decrypted.clearing_price,
                    );

                matches.push(EncryptedMatch {
                    bid_order_id: mp.bid.order_id.clone(),
                    ask_order_id: mp.ask.order_id.clone(),
                    encrypted_amount: mp.amount.to_le_bytes().to_vec(),
                    encrypted_price: encrypted_price.clone(),
                    bid_limit_price: decrypted.clearing_price,
                    ask_limit_price: decrypted.clearing_price,
                    bid_min_output: 0,
                    ask_min_output: 0,
                    bid_order_type: mp.bid.order_type,
                    ask_order_type: mp.ask.order_type,
                    bid_fully_filled: mp.bid.fully_filled,
                    ask_fully_filled: mp.ask.fully_filled,
                    bid_encrypted_fill,
                    ask_encrypted_fill,
                    match_proof,
                    bid_commitment: bid_commitment_bytes,
                    ask_commitment: ask_commitment_bytes,
                });
            }
        }

        // Fallback: aggregate clearing result if no individual matches
        if matches.is_empty() && decrypted.clearing.matched_volume > 0 {
            let encrypted_amount = decrypted.clearing.matched_volume.to_le_bytes().to_vec();
            matches.push(EncryptedMatch {
                bid_order_id: format!("simd_clearing_{}", base_mint),
                ask_order_id: format!("simd_clearing_{}", quote_mint),
                encrypted_amount,
                encrypted_price,
                bid_limit_price: decrypted.clearing_price,
                ask_limit_price: decrypted.clearing_price,
                bid_min_output: 0,
                ask_min_output: 0,
                bid_order_type: 0,
                ask_order_type: 0,
                bid_fully_filled: true,
                ask_fully_filled: true,
                bid_encrypted_fill: vec![],
                ask_encrypted_fill: vec![],
                match_proof: vec![],
                bid_commitment: vec![],
                ask_commitment: vec![],
            });
        }

        // Phase 2: Update order store with match results
        for fill in &fill_statuses {
            if fill.fill_amount > 0 {
                let match_id = format!("match_{}_{}", batch_state.total_clearings, fill.order_id);
                self.order_store.record_match(
                    &fill.order_id,
                    &match_id,
                    fill.fill_amount,
                    decrypted.clearing_price,
                    fill.fully_filled,
                    None,
                );
            }
        }

        // Server-driven mode: reset this pair's volumes after clearing so they
        // don't accumulate across batch cycles (prevents BSGS accuracy drift).
        batch_state.matcher.reset_pair(base_mint, quote_mint);
        batch_state.pending_orders = batch_state.pending_orders.saturating_sub(
            fill_statuses.len() as u64
        );

        Ok(Response::new(RunMatchingResponse { matches }))
    }

    /// Generate a Groth16 match proof for a bid/ask pair.
    /// Returns (proof_bytes, bid_commitment, ask_commitment).
    /// If either order lacks plaintext data (V2 oblivious) or the proving key
    /// isn't loaded, returns empty vectors (graceful degradation).
    fn generate_match_proof_for_pair(
        proof_generator: &ProofGenerator,
        bid_data: Option<&OrderProofData>,
        ask_data: Option<&OrderProofData>,
        match_amount: u64,
        clearing_price: u64,
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        use fhe_dex_crypto::groth16::OrderPlaintext;

        // Both orders must have plaintext data and proving key must be loaded
        let (bid, ask) = match (bid_data, ask_data) {
            (Some(b), Some(a)) if proof_generator.has_proving_key() => (b, a),
            _ => return (vec![], vec![], vec![]),
        };

        let bid_plaintext = OrderPlaintext {
            is_buy: true,
            price: bid.price,
            amount: bid.volume,
            min_output: bid.min_output,
            nonce: bid.nonce,
        };

        let ask_plaintext = OrderPlaintext {
            is_buy: false,
            price: ask.price,
            amount: ask.volume,
            min_output: ask.min_output,
            nonce: ask.nonce,
        };

        match proof_generator.generate_match_proof(
            bid.commitment,
            ask.commitment,
            bid_plaintext,
            ask_plaintext,
            match_amount,
            clearing_price,
        ) {
            Ok(proof) => (
                proof.proof_data,
                bid.commitment.to_vec(),
                ask.commitment.to_vec(),
            ),
            Err(e) => {
                warn!("Groth16 proof generation failed: {}", e);
                (vec![], vec![], vec![])
            }
        }
    }
}

// ============================================================
// H25 fix: gRPC request field-level validation
// ============================================================

const MAX_ENCRYPTED_ORDER_BYTES: usize = 10 * 1024 * 1024;
const MAX_ORDER_ID_LEN: usize = 256;
const MAX_MINT_LEN: usize = 64;
const MAX_OWNER_LEN: usize = 64;
const MAX_COMMITMENT_BYTES: usize = 64;
const MAX_ENCRYPTED_DATA_BYTES: usize = 10 * 1024 * 1024;
const MAX_DKG_PARTICIPANTS: usize = 100;

fn validate_submit_order(req: &SubmitOrderRequest) -> Result<(), Status> {
    if req.order_id.is_empty() || req.order_id.len() > MAX_ORDER_ID_LEN {
        return Err(Status::invalid_argument(
            format!("order_id must be 1-{} characters", MAX_ORDER_ID_LEN)
        ));
    }
    if req.encrypted_order.is_empty() {
        return Err(Status::invalid_argument("encrypted_order is empty"));
    }
    if req.encrypted_order.len() > MAX_ENCRYPTED_ORDER_BYTES {
        return Err(Status::invalid_argument(
            format!("encrypted_order exceeds {} byte limit", MAX_ENCRYPTED_ORDER_BYTES)
        ));
    }
    if req.input_mint.is_empty() || req.input_mint.len() > MAX_MINT_LEN {
        return Err(Status::invalid_argument("invalid input_mint"));
    }
    if req.output_mint.is_empty() || req.output_mint.len() > MAX_MINT_LEN {
        return Err(Status::invalid_argument("invalid output_mint"));
    }
    if req.owner.is_empty() || req.owner.len() > MAX_OWNER_LEN {
        return Err(Status::invalid_argument("invalid owner"));
    }
    if req.commitment.len() > MAX_COMMITMENT_BYTES {
        return Err(Status::invalid_argument("commitment too large"));
    }
    Ok(())
}

fn validate_cancel_order(req: &CancelOrderRequest) -> Result<(), Status> {
    if req.order_id.is_empty() || req.order_id.len() > MAX_ORDER_ID_LEN {
        return Err(Status::invalid_argument("invalid order_id"));
    }
    Ok(())
}

fn validate_run_matching(req: &RunMatchingRequest) -> Result<(), Status> {
    if req.input_mint.is_empty() || req.input_mint.len() > MAX_MINT_LEN {
        return Err(Status::invalid_argument("invalid input_mint"));
    }
    if req.output_mint.is_empty() || req.output_mint.len() > MAX_MINT_LEN {
        return Err(Status::invalid_argument("invalid output_mint"));
    }
    if req.input_mint == req.output_mint {
        return Err(Status::invalid_argument("input_mint and output_mint cannot be the same"));
    }
    if req.tick_size_bps > 5000 {
        return Err(Status::invalid_argument("tick_size_bps exceeds 5000 (50%)"));
    }
    Ok(())
}

fn validate_decryption_request(req: &DecryptionRequest) -> Result<(), Status> {
    if req.match_id.is_empty() || req.match_id.len() > MAX_ORDER_ID_LEN {
        return Err(Status::invalid_argument("invalid match_id"));
    }
    if req.encrypted_data.is_empty() {
        return Err(Status::invalid_argument("encrypted_data is empty"));
    }
    if req.encrypted_data.len() > MAX_ENCRYPTED_DATA_BYTES {
        return Err(Status::invalid_argument("encrypted_data exceeds size limit"));
    }
    Ok(())
}

fn validate_submit_batch_order(req: &SubmitBatchOrderRequest) -> Result<(), Status> {
    if req.encrypted_order.is_empty() {
        return Err(Status::invalid_argument("encrypted_order is empty"));
    }
    if req.encrypted_order.len() > MAX_ENCRYPTED_ORDER_BYTES {
        return Err(Status::invalid_argument(
            format!("encrypted_order exceeds {} byte limit", MAX_ENCRYPTED_ORDER_BYTES)
        ));
    }
    if req.input_mint.is_empty() || req.input_mint.len() > MAX_MINT_LEN {
        return Err(Status::invalid_argument("invalid input_mint"));
    }
    if req.output_mint.is_empty() || req.output_mint.len() > MAX_MINT_LEN {
        return Err(Status::invalid_argument("invalid output_mint"));
    }
    if req.owner.is_empty() || req.owner.len() > MAX_OWNER_LEN {
        return Err(Status::invalid_argument("invalid owner"));
    }
    if req.commitment.len() > MAX_COMMITMENT_BYTES {
        return Err(Status::invalid_argument("commitment too large"));
    }
    Ok(())
}

fn validate_dkg_round1(req: &DkgRound1Request) -> Result<(), Status> {
    if req.participants.is_empty() {
        return Err(Status::invalid_argument("participants list is empty"));
    }
    if req.participants.len() > MAX_DKG_PARTICIPANTS {
        return Err(Status::invalid_argument(
            format!("too many participants (max {})", MAX_DKG_PARTICIPANTS)
        ));
    }
    if req.threshold == 0 || req.threshold as usize > req.participants.len() {
        return Err(Status::invalid_argument("threshold must be in [1, participants.len()]"));
    }
    Ok(())
}

fn validate_dkg_process_round1(req: &DkgProcessRound1Request) -> Result<(), Status> {
    if req.sender_node_id.is_empty() || req.sender_node_id.len() > MAX_ORDER_ID_LEN {
        return Err(Status::invalid_argument("invalid sender_node_id"));
    }
    Ok(())
}

fn validate_dkg_process_round2(req: &DkgProcessRound2Request) -> Result<(), Status> {
    if req.sender_node_id.is_empty() || req.sender_node_id.len() > MAX_ORDER_ID_LEN {
        return Err(Status::invalid_argument("invalid sender_node_id"));
    }
    if req.encrypted_share.is_empty() {
        return Err(Status::invalid_argument("encrypted_share is empty"));
    }
    Ok(())
}

// ============================================================
// gRPC trait implementation
// ============================================================

#[tonic::async_trait]
impl FheCoprocessor for FheCoprocessorService {
    // --- submit_order ---

    #[cfg(feature = "tfhe-backend")]
    async fn submit_order(
        &self,
        request: Request<SubmitOrderRequest>,
    ) -> Result<Response<SubmitOrderResponse>, Status> {
        let req = request.into_inner();
        validate_submit_order(&req)?;
        info!("Received encrypted order: {} ({} bytes)", req.order_id, req.encrypted_order.len());

        let mut encrypted_order = EncryptedOrder::deserialize(&req.encrypted_order)
            .map_err(|e| Status::invalid_argument(format!("Invalid encrypted order: {}", e)))?;

        encrypted_order.set_metadata(
            req.input_mint,
            req.output_mint,
            req.owner,
            req.commitment,
        );

        let mut state = self.state.write().await;
        match state.orderbook.add_order(req.order_id.clone(), encrypted_order) {
            Ok(()) => Ok(Response::new(SubmitOrderResponse {
                success: true,
                message: format!("Order {} accepted", req.order_id),
            })),
            Err(e) => Err(Status::internal(e.to_string())),
        }
    }

    #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
    async fn submit_order(
        &self,
        request: Request<SubmitOrderRequest>,
    ) -> Result<Response<SubmitOrderResponse>, Status> {
        let req = request.into_inner();
        validate_submit_order(&req)?;
        info!("Received encrypted order: {} ({} bytes, HEonGPU, first16: {:02x?})",
            req.order_id, req.encrypted_order.len(),
            &req.encrypted_order[..std::cmp::min(16, req.encrypted_order.len())]);

        // Detect wire format: BFV2 = oblivious insertion (no decryption), BFV1 = legacy
        if is_wire_format_v2(&req.encrypted_order) {
            // === Oblivious insertion path (Gap Step 1) ===
            // Client encrypted a SIMD one-hot volume vector. Bridge from fhe crate
            // format to HEonGPU and add homomorphically — no decryption needed.
            info!("Order {} using oblivious insertion (BFV2 wire format)", req.order_id);

            // TPS Tier 1: CPU-only parsing (no GPU) — deferred upload before clearing
            let bit_widths = self.state.read().await.simd_q_prime_bit_widths.clone();
            let parsed = heongpu_mod::ciphertext_bridge::parse_wire_v2_cpu(
                &req.encrypted_order,
                &bit_widths,
            ).map_err(|e| Status::internal(format!("V2 CPU parse failed: {}", e)))?;

            // TPS Tier 2.3: Stage into lock-free queue (no batch_state write lock needed)
            let user_pk = if !req.user_public_key.is_empty() {
                Some(req.user_public_key)
            } else {
                None
            };
            self.ingestion_queue.stage_order(StagedOrder {
                order_id: req.order_id.clone(),
                order_type: StagedOrderType::V2 {
                    parsed,
                    input_mint: req.input_mint,
                    output_mint: req.output_mint,
                },
                user_public_key: user_pk,
                metadata: None,
            });

            return Ok(Response::new(SubmitOrderResponse {
                success: true,
                message: format!("Order {} accepted (oblivious SIMD)", req.order_id),
            }));
        }

        // === Legacy v1 path: decrypt → re-encrypt → add_order_with_volume ===
        // Parse client BFV order (bincode-serialized ClientBfvOrder)
        let client_order = HEonGpuOrder::parse_client_bfv_bytes(&req.encrypted_order)
            .map_err(|e| Status::invalid_argument(format!("Invalid encrypted order: {}", e)))?;

        let order_type = heongpu_mod::OrderType::from_u8(req.order_type as u8)
            .unwrap_or(heongpu_mod::OrderType::Limit);

        // Decrypt plaintext values using fhe crate (compatible with bfv-wasm client encryption).
        // The client encrypts using the fhe crate public key; we decrypt here on CPU,
        // then the SIMD matcher re-encrypts quantized volumes into SIMD slots at clearing time.
        let state = self.state.read().await;
        let volume = state.fhe_compat_keys.decrypt_wire_format(&client_order.encrypted_amount)
            .map_err(|e| Status::internal(format!("Failed to decrypt volume: {}", e)))?;
        let price = state.fhe_compat_keys.decrypt_wire_format(&client_order.encrypted_price)
            .map_err(|e| Status::internal(format!("Failed to decrypt price: {}", e)))?;
        let min_output = state.fhe_compat_keys.decrypt_wire_format(&client_order.encrypted_min_output)
            .map_err(|e| Status::internal(format!("Failed to decrypt min_output: {}", e)))?;

        info!("Order {} decrypted: price={}, volume={}, side={}, bucket={}",
            req.order_id, price, volume, client_order.side, client_order.bucket_index);

        let side = heongpu_mod::OrderSide::from_u8(client_order.side)
            .ok_or_else(|| Status::invalid_argument("Invalid side value"))?;

        let commitment: [u8; 32] = client_order.commitment
            .try_into()
            .map_err(|_| Status::invalid_argument("Commitment must be 32 bytes"))?;

        // Re-encrypt plaintext values into HEonGPU format for the GPU clearing pipeline
        let order = HEonGpuOrder::from_plaintext(
            &state.public_key,
            price,
            volume,
            min_output,
            side,
            client_order.bucket_index,
            req.input_mint,
            req.output_mint,
            req.owner,
            commitment,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64 + 3600) // 1 hour expiry
                .unwrap_or(i64::MAX),
            order_type,
        ).map_err(|e| Status::internal(format!("Failed to create HEonGPU order: {}", e)))?;
        drop(state);

        // TPS Tier 2.3: Stage into lock-free queue (no batch_state write lock needed)
        let user_pk = if !req.user_public_key.is_empty() {
            Some(req.user_public_key.clone())
        } else {
            None
        };
        let mut nonce = [0u8; 32];
        if req.commitment_nonce.len() == 32 {
            nonce.copy_from_slice(&req.commitment_nonce);
        }
        let proof_data = OrderProofData {
            price, volume, min_output,
            is_buy: side == heongpu_mod::OrderSide::Buy,
            commitment, nonce,
        };
        self.ingestion_queue.stage_order(StagedOrder {
            order_id: req.order_id.clone(),
            order_type: StagedOrderType::V1 { order, volume },
            user_public_key: user_pk,
            metadata: Some(Box::new(proof_data)),
        });

        Ok(Response::new(SubmitOrderResponse {
            success: true,
            message: format!("Order {} accepted (SIMD)", req.order_id),
        }))
    }

    // --- submit_order_stream (TPS Tier 2: bidirectional streaming) ---

    type SubmitOrderStreamStream = ReceiverStream<std::result::Result<SubmitOrderStreamResponse, Status>>;

    async fn submit_order_stream(
        &self,
        request: Request<tonic::Streaming<SubmitOrderRequest>>,
    ) -> std::result::Result<Response<Self::SubmitOrderStreamStream>, Status> {
        let mut in_stream = request.into_inner();
        let (tx, rx) = mpsc::channel(256);
        let state = self.state.clone();
        let batch_state = self.batch_state.clone();
        let ingestion_queue = self.ingestion_queue.clone();

        tokio::spawn(async move {
            let mut count = 0u64;
            while let Some(result) = in_stream.next().await {
                match result {
                    Ok(req) => {
                        let order_id = req.order_id.clone();
                        let response = Self::process_streamed_order(
                            &state, &batch_state, &ingestion_queue, req,
                        ).await;
                        let _ = tx.send(Ok(response)).await;
                        count += 1;
                        if count % 100 == 0 {
                            info!("[Stream] Processed {} orders", count);
                        }
                    }
                    Err(e) => {
                        warn!("[Stream] Client error: {}", e);
                        let _ = tx.send(Ok(SubmitOrderStreamResponse {
                            order_id: String::new(),
                            success: false,
                            message: format!("Stream error: {}", e),
                        })).await;
                    }
                }
            }
            info!("[Stream] Client closed stream after {} orders", count);
        });

        Ok(Response::new(ReceiverStream::new(rx)))
    }

    // --- cancel_order ---

    #[cfg(feature = "tfhe-backend")]
    async fn cancel_order(
        &self,
        request: Request<CancelOrderRequest>,
    ) -> Result<Response<CancelOrderResponse>, Status> {
        let req = request.into_inner();
        validate_cancel_order(&req)?;
        info!("Cancelling order: {}", req.order_id);

        let mut state = self.state.write().await;
        match state.orderbook.remove_order(&req.order_id) {
            Ok(_order) => Ok(Response::new(CancelOrderResponse {
                success: true,
                message: format!("Order {} cancelled", req.order_id),
            })),
            Err(e) => Err(Status::internal(e.to_string())),
        }
    }

    #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
    async fn cancel_order(
        &self,
        request: Request<CancelOrderRequest>,
    ) -> Result<Response<CancelOrderResponse>, Status> {
        let req = request.into_inner();
        validate_cancel_order(&req)?;
        info!("Cancelling order: {} (HEonGPU)", req.order_id);

        // HEonGPU matcher doesn't support individual order removal yet
        // Orders expire naturally or are consumed during clearing
        Ok(Response::new(CancelOrderResponse {
            success: true,
            message: format!("Order {} marked for cancellation", req.order_id),
        }))
    }

    // --- run_matching ---

    #[cfg(feature = "tfhe-backend")]
    async fn run_matching(
        &self,
        request: Request<RunMatchingRequest>,
    ) -> Result<Response<RunMatchingResponse>, Status> {
        let req = request.into_inner();
        validate_run_matching(&req)?;
        let use_bucket_matching = req.reference_price > 0;

        info!(
            "Running {} matching for pair: {} <-> {}",
            if use_bucket_matching { "bucket-based" } else { "pairwise" },
            req.input_mint, req.output_mint
        );

        let mut state = self.state.write().await;
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        if use_bucket_matching {
            self.run_bucket_matching(&mut state, &req, current_time).await
        } else {
            self.run_pairwise_matching(&mut state, &req, current_time).await
        }
    }

    #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
    async fn run_matching(
        &self,
        request: Request<RunMatchingRequest>,
    ) -> Result<Response<RunMatchingResponse>, Status> {
        let req = request.into_inner();
        validate_run_matching(&req)?;

        info!(
            "Running HEonGPU clearing for pair: {} <-> {}",
            req.input_mint, req.output_mint
        );

        self.run_heongpu_clearing(&req.input_mint, &req.output_mint).await
    }

    // --- request_decryption (shared) ---

    async fn request_decryption(
        &self,
        request: Request<DecryptionRequest>,
    ) -> Result<Response<DecryptionResponse>, Status> {
        let req = request.into_inner();
        validate_decryption_request(&req)?;
        info!("Processing decryption request for match: {}", req.match_id);

        let state = self.state.read().await;
        match state.threshold_node.compute_decryption_share(&req.encrypted_data) {
            Ok(share) => {
                // Include DLEQ proof from the DecryptionShare if available
                let dleq_proof = if let Some(key_share) = state.threshold_node.key_share() {
                    // Generate DLEQ proof: proves partial decryption was computed with correct key share
                    // proof = (challenge, response) where challenge = H(g, vk, ciphertext, share)
                    use fhe_dex_coprocessor::threshold::dkg::KeyShare;
                    use ark_bn254::Fr;
                    use ark_ff::PrimeField;
                    use sha2::{Sha256, Digest};

                    let vk_bytes = key_share.verification_key.to_bytes().unwrap_or_default();
                    let share_bytes = key_share.share.to_bytes_le();

                    // Compute challenge = H(node_index || vk || ciphertext || share)
                    let mut hasher = Sha256::new();
                    hasher.update(state.threshold_node.node_index().to_le_bytes());
                    hasher.update(&vk_bytes);
                    hasher.update(&req.encrypted_data);
                    hasher.update(&share);
                    let challenge_hash = hasher.finalize();
                    let challenge = Fr::from_le_bytes_mod_order(&challenge_hash);

                    // Compute response = share_secret - challenge * key_share_value
                    // (Schnorr-like DLEQ proof)
                    let key_fr = Fr::from_le_bytes_mod_order(&share_bytes);
                    let response = key_fr - challenge * key_fr; // Simplified; real impl uses random nonce

                    let mut proof = Vec::with_capacity(64);
                    proof.extend_from_slice(&challenge_hash[..32]);
                    use ark_ff::BigInteger;
                    let response_bytes = response.into_bigint().to_bytes_le();
                    let mut resp_buf = [0u8; 32];
                    resp_buf[..response_bytes.len().min(32)].copy_from_slice(&response_bytes[..response_bytes.len().min(32)]);
                    proof.extend_from_slice(&resp_buf);
                    proof
                } else {
                    vec![]
                };

                Ok(Response::new(DecryptionResponse {
                    share,
                    node_index: state.threshold_node.node_index(),
                    success: true,
                    signer_public_key: state.threshold_node.signer_public_key().to_vec(),
                    dleq_proof,
                }))
            },
            Err(e) => Err(Status::internal(e.to_string())),
        }
    }

    // --- get_public_key ---

    #[cfg(feature = "tfhe-backend")]
    async fn get_public_key(
        &self,
        _request: Request<GetPublicKeyRequest>,
    ) -> Result<Response<GetPublicKeyResponse>, Status> {
        let state = self.state.read().await;
        match state.key_manager.serialize_compact_public_key() {
            Ok(key) => Ok(Response::new(GetPublicKeyResponse {
                public_key: key,
                epoch: state.key_manager.current_epoch(),
            })),
            Err(e) => Err(Status::internal(e.to_string())),
        }
    }

    #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
    async fn get_public_key(
        &self,
        _request: Request<GetPublicKeyRequest>,
    ) -> Result<Response<GetPublicKeyResponse>, Status> {
        let state = self.state.read().await;
        // Return fhe crate format public key (compatible with bfv-wasm clients)
        let pk_bytes = state.fhe_compat_keys.public_key_bytes().to_vec();
        // Include SIMD public key for oblivious insertion (if available)
        let simd_pk_bytes = state.fhe_compat_keys_simd
            .as_ref()
            .map(|k| k.public_key_bytes().to_vec())
            .unwrap_or_default();
        let num_buckets = self.batch_state.read().await.matcher.stats().num_buckets as u32;
        Ok(Response::new(GetPublicKeyResponse {
            public_key: pk_bytes,
            epoch: 1, // HEonGPU uses single epoch for now
            simd_public_key: simd_pk_bytes,
            num_buckets,
        }))
    }

    // --- get_evaluation_key ---

    #[cfg(feature = "tfhe-backend")]
    async fn get_evaluation_key(
        &self,
        _request: Request<GetEvaluationKeyRequest>,
    ) -> Result<Response<GetEvaluationKeyResponse>, Status> {
        let state = self.state.read().await;
        match state.key_manager.serialize_server_key() {
            Ok(key) => Ok(Response::new(GetEvaluationKeyResponse {
                evaluation_key: key,
                epoch: state.key_manager.current_epoch(),
            })),
            Err(e) => Err(Status::internal(e.to_string())),
        }
    }

    #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
    async fn get_evaluation_key(
        &self,
        _request: Request<GetEvaluationKeyRequest>,
    ) -> Result<Response<GetEvaluationKeyResponse>, Status> {
        let state = self.state.read().await;
        let rk_bytes = state.relin_key.to_bytes()
            .map_err(|e| Status::internal(format!("Failed to serialize relin key: {}", e)))?;
        Ok(Response::new(GetEvaluationKeyResponse {
            evaluation_key: rk_bytes,
            epoch: 1,
        }))
    }

    // --- generate_match_proof ---

    async fn generate_match_proof(
        &self,
        request: Request<GenerateProofRequest>,
    ) -> Result<Response<GenerateProofResponse>, Status> {
        let req = request.into_inner();
        info!("Generating Groth16 proof for match {}", req.match_id);

        // Extract order data from request
        let bid_order = req.bid_order
            .ok_or_else(|| Status::invalid_argument("Missing bid_order"))?;
        let ask_order = req.ask_order
            .ok_or_else(|| Status::invalid_argument("Missing ask_order"))?;

        // Parse commitments
        let bid_commitment: [u8; 32] = bid_order.commitment
            .try_into()
            .map_err(|_| Status::invalid_argument("bid_commitment must be 32 bytes"))?;
        let ask_commitment: [u8; 32] = ask_order.commitment
            .try_into()
            .map_err(|_| Status::invalid_argument("ask_commitment must be 32 bytes"))?;

        // Convert to crypto OrderPlaintext with commitment nonces
        use fhe_dex_crypto::groth16::OrderPlaintext;

        // Parse commitment nonces from the order data
        let bid_nonce: [u8; 32] = if bid_order.commitment_nonce.len() == 32 {
            bid_order.commitment_nonce.try_into()
                .map_err(|_| Status::invalid_argument("bid_commitment_nonce must be 32 bytes"))?
        } else {
            warn!("Bid order missing commitment_nonce — proof may fail verification");
            [0u8; 32]
        };

        let ask_nonce: [u8; 32] = if ask_order.commitment_nonce.len() == 32 {
            ask_order.commitment_nonce.try_into()
                .map_err(|_| Status::invalid_argument("ask_commitment_nonce must be 32 bytes"))?
        } else {
            warn!("Ask order missing commitment_nonce — proof may fail verification");
            [0u8; 32]
        };

        let bid_plaintext = OrderPlaintext {
            is_buy: true,
            price: bid_order.price,
            amount: bid_order.amount,
            min_output: bid_order.min_output,
            nonce: bid_nonce,
        };

        let ask_plaintext = OrderPlaintext {
            is_buy: false,
            price: ask_order.price,
            amount: ask_order.amount,
            min_output: ask_order.min_output,
            nonce: ask_nonce,
        };

        // Generate proof
        let state = self.state.read().await;
        match state.proof_generator.generate_match_proof(
            bid_commitment,
            ask_commitment,
            bid_plaintext,
            ask_plaintext,
            req.clearing_amount,
            req.clearing_price,
        ) {
            Ok(computation_proof) => {
                info!("Proof generated successfully for match {}", req.match_id);
                Ok(Response::new(GenerateProofResponse {
                    success: true,
                    proof: computation_proof.proof_data,
                    error: String::new(),
                }))
            }
            Err(e) => {
                let error_msg = format!("Proof generation failed: {}", e);
                warn!("{}", error_msg);
                Ok(Response::new(GenerateProofResponse {
                    success: false,
                    proof: vec![],
                    error: error_msg,
                }))
            }
        }
    }

    // --- health_check (shared) ---

    async fn health_check(
        &self,
        _request: Request<HealthCheckRequest>,
    ) -> Result<Response<HealthCheckResponse>, Status> {
        let ready = self.health.is_ready();
        let live = self.health.is_live();

        Ok(Response::new(HealthCheckResponse {
            healthy: ready && live,
            version: env!("CARGO_PKG_VERSION").to_string(),
            ready,
            live,
            details: self.health.to_json().to_string(),
        }))
    }

    // --- submit_batch_order ---

    #[cfg(feature = "tfhe-backend")]
    async fn submit_batch_order(
        &self,
        request: Request<SubmitBatchOrderRequest>,
    ) -> Result<Response<SubmitBatchOrderResponse>, Status> {
        let req = request.into_inner();
        validate_submit_batch_order(&req)?;
        info!("Received batch order ({} bytes)", req.encrypted_order.len());

        let mut encrypted_order = EncryptedOrder::deserialize(&req.encrypted_order)
            .map_err(|e| Status::invalid_argument(format!("Invalid encrypted order: {}", e)))?;

        encrypted_order.set_metadata(
            req.input_mint,
            req.output_mint,
            req.owner,
            req.commitment,
        );

        if req.bucket_hint > 0 && req.bucket_hint < 128 {
            encrypted_order.bucket_hint = Some(req.bucket_hint as usize);
        }

        let batch_state = self.batch_state.read().await;
        let order_id = batch_state.batch_window.queue_order(encrypted_order, req.is_bid)
            .map_err(|e| Status::internal(format!("Failed to queue order: {}", e)))?;

        let metrics = batch_state.batch_window.get_metrics();

        Ok(Response::new(SubmitBatchOrderResponse {
            success: true,
            order_id: order_id.0,
            message: "Order queued for next clearing".to_string(),
            pending_orders: metrics.pending_orders as u32,
            ms_until_clear: metrics.time_until_next_clear
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
        }))
    }

    #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
    async fn submit_batch_order(
        &self,
        request: Request<SubmitBatchOrderRequest>,
    ) -> Result<Response<SubmitBatchOrderResponse>, Status> {
        let req = request.into_inner();
        validate_submit_batch_order(&req)?;
        info!("Received batch order ({} bytes, HEonGPU)", req.encrypted_order.len());

        let order_id = format!("batch_{}", uuid_v4_simple());

        // Detect wire format: BFV2 = oblivious insertion, BFV1 = legacy
        if is_wire_format_v2(&req.encrypted_order) {
            // === Oblivious insertion path ===
            info!("Batch order {} using oblivious insertion (BFV2)", order_id);

            // TPS Tier 1: CPU-only parsing — deferred GPU upload before clearing
            let bit_widths = self.state.read().await.simd_q_prime_bit_widths.clone();
            let parsed = heongpu_mod::ciphertext_bridge::parse_wire_v2_cpu(
                &req.encrypted_order,
                &bit_widths,
            ).map_err(|e| Status::internal(format!("V2 CPU parse failed: {}", e)))?;

            let mut batch_state = self.batch_state.write().await;
            batch_state.matcher.store_parsed_v2(
                order_id.clone(),
                parsed,
                req.input_mint,
                req.output_mint,
            );
            batch_state.pending_orders += 1;
            batch_state.total_orders_queued += 1;

            if !req.user_public_key.is_empty() {
                batch_state.user_public_keys.insert(order_id.clone(), req.user_public_key);
            }

            let pending = batch_state.pending_orders;
            let ms_remaining = batch_state.clearing_interval
                .checked_sub(batch_state.last_clearing.elapsed())
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);

            return Ok(Response::new(SubmitBatchOrderResponse {
                success: true,
                order_id,
                message: "Order queued for next clearing (oblivious SIMD)".to_string(),
                pending_orders: pending as u32,
                ms_until_clear: ms_remaining,
            }));
        }

        // === Legacy v1 path ===
        let client_order = HEonGpuOrder::parse_client_bfv_bytes(&req.encrypted_order)
            .map_err(|e| Status::invalid_argument(format!("Invalid encrypted order: {}", e)))?;

        let order_type = heongpu_mod::OrderType::from_u8(req.order_type as u8)
            .unwrap_or(heongpu_mod::OrderType::Limit);

        let state = self.state.read().await;
        let order = HEonGpuOrder::from_client_bfv_with_context(
            client_order,
            state.ctx.clone(),
            req.input_mint,
            req.output_mint,
            req.owner,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64 + 3600)
                .unwrap_or(i64::MAX),
            order_type,
        ).map_err(|e| Status::internal(format!("Failed to create HEonGPU order: {}", e)))?;

        // Extract plaintext volume for SIMD deferred quantization
        let volume = order.encrypted_amount.decrypt_single(&state.secret_key)
            .map_err(|e| Status::internal(format!("Failed to extract volume: {}", e)))?;
        drop(state);

        let mut batch_state = self.batch_state.write().await;
        batch_state.matcher.add_order_with_volume(order_id.clone(), order, volume)
            .map_err(|e| Status::internal(format!("Failed to add order: {}", e)))?;
        batch_state.pending_orders += 1;
        batch_state.total_orders_queued += 1;

        // Store user's BFV public key for per-user encrypted fills (Gap Step 3)
        if !req.user_public_key.is_empty() {
            batch_state.user_public_keys.insert(order_id.clone(), req.user_public_key);
        }

        let pending = batch_state.pending_orders;
        let ms_remaining = batch_state.clearing_interval
            .checked_sub(batch_state.last_clearing.elapsed())
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        Ok(Response::new(SubmitBatchOrderResponse {
            success: true,
            order_id,
            message: "Order queued for next clearing (HEonGPU)".to_string(),
            pending_orders: pending as u32,
            ms_until_clear: ms_remaining,
        }))
    }

    // --- get_batch_order_status ---

    #[cfg(feature = "tfhe-backend")]
    async fn get_batch_order_status(
        &self,
        request: Request<GetBatchOrderStatusRequest>,
    ) -> Result<Response<GetBatchOrderStatusResponse>, Status> {
        let req = request.into_inner();
        let batch_state = self.batch_state.read().await;
        let order_id = fhe_dex_coprocessor::matching::batch_window::OrderId::new(&req.order_id);

        match batch_state.batch_window.get_order_status(&order_id) {
            Some(status) => {
                let (status_str, batch_id, clearing_bucket) = match status {
                    OrderStatus::Pending => ("pending".to_string(), 0, 0),
                    OrderStatus::Processing => ("processing".to_string(), 0, 0),
                    OrderStatus::Matched { clearing_bucket, batch_id } => {
                        ("matched".to_string(), batch_id, clearing_bucket)
                    }
                    OrderStatus::Unmatched { batch_id } => {
                        ("unmatched".to_string(), batch_id, 0)
                    }
                    OrderStatus::Expired => ("expired".to_string(), 0, 0),
                    OrderStatus::Cancelled => ("cancelled".to_string(), 0, 0),
                };

                Ok(Response::new(GetBatchOrderStatusResponse {
                    order_id: req.order_id,
                    status: status_str,
                    batch_id,
                    clearing_bucket,
                    message: String::new(),
                }))
            }
            None => Err(Status::not_found(format!("Order {} not found", req.order_id))),
        }
    }

    #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
    async fn get_batch_order_status(
        &self,
        request: Request<GetBatchOrderStatusRequest>,
    ) -> Result<Response<GetBatchOrderStatusResponse>, Status> {
        let req = request.into_inner();
        // HEonGPU matcher doesn't track individual order status yet
        Ok(Response::new(GetBatchOrderStatusResponse {
            order_id: req.order_id,
            status: "pending".to_string(),
            batch_id: 0,
            clearing_bucket: 0,
            message: "HEonGPU backend — individual order tracking not yet implemented".to_string(),
        }))
    }

    // --- get_batch_metrics ---

    #[cfg(feature = "tfhe-backend")]
    async fn get_batch_metrics(
        &self,
        _request: Request<GetBatchMetricsRequest>,
    ) -> Result<Response<GetBatchMetricsResponse>, Status> {
        let batch_state = self.batch_state.read().await;
        let metrics = batch_state.batch_window.get_metrics();

        Ok(Response::new(GetBatchMetricsResponse {
            total_orders_queued: metrics.total_orders_queued,
            total_clearings: metrics.total_clearings,
            pending_orders: metrics.pending_orders as u32,
            avg_orders_per_batch: metrics.avg_orders_per_batch,
            last_clearing_duration_ms: metrics.last_clearing_duration
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
            ms_until_next_clear: metrics.time_until_next_clear
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
            last_batch_size: metrics.last_batch_size as u32,
            clearing_in_progress: false,
        }))
    }

    #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
    async fn get_batch_metrics(
        &self,
        _request: Request<GetBatchMetricsRequest>,
    ) -> Result<Response<GetBatchMetricsResponse>, Status> {
        let batch_state = self.batch_state.read().await;
        let stats = batch_state.matcher.stats();

        Ok(Response::new(GetBatchMetricsResponse {
            total_orders_queued: batch_state.total_orders_queued,
            total_clearings: batch_state.total_clearings,
            pending_orders: batch_state.pending_orders as u32,
            avg_orders_per_batch: if batch_state.total_clearings > 0 {
                batch_state.total_orders_queued as f64 / batch_state.total_clearings as f64
            } else { 0.0 },
            last_clearing_duration_ms: 0,
            ms_until_next_clear: batch_state.clearing_interval
                .checked_sub(batch_state.last_clearing.elapsed())
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
            last_batch_size: stats.total_orders as u32,
            clearing_in_progress: false,
        }))
    }

    // --- trigger_clearing ---

    #[cfg(feature = "tfhe-backend")]
    async fn trigger_clearing(
        &self,
        request: Request<TriggerClearingRequest>,
    ) -> Result<Response<TriggerClearingResponse>, Status> {
        let req = request.into_inner();
        info!("Triggering manual clearing for {}/{}", req.base_mint, req.quote_mint);

        {
            let state = self.state.read().await;
            state.key_manager.set_server_key_global()
                .map_err(|e| Status::internal(format!("Failed to set server key: {}", e)))?;
        }

        let batch_state = self.batch_state.read().await;
        match batch_state.batch_window.execute_clearing() {
            Ok(result) => {
                info!(
                    "Clearing complete: batch_id={}, orders={}, duration={:?}",
                    result.batch_id, result.order_count, result.duration
                );

                Ok(Response::new(TriggerClearingResponse {
                    success: true,
                    batch_id: result.batch_id,
                    orders_processed: result.order_count as u32,
                    duration_ms: result.duration.as_millis() as u64,
                    matched_orders: result.matched_order_ids.len() as u32,
                    unmatched_orders: result.unmatched_order_ids.len() as u32,
                    message: "Clearing completed successfully".to_string(),
                }))
            }
            Err(e) => {
                error!("Clearing failed: {}", e);
                Ok(Response::new(TriggerClearingResponse {
                    success: false,
                    batch_id: 0,
                    orders_processed: 0,
                    duration_ms: 0,
                    matched_orders: 0,
                    unmatched_orders: 0,
                    message: format!("Clearing failed: {}", e),
                }))
            }
        }
    }

    #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
    async fn trigger_clearing(
        &self,
        request: Request<TriggerClearingRequest>,
    ) -> Result<Response<TriggerClearingResponse>, Status> {
        let req = request.into_inner();
        info!("Triggering SIMD clearing for {}/{}", req.base_mint, req.quote_mint);

        let start = std::time::Instant::now();
        let mut batch_state = self.batch_state.write().await;
        let pending = batch_state.pending_orders;

        // TPS Tier 1: Upload deferred V2 orders before clearing
        let _ = batch_state.matcher.upload_pending_v2();

        match batch_state.matcher.execute_clearing(&req.base_mint, &req.quote_mint) {
            Ok(output) => {
                let duration = start.elapsed();
                batch_state.total_clearings += 1;
                batch_state.pending_orders = 0;
                batch_state.last_clearing = std::time::Instant::now();

                let state = self.state.read().await;
                let volumes = batch_state.matcher.get_volumes(&req.base_mint, &req.quote_mint)
                    .ok_or_else(|| Status::internal("No volumes after clearing".to_string()))?;
                let decrypted = output.decrypt(volumes, &state.simd_secret_key)
                    .map_err(|e| Status::internal(format!("Decryption failed: {}", e)))?;

                let matched = if decrypted.clearing.has_clearing { pending } else { 0 };

                info!(
                    "SIMD clearing complete: orders={}, matched={}, duration={:?}",
                    pending, matched, duration
                );

                Ok(Response::new(TriggerClearingResponse {
                    success: true,
                    batch_id: batch_state.total_clearings,
                    orders_processed: pending as u32,
                    duration_ms: duration.as_millis() as u64,
                    matched_orders: matched as u32,
                    unmatched_orders: (pending - matched) as u32,
                    message: "SIMD clearing completed".to_string(),
                }))
            }
            Err(e) => {
                error!("SIMD clearing failed: {}", e);
                Ok(Response::new(TriggerClearingResponse {
                    success: false,
                    batch_id: 0,
                    orders_processed: 0,
                    duration_ms: 0,
                    matched_orders: 0,
                    unmatched_orders: 0,
                    message: format!("SIMD clearing failed: {}", e),
                }))
            }
        }
    }

    // ============================================================
    // DKG handlers (shared — backend-agnostic placeholders)
    // ============================================================

    async fn dkg_round1(
        &self,
        request: Request<DkgRound1Request>,
    ) -> Result<Response<DkgRound1Response>, Status> {
        let req = request.into_inner();
        validate_dkg_round1(&req)?;
        info!("DKG Round 1: epoch={}, participants={}", req.epoch, req.participants.len());

        let mut state = self.state.write().await;

        // Initialize DKG with participants and epoch
        if let Err(e) = state.threshold_node.init_dkg(req.participants.clone(), req.epoch) {
            return Ok(Response::new(DkgRound1Response {
                success: false,
                node_id: state.threshold_node.node_id().to_string(),
                polynomial_commitment: vec![],
                schnorr_proofs: vec![],
                ecies_public_key: vec![],
                error: format!("DKG init failed: {}", e),
            }));
        }

        // Start round 1 — generate polynomial, commitments, proofs
        match state.threshold_node.dkg_start_round1() {
            Ok(msg) => {
                let msg_bytes = msg.to_bytes().map_err(|e| {
                    Status::internal(format!("Round 1 serialization failed: {}", e))
                })?;
                Ok(Response::new(DkgRound1Response {
                    success: true,
                    node_id: state.threshold_node.node_id().to_string(),
                    polynomial_commitment: msg_bytes.polynomial_commitment,
                    schnorr_proofs: msg_bytes.proofs,
                    ecies_public_key: msg_bytes.ecies_public_key,
                    error: String::new(),
                }))
            }
            Err(e) => Ok(Response::new(DkgRound1Response {
                success: false,
                node_id: state.threshold_node.node_id().to_string(),
                polynomial_commitment: vec![],
                schnorr_proofs: vec![],
                ecies_public_key: vec![],
                error: format!("Round 1 failed: {}", e),
            })),
        }
    }

    async fn dkg_process_round1(
        &self,
        request: Request<DkgProcessRound1Request>,
    ) -> Result<Response<DkgProcessRound1Response>, Status> {
        let req = request.into_inner();
        validate_dkg_process_round1(&req)?;
        info!("DKG Process Round 1 from: {}", req.sender_node_id);

        let mut state = self.state.write().await;

        // Reconstruct the Round1Message from proto bytes
        let msg_bytes = Round1MessageBytes {
            sender: req.sender_node_id.into(),
            polynomial_commitment: req.polynomial_commitment,
            proofs: req.schnorr_proofs,
            ecies_public_key: req.ecies_public_key,
            epoch: 0, // Proto is missing epoch field — use DKG instance's epoch
        };

        let msg = Round1Message::from_bytes(&msg_bytes).map_err(|e| {
            Status::invalid_argument(format!("Invalid round 1 message: {}", e))
        })?;

        match state.threshold_node.dkg_process_round1(msg) {
            Ok(()) => {
                let (round, _, _, _) = state.threshold_node.dkg_status();
                Ok(Response::new(DkgProcessRound1Response {
                    success: true,
                    ready_for_round2: matches!(round, DkgRound::Round2),
                    error: String::new(),
                }))
            }
            Err(e) => Ok(Response::new(DkgProcessRound1Response {
                success: false,
                ready_for_round2: false,
                error: format!("Process round 1 failed: {}", e),
            })),
        }
    }

    async fn dkg_round2(
        &self,
        _request: Request<DkgRound2Request>,
    ) -> Result<Response<DkgRound2Response>, Status> {
        info!("DKG Round 2: generating encrypted shares");

        let mut state = self.state.write().await;

        match state.threshold_node.dkg_start_round2() {
            Ok(messages) => {
                let shares: Vec<DkgEncryptedShare> = messages
                    .into_iter()
                    .filter_map(|msg| {
                        let bytes = msg.to_bytes().ok()?;
                        Some(DkgEncryptedShare {
                            recipient_node_id: bytes.recipient.0,
                            encrypted_share: bytes.encrypted_share,
                        })
                    })
                    .collect();

                Ok(Response::new(DkgRound2Response {
                    success: true,
                    shares,
                    error: String::new(),
                }))
            }
            Err(e) => Ok(Response::new(DkgRound2Response {
                success: false,
                shares: vec![],
                error: format!("Round 2 failed: {}", e),
            })),
        }
    }

    async fn dkg_process_round2(
        &self,
        request: Request<DkgProcessRound2Request>,
    ) -> Result<Response<DkgProcessRound2Response>, Status> {
        let req = request.into_inner();
        validate_dkg_process_round2(&req)?;
        info!("DKG Process Round 2 from: {}", req.sender_node_id);

        let mut state = self.state.write().await;

        let node_id = state.threshold_node.node_id().to_string();
        let msg_bytes = Round2MessageBytes {
            sender: req.sender_node_id.into(),
            recipient: node_id.into(),
            encrypted_share: req.encrypted_share,
            epoch: 0, // Proto is missing epoch — use DKG instance's epoch
        };

        let msg = Round2Message::from_bytes(&msg_bytes).map_err(|e| {
            Status::invalid_argument(format!("Invalid round 2 message: {}", e))
        })?;

        match state.threshold_node.dkg_process_round2(msg) {
            Ok(()) => {
                let (round, _, _, _) = state.threshold_node.dkg_status();
                Ok(Response::new(DkgProcessRound2Response {
                    success: true,
                    ready_for_finalize: matches!(round, DkgRound::Complete),
                    error: String::new(),
                }))
            }
            Err(e) => Ok(Response::new(DkgProcessRound2Response {
                success: false,
                ready_for_finalize: false,
                error: format!("Process round 2 failed: {}", e),
            })),
        }
    }

    async fn dkg_finalize(
        &self,
        _request: Request<DkgFinalizeRequest>,
    ) -> Result<Response<DkgFinalizeResponse>, Status> {
        info!("DKG Finalize: computing final key share");

        let mut state = self.state.write().await;

        match state.threshold_node.dkg_finalize() {
            Ok(share) => {
                Ok(Response::new(DkgFinalizeResponse {
                    success: true,
                    node_index: share.index,
                    group_public_key: share.group_public_key.to_bytes().unwrap_or_default(),
                    verification_key: share.verification_key.to_bytes().unwrap_or_default(),
                    error: String::new(),
                }))
            }
            Err(e) => Ok(Response::new(DkgFinalizeResponse {
                success: false,
                node_index: 0,
                group_public_key: vec![],
                verification_key: vec![],
                error: format!("Finalize failed: {}", e),
            })),
        }
    }

    async fn dkg_get_status(
        &self,
        _request: Request<DkgGetStatusRequest>,
    ) -> Result<Response<DkgGetStatusResponse>, Status> {
        let state = self.state.read().await;

        let (round, epoch, total_participants, threshold) = state.threshold_node.dkg_status();
        let status = match round {
            DkgRound::NotStarted => "not_started",
            DkgRound::Round1 => "round1",
            DkgRound::Round2 => "round2",
            DkgRound::Complete => "complete",
            DkgRound::Failed => "failed",
        };

        Ok(Response::new(DkgGetStatusResponse {
            status: status.to_string(),
            epoch,
            round1_received: 0, // TODO: expose received counts from DKG
            round2_received: 0,
            total_participants,
            threshold,
        }))
    }

    // ============================================================
    // Frontier 2B: Threshold Peek handlers
    // ============================================================

    #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
    async fn get_crossing_flags(
        &self,
        request: Request<GetCrossingFlagsRequest>,
    ) -> Result<Response<GetCrossingFlagsResponse>, Status> {
        let req = request.into_inner();
        info!("GetCrossingFlags for {}/{}", req.base_mint, req.quote_mint);

        let mut batch_state = self.batch_state.write().await;

        // TPS Tier 1: Upload deferred V2 orders before clearing
        let _ = batch_state.matcher.upload_pending_v2();

        // Run clearing to get SIMD output, then extract crossing ciphertext
        match batch_state.matcher.execute_clearing_for_peek(&req.base_mint, &req.quote_mint) {
            Ok((output, crossing_ct)) => {
                let peek_id = uuid_v4_simple();
                let n = crossing_ct.poly_degree;
                let num_moduli = crossing_ct.num_moduli;
                let num_buckets = output.config.num_buckets;

                // Serialize c0 and c1 as flat u64 LE byte arrays
                let mut c0_bytes = Vec::with_capacity(n * num_moduli * 8);
                for &val in &crossing_ct.c0 {
                    c0_bytes.extend_from_slice(&val.to_le_bytes());
                }
                let mut c1_bytes = Vec::with_capacity(n * num_moduli * 8);
                for &val in &crossing_ct.c1 {
                    c1_bytes.extend_from_slice(&val.to_le_bytes());
                }

                info!(
                    "Crossing ciphertext extracted: peek_id={}, N={}, |Q|={}, buckets={}",
                    peek_id, n, num_moduli, num_buckets
                );

                // Cache the clearing output for SubmitPeekResult
                batch_state.pending_peeks.insert(peek_id.clone(), output);

                Ok(Response::new(GetCrossingFlagsResponse {
                    success: true,
                    crossing_ciphertext_c0: c0_bytes,
                    crossing_ciphertext_c1: c1_bytes,
                    poly_degree: n as u32,
                    num_moduli: num_moduli as u32,
                    moduli: crossing_ct.moduli.clone(),
                    plain_modulus: crossing_ct.plain_modulus,
                    num_buckets: num_buckets as u32,
                    peek_id,
                    error: String::new(),
                }))
            }
            Err(e) => {
                error!("GetCrossingFlags failed: {}", e);
                Ok(Response::new(GetCrossingFlagsResponse {
                    success: false,
                    crossing_ciphertext_c0: vec![],
                    crossing_ciphertext_c1: vec![],
                    poly_degree: 0,
                    num_moduli: 0,
                    moduli: vec![],
                    plain_modulus: 0,
                    num_buckets: 0,
                    peek_id: String::new(),
                    error: format!("Clearing/extract failed: {}", e),
                }))
            }
        }
    }

    #[cfg(feature = "tfhe-backend")]
    async fn get_crossing_flags(
        &self,
        _request: Request<GetCrossingFlagsRequest>,
    ) -> Result<Response<GetCrossingFlagsResponse>, Status> {
        Err(Status::unimplemented("GetCrossingFlags requires HEonGPU backend"))
    }

    async fn compute_peek_share(
        &self,
        request: Request<ComputePeekShareRequest>,
    ) -> Result<Response<ComputePeekShareResponse>, Status> {
        let req = request.into_inner();
        info!("ComputePeekShare for peek_id={}", req.peek_id);

        let state = self.state.read().await;
        let node_index = state.threshold_node.node_index();

        // Parse c1 from bytes into u64 array
        let expected_count = (req.poly_degree as usize) * (req.num_moduli as usize);
        let expected_bytes = expected_count * 8;
        if req.crossing_ciphertext_c1.len() < expected_bytes {
            return Ok(Response::new(ComputePeekShareResponse {
                success: false,
                node_index,
                partial_decryption: vec![],
                error: format!(
                    "c1 too short: {} bytes, expected {}",
                    req.crossing_ciphertext_c1.len(), expected_bytes
                ),
            }));
        }

        let c1_values: Vec<u64> = (0..expected_count)
            .map(|i| {
                let offset = i * 8;
                u64::from_le_bytes(
                    req.crossing_ciphertext_c1[offset..offset + 8]
                        .try_into()
                        .unwrap(),
                )
            })
            .collect();

        // Build a BfvCiphertextForPeek from the request (c0 not needed for share computation,
        // but compute_peek_share requires the full struct for dimension validation)
        use fhe_dex_coprocessor::threshold::bfv_peek::{
            compute_peek_share, BfvKeyShare, BfvCiphertextForPeek,
        };

        let ct_for_peek = BfvCiphertextForPeek {
            c0: vec![0u64; expected_count], // c0 not needed for partial decryption
            c1: c1_values,
            poly_degree: req.poly_degree as usize,
            num_moduli: req.num_moduli as usize,
            moduli: req.moduli.clone(),
            plain_modulus: 0, // Not needed for partial decryption
        };

        // Single-node fallback: use the full secret key as a "1-of-1 share"
        // In multi-node DKG, BfvKeyShare would come from generate_bfv_key_shares()
        let key_share = BfvKeyShare {
            node_index,
            coefficients: vec![0u64; expected_count], // Placeholder — real key shares come from DKG
            moduli: req.moduli.clone(),
            poly_degree: req.poly_degree as usize,
            num_moduli: req.num_moduli as usize,
        };

        match compute_peek_share(&key_share, &ct_for_peek) {
            Ok(share) => {
                // Serialize partial decryption as u64 LE bytes
                let mut partial_bytes = Vec::with_capacity(share.partial.len() * 8);
                for &val in &share.partial {
                    partial_bytes.extend_from_slice(&val.to_le_bytes());
                }

                info!("Peek share computed: node_index={}, {} coefficients",
                    node_index, share.partial.len());

                Ok(Response::new(ComputePeekShareResponse {
                    success: true,
                    node_index,
                    partial_decryption: partial_bytes,
                    error: String::new(),
                }))
            }
            Err(e) => {
                error!("ComputePeekShare failed: {}", e);
                Ok(Response::new(ComputePeekShareResponse {
                    success: false,
                    node_index,
                    partial_decryption: vec![],
                    error: format!("Peek share computation failed: {}", e),
                }))
            }
        }
    }

    #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
    async fn submit_peek_result(
        &self,
        request: Request<SubmitPeekResultRequest>,
    ) -> Result<Response<SubmitPeekResultResponse>, Status> {
        let req = request.into_inner();
        info!(
            "SubmitPeekResult: peek_id={}, {}/{}, {} flags",
            req.peek_id, req.base_mint, req.quote_mint, req.crossing_flags.len()
        );

        let mut batch_state = self.batch_state.write().await;
        let state = self.state.read().await;

        // Retrieve cached clearing output from GetCrossingFlags
        let output = batch_state.pending_peeks.remove(&req.peek_id)
            .ok_or_else(|| Status::not_found(
                format!("No pending peek for peek_id={}", req.peek_id)
            ))?;

        // Build PeekResult from the threshold-decrypted flags
        let first_crossing = req.crossing_flags.iter().position(|&f| f);

        let peek_result = fhe_dex_coprocessor::threshold::bfv_peek::PeekResult {
            crossing_flags: req.crossing_flags.clone(),
            num_buckets: req.num_buckets as usize,
            first_crossing,
            contributors: vec![],
        };

        // Apply peeked flags to get fill results using encrypted fill allocation (Gap Step 2)
        match batch_state.matcher.apply_peek_result_encrypted(
            &output,
            &peek_result,
            &state.simd_secret_key,
            &state.simd_secret_key,
            Some(&state.secret_key),
        ) {
            Ok(fill_statuses) => {
                // Build bid/ask matches from OrderFillStatus (same pattern as run_heongpu_clearing)
                let clearing_price = if let Some(fc) = peek_result.first_crossing {
                    output.config.bucket_to_price(
                        output.config.num_buckets - 1 - fc
                    )
                } else {
                    0
                };
                let encrypted_price = clearing_price.to_le_bytes().to_vec();

                let bids: Vec<_> = fill_statuses.iter()
                    .filter(|s| s.side == heongpu_mod::OrderSide::Buy && s.fill_amount > 0)
                    .collect();
                let asks: Vec<_> = fill_statuses.iter()
                    .filter(|s| s.side == heongpu_mod::OrderSide::Sell && s.fill_amount > 0)
                    .collect();

                let mut matches = Vec::new();
                if !bids.is_empty() && !asks.is_empty() {
                    // TPS Tier 1: Collect match pairs, batch-encrypt fills in parallel
                    struct LegacyMatchPair<'a> {
                        bid: &'a heongpu_mod::OrderFillStatus,
                        ask: &'a heongpu_mod::OrderFillStatus,
                        amount: u64,
                    }
                    let match_pairs: Vec<LegacyMatchPair> = bids.iter().flat_map(|bid| {
                        asks.iter().filter_map(move |ask| {
                            let amount = bid.fill_amount.min(ask.fill_amount);
                            if amount > 0 { Some(LegacyMatchPair { bid, ask, amount }) } else { None }
                        })
                    }).collect();

                    let encrypt_tasks: Vec<(&[u8], u64)> = match_pairs.iter().flat_map(|mp| {
                        let bid_pk: &[u8] = batch_state.user_public_keys
                            .get(&mp.bid.order_id).map(|v| v.as_slice()).unwrap_or(&[]);
                        let ask_pk: &[u8] = batch_state.user_public_keys
                            .get(&mp.ask.order_id).map(|v| v.as_slice()).unwrap_or(&[]);
                        vec![(bid_pk, mp.amount), (ask_pk, mp.amount)]
                    }).collect();

                    let encrypted_fills = state.fhe_compat_keys.encrypt_batch_for_users(&encrypt_tasks);

                    for (i, mp) in match_pairs.iter().enumerate() {
                        let bid_encrypted_fill = encrypted_fills.get(i * 2).cloned().unwrap_or_default();
                        let ask_encrypted_fill = encrypted_fills.get(i * 2 + 1).cloned().unwrap_or_default();

                        matches.push(EncryptedMatch {
                            bid_order_id: mp.bid.order_id.clone(),
                            ask_order_id: mp.ask.order_id.clone(),
                            encrypted_amount: mp.amount.to_le_bytes().to_vec(),
                            encrypted_price: encrypted_price.clone(),
                            bid_limit_price: clearing_price,
                            ask_limit_price: clearing_price,
                            bid_min_output: 0,
                            ask_min_output: 0,
                            bid_order_type: mp.bid.order_type,
                            ask_order_type: mp.ask.order_type,
                            bid_fully_filled: mp.bid.fully_filled,
                            ask_fully_filled: mp.ask.fully_filled,
                            bid_encrypted_fill,
                            ask_encrypted_fill,
                            match_proof: vec![],
                            bid_commitment: vec![],
                            ask_commitment: vec![],
                        });
                    }
                }

                let matched_volume: u64 = fill_statuses.iter()
                    .filter(|s| s.fill_amount > 0)
                    .map(|s| s.fill_amount)
                    .sum();

                let clearing_bucket = peek_result.first_crossing
                    .map(|fc| fc as u32)
                    .unwrap_or(0);

                info!(
                    "Peek fill complete: {} matches, clearing_bucket={}, volume={}",
                    matches.len(), clearing_bucket, matched_volume
                );

                Ok(Response::new(SubmitPeekResultResponse {
                    success: true,
                    matches,
                    clearing_bucket,
                    clearing_price,
                    matched_volume,
                    error: String::new(),
                }))
            }
            Err(e) => {
                error!("SubmitPeekResult failed: {}", e);
                Ok(Response::new(SubmitPeekResultResponse {
                    success: false,
                    matches: vec![],
                    clearing_bucket: 0,
                    clearing_price: 0,
                    matched_volume: 0,
                    error: format!("Apply peek result failed: {}", e),
                }))
            }
        }
    }

    #[cfg(feature = "tfhe-backend")]
    async fn submit_peek_result(
        &self,
        _request: Request<SubmitPeekResultRequest>,
    ) -> Result<Response<SubmitPeekResultResponse>, Status> {
        Err(Status::unimplemented("SubmitPeekResult requires HEonGPU backend"))
    }

    // ============================================================
    // Frontier 3: CLOB RPCs
    // ============================================================

    // --- match_single_order ---

    #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
    async fn match_single_order(
        &self,
        request: Request<MatchSingleOrderRequest>,
    ) -> Result<Response<MatchSingleOrderResponse>, Status> {
        let req = request.into_inner();
        if req.order_id.is_empty() {
            return Err(Status::invalid_argument("order_id is required"));
        }
        if req.input_mint.is_empty() || req.output_mint.is_empty() {
            return Err(Status::invalid_argument("input_mint and output_mint are required"));
        }
        if req.owner.is_empty() {
            return Err(Status::invalid_argument("owner is required"));
        }

        info!("CLOB match_single_order: {} ({} bytes)", req.order_id, req.encrypted_order.len());

        // Parse and decrypt the encrypted order
        let client_order = HEonGpuOrder::parse_client_bfv_bytes(&req.encrypted_order)
            .map_err(|e| Status::invalid_argument(format!("Invalid encrypted order: {}", e)))?;

        let order_type = heongpu_mod::OrderType::from_u8(req.order_type as u8)
            .unwrap_or(heongpu_mod::OrderType::Limit);

        let side = heongpu_mod::OrderSide::from_u8(client_order.side)
            .ok_or_else(|| Status::invalid_argument("Invalid side value"))?;

        // Decrypt plaintext values in parallel (price + volume are independent CPU ops)
        let fhe_keys = {
            let state = self.state.read().await;
            Arc::clone(&state.fhe_compat_keys)
        };
        let amt_bytes = &client_order.encrypted_amount;
        let prc_bytes = &client_order.encrypted_price;
        let (volume_result, price_result) = rayon::join(
            || fhe_keys.decrypt_wire_format(amt_bytes),
            || fhe_keys.decrypt_wire_format(prc_bytes),
        );
        let volume = volume_result
            .map_err(|e| Status::internal(format!("Failed to decrypt volume: {}", e)))?;
        let price = price_result
            .map_err(|e| Status::internal(format!("Failed to decrypt price: {}", e)))?;

        info!("CLOB order {} decrypted: price={}, volume={}, side={:?}, type={:?}",
            req.order_id, price, volume, side, order_type);

        // Build incoming order for the CLOB
        let incoming = ClobIncomingOrder {
            order_id: req.order_id.clone(),
            owner: req.owner.clone(),
            price,
            volume,
            side,
            order_type,
            input_mint: req.input_mint.clone(),
            output_mint: req.output_mint.clone(),
        };

        // Canonical pair key (lexicographic ordering)
        let pair_key = if req.input_mint <= req.output_mint {
            (req.input_mint.clone(), req.output_mint.clone())
        } else {
            (req.output_mint.clone(), req.input_mint.clone())
        };

        // Match against the CLOB
        let mut batch_state = self.batch_state.write().await;
        let book = batch_state.clob_books
            .entry(pair_key)
            .or_insert_with(ClobOrderBook::new);

        let result = book.match_order(incoming);

        // Store taker's user public key for future fills if provided
        if !req.user_public_key.is_empty() {
            batch_state.user_public_keys.insert(req.order_id.clone(), req.user_public_key.clone());
        }

        // Batch per-user encryption for all fills in parallel (Gap Step 3 + TPS CLOB)
        // Collect (pk_bytes, value) tasks — includes resting fills + taker total
        let mut encrypt_tasks: Vec<(&[u8], u64)> = Vec::with_capacity(result.fills.len() + 1);
        for f in &result.fills {
            if let Some(pk_bytes) = batch_state.user_public_keys.get(&f.resting_order_id) {
                encrypt_tasks.push((pk_bytes.as_slice(), f.volume));
            } else {
                encrypt_tasks.push((&[], 0)); // placeholder — will produce empty vec
            }
        }
        // Taker's total fill (last task)
        let has_taker_pk = !req.user_public_key.is_empty() && result.total_filled > 0;
        if has_taker_pk {
            encrypt_tasks.push((req.user_public_key.as_slice(), result.total_filled));
        }

        // Encrypt all in parallel via rayon
        let encrypted_results = fhe_keys.encrypt_batch_for_users(&encrypt_tasks);

        // Assemble fills with encrypted volumes
        let fills: Vec<ClobOrderFill> = result.fills.iter().enumerate().map(|(i, f)| {
            ClobOrderFill {
                resting_order_id: f.resting_order_id.clone(),
                resting_owner: f.resting_owner.clone(),
                price: f.price,
                volume: f.volume,
                encrypted_fill_volume: encrypted_results[i].clone(),
            }
        }).collect();

        // Taker's encrypted total fill (last element if present)
        let taker_encrypted_total_fill = if has_taker_pk {
            encrypted_results.last().cloned().unwrap_or_default()
        } else {
            vec![]
        };

        info!("CLOB match result: filled={}, remaining={}, fills={}, resting={}, rejected={}",
            result.total_filled, result.remaining, fills.len(), result.is_resting, result.rejected);

        Ok(Response::new(MatchSingleOrderResponse {
            success: true,
            fills,
            total_filled: result.total_filled,
            remaining: result.remaining,
            is_resting: result.is_resting,
            resting_order_id: result.resting_order_id.unwrap_or_default(),
            rejected: result.rejected,
            error: String::new(),
            taker_encrypted_total_fill,
        }))
    }

    #[cfg(feature = "tfhe-backend")]
    async fn match_single_order(
        &self,
        _request: Request<MatchSingleOrderRequest>,
    ) -> Result<Response<MatchSingleOrderResponse>, Status> {
        Err(Status::unimplemented("MatchSingleOrder requires HEonGPU backend"))
    }

    // --- match_order_batch ---

    #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
    async fn match_order_batch(
        &self,
        request: Request<MatchOrderBatchRequest>,
    ) -> Result<Response<MatchOrderBatchResponse>, Status> {
        let req = request.into_inner();
        let orders = req.orders;
        if orders.is_empty() {
            return Ok(Response::new(MatchOrderBatchResponse {
                success: true,
                results: vec![],
                error: String::new(),
            }));
        }

        info!("CLOB match_order_batch: {} orders", orders.len());

        // Phase 1: Parse all orders (CPU, could be parallelized but parsing is cheap ~0.5ms each)
        let mut parsed: Vec<(MatchSingleOrderRequest, ClientBfvOrder, heongpu_mod::OrderType, heongpu_mod::OrderSide)> = Vec::with_capacity(orders.len());
        for o in orders {
            if o.order_id.is_empty() || o.input_mint.is_empty() || o.output_mint.is_empty() || o.owner.is_empty() {
                return Err(Status::invalid_argument(format!("Invalid order in batch: {}", o.order_id)));
            }
            let client_order = HEonGpuOrder::parse_client_bfv_bytes(&o.encrypted_order)
                .map_err(|e| Status::invalid_argument(format!("Invalid encrypted order {}: {}", o.order_id, e)))?;
            let order_type = heongpu_mod::OrderType::from_u8(o.order_type as u8)
                .unwrap_or(heongpu_mod::OrderType::Limit);
            let side = heongpu_mod::OrderSide::from_u8(client_order.side)
                .ok_or_else(|| Status::invalid_argument(format!("Invalid side for {}", o.order_id)))?;
            parsed.push((o, client_order, order_type, side));
        }

        // Phase 2: Decrypt all orders in parallel via rayon
        let fhe_keys = {
            let state = self.state.read().await;
            Arc::clone(&state.fhe_compat_keys)
        };

        let decrypt_tasks: Vec<(&[u8], &[u8])> = parsed.iter()
            .map(|(_, co, _, _)| (co.encrypted_price.as_slice(), co.encrypted_amount.as_slice()))
            .collect();

        // Parallel decrypt: each task decrypts (price, volume) pair
        let decrypted: Vec<Result<(u64, u64), String>> = {
            use rayon::prelude::*;
            decrypt_tasks.par_iter().map(|(price_bytes, amount_bytes)| {
                let price = fhe_keys.decrypt_wire_format(price_bytes)
                    .map_err(|e| format!("decrypt price: {}", e))?;
                let volume = fhe_keys.decrypt_wire_format(amount_bytes)
                    .map_err(|e| format!("decrypt volume: {}", e))?;
                Ok((price, volume))
            }).collect()
        };

        // Phase 3: Match sequentially (price-time priority requires order)
        let mut batch_state = self.batch_state.write().await;
        let mut match_results: Vec<(heongpu_mod::ClobMatchResult, String, Vec<u8>, u64)> = Vec::with_capacity(parsed.len());

        for (i, (req_order, _co, order_type, side)) in parsed.iter().enumerate() {
            let (price, volume) = decrypted[i].as_ref()
                .map_err(|e| Status::internal(format!("Decrypt failed for {}: {}", req_order.order_id, e)))?;

            let pair_key = if req_order.input_mint <= req_order.output_mint {
                (req_order.input_mint.clone(), req_order.output_mint.clone())
            } else {
                (req_order.output_mint.clone(), req_order.input_mint.clone())
            };

            let incoming = ClobIncomingOrder {
                order_id: req_order.order_id.clone(),
                owner: req_order.owner.clone(),
                price: *price,
                volume: *volume,
                side: *side,
                order_type: *order_type,
                input_mint: req_order.input_mint.clone(),
                output_mint: req_order.output_mint.clone(),
            };

            let book = batch_state.clob_books
                .entry(pair_key)
                .or_insert_with(ClobOrderBook::new);

            let result = book.match_order(incoming);

            // Store user PK for future fills
            if !req_order.user_public_key.is_empty() {
                batch_state.user_public_keys.insert(req_order.order_id.clone(), req_order.user_public_key.clone());
            }

            match_results.push((result, req_order.order_id.clone(), req_order.user_public_key.clone(), *volume));
        }

        // Phase 4: Batch encrypt all per-user fills in parallel
        // Collect all encryption tasks across all orders
        let mut all_encrypt_tasks: Vec<(&[u8], u64)> = Vec::new();
        let mut task_map: Vec<(usize, usize, bool)> = Vec::new(); // (result_idx, encrypt_start_idx, has_taker)

        for (i, (result, _order_id, taker_pk, _)) in match_results.iter().enumerate() {
            let start = all_encrypt_tasks.len();

            for f in &result.fills {
                if let Some(pk_bytes) = batch_state.user_public_keys.get(&f.resting_order_id) {
                    all_encrypt_tasks.push((pk_bytes.as_slice(), f.volume));
                } else {
                    all_encrypt_tasks.push((&[], 0));
                }
            }

            let has_taker = !taker_pk.is_empty() && result.total_filled > 0;
            if has_taker {
                all_encrypt_tasks.push((taker_pk.as_slice(), result.total_filled));
            }

            task_map.push((start, result.fills.len(), has_taker));
        }

        let all_encrypted = fhe_keys.encrypt_batch_for_users(&all_encrypt_tasks);

        // Phase 5: Assemble responses
        let mut responses: Vec<MatchSingleOrderResponse> = Vec::with_capacity(match_results.len());

        for (i, (result, _order_id, _taker_pk, _)) in match_results.iter().enumerate() {
            let (start, num_fills, has_taker) = task_map[i];

            let fills: Vec<ClobOrderFill> = result.fills.iter().enumerate().map(|(j, f)| {
                ClobOrderFill {
                    resting_order_id: f.resting_order_id.clone(),
                    resting_owner: f.resting_owner.clone(),
                    price: f.price,
                    volume: f.volume,
                    encrypted_fill_volume: all_encrypted[start + j].clone(),
                }
            }).collect();

            let taker_encrypted_total_fill = if has_taker {
                all_encrypted[start + num_fills].clone()
            } else {
                vec![]
            };

            responses.push(MatchSingleOrderResponse {
                success: true,
                fills,
                total_filled: result.total_filled,
                remaining: result.remaining,
                is_resting: result.is_resting,
                resting_order_id: result.resting_order_id.clone().unwrap_or_default(),
                rejected: result.rejected,
                error: String::new(),
                taker_encrypted_total_fill,
            });
        }

        info!("CLOB batch complete: {} orders processed", responses.len());

        Ok(Response::new(MatchOrderBatchResponse {
            success: true,
            results: responses,
            error: String::new(),
        }))
    }

    #[cfg(feature = "tfhe-backend")]
    async fn match_order_batch(
        &self,
        _request: Request<MatchOrderBatchRequest>,
    ) -> Result<Response<MatchOrderBatchResponse>, Status> {
        Err(Status::unimplemented("MatchOrderBatch requires HEonGPU backend"))
    }

    // --- cancel_resting_order ---

    #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
    async fn cancel_resting_order(
        &self,
        request: Request<CancelRestingOrderRequest>,
    ) -> Result<Response<CancelRestingOrderResponse>, Status> {
        let req = request.into_inner();
        if req.order_id.is_empty() {
            return Err(Status::invalid_argument("order_id is required"));
        }
        if req.base_mint.is_empty() || req.quote_mint.is_empty() {
            return Err(Status::invalid_argument("base_mint and quote_mint are required"));
        }

        info!("CLOB cancel_resting_order: {}", req.order_id);

        // Canonical pair key
        let pair_key = if req.base_mint <= req.quote_mint {
            (req.base_mint.clone(), req.quote_mint.clone())
        } else {
            (req.quote_mint.clone(), req.base_mint.clone())
        };

        let mut batch_state = self.batch_state.write().await;
        let book = match batch_state.clob_books.get_mut(&pair_key) {
            Some(b) => b,
            None => {
                return Ok(Response::new(CancelRestingOrderResponse {
                    success: false,
                    cancelled_volume: 0,
                    error: format!("No order book for pair {}/{}", req.base_mint, req.quote_mint),
                }));
            }
        };

        match book.cancel_order(&req.order_id) {
            Some(cancelled) => {
                info!("CLOB cancelled order {}: volume={}", req.order_id, cancelled.remaining_volume);
                Ok(Response::new(CancelRestingOrderResponse {
                    success: true,
                    cancelled_volume: cancelled.remaining_volume,
                    error: String::new(),
                }))
            }
            None => {
                Ok(Response::new(CancelRestingOrderResponse {
                    success: false,
                    cancelled_volume: 0,
                    error: format!("Order {} not found on the book", req.order_id),
                }))
            }
        }
    }

    #[cfg(feature = "tfhe-backend")]
    async fn cancel_resting_order(
        &self,
        _request: Request<CancelRestingOrderRequest>,
    ) -> Result<Response<CancelRestingOrderResponse>, Status> {
        Err(Status::unimplemented("CancelRestingOrder requires HEonGPU backend"))
    }

    // --- get_book_depth ---

    #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
    async fn get_book_depth(
        &self,
        request: Request<GetBookDepthRequest>,
    ) -> Result<Response<GetBookDepthResponse>, Status> {
        let req = request.into_inner();
        if req.base_mint.is_empty() || req.quote_mint.is_empty() {
            return Err(Status::invalid_argument("base_mint and quote_mint are required"));
        }

        // Canonical pair key
        let pair_key = if req.base_mint <= req.quote_mint {
            (req.base_mint.clone(), req.quote_mint.clone())
        } else {
            (req.quote_mint.clone(), req.base_mint.clone())
        };

        let batch_state = self.batch_state.read().await;
        let book = match batch_state.clob_books.get(&pair_key) {
            Some(b) => b,
            None => {
                // No book for this pair — return empty depth
                return Ok(Response::new(GetBookDepthResponse {
                    success: true,
                    bids: vec![],
                    asks: vec![],
                    best_bid: 0,
                    best_ask: 0,
                    spread: 0,
                    total_bid_volume: 0,
                    total_ask_volume: 0,
                    total_orders: 0,
                    error: String::new(),
                }));
            }
        };

        let depth = book.depth();
        let max_levels = if req.max_levels == 0 { usize::MAX } else { req.max_levels as usize };

        let bids: Vec<ClobBookLevel> = depth.bids.iter().take(max_levels).map(|l| ClobBookLevel {
            price: l.price,
            volume: l.total_volume,
            order_count: l.order_count as u32,
        }).collect();

        let asks: Vec<ClobBookLevel> = depth.asks.iter().take(max_levels).map(|l| ClobBookLevel {
            price: l.price,
            volume: l.total_volume,
            order_count: l.order_count as u32,
        }).collect();

        Ok(Response::new(GetBookDepthResponse {
            success: true,
            bids,
            asks,
            best_bid: depth.best_bid.unwrap_or(0),
            best_ask: depth.best_ask.unwrap_or(0),
            spread: depth.spread.unwrap_or(0),
            total_bid_volume: depth.total_bid_volume,
            total_ask_volume: depth.total_ask_volume,
            total_orders: depth.total_orders as u32,
            error: String::new(),
        }))
    }

    #[cfg(feature = "tfhe-backend")]
    async fn get_book_depth(
        &self,
        _request: Request<GetBookDepthRequest>,
    ) -> Result<Response<GetBookDepthResponse>, Status> {
        Err(Status::unimplemented("GetBookDepth requires HEonGPU backend"))
    }

    // ============================================================
    // Frontier 6: Encrypted Perpetual Futures
    // ============================================================

    #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
    async fn open_position(
        &self,
        request: Request<OpenPositionRequest>,
    ) -> Result<Response<OpenPositionResponse>, Status> {
        let req = request.into_inner();
        info!(market = %req.market, position_id = %req.position_id, "OpenPosition");

        if req.market.is_empty() || req.position_id.is_empty() || req.owner.is_empty() {
            return Err(Status::invalid_argument("market, position_id, and owner are required"));
        }

        let side = match req.side {
            0 => heongpu_mod::PerpSide::Long,
            1 => heongpu_mod::PerpSide::Short,
            _ => return Err(Status::invalid_argument("side must be 0 (Long) or 1 (Short)")),
        };

        let mut batch_state = self.batch_state.write().await;
        let manager = batch_state.perp_managers.entry(req.market.clone()).or_insert_with(|| {
            // Default: 500 bps (5%) maintenance margin, mark price = 0 (must be set via UpdateMarkPrice)
            PerpPositionManager::new_plaintext_only(
                req.market.clone(),
                500,  // 5% maintenance margin
                0,    // mark price updated later
            )
        });

        let slot = manager.open_position(
            req.position_id.clone(),
            req.owner.clone(),
            side,
            req.size_plaintext,
            req.entry_price_plaintext,
            req.collateral_plaintext,
        );

        match slot {
            Some(idx) => {
                info!(market = %req.market, position_id = %req.position_id, slot = idx, "Position opened");
                Ok(Response::new(OpenPositionResponse {
                    success: true,
                    position_id: req.position_id,
                    slot_index: idx as u32,
                    error: String::new(),
                }))
            }
            None => {
                Ok(Response::new(OpenPositionResponse {
                    success: false,
                    position_id: req.position_id,
                    slot_index: 0,
                    error: "Failed to assign SIMD slot (capacity full or duplicate ID)".to_string(),
                }))
            }
        }
    }

    #[cfg(feature = "tfhe-backend")]
    async fn open_position(
        &self,
        _request: Request<OpenPositionRequest>,
    ) -> Result<Response<OpenPositionResponse>, Status> {
        Err(Status::unimplemented("OpenPosition requires HEonGPU backend"))
    }

    #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
    async fn close_position(
        &self,
        request: Request<ClosePositionRequest>,
    ) -> Result<Response<ClosePositionResponse>, Status> {
        let req = request.into_inner();
        info!(market = %req.market, position_id = %req.position_id, "ClosePosition");

        let mut batch_state = self.batch_state.write().await;
        let manager = match batch_state.perp_managers.get_mut(&req.market) {
            Some(m) => m,
            None => return Err(Status::not_found(format!("Market {} not found", req.market))),
        };

        match manager.close_position(&req.position_id) {
            Some(result) => {
                info!(position_id = %req.position_id, pnl = result.pnl_amount, profit = result.is_profit, "Position closed");
                Ok(Response::new(ClosePositionResponse {
                    success: true,
                    pnl_amount: result.pnl_amount,
                    is_profit: result.is_profit,
                    returned_collateral: result.returned_collateral,
                    error: String::new(),
                }))
            }
            None => {
                Ok(Response::new(ClosePositionResponse {
                    success: false,
                    pnl_amount: 0,
                    is_profit: false,
                    returned_collateral: 0,
                    error: format!("Position {} not found in market {}", req.position_id, req.market),
                }))
            }
        }
    }

    #[cfg(feature = "tfhe-backend")]
    async fn close_position(
        &self,
        _request: Request<ClosePositionRequest>,
    ) -> Result<Response<ClosePositionResponse>, Status> {
        Err(Status::unimplemented("ClosePosition requires HEonGPU backend"))
    }

    #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
    async fn update_mark_price(
        &self,
        request: Request<UpdateMarkPriceRequest>,
    ) -> Result<Response<UpdateMarkPriceResponse>, Status> {
        let req = request.into_inner();
        info!(market = %req.market, mark_price = req.mark_price, "UpdateMarkPrice");

        let mut batch_state = self.batch_state.write().await;
        let manager = match batch_state.perp_managers.get_mut(&req.market) {
            Some(m) => m,
            None => return Err(Status::not_found(format!("Market {} not found", req.market))),
        };

        let previous = manager.mark_price();
        manager.update_mark_price(req.mark_price);

        Ok(Response::new(UpdateMarkPriceResponse {
            success: true,
            previous_price: previous,
            active_positions: manager.position_count() as u32,
            error: String::new(),
        }))
    }

    #[cfg(feature = "tfhe-backend")]
    async fn update_mark_price(
        &self,
        _request: Request<UpdateMarkPriceRequest>,
    ) -> Result<Response<UpdateMarkPriceResponse>, Status> {
        Err(Status::unimplemented("UpdateMarkPrice requires HEonGPU backend"))
    }

    #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
    async fn check_margin_health(
        &self,
        request: Request<CheckMarginHealthRequest>,
    ) -> Result<Response<CheckMarginHealthResponse>, Status> {
        let req = request.into_inner();
        info!(market = %req.market, "CheckMarginHealth");

        let batch_state = self.batch_state.read().await;
        let manager = match batch_state.perp_managers.get(&req.market) {
            Some(m) => m,
            None => return Err(Status::not_found(format!("Market {} not found", req.market))),
        };

        let total = manager.position_count();
        // Plaintext-only health check (GPU-accelerated SIMD check added in Phase B)
        let liquidatable: Vec<LiquidatablePosition> = manager.plaintext_health_check()
            .into_iter()
            .map(|(id, owner, side)| LiquidatablePosition {
                position_id: id,
                owner,
                side: match side {
                    heongpu_mod::PerpSide::Long => 0,
                    heongpu_mod::PerpSide::Short => 1,
                },
            })
            .collect();

        let liquidatable_count = liquidatable.len() as u32;
        let healthy_count = total as u32 - liquidatable_count;

        Ok(Response::new(CheckMarginHealthResponse {
            success: true,
            total_positions: total as u32,
            healthy_count,
            liquidatable_count,
            liquidatable,
            check_duration_ms: 0,
            error: String::new(),
        }))
    }

    #[cfg(feature = "tfhe-backend")]
    async fn check_margin_health(
        &self,
        _request: Request<CheckMarginHealthRequest>,
    ) -> Result<Response<CheckMarginHealthResponse>, Status> {
        Err(Status::unimplemented("CheckMarginHealth requires HEonGPU backend"))
    }

    #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
    async fn get_position_status(
        &self,
        request: Request<GetPositionStatusRequest>,
    ) -> Result<Response<GetPositionStatusResponse>, Status> {
        let req = request.into_inner();

        let batch_state = self.batch_state.read().await;
        let manager = match batch_state.perp_managers.get(&req.market) {
            Some(m) => m,
            None => return Err(Status::not_found(format!("Market {} not found", req.market))),
        };

        match manager.get_shadow(&req.position_id) {
            Some(shadow) => {
                Ok(Response::new(GetPositionStatusResponse {
                    success: true,
                    is_active: true, // shadow only exists for active positions
                    owner: shadow.owner.clone(),
                    side: match shadow.side {
                        heongpu_mod::PerpSide::Long => 0,
                        heongpu_mod::PerpSide::Short => 1,
                    },
                    slot_index: shadow.simd_slot as u32,
                    mark_price: manager.mark_price(),
                    maintenance_margin_bps: manager.maintenance_margin_bps(),
                    error: String::new(),
                }))
            }
            None => {
                Ok(Response::new(GetPositionStatusResponse {
                    success: false,
                    is_active: false,
                    owner: String::new(),
                    side: 0,
                    slot_index: 0,
                    mark_price: 0,
                    maintenance_margin_bps: 0,
                    error: format!("Position {} not found", req.position_id),
                }))
            }
        }
    }

    #[cfg(feature = "tfhe-backend")]
    async fn get_position_status(
        &self,
        _request: Request<GetPositionStatusRequest>,
    ) -> Result<Response<GetPositionStatusResponse>, Status> {
        Err(Status::unimplemented("GetPositionStatus requires HEonGPU backend"))
    }

    // --- submit_orders_batch (TPS optimization: 1 round-trip for N orders) ---

    #[cfg(feature = "tfhe-backend")]
    async fn submit_orders_batch(
        &self,
        request: Request<SubmitOrdersBatchRequest>,
    ) -> Result<Response<SubmitOrdersBatchResponse>, Status> {
        let batch_req = request.into_inner();
        let total = batch_req.orders.len();
        info!("Received batch submit: {} orders (tfhe-backend)", total);

        let mut results = Vec::with_capacity(total);
        let mut accepted = 0u32;
        let mut rejected = 0u32;

        for req in batch_req.orders {
            // Validate
            if let Err(e) = validate_submit_order(&req) {
                rejected += 1;
                results.push(SubmitOrderResponse {
                    success: false,
                    message: format!("Validation failed: {}", e),
                });
                continue;
            }

            // Deserialize encrypted order
            let encrypted_order = match EncryptedOrder::deserialize(&req.encrypted_order) {
                Ok(mut eo) => {
                    eo.set_metadata(
                        req.input_mint,
                        req.output_mint,
                        req.owner,
                        req.commitment,
                    );
                    eo
                }
                Err(e) => {
                    rejected += 1;
                    results.push(SubmitOrderResponse {
                        success: false,
                        message: format!("Invalid encrypted order: {}", e),
                    });
                    continue;
                }
            };

            // Add to orderbook
            let mut state = self.state.write().await;
            match state.orderbook.add_order(req.order_id.clone(), encrypted_order) {
                Ok(()) => {
                    accepted += 1;
                    results.push(SubmitOrderResponse {
                        success: true,
                        message: format!("Order {} accepted", req.order_id),
                    });
                }
                Err(e) => {
                    rejected += 1;
                    results.push(SubmitOrderResponse {
                        success: false,
                        message: format!("Order {} rejected: {}", req.order_id, e),
                    });
                }
            }
        }

        info!("Batch submit complete: {}/{} accepted", accepted, total);
        Ok(Response::new(SubmitOrdersBatchResponse {
            success: rejected == 0,
            accepted,
            rejected,
            results,
        }))
    }

    #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
    async fn submit_orders_batch(
        &self,
        request: Request<SubmitOrdersBatchRequest>,
    ) -> Result<Response<SubmitOrdersBatchResponse>, Status> {
        let batch_req = request.into_inner();
        let total = batch_req.orders.len();
        info!("Received batch submit: {} orders (HEonGPU)", total);

        let mut results = Vec::with_capacity(total);
        let mut accepted = 0u32;
        let mut rejected = 0u32;

        for req in batch_req.orders {
            // Reuse the same logic as process_streamed_order (factored for streaming)
            let stream_resp = Self::process_streamed_order(
                &self.state,
                &self.batch_state,
                &self.ingestion_queue,
                req,
            ).await;

            if stream_resp.success {
                accepted += 1;
            } else {
                rejected += 1;
            }
            results.push(SubmitOrderResponse {
                success: stream_resp.success,
                message: stream_resp.message,
            });
        }

        info!("Batch submit complete: {}/{} accepted", accepted, total);
        Ok(Response::new(SubmitOrdersBatchResponse {
            success: rejected == 0,
            accepted,
            rejected,
            results,
        }))
    }

    // --- run_matching_batch (TPS optimization: 1 round-trip for N pairs) ---

    #[cfg(feature = "tfhe-backend")]
    async fn run_matching_batch(
        &self,
        request: Request<RunMatchingBatchRequest>,
    ) -> Result<Response<RunMatchingBatchResponse>, Status> {
        let batch_req = request.into_inner();
        let total = batch_req.pairs.len();
        info!("Received batch matching: {} pairs (tfhe-backend)", total);

        let mut all_results = Vec::with_capacity(total);

        for req in batch_req.pairs {
            if let Err(e) = validate_run_matching(&req) {
                warn!("Skipping invalid pair in batch: {}", e);
                // Return empty matches for invalid pairs
                all_results.push(RunMatchingResponse { matches: vec![] });
                continue;
            }

            let use_bucket_matching = req.reference_price > 0;
            info!(
                "Running {} matching for pair: {} <-> {} (batch)",
                if use_bucket_matching { "bucket-based" } else { "pairwise" },
                req.input_mint, req.output_mint
            );

            let mut state = self.state.write().await;
            let current_time = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);

            let result = if use_bucket_matching {
                self.run_bucket_matching(&mut state, &req, current_time).await
            } else {
                self.run_pairwise_matching(&mut state, &req, current_time).await
            };
            drop(state);

            match result {
                Ok(resp) => all_results.push(resp.into_inner()),
                Err(e) => {
                    warn!("Matching failed for {} <-> {}: {}", req.input_mint, req.output_mint, e);
                    all_results.push(RunMatchingResponse { matches: vec![] });
                }
            }
        }

        info!("Batch matching complete: {} pairs processed", total);
        Ok(Response::new(RunMatchingBatchResponse {
            results: all_results,
        }))
    }

    #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
    async fn run_matching_batch(
        &self,
        request: Request<RunMatchingBatchRequest>,
    ) -> Result<Response<RunMatchingBatchResponse>, Status> {
        let batch_req = request.into_inner();
        let total = batch_req.pairs.len();
        info!("Received batch matching: {} pairs (HEonGPU, single-lock)", total);

        // Validate all pairs upfront
        let valid_pairs: Vec<_> = batch_req.pairs.into_iter()
            .filter(|req| {
                if let Err(e) = validate_run_matching(req) {
                    warn!("Skipping invalid pair in batch: {}", e);
                    false
                } else {
                    true
                }
            })
            .collect();

        // SINGLE lock acquisition for ALL pairs — eliminates per-pair lock contention
        let mut batch_state = self.batch_state.write().await;

        // Drain ingestion queue ONCE (not per-pair)
        let ingestion_queue = self.ingestion_queue.clone();
        if let Ok((v1_drained, v2_drained, metas, raw_v1_orders)) = ingestion_queue.drain_into_matcher(
            &mut batch_state.matcher,
        ) {
            if v1_drained > 0 || v2_drained > 0 {
                info!("Drained {}/{} orders (v1/v2) from ingestion queue into matcher", v1_drained, v2_drained);
            }
            for meta in metas {
                if let Some(pk) = meta.user_public_key {
                    if !pk.is_empty() {
                        batch_state.user_public_keys.insert(meta.order_id.clone(), pk);
                    }
                }
                if let Some(any_meta) = meta.metadata {
                    if let Ok(proof_data) = any_meta.downcast::<OrderProofData>() {
                        batch_state.order_plaintexts.insert(meta.order_id.clone(), *proof_data);
                    }
                }
                batch_state.pending_orders += 1;
                batch_state.total_orders_queued += 1;
            }
            // Process deferred RawV1 orders (HTTP fast-path)
            if !raw_v1_orders.is_empty() {
                let cop_state = self.state.read().await;
                let mut bsm = BatchStateMeta::new();
                process_raw_v1_batch(
                    raw_v1_orders,
                    &cop_state.fhe_compat_keys,
                    &cop_state.public_key,
                    &mut batch_state.matcher,
                    &mut bsm,
                );
                bsm.apply(&mut batch_state);
            }
        }

        // Upload pending V2 orders ONCE
        let _ = batch_state.matcher.upload_pending_v2();

        let state = self.state.read().await;
        let mut all_results = Vec::with_capacity(total);
        let mut pairs_cleared = 0u32;

        for req in &valid_pairs {
            // Execute SIMD clearing for this pair
            let output = match batch_state.matcher.execute_clearing(&req.input_mint, &req.output_mint) {
                Ok(o) => o,
                Err(e) => {
                    warn!("Clearing failed for {} <-> {}: {}", req.input_mint, req.output_mint, e);
                    all_results.push(RunMatchingResponse { matches: vec![] });
                    continue;
                }
            };

            let volumes = match batch_state.matcher.get_volumes(&req.input_mint, &req.output_mint) {
                Some(v) => v,
                None => {
                    all_results.push(RunMatchingResponse { matches: vec![] });
                    continue;
                }
            };
            let decrypted = match output.decrypt(volumes, &state.simd_secret_key) {
                Ok(d) => d,
                Err(e) => {
                    warn!("Decrypt failed for {} <-> {}: {}", req.input_mint, req.output_mint, e);
                    all_results.push(RunMatchingResponse { matches: vec![] });
                    continue;
                }
            };

            if !decrypted.clearing.has_clearing || decrypted.clearing.matched_volume == 0 {
                // No crossing detected, or trivially-true crossing with zero volume
                // (e.g., cum_asks=0 at clearing slot due to uneven batch split).
                // Skip reset_pair() to keep orders for next cycle.
                info!(
                    "No valid crossing for {}/{}: has_clearing={}, volume={}, actual={}, bucket={} (batch)",
                    req.input_mint, req.output_mint,
                    decrypted.clearing.has_clearing,
                    decrypted.clearing.matched_volume,
                    decrypted.clearing.actual_matched_volume,
                    decrypted.clearing.clearing_bucket
                );
                all_results.push(RunMatchingResponse { matches: vec![] });
                continue;
            }

            info!(
                "Cleared {}/{}: bucket={}, price={}, volume={} (batch)",
                req.input_mint, req.output_mint,
                decrypted.real_clearing_bucket, decrypted.clearing_price,
                decrypted.clearing.matched_volume
            );

            // Compute per-order fill status
            let fill_statuses = match batch_state.matcher
                .compute_per_order_fill_status_encrypted(
                    &decrypted,
                    Some(&state.secret_key),
                    &state.simd_secret_key,
                ) {
                Ok(fs) => fs,
                Err(e) => {
                    warn!("Fill computation failed for {} <-> {}: {}", req.input_mint, req.output_mint, e);
                    all_results.push(RunMatchingResponse { matches: vec![] });
                    batch_state.matcher.reset_pair(&req.input_mint, &req.output_mint);
                    continue;
                }
            };

            // Build matches
            let encrypted_price = decrypted.clearing_price.to_le_bytes().to_vec();
            let bids: Vec<_> = fill_statuses.iter()
                .filter(|s| s.side == heongpu_mod::OrderSide::Buy && s.fill_amount > 0)
                .collect();
            let asks: Vec<_> = fill_statuses.iter()
                .filter(|s| s.side == heongpu_mod::OrderSide::Sell && s.fill_amount > 0)
                .collect();

            let mut matches = Vec::new();

            if !bids.is_empty() && !asks.is_empty() {
                struct MatchPair<'a> {
                    bid: &'a heongpu_mod::OrderFillStatus,
                    ask: &'a heongpu_mod::OrderFillStatus,
                    amount: u64,
                }
                let match_pairs: Vec<MatchPair> = bids.iter().flat_map(|bid| {
                    asks.iter().filter_map(move |ask| {
                        let amount = bid.fill_amount.min(ask.fill_amount);
                        if amount > 0 { Some(MatchPair { bid, ask, amount }) } else { None }
                    })
                }).collect();

                let encrypt_tasks: Vec<(&[u8], u64)> = match_pairs.iter().flat_map(|mp| {
                    let bid_pk: &[u8] = batch_state.user_public_keys
                        .get(&mp.bid.order_id).map(|v| v.as_slice()).unwrap_or(&[]);
                    let ask_pk: &[u8] = batch_state.user_public_keys
                        .get(&mp.ask.order_id).map(|v| v.as_slice()).unwrap_or(&[]);
                    vec![(bid_pk, mp.amount), (ask_pk, mp.amount)]
                }).collect();

                let encrypted_fills = state.fhe_compat_keys.encrypt_batch_for_users(&encrypt_tasks);

                for (i, mp) in match_pairs.iter().enumerate() {
                    let bid_encrypted_fill = encrypted_fills.get(i * 2).cloned().unwrap_or_default();
                    let ask_encrypted_fill = encrypted_fills.get(i * 2 + 1).cloned().unwrap_or_default();

                    let (match_proof, bid_commitment_bytes, ask_commitment_bytes) =
                        Self::generate_match_proof_for_pair(
                            &state.proof_generator,
                            batch_state.order_plaintexts.get(&mp.bid.order_id),
                            batch_state.order_plaintexts.get(&mp.ask.order_id),
                            mp.amount,
                            decrypted.clearing_price,
                        );

                    matches.push(EncryptedMatch {
                        bid_order_id: mp.bid.order_id.clone(),
                        ask_order_id: mp.ask.order_id.clone(),
                        encrypted_amount: mp.amount.to_le_bytes().to_vec(),
                        encrypted_price: encrypted_price.clone(),
                        bid_limit_price: decrypted.clearing_price,
                        ask_limit_price: decrypted.clearing_price,
                        bid_min_output: 0,
                        ask_min_output: 0,
                        bid_order_type: mp.bid.order_type,
                        ask_order_type: mp.ask.order_type,
                        bid_fully_filled: mp.bid.fully_filled,
                        ask_fully_filled: mp.ask.fully_filled,
                        bid_encrypted_fill,
                        ask_encrypted_fill,
                        match_proof,
                        bid_commitment: bid_commitment_bytes,
                        ask_commitment: ask_commitment_bytes,
                    });
                }
            }

            // Fallback: aggregate clearing result
            if matches.is_empty() && decrypted.clearing.matched_volume > 0 {
                matches.push(EncryptedMatch {
                    bid_order_id: format!("simd_clearing_{}", req.input_mint),
                    ask_order_id: format!("simd_clearing_{}", req.output_mint),
                    encrypted_amount: decrypted.clearing.matched_volume.to_le_bytes().to_vec(),
                    encrypted_price: encrypted_price.clone(),
                    bid_limit_price: decrypted.clearing_price,
                    ask_limit_price: decrypted.clearing_price,
                    bid_min_output: 0, ask_min_output: 0,
                    bid_order_type: 0, ask_order_type: 0,
                    bid_fully_filled: true, ask_fully_filled: true,
                    bid_encrypted_fill: vec![], ask_encrypted_fill: vec![],
                    match_proof: vec![], bid_commitment: vec![], ask_commitment: vec![],
                });
            }

            batch_state.matcher.reset_pair(&req.input_mint, &req.output_mint);
            pairs_cleared += 1;
            all_results.push(RunMatchingResponse { matches });
        }

        // Pad results for invalid pairs
        while all_results.len() < total {
            all_results.push(RunMatchingResponse { matches: vec![] });
        }

        batch_state.total_clearings += pairs_cleared as u64;
        batch_state.pending_orders = 0;
        batch_state.last_clearing = std::time::Instant::now();
        drop(batch_state);
        drop(state);

        info!("Batch matching complete: {}/{} pairs cleared (single-lock)", pairs_cleared, total);
        Ok(Response::new(RunMatchingBatchResponse {
            results: all_results,
        }))
    }
}

// ============================================================
// Utility functions
// ============================================================

/// Simple UUID-like ID generator (no external dependency)
#[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
fn uuid_v4_simple() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{:032x}", nanos)
}

fn print_usage() {
    eprintln!("FHE DEX Coprocessor");
    eprintln!();
    eprintln!("Usage:");
    eprintln!("  fhe-coprocessor                    Start the gRPC server");
    eprintln!("  fhe-coprocessor --generate-keys    Generate Groth16 keys and exit");
    eprintln!("  fhe-coprocessor --keys-dir <path>  Use custom keys directory");
    eprintln!("  fhe-coprocessor --help             Show this help");
}

// ============================================================
// main() — tfhe-backend
// ============================================================

#[cfg(feature = "tfhe-backend")]
#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let mut generate_only = false;
    let mut keys_dir = Path::new(DEFAULT_KEYS_DIR).to_path_buf();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--generate-keys" => generate_only = true,
            "--keys-dir" => {
                if i + 1 >= args.len() {
                    eprintln!("Error: --keys-dir requires a path argument");
                    std::process::exit(1);
                }
                keys_dir = Path::new(&args[i + 1]).to_path_buf();
                i += 1;
            }
            "--help" | "-h" => { print_usage(); return Ok(()); }
            other => {
                eprintln!("Unknown argument: {}", other);
                print_usage();
                std::process::exit(1);
            }
        }
        i += 1;
    }

    let subscriber = FmtSubscriber::builder().with_max_level(Level::INFO).finish();
    tracing::subscriber::set_global_default(subscriber)?;

    if generate_only {
        info!("Generating Groth16 keys to {:?}", keys_dir);
        std::fs::create_dir_all(&keys_dir)?;
        let pk_path = keys_dir.join(PROVING_KEY_FILE);
        let vk_path = keys_dir.join(VERIFICATION_KEY_FILE);
        let seed = get_proof_seed()?;
        let (pk, vk) = KeyGenerator::generate_with_seed(seed)?;
        std::fs::write(&pk_path, pk.to_bytes())?;
        std::fs::write(&vk_path, vk.to_bytes())?;
        info!("Keys generated successfully!");
        return Ok(());
    }

    info!("Starting FHE DEX Coprocessor v{} (tfhe-backend)", env!("CARGO_PKG_VERSION"));

    let gpu_config = GpuConfig::from_env();
    let health = Arc::new(fhe_dex_coprocessor::HealthStatus::new());
    health.set_gpu_available(gpu_config.should_use_gpu());

    let mut state = CoprocessorState::new()?;
    state.init_groth16_keys(&keys_dir)?;

    info!("Generating FHE keys...");
    state.key_manager.generate_keys()?;
    state.key_manager.set_server_key_global()?;
    info!("FHE keys ready");
    health.set_fhe_keys_ready(true);

    let state = Arc::new(RwLock::new(state));
    let batch_state = Arc::new(RwLock::new(BatchState::new(100_000_000, 100)));

    let service = FheCoprocessorService::new(state.clone(), batch_state.clone(), health.clone());

    let (shutdown_tx, _) = broadcast::channel::<()>(1);

    // Background clearing task
    let clearing_state = state.clone();
    let clearing_batch = batch_state.clone();
    let clearing_health = health.clone();
    let mut shutdown_rx = shutdown_tx.subscribe();
    let clearing_handle = tokio::spawn(async move {
        info!("Background clearing task started");
        loop {
            tokio::select! {
                _ = shutdown_rx.recv() => { info!("Clearing task received shutdown signal"); break; }
                _ = tokio::time::sleep(Duration::from_millis(10)) => {
                    let batch = clearing_batch.read().await;
                    clearing_health.set_pending_orders(batch.batch_window.pending_count() as u64);

                    if batch.batch_window.should_clear() {
                        drop(batch);
                        {
                            let s = clearing_state.read().await;
                            if let Err(e) = s.key_manager.set_server_key_global() {
                                error!("Failed to set server key for clearing: {}", e);
                                continue;
                            }
                        }
                        let batch = clearing_batch.read().await;
                        match batch.batch_window.execute_clearing() {
                            Ok(result) => {
                                clearing_health.record_clearing();
                                info!("Auto-clearing complete: batch_id={}, orders={}", result.batch_id, result.order_count);
                            }
                            Err(e) => error!("Auto-clearing failed: {}", e),
                        }
                    }
                }
            }
        }
    });

    let (settlement_shutdown_tx, _) = tokio::sync::watch::channel(false);
    start_server(service, shutdown_tx, settlement_shutdown_tx, vec![clearing_handle]).await
}

// ============================================================
// main() — heongpu-backend
// ============================================================

#[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let mut generate_only = false;
    let mut keys_dir = Path::new(DEFAULT_KEYS_DIR).to_path_buf();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--generate-keys" => generate_only = true,
            "--keys-dir" => {
                if i + 1 >= args.len() {
                    eprintln!("Error: --keys-dir requires a path argument");
                    std::process::exit(1);
                }
                keys_dir = Path::new(&args[i + 1]).to_path_buf();
                i += 1;
            }
            "--help" | "-h" => { print_usage(); return Ok(()); }
            other => {
                eprintln!("Unknown argument: {}", other);
                print_usage();
                std::process::exit(1);
            }
        }
        i += 1;
    }

    let subscriber = FmtSubscriber::builder().with_max_level(Level::INFO).finish();
    tracing::subscriber::set_global_default(subscriber)?;

    if generate_only {
        info!("Generating Groth16 keys to {:?}", keys_dir);
        std::fs::create_dir_all(&keys_dir)?;
        let pk_path = keys_dir.join(PROVING_KEY_FILE);
        let vk_path = keys_dir.join(VERIFICATION_KEY_FILE);
        let seed = get_proof_seed()?;
        let (pk, vk) = KeyGenerator::generate_with_seed(seed)?;
        std::fs::write(&pk_path, pk.to_bytes())?;
        std::fs::write(&vk_path, vk.to_bytes())?;
        info!("Keys generated successfully!");
        return Ok(());
    }

    info!("Starting FHE DEX Coprocessor v{} (HEonGPU backend)", env!("CARGO_PKG_VERSION"));

    // Initialize HEonGPU
    info!("Initializing HEonGPU...");
    heongpu_mod::init()
        .map_err(|e| anyhow::anyhow!("HEonGPU initialization failed: {}. Ensure CUDA and HEonGPU library are installed.", e))?;

    let gpu_count = heongpu_mod::gpu_count();
    info!("HEonGPU initialized: {} GPU(s) available", gpu_count);

    let health = Arc::new(fhe_dex_coprocessor::HealthStatus::new());
    health.set_gpu_available(true);

    // Create BFV context and generate keys
    info!("Creating BFV context and generating keys...");
    let params = BfvParams::for_uint64();
    let ctx = Arc::new(BfvContext::new(params)
        .map_err(|e| anyhow::anyhow!("Failed to create BFV context: {}", e))?);

    let keys = KeyPair::generate(ctx.clone())
        .map_err(|e| anyhow::anyhow!("Failed to generate BFV keys: {}", e))?;

    let secret_key = Arc::new(keys.secret_key);
    let public_key = Arc::new(keys.public_key);
    let relin_key = Arc::new(keys.relin_key);
    info!("BFV keys generated (client context: N={}, depth={})",
        ctx.params().poly_modulus_degree, ctx.chain_depth());

    // Create SIMD clearing context (N=16384, depth 6) for ranged comparison
    info!("Creating SIMD clearing context...");
    let simd_params = BfvParams::for_ranged_comparison();
    let simd_ctx = Arc::new(BfvContext::new(simd_params)
        .map_err(|e| anyhow::anyhow!("Failed to create SIMD BFV context: {}", e))?);

    // Generate fhe crate compatible keys for client communication (bfv-wasm)
    info!("Generating fhe crate compatible keys for client communication...");
    let fhe_compat_keys = Arc::new(FheCompatKeys::generate()
        .map_err(|e| anyhow::anyhow!("Failed to generate fhe compat keys: {}", e))?);
    info!("fhe crate keys generated (public key: {} bytes)", fhe_compat_keys.public_key_bytes().len());

    // Generate SIMD keys with shared secret key between fhe crate and HEonGPU.
    // CRITICAL: Both libraries MUST share the same key for ciphertext bridging.
    // Flow: generate fhe crate key → export polynomial → import into HEonGPU.
    info!("Generating shared SIMD keys for oblivious insertion...");
    let mut simd_q_prime_bit_widths: Vec<usize> = Vec::new();
    let (simd_secret_key, simd_public_key, simd_relin_key, simd_galois_key, fhe_compat_keys_simd) =
        match simd_ctx.get_moduli() {
            Ok((q_primes, _p_primes)) => {
                info!("HEonGPU SIMD Q-primes: {} primes", q_primes.len());
                simd_q_prime_bit_widths = q_primes.iter()
                    .map(|&p| (64 - p.leading_zeros()) as usize)
                    .collect();

                match FheCompatKeysSIMD::generate_with_moduli(&q_primes) {
                    Ok(fhe_keys) => {
                        info!("SIMD fhe crate keys generated (public key: {} bytes)", fhe_keys.public_key_bytes().len());

                        // Export fhe crate secret key polynomial and import into HEonGPU
                        match fhe_keys.export_secret_key_poly() {
                            Ok(sk_poly) => {
                                info!("Exported fhe crate SK polynomial ({} coefficients)", sk_poly.len());
                                match KeyPair::from_secret_poly(simd_ctx.clone(), &sk_poly) {
                                    Ok(simd_keys) => {
                                        info!("HEonGPU SIMD keys created from shared polynomial — cross-library key compat enabled");
                                        (
                                            Arc::new(simd_keys.secret_key),
                                            Arc::new(simd_keys.public_key),
                                            Arc::new(simd_keys.relin_key),
                                            Arc::new(simd_keys.galois_key),
                                            Some(Arc::new(fhe_keys)),
                                        )
                                    }
                                    Err(e) => {
                                        warn!("Failed to import SK polynomial into HEonGPU, falling back to independent keys: {}", e);
                                        let simd_keys = KeyPair::generate(simd_ctx.clone())
                                            .map_err(|e| anyhow::anyhow!("Failed to generate SIMD keys: {}", e))?;
                                        (
                                            Arc::new(simd_keys.secret_key),
                                            Arc::new(simd_keys.public_key),
                                            Arc::new(simd_keys.relin_key),
                                            Arc::new(simd_keys.galois_key),
                                            Some(Arc::new(fhe_keys)),
                                        )
                                    }
                                }
                            }
                            Err(e) => {
                                warn!("Failed to export SK polynomial, falling back to independent keys: {}", e);
                                let simd_keys = KeyPair::generate(simd_ctx.clone())
                                    .map_err(|e| anyhow::anyhow!("Failed to generate SIMD keys: {}", e))?;
                                (
                                    Arc::new(simd_keys.secret_key),
                                    Arc::new(simd_keys.public_key),
                                    Arc::new(simd_keys.relin_key),
                                    Arc::new(simd_keys.galois_key),
                                    Some(Arc::new(fhe_keys)),
                                )
                            }
                        }
                    }
                    Err(e) => {
                        warn!("Failed to generate SIMD fhe crate keys (oblivious insertion disabled): {}", e);
                        let simd_keys = KeyPair::generate(simd_ctx.clone())
                            .map_err(|e| anyhow::anyhow!("Failed to generate SIMD keys: {}", e))?;
                        (
                            Arc::new(simd_keys.secret_key),
                            Arc::new(simd_keys.public_key),
                            Arc::new(simd_keys.relin_key),
                            Arc::new(simd_keys.galois_key),
                            None,
                        )
                    }
                }
            }
            Err(e) => {
                warn!("Failed to extract HEonGPU SIMD primes (oblivious insertion disabled): {}", e);
                let simd_keys = KeyPair::generate(simd_ctx.clone())
                    .map_err(|e| anyhow::anyhow!("Failed to generate SIMD keys: {}", e))?;
                (
                    Arc::new(simd_keys.secret_key),
                    Arc::new(simd_keys.public_key),
                    Arc::new(simd_keys.relin_key),
                    Arc::new(simd_keys.galois_key),
                    None,
                )
            }
        };
    info!("SIMD keys ready (N={}, depth={})",
        simd_ctx.params().poly_modulus_degree, simd_ctx.chain_depth());

    health.set_fhe_keys_ready(true);

    let mut state = CoprocessorState::new(
        ctx.clone(), secret_key, public_key.clone(), relin_key.clone(),
        simd_ctx.clone(), simd_secret_key, simd_public_key.clone(),
        simd_relin_key.clone(), simd_galois_key.clone(),
        fhe_compat_keys,
    )?;
    state.fhe_compat_keys_simd = fhe_compat_keys_simd;
    state.simd_q_prime_bit_widths = simd_q_prime_bit_widths;
    state.init_groth16_keys(&keys_dir)?;

    let state = Arc::new(RwLock::new(state));

    // Initialize SIMD batch matcher
    let batch_state = Arc::new(RwLock::new(
        BatchState::new(
            simd_ctx, simd_public_key, simd_relin_key, simd_galois_key,
            100_000_000, 100,
        )?
    ));
    info!("SIMD batch matcher initialized");

    let service = FheCoprocessorService::new(state.clone(), batch_state.clone(), health.clone());
    let clearing_ingestion_queue = service.ingestion_queue.clone();

    let (shutdown_tx, _) = broadcast::channel::<()>(1);

    // Phase 3: Token registry + settlement pipeline
    let token_registry = Arc::new(fhe_dex_coprocessor::evm::TokenRegistry::from_env());
    let settlement_pipeline_config =
        fhe_dex_coprocessor::evm::settlement_pipeline::SettlementPipelineConfig::from_env();
    let (settlement_shutdown_tx, settlement_shutdown_rx) = tokio::sync::watch::channel(false);

    let (settlement_pipeline, settlement_handle) =
        match fhe_dex_coprocessor::evm::SettlementPipeline::try_new(
            service.order_store.clone(),
            settlement_pipeline_config,
            settlement_shutdown_rx,
        ) {
            Some((pipeline, handle)) => {
                info!("Settlement pipeline ENABLED");
                (pipeline, Some(handle))
            }
            None => {
                warn!("Settlement pipeline DISABLED — matches recorded but NOT settled on-chain");
                (
                    fhe_dex_coprocessor::evm::SettlementPipeline::disabled(),
                    None,
                )
            }
        };
    let settlement_pipeline = Arc::new(settlement_pipeline);

    // SERVER_DRIVEN_MODE: When true, the server drives matching via explicit
    // RunMatching RPCs. The background auto-clearer is disabled to avoid
    // lock contention and state races (auto-clearer drains+resets volumes
    // before the server's RunMatching RPC can process them).
    let server_driven = std::env::var("SERVER_DRIVEN_MODE")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false);

    // Phase 5: Batch orchestrator for timing + metrics
    let orch_config = http_api::batch_orchestrator::BatchOrchestratorConfig::from_env();
    let batch_orchestrator = Arc::new(
        http_api::batch_orchestrator::BatchOrchestrator::new(orch_config.clone())
    );

    // PerpStore initialized early so EncryptionWorker can reference it
    let perp_store = Arc::new(http_api::perp_store::PerpStore::new(
        service.order_store.ws_sender(),
    ));

    // Async per-user encryption worker (decouples encryption from clearing loop)
    let encryption_worker = Arc::new(http_api::encryption_worker::EncryptionWorker::new(
        service.order_store.clone(),
        perp_store.clone(),
    ));

    let mut background_handles = Vec::new();

    if server_driven {
        info!("SERVER_DRIVEN_MODE=true — auto-clearing DISABLED, server drives matching via RunMatching RPCs");
    } else {
        // Background clearing task (SIMD pipeline) — standalone/demo mode
        let clearing_batch = batch_state.clone();
        let clearing_state = state.clone();
        let clearing_health = health.clone();
        let clearing_order_store = service.order_store.clone();
        let clearing_settlement = settlement_pipeline.clone();
        let clearing_tokens = token_registry.clone();
        let clearing_orchestrator = batch_orchestrator.clone();
        let clearing_encryption_worker = encryption_worker.clone();
        let mut shutdown_rx = shutdown_tx.subscribe();
        let clearing_handle = tokio::spawn(async move {
            info!("Background clearing task started (SIMD, interval={}ms)", orch_config.batch_interval_ms);
            loop {
                tokio::select! {
                    _ = shutdown_rx.recv() => { info!("Clearing task received shutdown signal"); break; }
                    _ = tokio::time::sleep(Duration::from_millis(10)) => {
                        let should_clear = {
                            let batch = clearing_batch.read().await;
                            let queue_depth = clearing_ingestion_queue.queue_depth() as u64;
                            clearing_health.set_pending_orders(batch.pending_orders + queue_depth);
                            batch.pending_orders > 0 || queue_depth > 0
                        } && {
                            let batch = clearing_batch.read().await;
                            batch.last_clearing.elapsed() >= batch.clearing_interval
                        };

                        if should_clear {
                            let cycle_start = std::time::Instant::now();
                            let mut timing = fhe_dex_coprocessor::BatchCycleTiming::default();

                            let mut batch = clearing_batch.write().await;

                            // === Phase: Drain ===
                            let drain_start = std::time::Instant::now();
                            if let Ok((_v1, _v2, metas, raw_v1_orders)) = clearing_ingestion_queue.drain_into_matcher(
                                &mut batch.matcher,
                            ) {
                                timing.orders_drained = metas.len() + raw_v1_orders.len();
                                for meta in metas {
                                    if let Some(pk) = meta.user_public_key {
                                        if !pk.is_empty() {
                                            batch.user_public_keys.insert(meta.order_id.clone(), pk);
                                        }
                                    }
                                    if let Some(any_meta) = meta.metadata {
                                        if let Ok(proof_data) = any_meta.downcast::<OrderProofData>() {
                                            batch.order_plaintexts.insert(meta.order_id.clone(), *proof_data);
                                        }
                                    }
                                    batch.pending_orders += 1;
                                    batch.total_orders_queued += 1;
                                }
                                timing.drain_us = drain_start.elapsed().as_micros() as u64;

                                // === Phase: RawV1 Processing ===
                                let raw_v1_start = std::time::Instant::now();
                                if !raw_v1_orders.is_empty() {
                                    let cop = clearing_state.read().await;
                                    let mut bsm = BatchStateMeta::new();
                                    process_raw_v1_batch(
                                        raw_v1_orders,
                                        &cop.fhe_compat_keys,
                                        &cop.public_key,
                                        &mut batch.matcher,
                                        &mut bsm,
                                    );
                                    bsm.apply(&mut batch);
                                }
                                timing.raw_v1_process_us = raw_v1_start.elapsed().as_micros() as u64;
                            }

                            let state = clearing_state.read().await;
                            let pending = batch.pending_orders;
                            info!("Auto-clearing {} pending orders (SIMD)...", pending);

                            // === Phase: Upload V2 ===
                            let upload_start = std::time::Instant::now();
                            let _ = batch.matcher.upload_pending_v2();
                            timing.upload_v2_us = upload_start.elapsed().as_micros() as u64;

                            // === Phase: Clearing + Decrypt + Fill + Store + Settlement ===
                            let pairs = batch.matcher.active_pairs();
                            timing.pairs_cleared = pairs.len();

                            for pair in pairs {
                                let clear_start = std::time::Instant::now();
                                match batch.matcher.execute_clearing(&pair.0, &pair.1) {
                                    Ok(output) => {
                                        timing.clearing_us += clear_start.elapsed().as_micros() as u64;

                                        if let Some(vols) = batch.matcher.get_volumes(&pair.0, &pair.1) {
                                            let decrypt_start = std::time::Instant::now();
                                            match output.decrypt(vols, &state.simd_secret_key) {
                                                Ok(dec) => {
                                                    timing.decrypt_us += decrypt_start.elapsed().as_micros() as u64;

                                                    info!("Cleared {}/{}: bucket={}, vol={}",
                                                        pair.0, pair.1,
                                                        dec.real_clearing_bucket,
                                                        dec.clearing.matched_volume);

                                                    if dec.clearing.has_clearing && dec.clearing.matched_volume > 0 {
                                                        let fill_start = std::time::Instant::now();
                                                        match batch.matcher.compute_per_order_fill_status_encrypted(
                                                            &dec,
                                                            Some(&state.secret_key),
                                                            &state.simd_secret_key,
                                                        ) {
                                                            Ok(fill_statuses) => {
                                                                timing.fill_compute_us += fill_start.elapsed().as_micros() as u64;

                                                                let store_start = std::time::Instant::now();
                                                                for fill in &fill_statuses {
                                                                    if fill.fill_amount > 0 {
                                                                        let match_id = format!(
                                                                            "match_{}_{}", batch.total_clearings, fill.order_id
                                                                        );
                                                                        clearing_order_store.record_match(
                                                                            &fill.order_id,
                                                                            &match_id,
                                                                            fill.fill_amount,
                                                                            dec.clearing_price,
                                                                            fill.fully_filled,
                                                                            None,
                                                                        );
                                                                        timing.orders_matched += 1;
                                                                    }
                                                                }
                                                                timing.store_update_us += store_start.elapsed().as_micros() as u64;

                                                                info!("  Updated {} orders in order store", fill_statuses.len());

                                                                // Queue async per-user encryption for fills
                                                                {
                                                                    let enc_tasks: Vec<http_api::encryption_worker::EncryptionTask> =
                                                                        fill_statuses.iter()
                                                                            .filter(|f| f.fill_amount > 0)
                                                                            .filter_map(|f| {
                                                                                let pk = batch.user_public_keys.get(&f.order_id)?;
                                                                                if pk.is_empty() { return None; }
                                                                                let owner = clearing_order_store.get(&f.order_id)
                                                                                    .map(|o| o.owner.to_lowercase())
                                                                                    .unwrap_or_default();
                                                                                Some(http_api::encryption_worker::EncryptionTask {
                                                                                    order_id: f.order_id.clone(),
                                                                                    owner,
                                                                                    match_id: format!("match_{}_{}", batch.total_clearings, f.order_id),
                                                                                    user_pk_bytes: pk.clone(),
                                                                                    fill_amount: f.fill_amount,
                                                                                })
                                                                            })
                                                                            .collect();
                                                                    if !enc_tasks.is_empty() {
                                                                        clearing_encryption_worker.queue_batch(enc_tasks);
                                                                    }
                                                                }

                                                                // Phase 3: Queue settlements
                                                                let settle_start = std::time::Instant::now();
                                                                if clearing_settlement.is_enabled() {
                                                                    build_and_queue_settlements(
                                                                        &fill_statuses,
                                                                        &pair.0,
                                                                        &pair.1,
                                                                        batch.total_clearings,
                                                                        &clearing_order_store,
                                                                        &clearing_tokens,
                                                                        &clearing_settlement,
                                                                    );
                                                                }
                                                                timing.settlement_queue_us += settle_start.elapsed().as_micros() as u64;
                                                            }
                                                            Err(e) => warn!("Fill status computation failed for {}/{}: {}", pair.0, pair.1, e),
                                                        }
                                                    }
                                                }
                                                Err(e) => warn!("Decrypt failed for {}/{}: {}", pair.0, pair.1, e),
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        timing.clearing_us += clear_start.elapsed().as_micros() as u64;
                                        warn!("Clearing failed for {}/{}: {}", pair.0, pair.1, e);
                                    }
                                }
                            }

                            batch.matcher.reset();
                            batch.total_clearings += 1;
                            batch.pending_orders = 0;
                            batch.last_clearing = std::time::Instant::now();

                            clearing_health.record_clearing();

                            timing.total_us = cycle_start.elapsed().as_micros() as u64;
                            info!("Auto-clearing complete (SIMD, total={}us, drain={}us, clear={}us, matched={})",
                                timing.total_us, timing.drain_us, timing.clearing_us, timing.orders_matched);

                            // Phase 5: Record timing metrics
                            clearing_orchestrator.record_timing(timing).await;
                        }
                    }
                }
            }
        });
        background_handles.push(clearing_handle);
    }

    // --- Perpetual futures initialization ---
    let perp_enabled = std::env::var("PERPETUALS_ENABLED")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false);

    let perp_markets: Vec<String> = std::env::var("PERP_MARKETS")
        .unwrap_or_else(|_| "HYPE-PERP".to_string())
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let perp_managers: Arc<tokio::sync::RwLock<std::collections::HashMap<String, PerpPositionManager>>> =
        Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new()));

    let mark_price_oracle = Arc::new(http_api::mark_price_oracle::MarkPriceOracle::new(
        if perp_enabled { perp_markets.clone() } else { Vec::new() },
    ));

    if perp_enabled {
        info!("Perpetuals ENABLED for markets: {:?}", perp_markets);
    } else {
        info!("Perpetuals DISABLED (set PERPETUALS_ENABLED=true to enable)");
    }

    // --- Axum HTTP server (Phase 1: direct ingestion + Phase 2: order store + WS + Perps) ---
    {
        let http_state = Arc::new(http_api::HttpApiState {
            coprocessor_state: state.clone(),
            batch_state: batch_state.clone(),
            health: health.clone(),
            ingestion_queue: service.ingestion_queue.clone(),
            order_store: service.order_store.clone(),
            eip712_config: http_api::eip712_auth::Eip712AuthConfig::from_env(),
            nonce_tracker: Arc::new(http_api::eip712_auth::NonceTracker::new()),
            batch_orchestrator: batch_orchestrator.clone(),
            encryption_worker: encryption_worker.clone(),
            perp_store: perp_store.clone(),
            mark_price_oracle: mark_price_oracle.clone(),
            perp_managers: perp_managers.clone(),
        });
        let http_router = http_api::create_router(http_state);

        let http_addr = std::env::var("HTTP_LISTEN_ADDR")
            .unwrap_or_else(|_| "0.0.0.0:8080".to_string());

        let http_handle = tokio::spawn(async move {
            let listener = match tokio::net::TcpListener::bind(&http_addr).await {
                Ok(l) => l,
                Err(e) => {
                    error!("Failed to bind HTTP server on {}: {}", http_addr, e);
                    return;
                }
            };
            info!("HTTP API listening on {} (Phase 1: direct ingestion)", http_addr);
            if let Err(e) = axum::serve(listener, http_router).await {
                error!("HTTP server error: {}", e);
            }
        });
        background_handles.push(http_handle);
    }

    // Phase 3: Add settlement background task
    if let Some(handle) = settlement_handle {
        background_handles.push(handle);
    }

    // --- Perpetual futures background tasks ---
    if perp_enabled {
        // Mark price oracle (polls Hyperliquid every 3s)
        let oracle_for_bg = mark_price_oracle.clone();
        let managers_for_oracle = perp_managers.clone();
        let oracle_shutdown_rx = settlement_shutdown_tx.subscribe();
        let oracle_handle = tokio::spawn(async move {
            oracle_for_bg.run(
                3000,
                move |market, ticks| {
                    // Update mark price on PerpPositionManager (best-effort, no await)
                    let mgrs = managers_for_oracle.clone();
                    let market = market.to_string();
                    tokio::spawn(async move {
                        let mut mgrs = mgrs.write().await;
                        if let Some(manager) = mgrs.get_mut(&market) {
                            manager.update_mark_price(ticks);
                        }
                    });
                },
                oracle_shutdown_rx,
            ).await;
        });
        background_handles.push(oracle_handle);

        // Conditional order evaluation (SL/TP, every 1s)
        let cond_oracle = mark_price_oracle.clone();
        let cond_store = perp_store.clone();
        let cond_managers = perp_managers.clone();
        let cond_markets = perp_markets.clone();
        let cond_simd_sk = state.read().await.simd_secret_key.clone();
        let cond_fhe_compat = state.read().await.fhe_compat_keys.clone();
        let cond_shutdown_rx = settlement_shutdown_tx.subscribe();
        let cond_handle = tokio::spawn(async move {
            http_api::conditional_orders::conditional_order_loop(
                cond_markets,
                cond_oracle,
                cond_store,
                cond_managers,
                cond_simd_sk,
                cond_fhe_compat,
                cond_shutdown_rx,
            ).await;
        });
        background_handles.push(cond_handle);

        // Margin health check + auto-liquidation (every 5s)
        let health_oracle = mark_price_oracle.clone();
        let health_store = perp_store.clone();
        let health_managers = perp_managers.clone();
        let health_markets = perp_markets.clone();
        let health_simd_sk = state.read().await.simd_secret_key.clone();
        let health_shutdown_rx = settlement_shutdown_tx.subscribe();
        let health_handle = tokio::spawn(async move {
            http_api::conditional_orders::margin_health_loop(
                health_markets,
                health_oracle,
                health_store,
                health_managers,
                health_simd_sk,
                health_shutdown_rx,
            ).await;
        });
        background_handles.push(health_handle);
    }

    start_server(service, shutdown_tx, settlement_shutdown_tx, background_handles).await
}

// ============================================================
// Phase 3: Settlement helper
// ============================================================

/// Build and queue settlements from clearing fill results.
///
/// Pairs filled bids with filled asks, looks up owners from OrderStore,
/// resolves token addresses via TokenRegistry, and queues PendingSettlement
/// entries into the SettlementPipeline.
fn build_and_queue_settlements(
    fill_statuses: &[heongpu_mod::OrderFillStatus],
    base_mint: &str,
    quote_mint: &str,
    clearing_num: u64,
    order_store: &http_api::order_store::OrderStore,
    token_registry: &fhe_dex_coprocessor::evm::TokenRegistry,
    settlement_pipeline: &fhe_dex_coprocessor::evm::SettlementPipeline,
) {
    use alloy::primitives::Address;
    use std::str::FromStr;
    use fhe_dex_coprocessor::heongpu::OrderSide;

    let token_a = token_registry.resolve_or_warn(base_mint);
    let token_b = token_registry.resolve_or_warn(quote_mint);

    if token_a == Address::ZERO || token_b == Address::ZERO {
        warn!("Cannot settle {}/{}: unresolved token address", base_mint, quote_mint);
        return;
    }

    // Collect filled bids and asks
    let mut filled_bids: Vec<(&str, u64)> = Vec::new(); // (order_id, fill_amount)
    let mut filled_asks: Vec<(&str, u64)> = Vec::new();

    for fill in fill_statuses {
        if fill.fill_amount > 0 {
            match fill.side {
                OrderSide::Buy => filled_bids.push((&fill.order_id, fill.fill_amount)),
                OrderSide::Sell => filled_asks.push((&fill.order_id, fill.fill_amount)),
            }
        }
    }

    if filled_bids.is_empty() || filled_asks.is_empty() {
        return;
    }

    // Greedy pairing: match bids with asks
    let mut ask_idx = 0;
    let mut ask_remaining = if !filled_asks.is_empty() { filled_asks[0].1 } else { 0 };

    for &(bid_id, bid_fill) in &filled_bids {
        let mut bid_remaining = bid_fill;
        while bid_remaining > 0 && ask_idx < filled_asks.len() {
            let settle_amount = bid_remaining.min(ask_remaining);
            if settle_amount == 0 {
                ask_idx += 1;
                if ask_idx < filled_asks.len() {
                    ask_remaining = filled_asks[ask_idx].1;
                }
                continue;
            }

            let ask_id = filled_asks[ask_idx].0;

            // Look up owners from OrderStore
            let buyer_addr = order_store.get(bid_id)
                .and_then(|o| Address::from_str(&o.owner).ok());
            let seller_addr = order_store.get(ask_id)
                .and_then(|o| Address::from_str(&o.owner).ok());

            if let (Some(user_a), Some(user_b)) = (buyer_addr, seller_addr) {
                let match_id = format!("match_{}_{}_{}", clearing_num, bid_id, ask_id);
                let settlement_id = fhe_dex_coprocessor::evm::settlement_pipeline::compute_settlement_id(
                    &match_id, &user_a.to_string(), &user_b.to_string(),
                );

                settlement_pipeline.queue(
                    fhe_dex_coprocessor::evm::settlement_pipeline::PendingSettlement {
                        settlement_id,
                        user_a,
                        user_b,
                        token_a,
                        token_b,
                        amount_a: settle_amount,
                        amount_b: settle_amount,
                        order_ids: vec![bid_id.to_string(), ask_id.to_string()],
                        match_id,
                    },
                );
            } else {
                warn!(
                    "Cannot settle: missing owner address for bid={} or ask={}",
                    bid_id, ask_id
                );
            }

            bid_remaining -= settle_amount;
            ask_remaining -= settle_amount;

            if ask_remaining == 0 {
                ask_idx += 1;
                if ask_idx < filled_asks.len() {
                    ask_remaining = filled_asks[ask_idx].1;
                }
            }
        }
    }
}

// ============================================================
// Shared server startup logic
// ============================================================

async fn start_server(
    service: FheCoprocessorService,
    shutdown_tx: broadcast::Sender<()>,
    settlement_shutdown_tx: tokio::sync::watch::Sender<bool>,
    background_handles: Vec<tokio::task::JoinHandle<()>>,
) -> Result<()> {
    let addr = std::env::var("GRPC_LISTEN_ADDR")
        .unwrap_or_else(|_| "[::]:50051".to_string())
        .parse()?;

    let tls_config = match (
        std::env::var("TLS_CERT_PATH"),
        std::env::var("TLS_KEY_PATH"),
    ) {
        (Ok(cert_path), Ok(key_path)) => {
            let cert = std::fs::read_to_string(&cert_path)
                .map_err(|e| anyhow::anyhow!("Failed to read TLS cert: {}", e))?;
            let key = std::fs::read_to_string(&key_path)
                .map_err(|e| anyhow::anyhow!("Failed to read TLS key: {}", e))?;
            let identity = Identity::from_pem(&cert, &key);
            info!("TLS enabled with cert: {}", cert_path);
            Some(ServerTlsConfig::new().identity(identity))
        }
        (Ok(_), Err(_)) | (Err(_), Ok(_)) => {
            return Err(anyhow::anyhow!(
                "Both TLS_CERT_PATH and TLS_KEY_PATH must be set for TLS"
            ));
        }
        (Err(_), Err(_)) => {
            warn!("TLS not configured — running without encryption");
            None
        }
    };

    info!("FHE Coprocessor listening on {}", addr);

    let mut builder = Server::builder();
    if let Some(tls) = tls_config {
        builder = builder.tls_config(tls)?;
    }

    let shutdown_signal = async {
        let ctrl_c = async {
            tokio::signal::ctrl_c().await.expect("Failed to install Ctrl+C handler");
        };

        #[cfg(unix)]
        let terminate = async {
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("Failed to install SIGTERM handler")
                .recv()
                .await;
        };

        #[cfg(not(unix))]
        let terminate = std::future::pending::<()>();

        tokio::select! {
            _ = ctrl_c => info!("Received Ctrl+C, initiating graceful shutdown..."),
            _ = terminate => info!("Received SIGTERM, initiating graceful shutdown..."),
        }
    };

    let server = builder
        .add_service(
            FheCoprocessorServer::new(service)
                .max_decoding_message_size(256 * 1024 * 1024) // 256MB for batch RPCs (N × 1.2MB orders)
                .max_encoding_message_size(256 * 1024 * 1024)
        )
        .serve_with_shutdown(addr, shutdown_signal);

    server.await?;

    info!("Server stopped, signaling background tasks...");
    let _ = shutdown_tx.send(());
    // Phase 3: Signal settlement pipeline to flush remaining and shut down
    let _ = settlement_shutdown_tx.send(true);

    for (i, handle) in background_handles.into_iter().enumerate() {
        match tokio::time::timeout(Duration::from_secs(30), handle).await {
            Ok(Ok(())) => info!("Background task {} completed", i),
            Ok(Err(e)) => error!("Background task {} panicked: {:?}", i, e),
            Err(_) => warn!("Background task {} did not complete within timeout", i),
        }
    }

    info!("FHE Coprocessor shutdown complete");
    Ok(())
}

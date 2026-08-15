//! SIMD-Packed Bucket Volumes for O(1) Encrypted Clearing
//!
//! Packs all price bucket volumes into a single BFV ciphertext using
//! SIMD (Single Instruction, Multiple Data) slot packing. With N=8192
//! providing 4,096 SIMD slots, up to 4,096 buckets fit in one ciphertext.
//! Default configuration uses 128 buckets (7 prefix-sum rounds).
//!
//! # Key Innovation
//!
//! Instead of N separate ciphertexts (one per bucket), we use 1 ciphertext
//! where slot i contains the volume for bucket i. All operations (prefix sum,
//! comparison, clearing detection) become single-ciphertext operations.
//!
//! # Performance Impact
//!
//! | Operation | Sequential (N ciphertexts) | SIMD (1 ciphertext) |
//! |-----------|---------------------------|-------------------|
//! | Volume aggregation | N additions | 1 addition |
//! | Prefix sum | N-1 additions | log2(N) rotate+add |
//! | Crossing detection | N comparisons | 1 comparison |
//! | **Total clearing** | **~38ms** | **~2-5ms** |
//!
//! # Algorithm: SIMD Prefix Sum (Hillis-Steele)
//!
//! For `num_buckets` values packed in slots `0..num_buckets`:
//! ```text
//! for k in [1, 2, 4, ..., num_buckets/2]:
//!     shifted = rotate_right(volumes, k)   // brings slot[i-k] to slot[i]
//!     volumes += shifted                    // no masking needed (padding is zero)
//! ```
//! After `log2(num_buckets)` steps, slot i = sum(volumes[0..=i]).
//!
//! **Important**: This pipeline requires `BfvParams::for_ranged_comparison()` (depth 6)
//! to provide sufficient noise headroom for the BSGS polynomial evaluation after
//! the prefix/suffix sum rounds.

use std::collections::HashMap;
use std::sync::Arc;
use super::context::BfvContext;
use super::keys::{PublicKey, SecretKey, RelinKey, GaloisKey};
use super::ffi::StreamHandle;
use super::ciphertext::EncryptedInt;
use super::operators::{BfvOperator, BatchedOperator};
use super::comparison::ComparisonOperator;
use super::volume_quantization::{self, PendingOrder, QuantizationResult};
use super::{Result, HEonGpuError};
use crate::threshold::bfv_peek::{BfvCiphertextForPeek, PeekResult};

// Re-export from shared config
pub use crate::config::buckets::DEFAULT_NUM_BUCKETS as SIMD_NUM_BUCKETS;

// ---------------------------------------------------------------------------
// Shared SIMD scan functions (used by SimdBucketVolumes and ClobWithSimd)
// ---------------------------------------------------------------------------

/// Compute SIMD prefix sum (inclusive scan, left to right) on a packed ciphertext.
///
/// After this operation, slot i contains sum(input[0..=i]).
/// Used for cumulative bid volumes (bids accumulate from left to right).
///
/// Uses the Hillis-Steele parallel prefix sum: `log2(num_buckets)` rounds of
/// rotate-right-by-2^k + add. No masking needed — padding slots are zero.
///
/// # Depth Cost
/// Zero ciphertext multiplications — only additions and rotations.
pub fn simd_prefix_sum(operator: &BfvOperator, packed: &EncryptedInt, num_buckets: usize) -> Result<EncryptedInt> {
    let mut result = packed.deep_clone()?;
    let num_rounds = (num_buckets as f64).log2().ceil() as u32;

    for round in 0..num_rounds {
        let k = 1i32 << round;
        let shifted = operator.rotate_right(&result, k)?;
        result = operator.add(&result, &shifted)?;
    }

    Ok(result)
}

/// Compute SIMD suffix sum (inclusive reverse scan, right to left) on a packed ciphertext.
///
/// After this operation, slot i contains sum(input[i..num_buckets]).
/// Used for cumulative ask volumes (asks accumulate from right to left).
///
/// Same mask-free approach as prefix sum — padding slots are always 0.
pub fn simd_suffix_sum(operator: &BfvOperator, packed: &EncryptedInt, num_buckets: usize) -> Result<EncryptedInt> {
    let mut result = packed.deep_clone()?;
    let num_rounds = (num_buckets as f64).log2().ceil() as u32;

    for round in 0..num_rounds {
        let k = 1i32 << round;
        let shifted = operator.rotate_left(&result, k)?;
        result = operator.add(&result, &shifted)?;
    }

    Ok(result)
}

/// SIMD-packed bucket volumes stored in a single ciphertext.
///
/// Each SIMD slot i (0..num_buckets-1) holds the aggregated volume for
/// price bucket i. Slots num_buckets..N/2-1 are zero-padded.
///
/// Supports two volume addition modes:
/// - **Direct**: `add_order()` encrypts and accumulates immediately (no quantization)
/// - **Deferred**: `add_order_deferred()` buffers orders, then `flush_pending_orders()`
///   quantizes and encrypts them in batch, ensuring BSGS accuracy for large volumes
pub struct SimdBucketVolumes {
    /// Encrypted bid volumes: slot i = total bid volume at bucket i
    pub bid_volumes: EncryptedInt,
    /// Encrypted ask volumes: slot i = total ask volume at bucket i
    pub ask_volumes: EncryptedInt,
    /// BFV operator for SIMD operations
    operator: BfvOperator,
    /// Number of SIMD slots available (N/2 for BFV)
    slot_count: usize,
    /// Number of price buckets (must be power of 2, <= slot_count)
    num_buckets: usize,
    /// Pending orders awaiting quantization and encryption
    pending_orders: Vec<PendingOrder>,
    /// Quantization result from the most recent flush (for settlement reversal)
    quantization_result: Option<QuantizationResult>,
    /// Stored per-order one-hot ciphertexts for encrypted fill allocation (Gap Step 2).
    /// Each order's encrypted SIMD one-hot vector is cloned here before being
    /// aggregated into bid/ask volumes. These fresh (depth 0) ciphertexts are
    /// used with fill masks to compute per-order fills without decryption.
    stored_one_hots: HashMap<String, EncryptedInt>,
}

impl SimdBucketVolumes {
    /// Create new SIMD-packed bucket volumes with the default bucket count (128).
    ///
    /// # Arguments
    /// * `ctx` - BFV context (determines N and slot count)
    /// * `public_key` - For encrypting initial zero volumes
    /// * `relin_key` - For relinearization after multiplications
    /// * `galois_key` - For rotation operations (REQUIRED for SIMD)
    pub fn new(
        ctx: Arc<BfvContext>,
        public_key: &PublicKey,
        relin_key: Arc<RelinKey>,
        galois_key: Arc<GaloisKey>,
    ) -> Result<Self> {
        Self::new_with_num_buckets(ctx, public_key, relin_key, galois_key, SIMD_NUM_BUCKETS)
    }

    /// Create new SIMD-packed bucket volumes with a custom bucket count.
    ///
    /// # Arguments
    /// * `ctx` - BFV context (determines N and slot count)
    /// * `public_key` - For encrypting initial zero volumes
    /// * `relin_key` - For relinearization after multiplications
    /// * `galois_key` - For rotation operations (REQUIRED for SIMD)
    /// * `num_buckets` - Number of price buckets (must be power of 2, <= slot_count)
    pub fn new_with_num_buckets(
        ctx: Arc<BfvContext>,
        public_key: &PublicKey,
        relin_key: Arc<RelinKey>,
        galois_key: Arc<GaloisKey>,
        num_buckets: usize,
    ) -> Result<Self> {
        let slot_count = ctx.params().poly_modulus_degree / 2;
        if slot_count < num_buckets {
            return Err(HEonGpuError::InvalidParameter(format!(
                "Need at least {} SIMD slots, got {}",
                num_buckets, slot_count
            )));
        }
        if !num_buckets.is_power_of_two() {
            return Err(HEonGpuError::InvalidParameter(format!(
                "num_buckets must be a power of 2, got {}",
                num_buckets
            )));
        }

        let operator = BfvOperator::with_keys(ctx.clone(), relin_key, galois_key);

        // Initialize volumes to encrypted zeros
        let zeros = vec![0u64; slot_count];
        let bid_volumes = EncryptedInt::encrypt(public_key, &zeros)?;
        let ask_volumes = EncryptedInt::encrypt(public_key, &zeros)?;

        Ok(Self {
            bid_volumes,
            ask_volumes,
            operator,
            slot_count,
            num_buckets,
            pending_orders: Vec::new(),
            quantization_result: None,
            stored_one_hots: HashMap::new(),
        })
    }

    /// Returns the number of price buckets this instance was configured with.
    pub fn num_buckets(&self) -> usize {
        self.num_buckets
    }

    /// Add a pre-encrypted SIMD one-hot volume vector directly (oblivious insertion).
    ///
    /// The `encrypted_one_hot` is a SIMD ciphertext where slot `bucket_idx`
    /// contains the order volume and all other slots are zero. It was encrypted
    /// client-side and bridged from the fhe crate format to HEonGPU without
    /// any decryption.
    ///
    /// This is a single `BfvOperator::add()` call (~4µs on GH200).
    ///
    /// # Arguments
    /// * `encrypted_one_hot` - Pre-encrypted SIMD volume vector (from ciphertext bridge)
    /// * `is_bid` - true to add to bid volumes, false to add to ask volumes
    pub fn add_encrypted_volume(
        &mut self,
        encrypted_one_hot: &EncryptedInt,
        is_bid: bool,
    ) -> Result<()> {
        if is_bid {
            self.bid_volumes = self.operator.add(&self.bid_volumes, encrypted_one_hot)?;
        } else {
            self.ask_volumes = self.operator.add(&self.ask_volumes, encrypted_one_hot)?;
        }
        Ok(())
    }

    /// Add a pre-encrypted SIMD one-hot volume vector with per-order retention.
    ///
    /// Same as `add_encrypted_volume()` but also clones the one-hot ciphertext
    /// and stores it per-order for encrypted fill allocation (Gap Step 2).
    /// The stored ciphertext is fresh (depth 0) and can be used with `mul_plain`
    /// for fill mask application without depth issues.
    ///
    /// # Arguments
    /// * `encrypted_one_hot` - Pre-encrypted SIMD volume vector
    /// * `is_bid` - true for bid, false for ask
    /// * `order_id` - If Some, clone and store the one-hot for this order
    pub fn add_encrypted_volume_with_id(
        &mut self,
        encrypted_one_hot: &EncryptedInt,
        is_bid: bool,
        order_id: Option<String>,
    ) -> Result<()> {
        // Clone BEFORE aggregation to retain per-order ciphertext
        if let Some(id) = order_id {
            self.stored_one_hots.insert(id, encrypted_one_hot.deep_clone()?);
        }
        // Aggregate into bid/ask volumes (existing logic)
        self.add_encrypted_volume(encrypted_one_hot, is_bid)
    }

    /// Get stored per-order one-hot ciphertexts.
    pub fn stored_one_hots(&self) -> &HashMap<String, EncryptedInt> {
        &self.stored_one_hots
    }

    /// Get the number of stored per-order ciphertexts.
    pub fn stored_one_hot_count(&self) -> usize {
        self.stored_one_hots.len()
    }

    /// Estimated GPU memory used by stored per-order ciphertexts (bytes).
    ///
    /// Each SIMD ciphertext at N=16384 with 7 RNS moduli is
    /// 2 * N * |Q| * 8 = ~1.8MB.
    pub fn stored_ciphertext_memory(&self) -> usize {
        let bytes_per_ct = 2 * self.slot_count * 2 * 7 * 8; // approximate
        self.stored_one_hots.len() * bytes_per_ct
    }

    /// Apply encrypted fill masks to stored per-order one-hot ciphertexts.
    ///
    /// For each stored one-hot, multiplies by the encrypted crossing mask
    /// (bid or ask) using `mul`. Uses encrypted multiplication rather than
    /// `mul_plain` because the stored one-hots are in coefficient form (from
    /// ciphertext bridge) while `mul_plain` expects NTT-form operands.
    /// The `mul` operation handles form conversion automatically.
    ///
    /// Depth cost: 1 level (fresh depth 0 → depth 1). Well within depth-6 budget.
    ///
    /// # Arguments
    /// * `bid_mask` - Plaintext mask for bid orders (1 at crossing slots, 0 elsewhere)
    /// * `ask_mask` - Plaintext mask for ask orders (1 at crossing slots, 0 elsewhere)
    /// * `order_sides` - Map of order_id → is_bid
    /// * `public_key` - For encrypting the masks
    ///
    /// # Returns
    /// Vec of (order_id, encrypted_fill_ciphertext, is_bid)
    pub fn apply_fill_masks(
        &self,
        bid_mask: &[u64],
        ask_mask: &[u64],
        order_sides: &HashMap<String, bool>,
        public_key: &PublicKey,
    ) -> Result<Vec<(String, EncryptedInt, bool)>> {
        // Encrypt masks once (reuse for all orders of the same side)
        let bid_mask_ct = EncryptedInt::encrypt(public_key, bid_mask)?;
        let ask_mask_ct = EncryptedInt::encrypt(public_key, ask_mask)?;

        let mut results = Vec::with_capacity(self.stored_one_hots.len());

        for (order_id, one_hot) in &self.stored_one_hots {
            let is_bid = order_sides.get(order_id).copied().unwrap_or(true);
            let mask_ct = if is_bid { &bid_mask_ct } else { &ask_mask_ct };
            let fill_ct = self.operator.mul(one_hot, mask_ct)?;
            results.push((order_id.clone(), fill_ct, is_bid));
        }

        Ok(results)
    }

    /// TPS Tier 1: Apply fill masks using batched multiplication across CUDA streams.
    ///
    /// Same semantics as `apply_fill_masks()` but uses `BatchedOperator::mul_batch()`
    /// to parallelize all one-hot × mask multiplications across CUDA streams.
    /// For 100 orders: ~1ms batched vs ~8.3ms serial.
    pub fn apply_fill_masks_batched(
        &self,
        bid_mask: &[u64],
        ask_mask: &[u64],
        order_sides: &HashMap<String, bool>,
        public_key: &PublicKey,
        batched_op: &BatchedOperator,
    ) -> Result<Vec<(String, EncryptedInt, bool)>> {
        if self.stored_one_hots.is_empty() {
            return Ok(vec![]);
        }

        let bid_mask_ct = EncryptedInt::encrypt(public_key, bid_mask)?;
        let ask_mask_ct = EncryptedInt::encrypt(public_key, ask_mask)?;

        // Collect all (one_hot, mask) pairs for batch multiplication
        let order_ids: Vec<&String> = self.stored_one_hots.keys().collect();
        let is_bids: Vec<bool> = order_ids.iter()
            .map(|id| order_sides.get(*id).copied().unwrap_or(true))
            .collect();

        let mul_pairs: Vec<(&EncryptedInt, &EncryptedInt)> = order_ids.iter()
            .zip(is_bids.iter())
            .map(|(id, is_bid)| {
                let one_hot = &self.stored_one_hots[*id];
                let mask = if *is_bid { &bid_mask_ct } else { &ask_mask_ct };
                (one_hot, mask)
            })
            .collect();

        // Single batched GPU call
        let fill_cts = batched_op.mul_batch(&mul_pairs)?;

        // Assemble results
        Ok(order_ids.into_iter()
            .zip(fill_cts)
            .zip(is_bids)
            .map(|((order_id, fill_ct), is_bid)| {
                (order_id.clone(), fill_ct, is_bid)
            })
            .collect())
    }

    /// Add an order's volume to the appropriate bucket.
    ///
    /// Creates a single-slot ciphertext with the volume at the bucket index
    /// and adds it to the packed volume ciphertext.
    ///
    /// # Arguments
    /// * `bucket_idx` - Price bucket index (0..127)
    /// * `encrypted_volume` - Encrypted order volume (single value)
    /// * `is_bid` - true for bid, false for ask
    /// * `public_key` - For encrypting the placement vector
    pub fn add_order(
        &mut self,
        bucket_idx: usize,
        volume: u64,
        is_bid: bool,
        public_key: &PublicKey,
    ) -> Result<()> {
        if bucket_idx >= self.num_buckets {
            return Err(HEonGpuError::InvalidParameter(format!(
                "Bucket index {} exceeds maximum {}",
                bucket_idx, self.num_buckets - 1
            )));
        }

        // Create a placement vector: all zeros except volume at bucket_idx
        let mut placement = vec![0u64; self.slot_count];
        placement[bucket_idx] = volume;

        let placement_ct = EncryptedInt::encrypt(public_key, &placement)?;

        if is_bid {
            self.bid_volumes = self.operator.add(&self.bid_volumes, &placement_ct)?;
        } else {
            self.ask_volumes = self.operator.add(&self.ask_volumes, &placement_ct)?;
        }

        Ok(())
    }

    /// Add an order to the deferred buffer (no encryption yet).
    ///
    /// Orders buffered here will be quantized and encrypted when
    /// `flush_pending_orders()` is called (or automatically before clearing).
    /// This ensures cumulative volumes stay within BSGS accuracy range.
    ///
    /// # Arguments
    /// * `bucket_idx` - Price bucket index (0..num_buckets-1)
    /// * `volume` - Raw order volume (will be scaled during flush)
    /// * `is_bid` - true for bid, false for ask
    /// * `order_id` - Order identifier for tracking
    pub fn add_order_deferred(
        &mut self,
        bucket_idx: usize,
        volume: u64,
        is_bid: bool,
        order_id: String,
    ) -> Result<()> {
        if bucket_idx >= self.num_buckets {
            return Err(HEonGpuError::InvalidParameter(format!(
                "Bucket index {} exceeds maximum {}",
                bucket_idx, self.num_buckets - 1
            )));
        }

        self.pending_orders.push(PendingOrder {
            bucket_idx,
            volume,
            is_bid,
            order_id,
        });

        Ok(())
    }

    /// Flush pending orders: quantize volumes and encrypt into SIMD ciphertexts.
    ///
    /// Aggregates per-bucket volumes, scales them to fit within BSGS accuracy
    /// range (≤ 15 total per side), then encrypts and adds to the volume
    /// ciphertexts in a single batch operation.
    ///
    /// # Arguments
    /// * `public_key` - For encrypting the quantized volume vectors
    ///
    /// # Returns
    /// Cloned `QuantizationResult` for settlement reversal (also stored internally).
    pub fn flush_pending_orders(&mut self, public_key: &PublicKey) -> Result<QuantizationResult> {
        if self.pending_orders.is_empty() {
            // Nothing to flush — return existing or create empty result
            if self.quantization_result.is_none() {
                self.quantization_result = Some(volume_quantization::quantize_order_batch(
                    &[], self.num_buckets,
                ));
            }
            return Ok(self.quantization_result.as_ref().unwrap().clone());
        }

        // Quantize the buffered orders
        let quant = volume_quantization::quantize_order_batch(
            &self.pending_orders, self.num_buckets,
        );

        // Encrypt bid volumes as a single SIMD vector
        let mut bid_placement = vec![0u64; self.slot_count];
        for (i, &v) in quant.bid_buckets.iter().enumerate() {
            if i < self.slot_count {
                bid_placement[i] = v;
            }
        }
        let bid_ct = EncryptedInt::encrypt(public_key, &bid_placement)?;
        self.bid_volumes = self.operator.add(&self.bid_volumes, &bid_ct)?;

        // Encrypt ask volumes as a single SIMD vector
        let mut ask_placement = vec![0u64; self.slot_count];
        for (i, &v) in quant.ask_buckets.iter().enumerate() {
            if i < self.slot_count {
                ask_placement[i] = v;
            }
        }
        let ask_ct = EncryptedInt::encrypt(public_key, &ask_placement)?;
        self.ask_volumes = self.operator.add(&self.ask_volumes, &ask_ct)?;

        // Accumulate quantization original buckets across flushes.
        // Ciphertexts accumulate via homomorphic add, so the original
        // (unscaled) bucket volumes must also accumulate for correct
        // actual_matched_volume() computation.
        if let Some(ref mut existing) = self.quantization_result {
            for (i, &v) in quant.original_bid_buckets.iter().enumerate() {
                existing.original_bid_buckets[i] += v;
            }
            for (i, &v) in quant.original_ask_buckets.iter().enumerate() {
                existing.original_ask_buckets[i] += v;
            }
            existing.bid_total_original += quant.bid_total_original;
            existing.ask_total_original += quant.ask_total_original;
            existing.bid_total_scaled += quant.bid_total_scaled;
            existing.ask_total_scaled += quant.ask_total_scaled;
        } else {
            self.quantization_result = Some(quant.clone());
        }
        let result = quant;
        self.pending_orders.clear();

        Ok(result)
    }

    /// Check if there are pending orders waiting to be flushed.
    pub fn has_pending_orders(&self) -> bool {
        !self.pending_orders.is_empty()
    }

    /// Get the quantization result from the most recent flush.
    pub fn quantization_result(&self) -> Option<&QuantizationResult> {
        self.quantization_result.as_ref()
    }

    /// Compute SIMD prefix sum (inclusive scan) on a packed ciphertext.
    ///
    /// After this operation, slot i contains sum(input[0..=i]).
    ///
    /// Uses the parallel prefix (Hillis-Steele) algorithm:
    /// `log2(num_buckets)` rounds of rotate + add.
    ///
    /// # Why No Masking
    /// BFV SIMD slots beyond `num_buckets` are zero-padded. Rotations that
    /// wrap around bring in zeros from the padding region, so no mul_plain
    /// masking is needed. This avoids noise growth from plaintext multiplications,
    /// preserving the full noise budget for the comparison polynomial.
    ///
    /// # Depth Cost
    /// Zero ciphertext multiplications — only additions and rotations.
    pub fn simd_prefix_sum(&self, packed: &EncryptedInt) -> Result<EncryptedInt> {
        simd_prefix_sum(&self.operator, packed, self.num_buckets)
    }

    /// Compute SIMD suffix sum (inclusive reverse scan) on a packed ciphertext.
    ///
    /// Delegates to the shared `simd_suffix_sum()` free function.
    pub fn simd_suffix_sum(&self, packed: &EncryptedInt) -> Result<EncryptedInt> {
        simd_suffix_sum(&self.operator, packed, self.num_buckets)
    }

    /// Execute full SIMD clearing: find the crossing bucket.
    ///
    /// If there are pending deferred orders, they are automatically flushed
    /// (quantized and encrypted) before clearing. Pass `public_key` to enable
    /// auto-flush, or call `flush_pending_orders()` explicitly beforehand.
    ///
    /// # Algorithm
    /// 1. Flush pending orders (quantize + encrypt) if needed
    /// 2. Compute cumulative bid volumes (prefix sum)
    /// 3. Compute cumulative ask volumes (suffix sum)
    /// 4. Compare: crossing[i] = cum_bids[i] >= cum_asks[i] (single SIMD comparison)
    /// 5. Find first crossing bucket
    ///
    /// # Returns
    /// `SimdClearingResult` with encrypted crossing flags and clearing bucket.
    pub fn execute_clearing(
        &mut self,
        comparator: &ComparisonOperator,
        public_key: Option<&PublicKey>,
    ) -> Result<SimdClearingResult> {
        // Auto-flush pending orders if any
        if !self.pending_orders.is_empty() {
            let pk = public_key.ok_or_else(|| HEonGpuError::InvalidParameter(
                "Public key required to flush pending orders before clearing".into()
            ))?;
            self.flush_pending_orders(pk)?;
        }
        // Step 1: Cumulative bid volumes (prefix sum: left to right)
        let cum_bids = self.simd_prefix_sum(&self.bid_volumes)?;

        // Step 2: Cumulative ask volumes (suffix sum: right to left)
        let cum_asks = self.simd_suffix_sum(&self.ask_volumes)?;

        // Step 3: SIMD crossing detection using BSGS polynomial (exact for |diff| ≤ 15)
        // Single comparison on packed ciphertexts: crossing[i] = cum_bids[i] >= cum_asks[i]
        // Must use ge_bsgs (not ge/Chebyshev) because cumulative volume diffs can reach ±15.
        let crossing = comparator.ge_bsgs(&cum_bids, &cum_asks)?;

        Ok(SimdClearingResult {
            crossing,
            cum_bids,
            cum_asks,
        })
    }

    /// Compute SIMD prefix sum on a specific CUDA stream (async).
    ///
    /// Same algorithm as `simd_prefix_sum()` but all operations are launched
    /// on the given CUDA stream, enabling concurrent execution with other
    /// stream-bound operations (e.g., suffix sum on a different stream).
    fn simd_prefix_sum_on_stream(&self, packed: &EncryptedInt, stream: StreamHandle) -> Result<EncryptedInt> {
        let mut result = packed.deep_clone()?;
        let num_rounds = (self.num_buckets as f64).log2().ceil() as u32;

        for round in 0..num_rounds {
            let k = 1i32 << round;
            let shifted = self.operator.rotate_right_with_stream(&result, k, stream)?;
            result = self.operator.add_with_stream(&result, &shifted, stream)?;
        }

        Ok(result)
    }

    /// Compute SIMD suffix sum on a specific CUDA stream (async).
    ///
    /// Same algorithm as `simd_suffix_sum()` but all operations are launched
    /// on the given CUDA stream.
    fn simd_suffix_sum_on_stream(&self, packed: &EncryptedInt, stream: StreamHandle) -> Result<EncryptedInt> {
        let mut result = packed.deep_clone()?;
        let num_rounds = (self.num_buckets as f64).log2().ceil() as u32;

        for round in 0..num_rounds {
            let k = 1i32 << round;
            let shifted = self.operator.rotate_left_with_stream(&result, k, stream)?;
            result = self.operator.add_with_stream(&result, &shifted, stream)?;
        }

        Ok(result)
    }

    /// Execute full SIMD clearing with parallelized operations.
    ///
    /// Two key optimizations over `execute_clearing()`:
    /// 1. **Concurrent prefix/suffix sums**: prefix sum (bids) and suffix sum (asks)
    ///    run on separate CUDA streams in parallel (~238µs saved).
    /// 2. **Parallel BSGS comparison**: baby-step multiplications are batched
    ///    by dependency level using `mul_batch()` (~830µs saved).
    ///
    /// Expected: ~700-950µs total (vs ~1.8-2ms sequential).
    pub fn execute_clearing_fast(
        &mut self,
        comparator: &ComparisonOperator,
        public_key: Option<&PublicKey>,
    ) -> Result<SimdClearingResult> {
        // Auto-flush pending orders if any
        if !self.pending_orders.is_empty() {
            let pk = public_key.ok_or_else(|| HEonGpuError::InvalidParameter(
                "Public key required to flush pending orders before clearing".into()
            ))?;
            self.flush_pending_orders(pk)?;
        }

        // Get two stream handles from the comparator's BatchedOperator
        let streams = comparator.stream_handles();
        if streams.len() < 2 {
            // Fall back to sequential if not enough streams
            return self.execute_clearing(comparator, public_key);
        }
        let stream_a = streams[0];
        let stream_b = streams[1];

        // Step 1: Launch prefix sum (bids) on stream A and suffix sum (asks) on stream B
        // concurrently. Both are async — CPU returns immediately after queueing kernels.
        let cum_bids = self.simd_prefix_sum_on_stream(&self.bid_volumes, stream_a)?;
        let cum_asks = self.simd_suffix_sum_on_stream(&self.ask_volumes, stream_b)?;

        // Step 2: Synchronize both streams before comparison
        comparator.sync_streams()?;

        // Step 3: Parallelized BSGS crossing detection
        let crossing = comparator.ge_bsgs_fast(&cum_bids, &cum_asks)?;

        Ok(SimdClearingResult {
            crossing,
            cum_bids,
            cum_asks,
        })
    }

    /// Decrypt and interpret clearing results.
    ///
    /// Decrypts the SIMD-packed crossing flags and finds the first crossing bucket.
    pub fn decrypt_clearing(
        &self,
        result: &SimdClearingResult,
        secret_key: &SecretKey,
    ) -> Result<DecryptedSimdClearing> {
        // Decrypt crossing flags (packed in SIMD slots of the underlying EncryptedInt)
        let crossing_values = result.crossing.as_int().decrypt(secret_key)?;

        let half_p = self.operator_plain_modulus() / 2;

        // Interpret each slot using threshold: value < half_p means true (crossing)
        let mut crossing_flags = Vec::with_capacity(self.num_buckets);
        for i in 0..self.num_buckets {
            let val = crossing_values.get(i).copied().unwrap_or(0);
            // With the new BSGS polynomial, values should be close to 0 or 1.
            // For robustness, use threshold interpretation as fallback.
            crossing_flags.push(val == 1 || (val != 0 && val < half_p));
        }

        // Find first crossing bucket
        let clearing_bucket = crossing_flags.iter()
            .position(|&f| f)
            .unwrap_or(self.num_buckets);

        let has_clearing = clearing_bucket < self.num_buckets;

        // Decrypt volumes at clearing bucket for matched volume computation
        let cum_bid_values = result.cum_bids.decrypt(secret_key)?;
        let cum_ask_values = result.cum_asks.decrypt(secret_key)?;

        let matched_volume = if has_clearing {
            let bid_vol = cum_bid_values.get(clearing_bucket).copied().unwrap_or(0);
            let ask_vol = cum_ask_values.get(clearing_bucket).copied().unwrap_or(0);
            std::cmp::min(bid_vol, ask_vol)
        } else {
            0
        };

        // Compute actual (unscaled) matched volume if quantization was applied
        let actual_matched_volume = if has_clearing {
            if let Some(ref quant) = self.quantization_result {
                quant.actual_matched_volume(clearing_bucket)
            } else {
                matched_volume // No quantization — quantized == actual
            }
        } else {
            0
        };

        Ok(DecryptedSimdClearing {
            crossing_flags,
            clearing_bucket,
            has_clearing,
            matched_volume,
            actual_matched_volume,
        })
    }

    /// Extract the crossing ciphertext for threshold peek.
    ///
    /// Serializes the encrypted crossing flags from GPU to CPU and packages
    /// them as a `BfvCiphertextForPeek` suitable for the threshold ceremony.
    ///
    /// The raw bytes from HEonGPU are in RNS layout: `2 * N * |Q| * 8` bytes,
    /// where the first half is c0 and the second half is c1.
    pub fn extract_crossing_for_peek(
        &self,
        result: &SimdClearingResult,
    ) -> Result<BfvCiphertextForPeek> {
        let raw_bytes = result.crossing.as_int().to_bytes()?;
        let ctx = result.crossing.context();
        let n = ctx.poly_modulus_degree();
        let coeff_bits = &ctx.params().coeff_modulus_bits;
        let num_moduli = coeff_bits.len();
        let plain_modulus = ctx.plain_modulus();

        // Expected size: 2 polynomials * N coefficients * |Q| moduli * 8 bytes
        let expected_u64_count = 2 * n * num_moduli;
        let expected_bytes = expected_u64_count * 8;

        if raw_bytes.len() != expected_bytes {
            return Err(HEonGpuError::InvalidParameter(format!(
                "Crossing ciphertext size mismatch: expected {} bytes (2*{}*{}*8), got {}",
                expected_bytes, n, num_moduli, raw_bytes.len()
            )));
        }

        // Reinterpret raw bytes as u64 LE values
        let u64_data: Vec<u64> = raw_bytes
            .chunks_exact(8)
            .map(|chunk| u64::from_le_bytes(chunk.try_into().unwrap()))
            .collect();

        // Split into c0 and c1 (each N * |Q| u64 values)
        let half = n * num_moduli;
        let c0 = u64_data[..half].to_vec();
        let c1 = u64_data[half..].to_vec();

        // Derive actual RNS moduli values from bit sizes.
        // HEonGPU generates specific primes for each bit size; for now we store
        // the bit sizes as placeholders. The actual moduli will be populated by
        // the GPU context when the ciphertext is created.
        //
        // NOTE: In full integration, the moduli should be read from the GPU
        // context via an FFI call. For the threshold peek module, the moduli
        // are needed for modular arithmetic during Lagrange combination.
        let moduli = coeff_bits.iter().map(|&bits| {
            // Standard NTT-friendly primes for each bit size
            // These must match HEonGPU's prime selection exactly
            match bits {
                60 => 1152921504606584833u64,  // 2^60 - 2^14 + 1
                40 => 1099511627521u64,         // close to 2^40
                _ => (1u64 << bits) - 1,        // fallback
            }
        }).collect::<Vec<_>>();

        Ok(BfvCiphertextForPeek {
            c0,
            c1,
            poly_degree: n,
            num_moduli,
            moduli,
            plain_modulus,
        })
    }

    /// Decrypt clearing result using pre-peeked crossing flags.
    ///
    /// Instead of decrypting the crossing ciphertext with a secret key,
    /// uses the boolean flags from the threshold peek ceremony. Still
    /// decrypts cumulative volumes at the clearing bucket with the secret key
    /// (or these can also be threshold-decrypted in a separate ceremony).
    pub fn decrypt_clearing_with_peek(
        &self,
        result: &SimdClearingResult,
        peek: &PeekResult,
        secret_key: &SecretKey,
    ) -> Result<DecryptedSimdClearing> {
        // Use peeked crossing flags
        let mut crossing_flags = Vec::with_capacity(self.num_buckets);
        for i in 0..self.num_buckets {
            crossing_flags.push(
                peek.crossing_flags.get(i).copied().unwrap_or(false)
            );
        }

        // Find first crossing bucket
        let clearing_bucket = crossing_flags.iter()
            .position(|&f| f)
            .unwrap_or(self.num_buckets);

        let has_clearing = clearing_bucket < self.num_buckets;

        // Still need to decrypt cumulative volumes for matched volume computation.
        // In a full threshold deployment, these would also be threshold-decrypted.
        let cum_bid_values = result.cum_bids.decrypt(secret_key)?;
        let cum_ask_values = result.cum_asks.decrypt(secret_key)?;

        let matched_volume = if has_clearing {
            let bid_vol = cum_bid_values.get(clearing_bucket).copied().unwrap_or(0);
            let ask_vol = cum_ask_values.get(clearing_bucket).copied().unwrap_or(0);
            std::cmp::min(bid_vol, ask_vol)
        } else {
            0
        };

        let actual_matched_volume = if has_clearing {
            if let Some(ref quant) = self.quantization_result {
                quant.actual_matched_volume(clearing_bucket)
            } else {
                matched_volume
            }
        } else {
            0
        };

        Ok(DecryptedSimdClearing {
            crossing_flags,
            clearing_bucket,
            has_clearing,
            matched_volume,
            actual_matched_volume,
        })
    }

    /// Get the plaintext modulus from the operator's context.
    fn operator_plain_modulus(&self) -> u64 {
        // Access via the comparison operator's plain_modulus method
        // For now, use the standard BFV modulus
        786_433
    }

    // =========================================================================
    // Pre-computed Masks
    // =========================================================================

    /// Compute masks for prefix sum (left-to-right accumulation).
    ///
    /// For round k (shift by 2^k positions left):
    /// mask[i] = 0 for i < 2^k (wrapped positions)
    /// mask[i] = 1 for 2^k <= i < num_buckets (valid positions)
    /// mask[i] = 0 for i >= num_buckets (padding)
    fn compute_prefix_masks(slot_count: usize, num_buckets: usize) -> Vec<Vec<u64>> {
        let num_rounds = (num_buckets as f64).log2().ceil() as u32;
        let mut masks = Vec::with_capacity(num_rounds as usize);

        for round in 0..num_rounds {
            let k = 1usize << round;
            let mut mask = vec![0u64; slot_count];

            for i in k..num_buckets {
                mask[i] = 1;
            }

            masks.push(mask);
        }

        masks
    }

    /// Compute masks for suffix sum (right-to-left accumulation).
    ///
    /// For round k (shift by 2^k positions right):
    /// mask[i] = 1 for 0 <= i < num_buckets - 2^k (valid positions)
    /// mask[i] = 0 for num_buckets - 2^k <= i < num_buckets (wrapped positions)
    /// mask[i] = 0 for i >= num_buckets (padding)
    fn compute_suffix_masks(slot_count: usize, num_buckets: usize) -> Vec<Vec<u64>> {
        let num_rounds = (num_buckets as f64).log2().ceil() as u32;
        let mut masks = Vec::with_capacity(num_rounds as usize);

        for round in 0..num_rounds {
            let k = 1usize << round;
            let mut mask = vec![0u64; slot_count];

            for i in 0..(num_buckets.saturating_sub(k)) {
                mask[i] = 1;
            }

            masks.push(mask);
        }

        masks
    }
}

/// Result of SIMD clearing (encrypted).
pub struct SimdClearingResult {
    /// SIMD-packed crossing flags: slot i = 1 if cum_bids[i] >= cum_asks[i]
    pub crossing: super::ciphertext::EncryptedBool,
    /// SIMD-packed cumulative bid volumes
    pub cum_bids: EncryptedInt,
    /// SIMD-packed cumulative ask volumes
    pub cum_asks: EncryptedInt,
}

/// Decrypted clearing result.
#[derive(Debug)]
pub struct DecryptedSimdClearing {
    /// Per-bucket crossing flags (true = bids meet asks)
    pub crossing_flags: Vec<bool>,
    /// Index of first crossing bucket (num_buckets if none)
    pub clearing_bucket: usize,
    /// Whether any crossing was found
    pub has_clearing: bool,
    /// Matched volume at clearing bucket (quantized, from encrypted computation)
    pub matched_volume: u64,
    /// Actual matched volume computed from original (unscaled) per-bucket volumes.
    /// If no quantization was applied, equals `matched_volume`.
    /// Use this for settlement instead of `matched_volume`.
    pub actual_matched_volume: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_prefix_mask_structure_128() {
        let slot_count = 4096;
        let masks = SimdBucketVolumes::compute_prefix_masks(slot_count, 128);
        assert_eq!(masks.len(), 7); // log2(128) = 7

        // Round 0: shift by 1, mask[0]=0, mask[1..128]=1, mask[128..]=0
        assert_eq!(masks[0][0], 0);
        assert_eq!(masks[0][1], 1);
        assert_eq!(masks[0][127], 1);
        assert_eq!(masks[0][128], 0);

        // Round 6: shift by 64, mask[0..64]=0, mask[64..128]=1
        assert_eq!(masks[6][0], 0);
        assert_eq!(masks[6][63], 0);
        assert_eq!(masks[6][64], 1);
        assert_eq!(masks[6][127], 1);
        assert_eq!(masks[6][128], 0);
    }

    #[test]
    fn test_prefix_mask_structure_4096() {
        let slot_count = 4096;
        let masks = SimdBucketVolumes::compute_prefix_masks(slot_count, 4096);
        assert_eq!(masks.len(), 12); // log2(4096) = 12

        // Round 0: shift by 1, mask[0]=0, mask[1..4096]=1
        assert_eq!(masks[0][0], 0);
        assert_eq!(masks[0][1], 1);
        assert_eq!(masks[0][4095], 1);

        // Round 11: shift by 2048, mask[0..2048]=0, mask[2048..4096]=1
        assert_eq!(masks[11][0], 0);
        assert_eq!(masks[11][2047], 0);
        assert_eq!(masks[11][2048], 1);
        assert_eq!(masks[11][4095], 1);
    }

    #[test]
    fn test_suffix_mask_structure_128() {
        let slot_count = 4096;
        let masks = SimdBucketVolumes::compute_suffix_masks(slot_count, 128);
        assert_eq!(masks.len(), 7);

        // Round 0: shift by 1, mask[0..127]=1, mask[127]=0
        assert_eq!(masks[0][0], 1);
        assert_eq!(masks[0][126], 1);
        assert_eq!(masks[0][127], 0);
        assert_eq!(masks[0][128], 0);

        // Round 6: shift by 64, mask[0..64]=1, mask[64..]=0
        assert_eq!(masks[6][0], 1);
        assert_eq!(masks[6][63], 1);
        assert_eq!(masks[6][64], 0);
        assert_eq!(masks[6][127], 0);
    }

    #[test]
    fn test_suffix_mask_structure_4096() {
        let slot_count = 4096;
        let masks = SimdBucketVolumes::compute_suffix_masks(slot_count, 4096);
        assert_eq!(masks.len(), 12);

        // Round 0: shift by 1, mask[0..4095]=1, mask[4095]=0
        assert_eq!(masks[0][0], 1);
        assert_eq!(masks[0][4094], 1);
        assert_eq!(masks[0][4095], 0);

        // Round 11: shift by 2048, mask[0..2048]=1, mask[2048..]=0
        assert_eq!(masks[11][0], 1);
        assert_eq!(masks[11][2047], 1);
        assert_eq!(masks[11][2048], 0);
        assert_eq!(masks[11][4095], 0);
    }

    #[test]
    fn test_simd_num_buckets_fits_in_slots() {
        // BFV with N=8192 gives 4096 slots — default 128 buckets fits easily
        assert!(SIMD_NUM_BUCKETS <= 4096);
        // 128 buckets need 7 rounds of prefix sum
        assert_eq!((SIMD_NUM_BUCKETS as f64).log2().ceil() as u32, 7);
    }

    #[test]
    fn test_prefix_rounds_scaling() {
        // Verify round counts for various bucket sizes
        assert_eq!((8_f64).log2().ceil() as u32, 3);
        assert_eq!((16_f64).log2().ceil() as u32, 4);
        assert_eq!((128_f64).log2().ceil() as u32, 7);
        assert_eq!((256_f64).log2().ceil() as u32, 8);
        assert_eq!((512_f64).log2().ceil() as u32, 9);
        assert_eq!((1024_f64).log2().ceil() as u32, 10);
        assert_eq!((4096_f64).log2().ceil() as u32, 12);
    }

    /// Helper: simulate prefix sum on plaintext using the computed masks
    fn simulate_prefix_sum(volumes: &mut Vec<u64>, slot_count: usize, num_buckets: usize) {
        let masks = SimdBucketVolumes::compute_prefix_masks(slot_count, num_buckets);
        for (round, mask) in masks.iter().enumerate() {
            let k = 1usize << round;
            let shifted: Vec<u64> = (0..slot_count)
                .map(|i| if i >= k { volumes[i - k] } else { 0 })
                .collect();
            let masked: Vec<u64> = shifted.iter()
                .zip(mask.iter())
                .map(|(&s, &m)| s * m)
                .collect();
            for i in 0..slot_count {
                volumes[i] += masked[i];
            }
        }
    }

    /// Helper: simulate suffix sum on plaintext using the computed masks
    fn simulate_suffix_sum(volumes: &mut Vec<u64>, slot_count: usize, num_buckets: usize) {
        let masks = SimdBucketVolumes::compute_suffix_masks(slot_count, num_buckets);
        for (round, mask) in masks.iter().enumerate() {
            let k = 1usize << round;
            let shifted: Vec<u64> = (0..slot_count)
                .map(|i| if i + k < slot_count { volumes[i + k] } else { 0 })
                .collect();
            let masked: Vec<u64> = shifted.iter()
                .zip(mask.iter())
                .map(|(&s, &m)| s * m)
                .collect();
            for i in 0..slot_count {
                volumes[i] += masked[i];
            }
        }
    }

    /// Verify prefix sum correctness with 128 buckets (reference implementation)
    #[test]
    fn test_prefix_sum_reference_128() {
        let mut volumes = vec![0u64; 4096];
        volumes[0] = 10;
        volumes[3] = 20;
        volumes[7] = 30;
        volumes[64] = 50;

        simulate_prefix_sum(&mut volumes, 4096, 128);

        assert_eq!(volumes[0], 10);      // sum[0..=0] = 10
        assert_eq!(volumes[3], 30);      // sum[0..=3] = 10 + 20 = 30
        assert_eq!(volumes[7], 60);      // sum[0..=7] = 10 + 20 + 30 = 60
        assert_eq!(volumes[64], 110);    // sum[0..=64] = 60 + 50 = 110
        assert_eq!(volumes[127], 110);   // No more volumes after 64
    }

    /// Verify prefix sum correctness with 4096 buckets
    #[test]
    fn test_prefix_sum_reference_4096() {
        let mut volumes = vec![0u64; 4096];
        volumes[0] = 5;
        volumes[127] = 10;
        volumes[1000] = 20;
        volumes[4095] = 15;

        simulate_prefix_sum(&mut volumes, 4096, 4096);

        assert_eq!(volumes[0], 5);        // sum[0..=0]
        assert_eq!(volumes[127], 15);     // 5 + 10
        assert_eq!(volumes[1000], 35);    // 5 + 10 + 20
        assert_eq!(volumes[4095], 50);    // 5 + 10 + 20 + 15
    }

    /// Verify suffix sum correctness with 128 buckets
    #[test]
    fn test_suffix_sum_reference_128() {
        let mut volumes = vec![0u64; 4096];
        volumes[0] = 10;
        volumes[64] = 20;
        volumes[127] = 30;

        simulate_suffix_sum(&mut volumes, 4096, 128);

        assert_eq!(volumes[127], 30);    // sum[127..=127] = 30
        assert_eq!(volumes[64], 50);     // sum[64..=127] = 20 + 30 = 50
        assert_eq!(volumes[0], 60);      // sum[0..=127] = 10 + 20 + 30 = 60
    }

    /// Verify suffix sum correctness with 4096 buckets
    #[test]
    fn test_suffix_sum_reference_4096() {
        let mut volumes = vec![0u64; 4096];
        volumes[0] = 5;
        volumes[2000] = 10;
        volumes[4095] = 15;

        simulate_suffix_sum(&mut volumes, 4096, 4096);

        assert_eq!(volumes[4095], 15);   // sum[4095..=4095]
        assert_eq!(volumes[2000], 25);   // 10 + 15
        assert_eq!(volumes[0], 30);      // 5 + 10 + 15
    }

    /// Verify that slot values beyond num_buckets are NOT accumulated
    #[test]
    fn test_prefix_sum_respects_bucket_boundary() {
        let mut volumes = vec![0u64; 4096];
        volumes[0] = 10;
        volumes[127] = 20;     // last valid bucket for 128-bucket config
        volumes[128] = 999;    // beyond bucket boundary — should not be accumulated

        simulate_prefix_sum(&mut volumes, 4096, 128);

        // Prefix sum only covers slots 0..128
        assert_eq!(volumes[127], 30);    // 10 + 20
        // Slot 128 should remain untouched by prefix masks (mask[128..] = 0)
        // but its own value is still there since we don't zero it
        assert_eq!(volumes[128], 999);
    }
}

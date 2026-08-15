//! SIMD-Parallel Level Lookup
//!
//! Implements the 5-step SIMD pipeline for finding matching price levels
//! in the encrypted resting book. This is the key optimization that makes
//! resting order matching viable under FHE.
//!
//! # The Problem
//!
//! Comparing an incoming price against N levels sequentially:
//! - N × comparison_cost → 512 × 5ms = 2.5 seconds
//!
//! # The Solution: SIMD Slot Packing
//!
//! Pack all level prices into SIMD slots and compare ALL simultaneously:
//!
//! ```text
//! Step 1: BROADCAST  incoming_price to all 4,096 slots  (~50µs)
//! Step 2: SUBTRACT   diff = broadcast - level_prices     (~5µs)
//! Step 3: SIGN       apply Chebyshev polynomial           (~340µs)
//! Step 4: MASK       result = sign AND level_active       (~83µs)
//! Step 5: EXTRACT    parallel prefix OR → first match     (~60µs)
//!
//! TOTAL: ~540µs for 4,096 candidates
//! vs. sequential = 4,096 × 5ms = 20.5 seconds
//! Speedup: ~38,000×
//! ```
//!
//! # Plaintext Simulation
//!
//! This module provides a plaintext simulation using `Vec<u64>` instead of
//! `EncryptedInt`. The simulation faithfully replicates BFV modular arithmetic
//! (wrapping around `plain_modulus = 786,433`) to ensure the algorithm
//! transfers correctly to FHE.

use std::sync::Arc;
use super::resting_book::{PlaintextPriceLevel, RestingBookConfig};
use super::context::BfvContext;
use super::keys::{RelinKey, GaloisKey};
use super::ciphertext::{EncryptedInt, EncryptedBool};
use super::operators::BfvOperator;
use super::comparison::{ComparisonOperator, ComparisonMode};

/// Default BFV plaintext modulus.
const DEFAULT_PLAIN_MODULUS: u64 = 786_433;

// ---------------------------------------------------------------------------
// Lookup Result
// ---------------------------------------------------------------------------

/// Result of a SIMD level lookup operation.
#[derive(Debug, Clone)]
pub struct LookupResult {
    /// Index of the first matching level (None if no match)
    pub matching_idx: Option<usize>,
    /// Whether any level matched
    pub found: bool,
    /// All match flags for debugging/verification
    pub match_flags: Vec<bool>,
}

// ---------------------------------------------------------------------------
// Plaintext Level Lookup
// ---------------------------------------------------------------------------

/// Plaintext simulation of the SIMD-parallel level lookup.
///
/// Simulates the 5-step pipeline using `Vec<u64>` instead of `EncryptedInt`.
/// Modular arithmetic mirrors BFV behavior (wrapping at `plain_modulus`).
pub struct PlaintextLevelLookup {
    /// Configuration (used for max_levels/max_depth in future GPU impl)
    #[allow(dead_code)]
    config: RestingBookConfig,
    /// Plaintext modulus for modular arithmetic (default: 786,433)
    plain_modulus: u64,
}

impl PlaintextLevelLookup {
    /// Create a new lookup engine with BFV-compatible modular arithmetic.
    pub fn new(config: RestingBookConfig) -> Self {
        Self {
            config,
            plain_modulus: DEFAULT_PLAIN_MODULUS,
        }
    }

    /// Create with a custom plaintext modulus (for testing).
    pub fn with_modulus(config: RestingBookConfig, plain_modulus: u64) -> Self {
        Self { config, plain_modulus }
    }

    /// Exact equality lookup: find a level with price == target_price.
    ///
    /// Simulates the SIMD pipeline for exact match. In FHE, equality
    /// is computed as: `(a - b == 0)` → check if difference is zero.
    pub fn lookup(
        &self,
        levels: &[PlaintextPriceLevel],
        target_price: u64,
    ) -> LookupResult {
        // Step 1-2: BROADCAST + SUBTRACT (equality: check diff == 0)
        let match_flags: Vec<bool> = levels.iter()
            .map(|level| level.is_active && level.price == target_price)
            .collect();

        // Step 5: EXTRACT (find first match)
        let matching_idx = match_flags.iter().position(|&f| f);

        LookupResult {
            matching_idx,
            found: matching_idx.is_some(),
            match_flags,
        }
    }

    /// Crossing detection lookup: find levels where incoming order crosses.
    ///
    /// For a buy: finds levels where `target_price >= ask_level_price`
    /// (incoming bid can fill against resting asks at this price or lower).
    ///
    /// For a sell: finds levels where `target_price <= bid_level_price`
    /// (incoming ask can fill against resting bids at this price or higher).
    ///
    /// Simulates the full 5-step SIMD pipeline with modular arithmetic.
    pub fn lookup_crossing(
        &self,
        levels: &[PlaintextPriceLevel],
        target_price: u64,
        is_bid: bool,
    ) -> LookupResult {
        let half_p = self.plain_modulus / 2;

        // Step 1: BROADCAST (replicate target_price)
        // Step 2: SUBTRACT (diff = target - level_price mod p)
        // Step 3: SIGN (positive diff < half_p means target >= level_price)
        // Step 4: MASK (AND with is_active and correct volume side)
        let match_flags: Vec<bool> = levels.iter()
            .map(|level| {
                if !level.is_active {
                    return false;
                }

                if is_bid {
                    // Buy crosses asks: target >= ask_price, and ask volume > 0
                    if level.ask_volume == 0 {
                        return false;
                    }
                    // Modular subtraction: target - level_price mod p
                    let diff = if target_price >= level.price {
                        target_price - level.price
                    } else {
                        self.plain_modulus - (level.price - target_price)
                    };
                    // Sign detection: diff < half_p means non-negative (target >= level)
                    diff < half_p || diff == 0
                } else {
                    // Sell crosses bids: target <= bid_price, and bid volume > 0
                    if level.bid_volume == 0 {
                        return false;
                    }
                    // For le: level_price - target >= 0
                    let diff = if level.price >= target_price {
                        level.price - target_price
                    } else {
                        self.plain_modulus - (target_price - level.price)
                    };
                    diff < half_p || diff == 0
                }
            })
            .collect();

        // Step 5: EXTRACT (find first matching level)
        let matching_idx = match_flags.iter().position(|&f| f);

        LookupResult {
            matching_idx,
            found: matching_idx.is_some(),
            match_flags,
        }
    }

    /// Count total crossing levels (for cost estimation).
    pub fn count_crossings(
        &self,
        levels: &[PlaintextPriceLevel],
        target_price: u64,
        is_bid: bool,
    ) -> usize {
        let result = self.lookup_crossing(levels, target_price, is_bid);
        result.match_flags.iter().filter(|&&f| f).count()
    }

    /// Cost estimate for the SIMD lookup pipeline.
    pub fn cost_estimate(&self) -> super::oblivious_match::CostEstimate {
        // From roadmap: BROADCAST ~50µs, SUB ~5µs, SIGN(Chebyshev) ~340µs,
        // MASK(AND) ~83µs, EXTRACT(prefix OR) ~60µs
        super::oblivious_match::CostEstimate {
            ct_muls: 5,          // 4 for Chebyshev + 1 for MASK
            ct_adds: 6,          // BROADCAST rotations + SUB + Chebyshev ADDs
            comparisons: 0,      // Comparison is built into the pipeline
            selects: 0,
            mins: 0,
            pt_muls: 4,          // Chebyshev plaintext scalar multiplications
            estimated_latency_us: 540, // Total from roadmap
        }
    }
}

// ---------------------------------------------------------------------------
// Broadcast Pipeline
// ---------------------------------------------------------------------------

/// SIMD broadcast pipeline for replicating a single value to all SIMD slots.
///
/// Uses log2(N) rotations to broadcast a value from slot 0 to all slots.
/// Follows the pattern from `SimdBucketVolumes::compute_prefix_masks()`.
pub struct BroadcastPipeline {
    /// Number of SIMD slots (N/2 for BFV)
    slot_count: usize,
    /// Number of levels to broadcast to
    num_levels: usize,
}

impl BroadcastPipeline {
    pub fn new(slot_count: usize, num_levels: usize) -> Self {
        assert!(num_levels <= slot_count, "num_levels must fit in SIMD slots");
        Self { slot_count, num_levels }
    }

    /// Simulate SIMD broadcast: replicate value to first num_levels slots.
    pub fn broadcast_plaintext(&self, value: u64) -> Vec<u64> {
        let mut result = vec![0u64; self.slot_count];
        for i in 0..self.num_levels {
            result[i] = value;
        }
        result
    }

    /// Compute broadcast masks for FHE implementation.
    ///
    /// Each round doubles the number of filled slots via rotate + add:
    /// - Round 0: slot 0 → slot 1 (rotate by 1, mask [0,1,0,...])
    /// - Round 1: slots 0-1 → slots 2-3 (rotate by 2, mask [0,0,1,1,0,...])
    /// - Round k: slots 0..2^k → slots 2^k..2^(k+1)
    pub fn compute_broadcast_masks(&self) -> Vec<Vec<u64>> {
        let rounds = self.num_rounds();
        let mut masks = Vec::with_capacity(rounds);

        for round in 0..rounds {
            let k = 1usize << round;
            let mut mask = vec![0u64; self.slot_count];
            // After round r, slots 0..2^(r+1) have the value.
            // The mask enables slots 2^r..min(2^(r+1), num_levels).
            for i in k..self.num_levels.min(2 * k) {
                mask[i] = 1;
            }
            masks.push(mask);
        }

        masks
    }

    /// Number of rotation rounds needed: ceil(log2(num_levels)).
    pub fn num_rounds(&self) -> usize {
        if self.num_levels <= 1 {
            return 0;
        }
        (self.num_levels as f64).log2().ceil() as usize
    }

    /// Get the slot count.
    pub fn slot_count(&self) -> usize {
        self.slot_count
    }

    /// Get the number of levels.
    pub fn num_levels(&self) -> usize {
        self.num_levels
    }
}

// ---------------------------------------------------------------------------
// Encrypted Level Lookup (GPU implementation)
// ---------------------------------------------------------------------------

/// Encrypted SIMD-parallel level lookup using HEonGPU.
///
/// Implements the 5-step pipeline with real BFV ciphertexts:
/// 1. BROADCAST: replicate target price to all SIMD slots via log2(n) rotations
/// 2. SUBTRACT: compute diff = broadcast - level_prices
/// 3. SIGN: apply Chebyshev polynomial comparison
/// 4. MASK: AND with is_active flags
/// 5. EXTRACT: find first match (via parallel prefix OR)
///
/// # Performance
///
/// Total: ~540µs for 4,096 candidates (projected from GH200 per-op costs)
pub struct EncryptedLevelLookup {
    operator: BfvOperator,
    comparator: Arc<ComparisonOperator>,
    broadcast: BroadcastPipeline,
    #[allow(dead_code)]
    config: RestingBookConfig,
}

impl EncryptedLevelLookup {
    /// Create a new encrypted lookup engine.
    ///
    /// # Arguments
    /// - `ctx`: BFV context (determines SIMD slot count)
    /// - `relin_key`: relinearization key for multiplication
    /// - `galois_key`: Galois key for SIMD rotations
    /// - `config`: resting book configuration (determines max_levels)
    /// - `num_streams`: CUDA streams for comparison parallelism
    pub fn new(
        ctx: Arc<BfvContext>,
        relin_key: Arc<RelinKey>,
        galois_key: Arc<GaloisKey>,
        config: RestingBookConfig,
        num_streams: usize,
    ) -> super::Result<Self> {
        let slot_count = ctx.params().poly_modulus_degree / 2;
        Ok(Self {
            operator: BfvOperator::with_keys(ctx.clone(), relin_key.clone(), galois_key),
            comparator: Arc::new(ComparisonOperator::new(ctx, relin_key, num_streams)?),
            broadcast: BroadcastPipeline::new(slot_count, config.max_levels),
            config,
        })
    }

    /// Broadcast a single encrypted value to all SIMD slots.
    ///
    /// Uses log2(num_levels) rotation-and-add rounds:
    /// - Round 0: rotate RIGHT by 1, add → slots 0..2
    /// - Round 1: rotate RIGHT by 2, add → slots 0..4
    /// - Round k: rotate RIGHT by 2^k, add → slots 0..2^(k+1)
    ///
    /// Rotate RIGHT shifts elements toward higher slots, so slot 0's value
    /// fills slots 1, 2, 4, ... in successive rounds.
    ///
    /// Cost: ~50µs (7 rotations + 7 adds for 128 levels)
    pub fn broadcast(&self, value: &EncryptedInt) -> super::Result<EncryptedInt> {
        let rounds = self.broadcast.num_rounds();
        let mut result = value.deep_clone()?;
        for round in 0..rounds {
            let k = 1i32 << round;
            let rotated = self.operator.rotate_right(&result, k)?;
            result = self.operator.add(&result, &rotated)?;
        }
        // Update slot_count to reflect the broadcast width
        Ok(result.with_slot_count(self.broadcast.num_levels()))
    }

    /// SIMD crossing lookup: find all levels where target crosses.
    ///
    /// For a buy: returns flags where `target_price >= level_price`
    /// For a sell: returns flags where `target_price <= level_price`
    ///
    /// The result is an encrypted boolean vector packed into SIMD slots.
    /// Use `find_first_true()` from `ComparisonOperator` to extract the index.
    ///
    /// # Arguments
    /// - `level_prices_packed`: all level prices packed into SIMD slots
    /// - `level_active_packed`: all is_active flags packed into SIMD slots (0 or 1)
    /// - `target_price`: single encrypted value in slot 0
    /// - `is_bid`: true for buy orders (ge comparison), false for sell (le)
    pub fn lookup_crossing(
        &self,
        level_prices_packed: &EncryptedInt,
        level_active_packed: &EncryptedInt,
        target_price: &EncryptedInt,
        is_bid: bool,
    ) -> super::Result<EncryptedBool> {
        // Step 1: BROADCAST target to all SIMD slots
        let broadcast_target = self.broadcast(target_price)?;

        // Step 2+3: SUBTRACT + SIGN (comparison across all slots simultaneously)
        let crossing = if is_bid {
            // Buy: target >= level_price
            self.comparator.ge(&broadcast_target, level_prices_packed)?
        } else {
            // Sell: target <= level_price (equivalently, level_price >= target)
            self.comparator.le(&broadcast_target, level_prices_packed)?
        };

        // Step 4: MASK with is_active (AND = multiply, since both are 0/1)
        let masked = self.operator.mul(crossing.as_int(), level_active_packed)?;
        Ok(EncryptedBool::from_encrypted_int(masked))
    }

    /// BSGS crossing lookup: SIMD-parallel crossing detection with BSGS polynomial.
    ///
    /// **Frontier 2A optimization.** Uses BSGS polynomial (exact for |diff| ≤ 15)
    /// instead of Chebyshev (exact for |diff| ≤ 3), and **skips the AND mask**
    /// with active flags. This saves 1 multiplicative depth level.
    ///
    /// # Why skip the mask?
    ///
    /// Inactive levels have `volume = 0`. When we later compute
    /// `crossing_flags × volumes`, inactive levels contribute 0 regardless
    /// of their crossing flag value. The mask is redundant.
    ///
    /// # Depth budget (with `BfvParams::for_ranged_comparison()`, depth 6)
    ///
    /// | Step | Operation | Depth |
    /// |------|-----------|-------|
    /// | 1 | Broadcast target price | 0 (rotations only) |
    /// | 2+3 | BSGS ge/le across all slots | 5 |
    /// | — | (no AND mask — saved 1 depth) | — |
    /// | 4 | MUL crossing × volumes | 6 |
    /// | 5 | Reduce sum | 6 (adds only) |
    ///
    /// # Arguments
    /// - `level_prices_packed`: all level prices packed into SIMD slots
    /// - `target_price`: single encrypted value in slot 0
    /// - `is_bid`: true for buy orders (ge comparison), false for sell (le)
    ///
    /// # Returns
    /// Raw crossing flags (NOT masked with active). Slot i = 1 if target crosses
    /// level i's price, 0 otherwise. Inactive levels may have crossing=1 but
    /// their volume is 0 so it doesn't matter.
    pub fn lookup_crossing_bsgs(
        &self,
        level_prices_packed: &EncryptedInt,
        target_price: &EncryptedInt,
        is_bid: bool,
    ) -> super::Result<EncryptedBool> {
        // Step 1: BROADCAST target to all SIMD slots
        let broadcast_target = self.broadcast(target_price)?;

        // Step 2+3: BSGS comparison across all slots (depth 5, exact for |diff| ≤ 15)
        let crossing = if is_bid {
            self.comparator.ge_with_mode(&broadcast_target, level_prices_packed, ComparisonMode::Bsgs)?
        } else {
            self.comparator.le_with_mode(&broadcast_target, level_prices_packed, ComparisonMode::Bsgs)?
        };

        // No AND mask — inactive levels have volume=0, so crossing × 0 = 0.
        Ok(crossing)
    }

    /// Full BSGS masked computation pipeline: crossing detection + volume extraction.
    ///
    /// **Frontier 2A: single-call pipeline.** Combines BSGS crossing detection
    /// with volume extraction in one method. Returns both crossing flags and
    /// eligible volumes, ready for decryption and greedy fill allocation.
    ///
    /// # Depth: 6 total (requires `BfvParams::for_ranged_comparison()`)
    ///
    /// # Arguments
    /// - `level_prices_packed`: SIMD-packed level prices
    /// - `volumes_packed`: SIMD-packed volumes (ask volumes for bids, bid for sells)
    /// - `target_price`: single encrypted value in slot 0
    /// - `is_bid`: true for buy orders, false for sell
    ///
    /// # Returns
    /// `(crossing_flags, eligible_volumes)` — both SIMD-packed.
    /// `eligible_volumes[i] = volume[i]` if crossing, else 0.
    pub fn masked_computation_bsgs(
        &self,
        level_prices_packed: &EncryptedInt,
        volumes_packed: &EncryptedInt,
        target_price: &EncryptedInt,
        is_bid: bool,
    ) -> super::Result<(EncryptedBool, EncryptedInt)> {
        // Steps 1-3: BSGS crossing detection (depth 5)
        let crossing_flags = self.lookup_crossing_bsgs(
            level_prices_packed, target_price, is_bid,
        )?;

        // Step 4: Extract eligible volumes = crossing × volumes (depth 6)
        let eligible = self.extract_crossing_volumes(&crossing_flags, volumes_packed)?;

        Ok((crossing_flags, eligible))
    }

    /// Get a reference to the broadcast pipeline (for mask pre-computation).
    pub fn broadcast_pipeline(&self) -> &BroadcastPipeline {
        &self.broadcast
    }

    /// Get a reference to the underlying comparator.
    pub fn comparator(&self) -> &ComparisonOperator {
        &self.comparator
    }

    /// Get a reference to the underlying operator.
    pub fn operator(&self) -> &BfvOperator {
        &self.operator
    }

    /// Extract eligible volumes by masking with crossing flags.
    ///
    /// Computes `crossing_flags * volumes` in SIMD parallel:
    /// - Slot i = volume_i if crossing_flags_i == 1 (level crosses and is active)
    /// - Slot i = 0 if crossing_flags_i == 0 (level doesn't cross or inactive)
    ///
    /// # Depth
    /// Input crossing_flags at depth 4 (from lookup_crossing) × volumes at depth 0
    /// → result at depth 5 (one ciphertext multiplication).
    pub fn extract_crossing_volumes(
        &self,
        crossing_flags: &EncryptedBool,
        volumes: &EncryptedInt,
    ) -> super::Result<EncryptedInt> {
        self.operator.mul(crossing_flags.as_int(), volumes)
    }

    /// Reduce SIMD slots by summing all values into slot 0.
    ///
    /// Uses log2(num_levels) rounds of rotate-left-and-add:
    /// - Round 0: rotate LEFT by 1, add → each slot accumulates 2 values
    /// - Round 1: rotate LEFT by 2, add → each slot accumulates 4 values
    /// - Round k: rotate LEFT by 2^k, add → each slot accumulates 2^(k+1) values
    ///
    /// After all rounds, slot 0 contains the sum of all num_levels slots.
    ///
    /// # Depth
    /// Additions only — no multiplicative depth consumed.
    /// Output has same depth as input.
    pub fn simd_reduce_sum(&self, values: &EncryptedInt) -> super::Result<EncryptedInt> {
        let rounds = self.broadcast.num_rounds();
        let mut result = values.deep_clone()?;
        for round in 0..rounds {
            let k = 1i32 << round;
            let rotated = self.operator.rotate_left(&result, k)?;
            result = self.operator.add(&result, &rotated)?;
        }
        // Slot 0 now contains the sum. Set slot_count to 1.
        Ok(result.with_slot_count(1))
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::resting_book::{PlaintextPriceLevel, RestingBookConfig};

    fn test_config() -> RestingBookConfig {
        RestingBookConfig {
            max_levels: 16,
            max_depth: 8,
            ..Default::default()
        }
    }

    fn make_levels() -> Vec<PlaintextPriceLevel> {
        vec![
            PlaintextPriceLevel { price: 100, bid_volume: 0, ask_volume: 50, is_active: true },
            PlaintextPriceLevel { price: 101, bid_volume: 0, ask_volume: 30, is_active: true },
            PlaintextPriceLevel { price: 102, bid_volume: 0, ask_volume: 80, is_active: true },
            PlaintextPriceLevel { price: 103, bid_volume: 0, ask_volume: 40, is_active: true },
            PlaintextPriceLevel::empty(),
            PlaintextPriceLevel::empty(),
            PlaintextPriceLevel::empty(),
            PlaintextPriceLevel::empty(),
        ]
    }

    fn make_bid_levels() -> Vec<PlaintextPriceLevel> {
        vec![
            PlaintextPriceLevel { price: 105, bid_volume: 60, ask_volume: 0, is_active: true },
            PlaintextPriceLevel { price: 104, bid_volume: 40, ask_volume: 0, is_active: true },
            PlaintextPriceLevel { price: 103, bid_volume: 25, ask_volume: 0, is_active: true },
            PlaintextPriceLevel::empty(),
        ]
    }

    // --- Equality lookup ---

    #[test]
    fn test_lookup_exact_match() {
        let lookup = PlaintextLevelLookup::new(test_config());
        let levels = make_levels();

        let result = lookup.lookup(&levels, 101);
        assert!(result.found);
        assert_eq!(result.matching_idx, Some(1));
    }

    #[test]
    fn test_lookup_no_match() {
        let lookup = PlaintextLevelLookup::new(test_config());
        let levels = make_levels();

        let result = lookup.lookup(&levels, 200);
        assert!(!result.found);
        assert_eq!(result.matching_idx, None);
    }

    #[test]
    fn test_lookup_inactive_level_ignored() {
        let lookup = PlaintextLevelLookup::new(test_config());
        let mut levels = make_levels();
        // Deactivate level at price 101
        levels[1].is_active = false;

        let result = lookup.lookup(&levels, 101);
        assert!(!result.found);
    }

    #[test]
    fn test_lookup_finds_first_match() {
        let lookup = PlaintextLevelLookup::new(test_config());
        let mut levels = make_levels();
        // Add duplicate price (shouldn't happen in practice, but test first-match)
        levels[5] = PlaintextPriceLevel { price: 100, bid_volume: 0, ask_volume: 10, is_active: true };

        let result = lookup.lookup(&levels, 100);
        assert!(result.found);
        assert_eq!(result.matching_idx, Some(0)); // First match
    }

    // --- Crossing lookup ---

    #[test]
    fn test_crossing_bid_finds_asks() {
        let lookup = PlaintextLevelLookup::new(test_config());
        let levels = make_levels();

        // Buy @ 102: should cross ask levels at 100, 101, 102
        let result = lookup.lookup_crossing(&levels, 102, true);
        assert!(result.found);
        assert_eq!(result.matching_idx, Some(0)); // First crossing
        let crossings: usize = result.match_flags.iter().filter(|&&f| f).count();
        assert_eq!(crossings, 3); // 100, 101, 102
    }

    #[test]
    fn test_crossing_sell_finds_bids() {
        let lookup = PlaintextLevelLookup::new(test_config());
        let levels = make_bid_levels();

        // Sell @ 104: should cross bid levels at 105, 104
        let result = lookup.lookup_crossing(&levels, 104, false);
        assert!(result.found);
        let crossings: usize = result.match_flags.iter().filter(|&&f| f).count();
        assert_eq!(crossings, 2); // 105, 104
    }

    #[test]
    fn test_crossing_no_cross() {
        let lookup = PlaintextLevelLookup::new(test_config());
        let levels = make_levels();

        // Buy @ 99: all asks are at 100+, no crossing
        let result = lookup.lookup_crossing(&levels, 99, true);
        assert!(!result.found);
        assert_eq!(result.matching_idx, None);
    }

    #[test]
    fn test_crossing_exact_boundary() {
        let lookup = PlaintextLevelLookup::new(test_config());
        let levels = make_levels();

        // Buy @ 100: should cross exactly 1 level (100)
        let result = lookup.lookup_crossing(&levels, 100, true);
        assert!(result.found);
        let crossings: usize = result.match_flags.iter().filter(|&&f| f).count();
        assert_eq!(crossings, 1);
    }

    #[test]
    fn test_count_crossings() {
        let lookup = PlaintextLevelLookup::new(test_config());
        let levels = make_levels();

        assert_eq!(lookup.count_crossings(&levels, 105, true), 4);
        assert_eq!(lookup.count_crossings(&levels, 100, true), 1);
        assert_eq!(lookup.count_crossings(&levels, 99, true), 0);
    }

    // --- Broadcast pipeline ---

    #[test]
    fn test_broadcast_plaintext() {
        let pipe = BroadcastPipeline::new(4096, 256);
        let result = pipe.broadcast_plaintext(42);
        assert_eq!(result[0], 42);
        assert_eq!(result[255], 42);
        assert_eq!(result[256], 0);
        assert_eq!(result.len(), 4096);
    }

    #[test]
    fn test_broadcast_masks() {
        let pipe = BroadcastPipeline::new(4096, 256);
        let masks = pipe.compute_broadcast_masks();
        assert_eq!(pipe.num_rounds(), 8); // log2(256) = 8
        assert_eq!(masks.len(), 8);

        // First mask: enables slot 1 only
        assert_eq!(masks[0][0], 0);
        assert_eq!(masks[0][1], 1);
        assert_eq!(masks[0][2], 0);

        // Second mask: enables slots 2-3
        assert_eq!(masks[1][0], 0);
        assert_eq!(masks[1][1], 0);
        assert_eq!(masks[1][2], 1);
        assert_eq!(masks[1][3], 1);
        assert_eq!(masks[1][4], 0);
    }

    #[test]
    fn test_broadcast_small() {
        let pipe = BroadcastPipeline::new(16, 4);
        assert_eq!(pipe.num_rounds(), 2); // log2(4) = 2
        let masks = pipe.compute_broadcast_masks();
        assert_eq!(masks.len(), 2);
    }

    #[test]
    fn test_broadcast_single() {
        let pipe = BroadcastPipeline::new(16, 1);
        assert_eq!(pipe.num_rounds(), 0); // No broadcast needed
    }

    // --- Edge cases ---

    #[test]
    fn test_lookup_empty_levels() {
        let lookup = PlaintextLevelLookup::new(test_config());
        let levels = vec![PlaintextPriceLevel::empty(); 8];

        let result = lookup.lookup(&levels, 100);
        assert!(!result.found);

        let result = lookup.lookup_crossing(&levels, 100, true);
        assert!(!result.found);
    }

    #[test]
    fn test_lookup_zero_price() {
        let lookup = PlaintextLevelLookup::new(test_config());
        let mut levels = vec![PlaintextPriceLevel::empty(); 4];
        levels[0] = PlaintextPriceLevel { price: 0, bid_volume: 0, ask_volume: 10, is_active: true };

        let result = lookup.lookup(&levels, 0);
        assert!(result.found);
        assert_eq!(result.matching_idx, Some(0));
    }

    #[test]
    fn test_cost_estimate() {
        let lookup = PlaintextLevelLookup::new(test_config());
        let cost = lookup.cost_estimate();
        assert_eq!(cost.estimated_latency_us, 540);
    }

    // --- Frontier 2A: 4096-level scaling tests ---

    fn config_4096() -> RestingBookConfig {
        RestingBookConfig {
            max_levels: 4096,
            max_depth: 4096,
            ..Default::default()
        }
    }

    fn make_dense_ask_levels(num_levels: usize, base_price: u64) -> Vec<PlaintextPriceLevel> {
        (0..num_levels)
            .map(|i| PlaintextPriceLevel {
                price: base_price + i as u64,
                bid_volume: 0,
                ask_volume: 10 + (i as u64 % 50),
                is_active: true,
            })
            .collect()
    }

    fn make_dense_bid_levels(num_levels: usize, base_price: u64) -> Vec<PlaintextPriceLevel> {
        (0..num_levels)
            .map(|i| PlaintextPriceLevel {
                price: base_price + (num_levels - 1 - i) as u64,
                bid_volume: 10 + (i as u64 % 50),
                ask_volume: 0,
                is_active: true,
            })
            .collect()
    }

    #[test]
    fn test_4096_levels_buy_crosses_all() {
        let lookup = PlaintextLevelLookup::new(config_4096());
        let levels = make_dense_ask_levels(4096, 1000);

        // Buy at price 5095 (= 1000 + 4095): crosses all 4096 levels
        let result = lookup.lookup_crossing(&levels, 5095, true);
        assert!(result.found);
        let crossings = result.match_flags.iter().filter(|&&f| f).count();
        assert_eq!(crossings, 4096);
    }

    #[test]
    fn test_4096_levels_buy_crosses_half() {
        let lookup = PlaintextLevelLookup::new(config_4096());
        let levels = make_dense_ask_levels(4096, 1000);

        // Buy at price 3047 (= 1000 + 2047): crosses levels 0..2048
        let result = lookup.lookup_crossing(&levels, 3047, true);
        assert!(result.found);
        let crossings = result.match_flags.iter().filter(|&&f| f).count();
        assert_eq!(crossings, 2048);
    }

    #[test]
    fn test_4096_levels_buy_crosses_none() {
        let lookup = PlaintextLevelLookup::new(config_4096());
        let levels = make_dense_ask_levels(4096, 1000);

        // Buy at price 999: no crossing (all asks at 1000+)
        let result = lookup.lookup_crossing(&levels, 999, true);
        assert!(!result.found);
        let crossings = result.match_flags.iter().filter(|&&f| f).count();
        assert_eq!(crossings, 0);
    }

    #[test]
    fn test_4096_levels_sell_crosses_partial() {
        let lookup = PlaintextLevelLookup::new(config_4096());
        let levels = make_dense_bid_levels(4096, 1000);

        // Sell at price 4000: crosses bids at 4000..5095 (1096 levels)
        let result = lookup.lookup_crossing(&levels, 4000, false);
        assert!(result.found);
        let crossings = result.match_flags.iter().filter(|&&f| f).count();
        assert_eq!(crossings, 1096);
    }

    #[test]
    fn test_4096_levels_sparse_active() {
        let lookup = PlaintextLevelLookup::new(config_4096());

        // Only every 10th level is active (409 active out of 4096)
        let levels: Vec<PlaintextPriceLevel> = (0..4096)
            .map(|i| {
                if i % 10 == 0 {
                    PlaintextPriceLevel {
                        price: 1000 + i as u64,
                        bid_volume: 0,
                        ask_volume: 25,
                        is_active: true,
                    }
                } else {
                    PlaintextPriceLevel::empty()
                }
            })
            .collect();

        // Buy at 3000: should cross active levels from 1000 to 3000
        // That's prices 1000, 1010, 1020, ..., 3000 → 201 levels
        let result = lookup.lookup_crossing(&levels, 3000, true);
        assert!(result.found);
        let crossings = result.match_flags.iter().filter(|&&f| f).count();
        assert_eq!(crossings, 201);
    }

    #[test]
    fn test_4096_levels_count_crossings_boundary() {
        let lookup = PlaintextLevelLookup::new(config_4096());
        let levels = make_dense_ask_levels(4096, 1000);

        // Exact boundary: buy at 1000 crosses exactly 1 level
        assert_eq!(lookup.count_crossings(&levels, 1000, true), 1);
        // Buy at 1001 crosses 2 levels
        assert_eq!(lookup.count_crossings(&levels, 1001, true), 2);
        // Buy at 5095 (max) crosses all 4096
        assert_eq!(lookup.count_crossings(&levels, 5095, true), 4096);
    }

    #[test]
    fn test_broadcast_4096() {
        let pipe = BroadcastPipeline::new(8192, 4096);
        assert_eq!(pipe.num_rounds(), 12); // log2(4096) = 12
        let result = pipe.broadcast_plaintext(42);
        assert_eq!(result[0], 42);
        assert_eq!(result[4095], 42);
        assert_eq!(result[4096], 0);
    }
}

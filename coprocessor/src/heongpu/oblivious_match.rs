//! Oblivious Matching Engine — Fixed-Depth Evaluation Loop
//!
//! Implements the core matching algorithm for encrypted resting orders.
//! Under FHE, branching on encrypted values is impossible, so matching
//! must evaluate ALL levels with fixed, data-independent access patterns.
//!
//! # Algorithm
//!
//! ```text
//! For each level i in 0..MAX_DEPTH:
//!     crosses_i = (incoming_price >= level[i].price) AND level[i].is_active
//!     fill_i    = select(crosses_i, min(remaining, level[i].volume), 0)
//!     remaining = remaining - fill_i
//!     level[i].volume = level[i].volume - fill_i
//! ```
//!
//! The loop ALWAYS runs MAX_DEPTH iterations, even if remaining == 0
//! after the first fill. This is mandatory for FHE correctness.
//!
//! # Cost Model
//!
//! Per level: 1 comparison + 1 AND + 1 min + 1 select + 2 subs
//! Using measured HEonGPU per-op costs (GH200):
//! - MUL: 83µs, ADD/SUB: 5µs, Compare(Chebyshev): 320µs, Select: 170µs, Min: 490µs
//!
//! For MAX_DEPTH=16: estimated ~16ms total (optimistic, parallel streams)
//!
//! # Dual Implementation
//!
//! - `PlaintextObliviousMatch`: reference implementation for algorithm testing
//! - `EncryptedOps`: production implementation wrapping `ComparisonOperator` + `BfvOperator`
//! - `ObliviousOps` trait: abstraction allowing the same algorithm on both

use std::sync::Arc;
use super::resting_book::{PlaintextPriceLevel, RestingBookConfig};
use super::context::BfvContext;
use super::keys::{RelinKey, GaloisKey, PublicKey};
use super::ciphertext::{EncryptedInt, EncryptedBool};
use super::operators::BfvOperator;
use super::comparison::ComparisonOperator;

// ---------------------------------------------------------------------------
// Cost Estimation
// ---------------------------------------------------------------------------

/// Cost estimate for an oblivious matching operation.
///
/// Tracks the number of each FHE operation type to enable
/// latency projection from measured per-op benchmarks.
#[derive(Debug, Clone, Default)]
pub struct CostEstimate {
    /// Number of ciphertext-ciphertext multiplications
    pub ct_muls: usize,
    /// Number of ciphertext additions/subtractions
    pub ct_adds: usize,
    /// Number of comparison operations (ge/le)
    pub comparisons: usize,
    /// Number of conditional select operations
    pub selects: usize,
    /// Number of min operations
    pub mins: usize,
    /// Number of plaintext multiplications
    pub pt_muls: usize,
    /// Estimated latency in microseconds
    pub estimated_latency_us: u64,
}

impl CostEstimate {
    /// Compute estimated latency from measured HEonGPU per-op costs.
    ///
    /// Based on GH200 benchmarks (Phase 5, batched 8 streams):
    /// - MUL: 83µs, ADD: 5µs, Compare(Chebyshev): 320µs
    /// - Select: 170µs (1 MUL + 1 SUB + 1 ADD)
    /// - Min: 490µs (comparison + select)
    pub fn compute_latency(&mut self) {
        const MUL_US: u64 = 83;
        const ADD_US: u64 = 5;
        const COMPARE_US: u64 = 320;
        const SELECT_US: u64 = 170;
        const MIN_US: u64 = 490;

        self.estimated_latency_us = self.ct_muls as u64 * MUL_US
            + self.ct_adds as u64 * ADD_US
            + self.comparisons as u64 * COMPARE_US
            + self.selects as u64 * SELECT_US
            + self.mins as u64 * MIN_US;
    }

    /// Estimate cost for a given max_depth.
    ///
    /// Per level: 1 comparison + 1 AND (MUL) + 1 min + 1 select + 2 subs
    pub fn for_depth(max_depth: usize) -> Self {
        let mut est = Self {
            comparisons: max_depth,
            ct_muls: max_depth,      // AND = multiply by bool
            mins: max_depth,
            selects: max_depth,
            ct_adds: max_depth * 2,  // remaining -= fill, level.volume -= fill
            pt_muls: 0,
            estimated_latency_us: 0,
        };
        est.compute_latency();
        est
    }
}

// ---------------------------------------------------------------------------
// ObliviousOps trait
// ---------------------------------------------------------------------------

/// Trait for oblivious operations on either plaintext or encrypted values.
///
/// All methods return `Result<T>` to accommodate FHE operations that can fail
/// (e.g., GPU errors, out-of-memory). Plaintext implementations always return `Ok`.
///
/// Implementations:
/// - `PlaintextOps`: for algorithm testing (always succeeds)
/// - `EncryptedOps`: for production FHE (wraps `ComparisonOperator` + `BfvOperator`)
pub trait ObliviousOps {
    type Value;
    type Bool;

    /// Greater than or equal: a >= b
    fn ge(&self, a: &Self::Value, b: &Self::Value) -> super::Result<Self::Bool>;
    /// Less than or equal: a <= b
    fn le(&self, a: &Self::Value, b: &Self::Value) -> super::Result<Self::Bool>;
    /// Minimum of two values
    fn min(&self, a: &Self::Value, b: &Self::Value) -> super::Result<Self::Value>;
    /// Conditional select: if cond then a else b
    fn select(&self, cond: &Self::Bool, a: &Self::Value, b: &Self::Value) -> super::Result<Self::Value>;
    /// Subtract: a - b (saturating for plaintext)
    fn sub(&self, a: &Self::Value, b: &Self::Value) -> super::Result<Self::Value>;
    /// Logical AND
    fn and(&self, a: &Self::Bool, b: &Self::Bool) -> super::Result<Self::Bool>;
    /// Zero value
    fn zero(&self) -> super::Result<Self::Value>;
}

/// Plaintext implementation of ObliviousOps.
pub struct PlaintextOps;

impl ObliviousOps for PlaintextOps {
    type Value = u64;
    type Bool = bool;

    fn ge(&self, a: &u64, b: &u64) -> super::Result<bool> { Ok(a >= b) }
    fn le(&self, a: &u64, b: &u64) -> super::Result<bool> { Ok(a <= b) }
    fn min(&self, a: &u64, b: &u64) -> super::Result<u64> { Ok((*a).min(*b)) }
    fn select(&self, cond: &bool, a: &u64, b: &u64) -> super::Result<u64> {
        Ok(if *cond { *a } else { *b })
    }
    fn sub(&self, a: &u64, b: &u64) -> super::Result<u64> { Ok(a.saturating_sub(*b)) }
    fn and(&self, a: &bool, b: &bool) -> super::Result<bool> { Ok(*a && *b) }
    fn zero(&self) -> super::Result<u64> { Ok(0) }
}

// ---------------------------------------------------------------------------
// EncryptedOps — FHE implementation of ObliviousOps
// ---------------------------------------------------------------------------

/// FHE implementation of ObliviousOps using HEonGPU.
///
/// Wraps `ComparisonOperator` (ge, le, min, select) and `BfvOperator` (sub, add, mul)
/// to execute the oblivious matching algorithm on encrypted ciphertexts.
///
/// # Construction
///
/// Requires BFV context, keys, and a public key for encrypting the zero constant:
/// ```ignore
/// let ops = EncryptedOps::new(ctx, relin_key, galois_key, &public_key, 8)?;
/// ```
pub struct EncryptedOps {
    comparator: Arc<ComparisonOperator>,
    operator: BfvOperator,
    encrypted_zero: EncryptedInt,
}

impl EncryptedOps {
    /// Create a new EncryptedOps with all required keys.
    ///
    /// `num_streams` controls CUDA stream parallelism for batched comparisons.
    /// `public_key` is used to pre-encrypt a zero constant.
    pub fn new(
        ctx: Arc<BfvContext>,
        relin_key: Arc<RelinKey>,
        galois_key: Arc<GaloisKey>,
        public_key: &PublicKey,
        num_streams: usize,
    ) -> super::Result<Self> {
        let comparator = Arc::new(
            ComparisonOperator::new(ctx.clone(), relin_key.clone(), num_streams)?
        );
        let operator = BfvOperator::with_keys(ctx, relin_key, galois_key);
        let encrypted_zero = EncryptedInt::encrypt_single(public_key, 0)?;
        Ok(Self { comparator, operator, encrypted_zero })
    }

    /// Get a reference to the underlying comparator.
    pub fn comparator(&self) -> &ComparisonOperator {
        &self.comparator
    }

    /// Get a reference to the underlying operator.
    pub fn operator(&self) -> &BfvOperator {
        &self.operator
    }
}

impl ObliviousOps for EncryptedOps {
    type Value = EncryptedInt;
    type Bool = EncryptedBool;

    fn ge(&self, a: &EncryptedInt, b: &EncryptedInt) -> super::Result<EncryptedBool> {
        self.comparator.ge(a, b)
    }

    fn le(&self, a: &EncryptedInt, b: &EncryptedInt) -> super::Result<EncryptedBool> {
        self.comparator.le(a, b)
    }

    fn min(&self, a: &EncryptedInt, b: &EncryptedInt) -> super::Result<EncryptedInt> {
        self.comparator.min(a, b)
    }

    fn select(&self, cond: &EncryptedBool, a: &EncryptedInt, b: &EncryptedInt) -> super::Result<EncryptedInt> {
        self.comparator.select(cond, a, b)
    }

    fn sub(&self, a: &EncryptedInt, b: &EncryptedInt) -> super::Result<EncryptedInt> {
        self.operator.sub(a, b)
    }

    fn and(&self, a: &EncryptedBool, b: &EncryptedBool) -> super::Result<EncryptedBool> {
        // Boolean AND = multiplication (0*0=0, 0*1=0, 1*0=0, 1*1=1)
        let result = self.operator.mul(a.as_int(), b.as_int())?;
        Ok(EncryptedBool::from_encrypted_int(result))
    }

    fn zero(&self) -> super::Result<EncryptedInt> {
        self.encrypted_zero.deep_clone()
    }
}

// ---------------------------------------------------------------------------
// Match Result
// ---------------------------------------------------------------------------

/// Result of an oblivious match operation.
#[derive(Debug, Clone)]
pub struct MatchResult {
    /// Total volume filled across all levels
    pub total_filled: u64,
    /// Volume remaining after matching
    pub remaining: u64,
    /// Per-level fill details: (level_index, fill_amount)
    pub level_fills: Vec<(usize, u64)>,
    /// Number of levels walked (always == max_depth)
    pub depth_walked: usize,
    /// Cost estimate for equivalent FHE operations
    pub cost: CostEstimate,
}

// ---------------------------------------------------------------------------
// Plaintext Oblivious Match Engine
// ---------------------------------------------------------------------------

/// Plaintext oblivious matching engine.
///
/// Reference implementation of the fixed-depth evaluation loop.
/// Results must match `naive_match` for correctness verification.
pub struct PlaintextObliviousMatch {
    config: RestingBookConfig,
}

impl PlaintextObliviousMatch {
    pub fn new(config: RestingBookConfig) -> Self {
        Self { config }
    }

    /// Execute oblivious matching of an incoming order against resting levels.
    ///
    /// For a buy: crosses when `incoming_price >= ask_level_price`.
    /// For a sell: crosses when `incoming_price <= bid_level_price`.
    ///
    /// CRITICAL: This loop has FIXED depth (max_depth iterations).
    /// Every iteration executes the same operations regardless of fills.
    pub fn match_against_levels(
        &self,
        levels: &mut [PlaintextPriceLevel],
        incoming_price: u64,
        incoming_volume: u64,
        is_incoming_bid: bool,
    ) -> MatchResult {
        let ops = PlaintextOps;
        let max_depth = self.config.max_depth.min(levels.len());
        let mut remaining = incoming_volume;
        let mut level_fills = Vec::new();
        let cost = CostEstimate::for_depth(max_depth);

        for i in 0..max_depth {
            let level = &levels[i];

            // Step 1: Does this level cross? (comparison + AND)
            // In FHE: comparison on encrypted values + AND with encrypted is_active
            // In plaintext: short-circuit is fine (same result, different code path)
            let crosses = if is_incoming_bid {
                let price_ok = ops.ge(&incoming_price, &level.price).unwrap();
                let active_and_has_vol = ops.and(&level.is_active, &(level.ask_volume > 0)).unwrap();
                ops.and(&price_ok, &active_and_has_vol).unwrap()
            } else {
                let price_ok = ops.le(&incoming_price, &level.price).unwrap();
                let active_and_has_vol = ops.and(&level.is_active, &(level.bid_volume > 0)).unwrap();
                ops.and(&price_ok, &active_and_has_vol).unwrap()
            };

            // Step 2: Compute potential fill (min)
            let available = if is_incoming_bid {
                level.ask_volume
            } else {
                level.bid_volume
            };
            let potential_fill = ops.min(&remaining, &available).unwrap();

            // Step 3: Oblivious select: fill if crosses, else 0
            let zero = ops.zero().unwrap();
            let fill = ops.select(&crosses, &potential_fill, &zero).unwrap();

            // Step 4: Update state (always execute, fill may be 0)
            remaining = ops.sub(&remaining, &fill).unwrap();
            if fill > 0 {
                if is_incoming_bid {
                    levels[i].ask_volume -= fill;
                } else {
                    levels[i].bid_volume -= fill;
                }
                // Deactivate if both sides empty
                if levels[i].bid_volume == 0 && levels[i].ask_volume == 0 {
                    levels[i].is_active = false;
                }
                level_fills.push((i, fill));
            }
        }

        MatchResult {
            total_filled: incoming_volume.saturating_sub(remaining),
            remaining,
            level_fills,
            depth_walked: max_depth,
            cost,
        }
    }

    /// Naive branching matcher for correctness verification.
    ///
    /// Uses early exit (not possible in FHE). Results must match
    /// the oblivious version for all inputs.
    pub fn naive_match(
        levels: &[PlaintextPriceLevel],
        incoming_price: u64,
        incoming_volume: u64,
        is_incoming_bid: bool,
        max_depth: usize,
    ) -> (u64, Vec<(usize, u64)>) {
        let mut remaining = incoming_volume;
        let mut fills = Vec::new();
        let depth = max_depth.min(levels.len());

        for i in 0..depth {
            if remaining == 0 {
                break; // Early exit (NOT possible in FHE)
            }

            let level = &levels[i];
            let crosses = if is_incoming_bid {
                level.is_active && level.ask_volume > 0 && incoming_price >= level.price
            } else {
                level.is_active && level.bid_volume > 0 && incoming_price <= level.price
            };

            if !crosses {
                continue;
            }

            let available = if is_incoming_bid {
                level.ask_volume
            } else {
                level.bid_volume
            };
            let fill = remaining.min(available);
            remaining -= fill;
            fills.push((i, fill));
        }

        (incoming_volume.saturating_sub(remaining), fills)
    }
}

// ---------------------------------------------------------------------------
// Encrypted Oblivious Match Engine (SIMD-parallel)
// ---------------------------------------------------------------------------

/// Result of an encrypted SIMD oblivious match.
///
/// Contains encrypted outputs from the SIMD-parallel matching pipeline.
/// The coprocessor decrypts `total_crossing_volume` to determine fill allocation,
/// then uses `crossing_flags` and `eligible_volumes` for per-level fills.
pub struct EncryptedMatchResult2 {
    /// SIMD-packed crossing flags: slot i = 1 if level i crosses and is active
    pub crossing_flags: EncryptedBool,
    /// SIMD-packed eligible volumes: slot i = volume_i if crossing, else 0
    pub eligible_volumes: EncryptedInt,
    /// Total crossing volume across all levels (scalar in slot 0)
    pub total_crossing_volume: EncryptedInt,
}

/// Encrypted SIMD-parallel oblivious matching engine.
///
/// Uses the SIMD pipeline to match an incoming order against all resting
/// book levels in a single pass (no sequential iterations).
///
/// # Pipeline (depth budget for comparison context [60,40,40,40,40,60])
///
/// | Step | Operation | Depth |
/// |------|-----------|-------|
/// | 1 | Broadcast incoming price | 0 (rotations only) |
/// | 2 | ge/le across all SIMD slots | 3 (Chebyshev) |
/// | 3 | AND with is_active mask | 4 |
/// | 4 | MUL crossing_flags × volumes | 5 (at depth limit) |
/// | 5 | Rotate-and-add sum | 5 (adds only) |
///
/// # Trust Model
///
/// The coprocessor holds the secret key and can decrypt the total
/// crossing volume to determine fill allocation. This avoids the
/// depth explosion of sequential matching (each iteration adds depth 5).
pub struct EncryptedObliviousMatch {
    lookup: super::simd_level_lookup::EncryptedLevelLookup,
    config: RestingBookConfig,
}

impl EncryptedObliviousMatch {
    /// Create a new encrypted oblivious match engine.
    ///
    /// # Arguments
    /// - `ctx`: BFV context (comparison context recommended for depth 5)
    /// - `relin_key`: relinearization key
    /// - `galois_key`: Galois key for SIMD rotations
    /// - `config`: resting book configuration
    /// - `num_streams`: CUDA stream count for parallelism
    pub fn new(
        ctx: Arc<BfvContext>,
        relin_key: Arc<RelinKey>,
        galois_key: Arc<GaloisKey>,
        config: RestingBookConfig,
        num_streams: usize,
    ) -> super::Result<Self> {
        let lookup = super::simd_level_lookup::EncryptedLevelLookup::new(
            ctx, relin_key, galois_key, config.clone(), num_streams,
        )?;
        Ok(Self { lookup, config })
    }

    /// Match an incoming order against SIMD-packed resting book levels.
    ///
    /// Returns encrypted crossing flags, eligible volumes, and total volume.
    /// The coprocessor should decrypt `total_crossing_volume` to determine
    /// whether the order can be fully filled or needs partial allocation.
    ///
    /// # Arguments
    /// - `book_prices`: SIMD-packed level prices (slot i = price of level i)
    /// - `book_volumes`: SIMD-packed level volumes (bid or ask depending on `is_bid`)
    /// - `book_active`: SIMD-packed active flags (0 or 1)
    /// - `incoming_price`: encrypted scalar price in slot 0
    /// - `is_bid`: true = buy order (ge comparison), false = sell order (le)
    pub fn match_incoming(
        &self,
        book_prices: &EncryptedInt,
        book_volumes: &EncryptedInt,
        book_active: &EncryptedInt,
        incoming_price: &EncryptedInt,
        is_bid: bool,
    ) -> super::Result<EncryptedMatchResult2> {
        // Steps 1-3: BROADCAST + COMPARE + MASK → crossing flags (depth 4)
        let crossing_flags = self.lookup.lookup_crossing(
            book_prices, book_active, incoming_price, is_bid,
        )?;

        // Step 4: Extract eligible volumes = crossing_flags × volumes (depth 5)
        let eligible_volumes = self.lookup.extract_crossing_volumes(
            &crossing_flags, book_volumes,
        )?;

        // Step 5: Reduce sum via rotate-and-add → total in slot 0 (depth 5, adds only)
        let total_crossing_volume = self.lookup.simd_reduce_sum(&eligible_volumes)?;

        Ok(EncryptedMatchResult2 {
            crossing_flags,
            eligible_volumes,
            total_crossing_volume,
        })
    }

    /// BSGS match: Frontier 2A SIMD masked computation pipeline.
    ///
    /// Uses BSGS polynomial (exact for |diff| ≤ 15) instead of Chebyshev (±3).
    /// Skips the AND mask with active flags (inactive levels have volume=0).
    ///
    /// # Depth: 6 total (requires `BfvParams::for_ranged_comparison()`)
    ///
    /// | Step | Depth |
    /// |------|-------|
    /// | Broadcast | 0 |
    /// | BSGS ge/le | 5 |
    /// | MUL × volumes | 6 |
    /// | Reduce sum | 6 (adds only) |
    ///
    /// # Accuracy
    /// Exact for all price differences ≤ 15 per bucket. Since orders are
    /// quantized to fit within the BSGS range, this covers production usage.
    pub fn match_incoming_bsgs(
        &self,
        book_prices: &EncryptedInt,
        book_volumes: &EncryptedInt,
        incoming_price: &EncryptedInt,
        is_bid: bool,
    ) -> super::Result<EncryptedMatchResult2> {
        // Steps 1-4: BSGS crossing + volume extraction (depth 6)
        let (crossing_flags, eligible_volumes) = self.lookup.masked_computation_bsgs(
            book_prices, book_volumes, incoming_price, is_bid,
        )?;

        // Step 5: Reduce sum via rotate-and-add → total in slot 0
        let total_crossing_volume = self.lookup.simd_reduce_sum(&eligible_volumes)?;

        Ok(EncryptedMatchResult2 {
            crossing_flags,
            eligible_volumes,
            total_crossing_volume,
        })
    }

    /// Get the underlying lookup engine (for direct access to broadcast, etc.)
    pub fn lookup(&self) -> &super::simd_level_lookup::EncryptedLevelLookup {
        &self.lookup
    }

    /// Get the config.
    pub fn config(&self) -> &RestingBookConfig {
        &self.config
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::resting_book::RestingBookConfig;

    fn test_config() -> RestingBookConfig {
        RestingBookConfig {
            max_levels: 16,
            max_depth: 8,
            ..Default::default()
        }
    }

    fn make_ask_levels() -> Vec<PlaintextPriceLevel> {
        let mut levels = vec![PlaintextPriceLevel::empty(); 8];
        levels[0] = PlaintextPriceLevel { price: 100, bid_volume: 0, ask_volume: 50, is_active: true };
        levels[1] = PlaintextPriceLevel { price: 101, bid_volume: 0, ask_volume: 30, is_active: true };
        levels[2] = PlaintextPriceLevel { price: 102, bid_volume: 0, ask_volume: 80, is_active: true };
        levels[3] = PlaintextPriceLevel { price: 103, bid_volume: 0, ask_volume: 40, is_active: true };
        levels
    }

    fn make_bid_levels() -> Vec<PlaintextPriceLevel> {
        let mut levels = vec![PlaintextPriceLevel::empty(); 8];
        levels[0] = PlaintextPriceLevel { price: 105, bid_volume: 60, ask_volume: 0, is_active: true };
        levels[1] = PlaintextPriceLevel { price: 104, bid_volume: 40, ask_volume: 0, is_active: true };
        levels[2] = PlaintextPriceLevel { price: 103, bid_volume: 25, ask_volume: 0, is_active: true };
        levels
    }

    // --- Correctness vs naive ---

    #[test]
    fn test_oblivious_matches_naive_full_fill() {
        let engine = PlaintextObliviousMatch::new(test_config());
        let mut levels = make_ask_levels();
        let levels_copy = levels.clone();

        // Buy 200 @ 105: should fill 50+30+80+40 = 200
        let result = engine.match_against_levels(&mut levels, 105, 200, true);

        let (naive_filled, naive_fills) = PlaintextObliviousMatch::naive_match(
            &levels_copy, 105, 200, true, 8,
        );

        assert_eq!(result.total_filled, naive_filled);
        assert_eq!(result.total_filled, 200);
        assert_eq!(result.remaining, 0);
        // Verify fill amounts match
        for (of, nf) in result.level_fills.iter().zip(naive_fills.iter()) {
            assert_eq!(of, nf);
        }
    }

    #[test]
    fn test_oblivious_matches_naive_partial_fill() {
        let engine = PlaintextObliviousMatch::new(test_config());
        let mut levels = make_ask_levels();
        let levels_copy = levels.clone();

        // Buy 60 @ 101: fills 50 @ 100, 10 @ 101
        let result = engine.match_against_levels(&mut levels, 101, 60, true);

        let (naive_filled, _) = PlaintextObliviousMatch::naive_match(
            &levels_copy, 101, 60, true, 8,
        );

        assert_eq!(result.total_filled, naive_filled);
        assert_eq!(result.total_filled, 60);
        assert_eq!(result.remaining, 0);
        assert_eq!(result.level_fills, vec![(0, 50), (1, 10)]);
    }

    #[test]
    fn test_oblivious_matches_naive_no_cross() {
        let engine = PlaintextObliviousMatch::new(test_config());
        let mut levels = make_ask_levels();
        let levels_copy = levels.clone();

        // Buy 100 @ 99: no levels cross (all asks >= 100)
        let result = engine.match_against_levels(&mut levels, 99, 100, true);

        let (naive_filled, _) = PlaintextObliviousMatch::naive_match(
            &levels_copy, 99, 100, true, 8,
        );

        assert_eq!(result.total_filled, naive_filled);
        assert_eq!(result.total_filled, 0);
        assert_eq!(result.remaining, 100);
        assert!(result.level_fills.is_empty());
    }

    #[test]
    fn test_oblivious_matches_naive_exact_fill() {
        let engine = PlaintextObliviousMatch::new(test_config());
        let mut levels = make_ask_levels();
        let levels_copy = levels.clone();

        // Buy exactly 50 @ 100: fills exactly one level
        let result = engine.match_against_levels(&mut levels, 100, 50, true);

        let (naive_filled, _) = PlaintextObliviousMatch::naive_match(
            &levels_copy, 100, 50, true, 8,
        );

        assert_eq!(result.total_filled, naive_filled);
        assert_eq!(result.total_filled, 50);
        assert_eq!(result.level_fills, vec![(0, 50)]);
        // Level should be deactivated (no ask volume left, no bid volume)
        assert!(!levels[0].is_active);
    }

    // --- Fixed-depth guarantee ---

    #[test]
    fn test_fixed_depth_always_walks_max_depth() {
        let engine = PlaintextObliviousMatch::new(test_config());
        let mut levels = make_ask_levels();

        // Even when fully filled after first level, depth_walked == max_depth
        let result = engine.match_against_levels(&mut levels, 100, 10, true);
        assert_eq!(result.depth_walked, 8);

        // Verify cost matches depth
        let expected_cost = CostEstimate::for_depth(8);
        assert_eq!(result.cost.comparisons, expected_cost.comparisons);
        assert_eq!(result.cost.mins, expected_cost.mins);
    }

    // --- Cost model ---

    #[test]
    fn test_cost_estimate_depth_16() {
        let cost = CostEstimate::for_depth(16);
        assert_eq!(cost.comparisons, 16);
        assert_eq!(cost.ct_muls, 16);
        assert_eq!(cost.mins, 16);
        assert_eq!(cost.selects, 16);
        assert_eq!(cost.ct_adds, 32);
        // Estimated latency should be reasonable (< 100ms)
        assert!(cost.estimated_latency_us > 0);
        assert!(cost.estimated_latency_us < 100_000);
    }

    #[test]
    fn test_cost_estimate_depth_1() {
        let cost = CostEstimate::for_depth(1);
        assert_eq!(cost.comparisons, 1);
        // Single level: ~1ms
        assert!(cost.estimated_latency_us < 2_000);
    }

    // --- Sell side ---

    #[test]
    fn test_sell_crosses_bids() {
        let engine = PlaintextObliviousMatch::new(test_config());
        let mut levels = make_bid_levels();
        let levels_copy = levels.clone();

        // Sell 100 @ 103: matches bids at 105 (60) + 104 (40) = 100
        let result = engine.match_against_levels(&mut levels, 103, 100, false);

        let (naive_filled, _) = PlaintextObliviousMatch::naive_match(
            &levels_copy, 103, 100, false, 8,
        );

        assert_eq!(result.total_filled, naive_filled);
        assert_eq!(result.total_filled, 100);
        assert_eq!(result.remaining, 0);
    }

    // --- Edge cases ---

    #[test]
    fn test_match_empty_book() {
        let engine = PlaintextObliviousMatch::new(test_config());
        let mut levels = vec![PlaintextPriceLevel::empty(); 8];
        let result = engine.match_against_levels(&mut levels, 100, 50, true);
        assert_eq!(result.total_filled, 0);
        assert_eq!(result.remaining, 50);
    }

    #[test]
    fn test_match_zero_incoming_volume() {
        let engine = PlaintextObliviousMatch::new(test_config());
        let mut levels = make_ask_levels();
        let result = engine.match_against_levels(&mut levels, 105, 0, true);
        assert_eq!(result.total_filled, 0);
        assert_eq!(result.remaining, 0);
        assert!(result.level_fills.is_empty());
    }

    // --- PlaintextOps trait verification ---

    // --- Frontier 2A: 4096-level oblivious match tests ---

    #[test]
    fn test_oblivious_4096_levels_full_fill() {
        let config = RestingBookConfig {
            max_levels: 4096,
            max_depth: 4096,
            ..Default::default()
        };
        let engine = PlaintextObliviousMatch::new(config);

        // 4096 ask levels at prices 1000..5095, volume=10 each
        let mut levels: Vec<PlaintextPriceLevel> = (0..4096)
            .map(|i| PlaintextPriceLevel {
                price: 1000 + i as u64,
                bid_volume: 0,
                ask_volume: 10,
                is_active: true,
            })
            .collect();

        // Buy 100 @ 1009: crosses 10 levels (1000..1009), fills 100 exactly
        let result = engine.match_against_levels(&mut levels, 1009, 100, true);
        assert_eq!(result.total_filled, 100);
        assert_eq!(result.remaining, 0);
        assert_eq!(result.level_fills.len(), 10);

        // Verify fills: 10 per level across levels 0-9
        for (idx, vol) in &result.level_fills {
            assert_eq!(*vol, 10);
            assert!(*idx < 10);
        }
    }

    #[test]
    fn test_oblivious_4096_levels_partial_fill() {
        let config = RestingBookConfig {
            max_levels: 4096,
            max_depth: 4096,
            ..Default::default()
        };
        let engine = PlaintextObliviousMatch::new(config);

        let mut levels: Vec<PlaintextPriceLevel> = (0..4096)
            .map(|i| PlaintextPriceLevel {
                price: 1000 + i as u64,
                bid_volume: 0,
                ask_volume: 5,
                is_active: true,
            })
            .collect();

        // Buy 30 @ 2000: crosses 1001 levels, but only fills 30
        let result = engine.match_against_levels(&mut levels, 2000, 30, true);
        assert_eq!(result.total_filled, 30);
        assert_eq!(result.remaining, 0);
        // Fills 6 levels: 5+5+5+5+5+5 = 30
        assert_eq!(result.level_fills.len(), 6);
    }

    #[test]
    fn test_oblivious_4096_levels_greedy_priority() {
        let config = RestingBookConfig {
            max_levels: 4096,
            max_depth: 4096,
            ..Default::default()
        };
        let engine = PlaintextObliviousMatch::new(config);

        // Levels with varying volumes
        let mut levels: Vec<PlaintextPriceLevel> = (0..4096)
            .map(|i| {
                if i < 10 {
                    PlaintextPriceLevel {
                        price: 1000 + i as u64,
                        bid_volume: 0,
                        ask_volume: 100,
                        is_active: true,
                    }
                } else {
                    PlaintextPriceLevel::empty()
                }
            })
            .collect();

        // Buy 250 @ 1009: fills first 3 levels (100+100+50)
        let result = engine.match_against_levels(&mut levels, 1009, 250, true);
        assert_eq!(result.total_filled, 250);
        assert_eq!(result.remaining, 0);
        assert_eq!(result.level_fills, vec![(0, 100), (1, 100), (2, 50)]);

        // Verify remaining volume: level 2 has 50 left, levels 3-9 untouched
        assert_eq!(levels[0].ask_volume, 0);
        assert_eq!(levels[1].ask_volume, 0);
        assert_eq!(levels[2].ask_volume, 50);
        assert_eq!(levels[3].ask_volume, 100);
    }

    #[test]
    fn test_oblivious_4096_always_walks_max_depth() {
        let config = RestingBookConfig {
            max_levels: 4096,
            max_depth: 4096,
            ..Default::default()
        };
        let engine = PlaintextObliviousMatch::new(config);

        // Only first level active, rest empty
        let mut levels = vec![PlaintextPriceLevel::empty(); 4096];
        levels[0] = PlaintextPriceLevel {
            price: 1000,
            bid_volume: 0,
            ask_volume: 10,
            is_active: true,
        };

        let result = engine.match_against_levels(&mut levels, 1000, 5, true);
        assert_eq!(result.total_filled, 5);
        assert_eq!(result.depth_walked, 4096); // Always walks ALL levels
    }

    // --- PlaintextOps trait verification ---

    #[test]
    fn test_plaintext_ops_returns_ok() {
        let ops = PlaintextOps;
        assert_eq!(ops.ge(&10, &5).unwrap(), true);
        assert_eq!(ops.ge(&5, &10).unwrap(), false);
        assert_eq!(ops.le(&5, &10).unwrap(), true);
        assert_eq!(ops.min(&3, &7).unwrap(), 3);
        assert_eq!(ops.select(&true, &10, &20).unwrap(), 10);
        assert_eq!(ops.select(&false, &10, &20).unwrap(), 20);
        assert_eq!(ops.sub(&10, &3).unwrap(), 7);
        assert_eq!(ops.sub(&3, &10).unwrap(), 0); // saturating
        assert_eq!(ops.and(&true, &true).unwrap(), true);
        assert_eq!(ops.and(&true, &false).unwrap(), false);
        assert_eq!(ops.zero().unwrap(), 0);
    }
}

//! Encrypted Resting Book — Fixed-Capacity Price Level Array
//!
//! Data structures for Phase 2 of the encrypted orderbook: resting orders
//! that persist across batch clearing windows.
//!
//! # Design Constraints
//!
//! Under FHE, you cannot:
//! - Branch on encrypted values
//! - Conditionally resize arrays
//! - Short-circuit loops
//!
//! Every operation must touch predictable, data-independent locations.
//! This module uses fixed-capacity arrays where ALL levels are scanned
//! on every operation.
//!
//! # Architecture
//!
//! ```text
//! Incoming Order
//!     │
//!     ├─ [SIMD Level Lookup] Find matching level (~540µs on GPU)
//!     │
//!     ├─ [Oblivious Match] Walk MAX_DEPTH levels (~10-85ms on GPU)
//!     │   ├─ Fully filled: settle
//!     │   └─ Remaining → bucket auction
//!     │
//!     └─ [Bucket Auction] Existing SimdMatcher (~38ms on GPU)
//!         ├─ Matched: settle
//!         └─ Unmatched + should_rest(): insert here
//! ```
//!
//! # Two-Tier Types
//!
//! - `PlaintextPriceLevel` / `PlaintextRestingBook`: algorithm testing without GPU
//! - `EncryptedPriceLevel` / `EncryptedRestingBook`: type stubs for GPU implementation

use std::time::Duration;
use crate::config::buckets::BucketParams;
use super::ciphertext::{EncryptedInt, EncryptedBool};

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Fallback behavior when resting book latency exceeds threshold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FallbackMode {
    /// Phase 2a: resting book is passive write-only storage.
    /// Orders are stored but not actively matched against.
    PassiveStorage,
    /// Disable resting book entirely; all orders go to bucket auction.
    Disabled,
}

/// Configuration for the HEonGPU encrypted resting book.
///
/// Controls capacity limits, latency thresholds, and fallback behavior.
#[derive(Debug, Clone)]
pub struct RestingBookConfig {
    /// Maximum number of encrypted price levels (fixed at deploy time).
    /// Must fit in SIMD slots: max 4096 for N=8192.
    /// Recommended: 256 for Phase 2a, 512 for Phase 2b.
    pub max_levels: usize,

    /// Maximum depth to walk during oblivious matching.
    /// Controls the fixed-depth evaluation loop.
    /// Recommended: 16 for most markets, 32 for deep books.
    pub max_depth: usize,

    /// Maximum matching latency before triggering fallback (ms).
    /// If 3 consecutive operations exceed this, switch to fallback_mode.
    pub max_match_latency_ms: u64,

    /// Maximum insert latency before triggering fallback (ms).
    pub max_insert_latency_ms: u64,

    /// Fallback mode when latency thresholds are exceeded.
    pub fallback_mode: FallbackMode,

    /// Maximum time a resting order can idle without clearing involvement.
    pub max_idle: Duration,

    /// Maximum number of clearing cycles an order can survive.
    pub max_clearings: u32,

    /// Bucket params (shared with bucket auction config).
    pub bucket_params: BucketParams,
}

impl Default for RestingBookConfig {
    fn default() -> Self {
        Self {
            max_levels: 256,
            max_depth: 16,
            max_match_latency_ms: 200,
            max_insert_latency_ms: 50,
            fallback_mode: FallbackMode::PassiveStorage,
            max_idle: Duration::from_secs(3600),
            max_clearings: 100,
            bucket_params: BucketParams::default(),
        }
    }
}

// ---------------------------------------------------------------------------
// Plaintext types (for algorithm testing without GPU)
// ---------------------------------------------------------------------------

/// Plaintext price level for simulation/testing.
///
/// Mirrors `EncryptedPriceLevel` with plaintext values.
/// Tracks aggregate volume per level (Option A from roadmap).
#[derive(Debug, Clone)]
pub struct PlaintextPriceLevel {
    /// Price at this level
    pub price: u64,
    /// Total resting bid volume at this price
    pub bid_volume: u64,
    /// Total resting ask volume at this price
    pub ask_volume: u64,
    /// Whether this level is active (has any volume)
    pub is_active: bool,
}

impl PlaintextPriceLevel {
    /// Create an empty (inactive) price level.
    pub fn empty() -> Self {
        Self {
            price: 0,
            bid_volume: 0,
            ask_volume: 0,
            is_active: false,
        }
    }

    /// Create an active price level at the given price.
    pub fn new(price: u64) -> Self {
        Self {
            price,
            bid_volume: 0,
            ask_volume: 0,
            is_active: true,
        }
    }

    /// Total volume (bid + ask) at this level.
    pub fn total_volume(&self) -> u64 {
        self.bid_volume + self.ask_volume
    }
}

/// Result of plaintext oblivious matching.
#[derive(Debug, Clone)]
pub struct PlaintextMatchResult {
    /// Total volume filled across all levels
    pub total_filled: u64,
    /// Remaining unfilled volume (goes to bucket auction or rests)
    pub remaining: u64,
    /// Per-level fill amounts: (level_index, fill_amount)
    pub fills: Vec<(usize, u64)>,
    /// Number of levels walked (always == max_depth)
    pub depth_walked: usize,
}

/// Resting book statistics.
#[derive(Debug, Clone)]
pub struct RestingBookStats {
    pub num_active_levels: usize,
    pub max_levels: usize,
    pub total_bid_volume: u64,
    pub total_ask_volume: u64,
    pub best_bid_price: Option<u64>,
    pub best_ask_price: Option<u64>,
    pub spread: Option<u64>,
}

/// Plaintext resting book for simulation/testing.
///
/// Fixed-capacity array of price levels with aggregate-only tracking.
/// Every operation scans ALL levels for data-independent access patterns.
pub struct PlaintextRestingBook {
    /// Fixed-size array of price levels
    levels: Vec<PlaintextPriceLevel>,
    /// Index of the best (highest) bid level
    best_bid_idx: usize,
    /// Index of the best (lowest) ask level
    best_ask_idx: usize,
    /// Number of active levels
    num_active: usize,
    /// Configuration
    config: RestingBookConfig,
}

impl PlaintextRestingBook {
    /// Create a new resting book with all levels empty.
    pub fn new(config: RestingBookConfig) -> Self {
        let max_levels = config.max_levels;
        Self {
            levels: vec![PlaintextPriceLevel::empty(); max_levels],
            best_bid_idx: 0,
            best_ask_idx: max_levels, // sentinel: no asks
            num_active: 0,
            config,
        }
    }

    /// Insert volume at a price level. O(MAX_LEVELS) scan.
    ///
    /// Scans ALL levels to find existing price or first empty slot.
    /// The full scan is mandatory under FHE (no early return).
    ///
    /// Returns the level index where volume was placed, or None if full.
    pub fn insert(&mut self, price: u64, volume: u64, is_bid: bool) -> Option<usize> {
        // Phase 1: Scan ALL levels (data-independent)
        let mut match_idx: Option<usize> = None;
        let mut empty_idx: Option<usize> = None;

        for i in 0..self.config.max_levels {
            if self.levels[i].is_active && self.levels[i].price == price && match_idx.is_none() {
                match_idx = Some(i);
            }
            if !self.levels[i].is_active && empty_idx.is_none() {
                empty_idx = Some(i);
            }
        }

        // Phase 2: Apply insert at chosen index
        let target = match_idx.or(empty_idx)?;

        if match_idx.is_some() {
            // Existing level: add volume
            if is_bid {
                self.levels[target].bid_volume += volume;
            } else {
                self.levels[target].ask_volume += volume;
            }
        } else {
            // New level: initialize
            self.levels[target] = PlaintextPriceLevel::new(price);
            if is_bid {
                self.levels[target].bid_volume = volume;
            } else {
                self.levels[target].ask_volume = volume;
            }
            self.num_active += 1;
        }

        self.update_best_indices();
        Some(target)
    }

    /// Find the level index matching a given price. O(MAX_LEVELS) scan.
    pub fn find_level(&self, price: u64) -> Option<usize> {
        let mut result: Option<usize> = None;
        for i in 0..self.config.max_levels {
            if self.levels[i].is_active && self.levels[i].price == price {
                result = Some(i);
            }
        }
        result
    }

    /// Cancel (remove) volume from a specific level.
    ///
    /// Returns the actually cancelled amount (clamped to available).
    pub fn cancel(&mut self, level_idx: usize, volume: u64, is_bid: bool) -> u64 {
        if level_idx >= self.config.max_levels || !self.levels[level_idx].is_active {
            return 0;
        }

        let level = &mut self.levels[level_idx];
        let available = if is_bid { level.bid_volume } else { level.ask_volume };
        let cancelled = volume.min(available);

        if is_bid {
            level.bid_volume -= cancelled;
        } else {
            level.ask_volume -= cancelled;
        }

        // Deactivate if both volumes are zero
        if level.bid_volume == 0 && level.ask_volume == 0 {
            level.is_active = false;
            level.price = 0;
            self.num_active -= 1;
        }

        self.update_best_indices();
        cancelled
    }

    /// Compact the level array: move active levels to the front.
    ///
    /// After compaction, levels[0..num_active] are active and
    /// levels[num_active..] are empty. This is periodic maintenance.
    pub fn compact(&mut self) {
        let mut write_idx = 0;
        for read_idx in 0..self.config.max_levels {
            if self.levels[read_idx].is_active {
                if write_idx != read_idx {
                    self.levels[write_idx] = self.levels[read_idx].clone();
                    self.levels[read_idx] = PlaintextPriceLevel::empty();
                }
                write_idx += 1;
            }
        }
        self.update_best_indices();
    }

    /// Get all levels as a slice.
    pub fn levels(&self) -> &[PlaintextPriceLevel] {
        &self.levels
    }

    /// Get all levels as a mutable slice.
    pub fn levels_mut(&mut self) -> &mut [PlaintextPriceLevel] {
        &mut self.levels
    }

    /// Get the config.
    pub fn config(&self) -> &RestingBookConfig {
        &self.config
    }

    /// Get the number of active levels.
    pub fn num_active(&self) -> usize {
        self.num_active
    }

    /// Compute statistics for this resting book.
    pub fn stats(&self) -> RestingBookStats {
        let mut total_bid = 0u64;
        let mut total_ask = 0u64;
        let mut best_bid: Option<u64> = None;
        let mut best_ask: Option<u64> = None;

        for level in &self.levels {
            if !level.is_active {
                continue;
            }
            total_bid += level.bid_volume;
            total_ask += level.ask_volume;

            if level.bid_volume > 0 {
                match best_bid {
                    None => best_bid = Some(level.price),
                    Some(bp) if level.price > bp => best_bid = Some(level.price),
                    _ => {}
                }
            }
            if level.ask_volume > 0 {
                match best_ask {
                    None => best_ask = Some(level.price),
                    Some(ap) if level.price < ap => best_ask = Some(level.price),
                    _ => {}
                }
            }
        }

        let spread = match (best_bid, best_ask) {
            (Some(b), Some(a)) if a > b => Some(a - b),
            _ => None,
        };

        RestingBookStats {
            num_active_levels: self.num_active,
            max_levels: self.config.max_levels,
            total_bid_volume: total_bid,
            total_ask_volume: total_ask,
            best_bid_price: best_bid,
            best_ask_price: best_ask,
            spread,
        }
    }

    /// Update best bid/ask indices after any mutation.
    fn update_best_indices(&mut self) {
        let mut best_bid: Option<(usize, u64)> = None;
        let mut best_ask: Option<(usize, u64)> = None;

        for i in 0..self.config.max_levels {
            let level = &self.levels[i];
            if !level.is_active {
                continue;
            }
            if level.bid_volume > 0 {
                match best_bid {
                    None => best_bid = Some((i, level.price)),
                    Some((_, bp)) if level.price > bp => best_bid = Some((i, level.price)),
                    _ => {}
                }
            }
            if level.ask_volume > 0 {
                match best_ask {
                    None => best_ask = Some((i, level.price)),
                    Some((_, ap)) if level.price < ap => best_ask = Some((i, level.price)),
                    _ => {}
                }
            }
        }

        self.best_bid_idx = best_bid.map_or(0, |(i, _)| i);
        self.best_ask_idx = best_ask.map_or(self.config.max_levels, |(i, _)| i);
    }
}

// ---------------------------------------------------------------------------
// Encrypted type stubs (struct definitions only — no GPU method impls)
// ---------------------------------------------------------------------------

/// Encrypted price level using HEonGPU BFV ciphertexts.
///
/// Each field is an individually encrypted value. When packed into SIMD
/// (via `simd_level_lookup`), all prices go into one ciphertext, all
/// bid_volumes into another, etc.
///
/// NOTE: Cannot be instantiated without GPU. Exists to define the type
/// signature that the GPU implementation will use.
pub struct EncryptedPriceLevel {
    /// Encrypted price
    pub encrypted_price: EncryptedInt,
    /// Encrypted total bid volume
    pub encrypted_bid_volume: EncryptedInt,
    /// Encrypted total ask volume
    pub encrypted_ask_volume: EncryptedInt,
    /// Encrypted active flag (1 = active, 0 = empty)
    pub encrypted_is_active: EncryptedBool,
}

/// Encrypted resting book with fixed-capacity level array.
///
/// Operations are defined in `oblivious_match` and `simd_level_lookup` modules.
/// All algorithm testing uses `PlaintextRestingBook`.
pub struct EncryptedRestingBook {
    /// Fixed-capacity array of encrypted price levels
    pub levels: Vec<EncryptedPriceLevel>,
    /// Encrypted index of best bid
    pub encrypted_best_bid_idx: EncryptedInt,
    /// Encrypted index of best ask
    pub encrypted_best_ask_idx: EncryptedInt,
    /// Encrypted count of active levels
    pub encrypted_num_active: EncryptedInt,
    /// Configuration (plaintext, not encrypted)
    pub config: RestingBookConfig,
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> RestingBookConfig {
        RestingBookConfig {
            max_levels: 32,
            max_depth: 8,
            ..Default::default()
        }
    }

    // --- Insert tests ---

    #[test]
    fn test_insert_new_level() {
        let mut book = PlaintextRestingBook::new(test_config());
        let idx = book.insert(100, 50, true);
        assert!(idx.is_some());
        let i = idx.unwrap();
        assert!(book.levels[i].is_active);
        assert_eq!(book.levels[i].price, 100);
        assert_eq!(book.levels[i].bid_volume, 50);
        assert_eq!(book.levels[i].ask_volume, 0);
        assert_eq!(book.num_active(), 1);
    }

    #[test]
    fn test_insert_existing_level() {
        let mut book = PlaintextRestingBook::new(test_config());
        book.insert(100, 50, true);
        let idx = book.insert(100, 30, true);
        assert!(idx.is_some());
        let i = idx.unwrap();
        assert_eq!(book.levels[i].bid_volume, 80);
        assert_eq!(book.num_active(), 1); // Still one level
    }

    #[test]
    fn test_insert_bid_and_ask_same_level() {
        let mut book = PlaintextRestingBook::new(test_config());
        book.insert(100, 50, true);
        book.insert(100, 30, false);
        let i = book.find_level(100).unwrap();
        assert_eq!(book.levels[i].bid_volume, 50);
        assert_eq!(book.levels[i].ask_volume, 30);
        assert_eq!(book.num_active(), 1);
    }

    #[test]
    fn test_insert_full_book_returns_none() {
        let config = RestingBookConfig {
            max_levels: 4,
            max_depth: 4,
            ..Default::default()
        };
        let mut book = PlaintextRestingBook::new(config);
        assert!(book.insert(100, 10, true).is_some());
        assert!(book.insert(101, 10, true).is_some());
        assert!(book.insert(102, 10, true).is_some());
        assert!(book.insert(103, 10, true).is_some());
        // Book is full
        assert!(book.insert(104, 10, true).is_none());
    }

    // --- Cancel tests ---

    #[test]
    fn test_cancel_volume() {
        let mut book = PlaintextRestingBook::new(test_config());
        let i = book.insert(100, 50, true).unwrap();
        let cancelled = book.cancel(i, 20, true);
        assert_eq!(cancelled, 20);
        assert_eq!(book.levels[i].bid_volume, 30);
        assert!(book.levels[i].is_active);
    }

    #[test]
    fn test_cancel_full_deactivates() {
        let mut book = PlaintextRestingBook::new(test_config());
        let i = book.insert(100, 50, true).unwrap();
        let cancelled = book.cancel(i, 50, true);
        assert_eq!(cancelled, 50);
        assert!(!book.levels[i].is_active);
        assert_eq!(book.num_active(), 0);
    }

    #[test]
    fn test_cancel_clamps_to_available() {
        let mut book = PlaintextRestingBook::new(test_config());
        let i = book.insert(100, 50, true).unwrap();
        let cancelled = book.cancel(i, 999, true);
        assert_eq!(cancelled, 50);
    }

    #[test]
    fn test_cancel_nonexistent_level() {
        let mut book = PlaintextRestingBook::new(test_config());
        let cancelled = book.cancel(0, 50, true);
        assert_eq!(cancelled, 0);
    }

    // --- Find tests ---

    #[test]
    fn test_find_level_hit() {
        let mut book = PlaintextRestingBook::new(test_config());
        book.insert(100, 50, true);
        book.insert(200, 30, false);
        assert_eq!(book.find_level(100), Some(0));
        assert_eq!(book.find_level(200), Some(1));
    }

    #[test]
    fn test_find_level_miss() {
        let mut book = PlaintextRestingBook::new(test_config());
        book.insert(100, 50, true);
        assert_eq!(book.find_level(999), None);
    }

    // --- Best bid/ask tracking ---

    #[test]
    fn test_best_bid_ask_tracking() {
        let mut book = PlaintextRestingBook::new(test_config());
        book.insert(100, 50, true);
        book.insert(105, 30, true);
        book.insert(110, 20, false);
        book.insert(115, 40, false);

        let stats = book.stats();
        assert_eq!(stats.best_bid_price, Some(105));
        assert_eq!(stats.best_ask_price, Some(110));
        assert_eq!(stats.spread, Some(5));
    }

    // --- Compact test ---

    #[test]
    fn test_compact() {
        let mut book = PlaintextRestingBook::new(test_config());
        book.insert(100, 10, true);
        book.insert(200, 20, true);
        book.insert(300, 30, true);

        // Cancel middle level
        let mid = book.find_level(200).unwrap();
        book.cancel(mid, 20, true);
        assert_eq!(book.num_active(), 2);

        // Before compact: gap in the middle
        book.compact();

        // After compact: levels[0] and levels[1] are active, rest empty
        assert!(book.levels[0].is_active);
        assert!(book.levels[1].is_active);
        assert!(!book.levels[2].is_active);
        assert_eq!(book.num_active(), 2);
    }

    // --- Stats test ---

    #[test]
    fn test_empty_book_stats() {
        let book = PlaintextRestingBook::new(test_config());
        let stats = book.stats();
        assert_eq!(stats.num_active_levels, 0);
        assert_eq!(stats.max_levels, 32);
        assert_eq!(stats.total_bid_volume, 0);
        assert_eq!(stats.total_ask_volume, 0);
        assert_eq!(stats.best_bid_price, None);
        assert_eq!(stats.best_ask_price, None);
        assert_eq!(stats.spread, None);
    }

    #[test]
    fn test_stats_volumes() {
        let mut book = PlaintextRestingBook::new(test_config());
        book.insert(100, 50, true);
        book.insert(105, 30, true);
        book.insert(110, 20, false);

        let stats = book.stats();
        assert_eq!(stats.num_active_levels, 3);
        assert_eq!(stats.total_bid_volume, 80);
        assert_eq!(stats.total_ask_volume, 20);
    }
}

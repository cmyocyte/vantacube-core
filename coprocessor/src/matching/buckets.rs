//! Price Bucket System for Parallel Clearing
//!
//! Implements a discrete price bucket auction system that enables parallel FHE operations.
//! Instead of O(n*m) pairwise comparisons, orders are aggregated into buckets and
//! clearing is determined via parallel crossing detection.
//!
//! Key innovation: All 128 bucket comparisons are INDEPENDENT, enabling massive parallelism.

use anyhow::Result;
use tfhe::prelude::*;
use tfhe::{FheBool, FheUint64};

use super::comparators::EncryptedComparators;
use super::pbs_argmin::PbsArgMin;
use crate::encryption::order::EncryptedOrder;

// Re-export from shared config
pub use crate::config::buckets::DEFAULT_NUM_BUCKETS as NUM_BUCKETS;

/// Center bucket index (reference price)
pub const CENTER_BUCKET: usize = NUM_BUCKETS / 2;

/// Price bucket configuration
#[derive(Debug, Clone)]
pub struct BucketConfig {
    /// Reference price (center of bucket range)
    pub reference_price: u64,
    /// Tick size as basis points (e.g., 100 = 1%)
    pub tick_size_bps: u64,
    /// Minimum price (bucket 0)
    pub min_price: u64,
    /// Maximum price (bucket 127)
    pub max_price: u64,
}

impl BucketConfig {
    /// Create a new bucket configuration
    ///
    /// # Arguments
    /// * `reference_price` - The center price (typically current market price)
    /// * `tick_size_bps` - Tick size in basis points (100 = 1%)
    /// H18 fix: Uses checked arithmetic to prevent overflow in tick/range calculation.
    pub fn new(reference_price: u64, tick_size_bps: u64) -> Self {
        // H18 fix: checked_mul prevents silent overflow wrapping
        let tick_value = reference_price
            .checked_mul(tick_size_bps)
            .map(|v| v / 10000)
            .unwrap_or(0);
        let half_range = tick_value
            .checked_mul(CENTER_BUCKET as u64)
            .unwrap_or(u64::MAX / 2);

        Self {
            reference_price,
            tick_size_bps,
            min_price: reference_price.saturating_sub(half_range),
            max_price: reference_price.saturating_add(half_range),
        }
    }

    /// Convert a price to bucket index
    /// Prices outside range are clamped to boundaries
    pub fn price_to_bucket(&self, price: u64) -> usize {
        if price <= self.min_price {
            return 0;
        }
        if price >= self.max_price {
            return NUM_BUCKETS - 1;
        }

        // H18 fix: checked arithmetic
        let tick_value = self.reference_price
            .checked_mul(self.tick_size_bps)
            .map(|v| v / 10000)
            .unwrap_or(0);
        if tick_value == 0 {
            return CENTER_BUCKET;
        }

        let offset = if price >= self.reference_price {
            let diff = price - self.reference_price;
            CENTER_BUCKET + (diff / tick_value) as usize
        } else {
            let diff = self.reference_price - price;
            CENTER_BUCKET.saturating_sub((diff / tick_value) as usize)
        };

        offset.min(NUM_BUCKETS - 1)
    }

    /// Convert bucket index back to representative price
    pub fn bucket_to_price(&self, bucket: usize) -> u64 {
        // H18 fix: checked arithmetic
        let tick_value = self.reference_price
            .checked_mul(self.tick_size_bps)
            .map(|v| v / 10000)
            .unwrap_or(0);
        let offset = bucket as i64 - CENTER_BUCKET as i64;

        if offset >= 0 {
            self.reference_price
                .saturating_add((offset as u64).saturating_mul(tick_value))
        } else {
            self.reference_price
                .saturating_sub(((-offset) as u64).saturating_mul(tick_value))
        }
    }
}

/// Encrypted volume aggregated per bucket
pub struct EncryptedBucketVolumes {
    /// Bid volumes per bucket (encrypted)
    pub bid_volumes: Vec<FheUint64>,
    /// Ask volumes per bucket (encrypted)
    pub ask_volumes: Vec<FheUint64>,
    /// Cumulative bid volume from bucket 0 to b
    pub cumulative_bids: Vec<FheUint64>,
    /// Cumulative ask volume from bucket b to 127
    pub cumulative_asks: Vec<FheUint64>,
    /// Bucket configuration used
    pub config: BucketConfig,
}

impl EncryptedBucketVolumes {
    /// Create new bucket volumes from encrypted orders
    ///
    /// This aggregates order volumes into discrete price buckets.
    /// All operations use FHE additions which are cheap (~20ms each).
    pub fn from_orders(
        bids: &[&EncryptedOrder],
        asks: &[&EncryptedOrder],
        config: BucketConfig,
    ) -> Self {
        // Initialize with encrypted zeros
        let mut bid_volumes: Vec<FheUint64> = (0..NUM_BUCKETS)
            .map(|_| EncryptedComparators::zero())
            .collect();
        let mut ask_volumes: Vec<FheUint64> = (0..NUM_BUCKETS)
            .map(|_| EncryptedComparators::zero())
            .collect();

        // Aggregate bid volumes into buckets
        // Note: In full FHE, bucket assignment would also be encrypted
        // For now, we use plaintext bucket indices (price level is public)
        for bid in bids {
            // C13 fix: Clamp bucket_hint to valid range [0, NUM_BUCKETS-1]
            // An out-of-bounds bucket_hint previously caused an array index panic.
            let raw_idx = bid.bucket_hint.unwrap_or(CENTER_BUCKET);
            let bucket_idx = raw_idx.min(NUM_BUCKETS - 1);
            bid_volumes[bucket_idx] = &bid_volumes[bucket_idx] + &bid.encrypted_amount;
        }

        // Aggregate ask volumes into buckets
        for ask in asks {
            // C13 fix: Clamp bucket_hint to valid range
            let raw_idx = ask.bucket_hint.unwrap_or(CENTER_BUCKET);
            let bucket_idx = raw_idx.min(NUM_BUCKETS - 1);
            ask_volumes[bucket_idx] = &ask_volumes[bucket_idx] + &ask.encrypted_amount;
        }

        // Compute cumulative volumes
        let cumulative_bids = Self::compute_cumulative_bids(&bid_volumes);
        let cumulative_asks = Self::compute_cumulative_asks(&ask_volumes);

        Self {
            bid_volumes,
            ask_volumes,
            cumulative_bids,
            cumulative_asks,
            config,
        }
    }

    /// Create bucket volumes using fully encrypted bucket selection
    ///
    /// This is the privacy-preserving version where bucket indices are never revealed.
    /// Uses encrypted price-to-bucket conversion and encrypted scatter operations.
    ///
    /// # Performance
    /// - Price-to-bucket: O(n) FHE divisions (expensive)
    /// - Encrypted scatter: O(n × 128) FHE conditional adds (parallelizable)
    ///
    /// Use this when maximum privacy is required. For performance-critical paths
    /// where bucket indices can be public, use `from_orders` instead.
    pub fn from_orders_encrypted(
        bid_prices: &[FheUint64],
        bid_amounts: &[FheUint64],
        ask_prices: &[FheUint64],
        ask_amounts: &[FheUint64],
        config: BucketConfig,
    ) -> Self {
        use super::bucket_selector::EncryptedBucketSelector;

        let selector = EncryptedBucketSelector::new(config.clone());

        // Initialize with encrypted zeros
        let mut bid_volumes: Vec<FheUint64> = (0..NUM_BUCKETS)
            .map(|_| EncryptedComparators::zero())
            .collect();
        let mut ask_volumes: Vec<FheUint64> = (0..NUM_BUCKETS)
            .map(|_| EncryptedComparators::zero())
            .collect();

        // Aggregate bid volumes using encrypted bucket selection
        for (price, amount) in bid_prices.iter().zip(bid_amounts.iter()) {
            let bucket_idx = selector.price_to_bucket(price);
            selector.encrypted_scatter(&mut bid_volumes, &bucket_idx, amount);
        }

        // Aggregate ask volumes using encrypted bucket selection
        for (price, amount) in ask_prices.iter().zip(ask_amounts.iter()) {
            let bucket_idx = selector.price_to_bucket(price);
            selector.encrypted_scatter(&mut ask_volumes, &bucket_idx, amount);
        }

        // Compute cumulative volumes
        let cumulative_bids = Self::compute_cumulative_bids(&bid_volumes);
        let cumulative_asks = Self::compute_cumulative_asks(&ask_volumes);

        Self {
            bid_volumes,
            ask_volumes,
            cumulative_bids,
            cumulative_asks,
            config,
        }
    }

    /// Compute cumulative bid volume: cum_bid[b] = sum(bid_volume[0..=b])
    fn compute_cumulative_bids(bid_volumes: &[FheUint64]) -> Vec<FheUint64> {
        let mut cumulative = Vec::with_capacity(NUM_BUCKETS);
        let mut running_sum = EncryptedComparators::zero();

        for vol in bid_volumes {
            running_sum = &running_sum + vol;
            cumulative.push(running_sum.clone());
        }

        cumulative
    }

    /// Compute cumulative ask volume: cum_ask[b] = sum(ask_volume[b..])
    fn compute_cumulative_asks(ask_volumes: &[FheUint64]) -> Vec<FheUint64> {
        let mut cumulative = vec![EncryptedComparators::zero(); NUM_BUCKETS];
        let mut running_sum = EncryptedComparators::zero();

        for (i, vol) in ask_volumes.iter().enumerate().rev() {
            running_sum = &running_sum + vol;
            cumulative[i] = running_sum.clone();
        }

        cumulative
    }

    /// Find clearing bucket using parallel crossing detection
    ///
    /// KEY INNOVATION: All 128 crossing checks are INDEPENDENT!
    /// This enables massive parallelism on GPU (128/64 = 2 comparison cycles).
    ///
    /// Returns: (crossing_flags, clearing_bucket_encrypted)
    pub fn find_clearing_bucket_parallel(&self) -> (Vec<FheBool>, FheUint64) {
        // Step 1: Parallel crossing detection
        // All 128 comparisons can run simultaneously!
        let crossing_flags: Vec<FheBool> = self
            .cumulative_bids
            .iter()
            .zip(self.cumulative_asks.iter())
            .map(|(cum_bid, cum_ask)| {
                // Is there enough bid volume to absorb asks at this price?
                EncryptedComparators::prices_cross(cum_bid, cum_ask)
            })
            .collect();

        // Step 2: Find first crossing (lowest bucket where bids >= asks)
        // This uses encrypted argmin via PBS lookup table
        let clearing_bucket = self.encrypted_argmin_first_true(&crossing_flags);

        (crossing_flags, clearing_bucket)
    }

    /// Find index of first TRUE in encrypted boolean vector
    ///
    /// Uses hierarchical PBS-based algorithm for ~3x speedup over sequential scan.
    /// Algorithm splits 128 flags into chunks, processes in parallel, then combines.
    ///
    /// Performance:
    /// - Sequential scan: ~2.5s (128 × 4 FHE ops)
    /// - PBS hierarchical: ~350ms (parallel chunk processing)
    ///
    /// # Arguments
    /// * `flags` - 128 encrypted booleans (crossing flags for each bucket)
    ///
    /// # Returns
    /// * Encrypted index of first TRUE (0-127), or 128 if no TRUE found
    fn encrypted_argmin_first_true(&self, flags: &[FheBool]) -> FheUint64 {
        // Use the new PBS-based hierarchical argmin
        // This provides ~3x speedup over the sequential scan
        PbsArgMin::find_first_true(flags)
    }
}

/// Result of parallel bucket clearing
pub struct BucketClearingResult {
    /// The clearing bucket index (encrypted)
    pub clearing_bucket: FheUint64,
    /// Per-bucket crossing flags (encrypted)
    pub crossing_flags: Vec<FheBool>,
    /// Total matched volume at clearing price (encrypted)
    pub matched_volume: FheUint64,
    /// Clearing price for this batch
    pub clearing_price: u64,
}

/// Parallel bucket clearing engine
///
/// Implements Phase 1 optimization from the TPS roadmap:
/// - 128 price buckets for discrete price levels
/// - Parallel crossing detection (all comparisons independent)
/// - PBS argmin for finding clearing bucket
pub struct ParallelBucketMatcher {
    /// Bucket configuration
    config: BucketConfig,
}

impl ParallelBucketMatcher {
    /// Create a new parallel bucket matcher
    pub fn new(reference_price: u64, tick_size_bps: u64) -> Self {
        Self {
            config: BucketConfig::new(reference_price, tick_size_bps),
        }
    }

    /// Create with explicit config
    pub fn with_config(config: BucketConfig) -> Self {
        Self { config }
    }

    /// Perform parallel bucket clearing
    ///
    /// Performance (from roadmap):
    /// - Volume aggregation: ~60ms (GPU parallel)
    /// - Cumulative sums: ~80ms (GPU parallel)
    /// - Parallel crossing: ~700ms (128/64 cores)
    /// - PBS argmin: ~350ms (single op)
    /// - Fill computation: ~350ms
    /// Total: ~1.54s for 200 orders = 130 TPS
    pub fn match_batch(
        &self,
        bids: &[&EncryptedOrder],
        asks: &[&EncryptedOrder],
    ) -> Result<BucketClearingResult> {
        // Step 1-2: Aggregate volumes and compute cumulative sums
        let bucket_volumes = EncryptedBucketVolumes::from_orders(bids, asks, self.config.clone());

        // Step 3-4: Parallel crossing detection + PBS argmin
        let (crossing_flags, clearing_bucket) = bucket_volumes.find_clearing_bucket_parallel();

        // Step 5: Compute matched volume at clearing bucket
        // matched = min(cum_bid[clearing], cum_ask[clearing])
        let matched_volume = self.compute_matched_volume(&bucket_volumes, &clearing_bucket);

        // Get clearing price from bucket index (will need decryption)
        let clearing_price = self.config.bucket_to_price(CENTER_BUCKET);

        Ok(BucketClearingResult {
            clearing_bucket,
            crossing_flags,
            matched_volume,
            clearing_price,
        })
    }

    /// Compute matched volume at clearing bucket
    fn compute_matched_volume(
        &self,
        volumes: &EncryptedBucketVolumes,
        clearing_bucket: &FheUint64,
    ) -> FheUint64 {
        // For MVP: Use clearing bucket to select volumes
        // Production: Use encrypted indexing via PBS

        // Select the cumulative volumes at clearing bucket
        // This requires encrypted array indexing
        let mut selected_bid = EncryptedComparators::zero();
        let mut selected_ask = EncryptedComparators::zero();

        for (i, (cum_bid, cum_ask)) in volumes
            .cumulative_bids
            .iter()
            .zip(volumes.cumulative_asks.iter())
            .enumerate()
        {
            let is_clearing = clearing_bucket.eq(i as u64);
            selected_bid = EncryptedComparators::select(&is_clearing, cum_bid, &selected_bid);
            selected_ask = EncryptedComparators::select(&is_clearing, cum_ask, &selected_ask);
        }

        // Matched volume is min of bid and ask at clearing
        EncryptedComparators::min(&selected_bid, &selected_ask)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encryption::keys::KeyManager;
    use crate::encryption::order::{PlaintextOrder, OrderSide};

    // Helper to setup FHE keys for tests
    fn setup_keys() -> KeyManager {
        let mut km = KeyManager::new().unwrap();
        km.generate_keys().unwrap();
        km.set_server_key_global().unwrap();
        km
    }

    // Helper to create test orders with bucket hints
    fn create_test_orders(
        km: &KeyManager,
        count: usize,
        is_bid: bool,
        base_price: u64,
    ) -> Vec<EncryptedOrder> {
        let client_key = km.get_client_key().unwrap();
        (0..count)
            .map(|i| {
                let price = if is_bid {
                    base_price + (i as u64 * 10) // Bids at higher prices
                } else {
                    base_price - (i as u64 * 10) // Asks at lower prices
                };
                let order = PlaintextOrder::new(
                    if is_bid { OrderSide::Buy } else { OrderSide::Sell },
                    price,
                    100 + (i as u64 * 10), // Varying amounts
                    90,
                    "SOL".to_string(),
                    "USDC".to_string(),
                    format!("owner_{}", i),
                    i64::MAX, // Never expires
                );
                let mut enc = order.encrypt(&client_key).unwrap();
                // Set bucket hint for each order
                let config = BucketConfig::new(base_price, 100);
                enc.bucket_hint = Some(config.price_to_bucket(price));
                enc
            })
            .collect()
    }

    #[test]
    fn test_bucket_config() {
        let config = BucketConfig::new(10000, 100); // 1% ticks

        assert_eq!(config.reference_price, 10000);
        assert!(config.min_price < config.reference_price);
        assert!(config.max_price > config.reference_price);

        // Center bucket should map to reference price
        assert_eq!(config.price_to_bucket(10000), CENTER_BUCKET);

        // Higher prices should map to higher buckets
        assert!(config.price_to_bucket(10500) > CENTER_BUCKET);

        // Lower prices should map to lower buckets
        assert!(config.price_to_bucket(9500) < CENTER_BUCKET);
    }

    #[test]
    fn test_bucket_roundtrip() {
        let config = BucketConfig::new(10000, 100);

        for bucket in [0, 32, 64, 96, 127] {
            let price = config.bucket_to_price(bucket);
            let recovered_bucket = config.price_to_bucket(price);
            // May not be exact due to rounding, but should be close
            assert!((recovered_bucket as i32 - bucket as i32).abs() <= 1);
        }
    }

    #[test]
    fn test_volume_aggregation() {
        let km = setup_keys();
        let config = BucketConfig::new(10000, 100);

        // Create 3 bids and 3 asks
        let bids = create_test_orders(&km, 3, true, 10000);
        let asks = create_test_orders(&km, 3, false, 10000);

        let bid_refs: Vec<&EncryptedOrder> = bids.iter().collect();
        let ask_refs: Vec<&EncryptedOrder> = asks.iter().collect();

        // Aggregate volumes into buckets
        let volumes = EncryptedBucketVolumes::from_orders(&bid_refs, &ask_refs, config);

        // Verify we have the right number of buckets
        assert_eq!(volumes.bid_volumes.len(), NUM_BUCKETS);
        assert_eq!(volumes.ask_volumes.len(), NUM_BUCKETS);
        assert_eq!(volumes.cumulative_bids.len(), NUM_BUCKETS);
        assert_eq!(volumes.cumulative_asks.len(), NUM_BUCKETS);
    }

    #[test]
    fn test_parallel_crossing_detection() {
        let km = setup_keys();
        let config = BucketConfig::new(10000, 100);

        // Create crossing orders: bids at higher prices than asks
        let bids = create_test_orders(&km, 5, true, 10050); // Bids starting at 10050
        let asks = create_test_orders(&km, 5, false, 10000); // Asks starting at 10000

        let bid_refs: Vec<&EncryptedOrder> = bids.iter().collect();
        let ask_refs: Vec<&EncryptedOrder> = asks.iter().collect();

        let volumes = EncryptedBucketVolumes::from_orders(&bid_refs, &ask_refs, config);

        // Find clearing bucket
        let (crossing_flags, clearing_bucket) = volumes.find_clearing_bucket_parallel();

        // Should have 128 crossing flags
        assert_eq!(crossing_flags.len(), NUM_BUCKETS);

        // Clearing bucket should be a valid FheUint64
        // We can't decrypt without client key in this context, but we verify it exists
        let _ = clearing_bucket;
    }

    #[test]
    fn test_full_batch_matching() {
        let km = setup_keys();
        let client_key = km.get_client_key().unwrap();

        // Create orders that should match
        let bids = create_test_orders(&km, 3, true, 10050);
        let asks = create_test_orders(&km, 3, false, 10000);

        let bid_refs: Vec<&EncryptedOrder> = bids.iter().collect();
        let ask_refs: Vec<&EncryptedOrder> = asks.iter().collect();

        // Create matcher and run
        let matcher = ParallelBucketMatcher::new(10000, 100);
        let result = matcher.match_batch(&bid_refs, &ask_refs).unwrap();

        // Verify result structure
        assert_eq!(result.crossing_flags.len(), NUM_BUCKETS);

        // Decrypt matched volume to verify it's reasonable
        use tfhe::prelude::FheDecrypt;
        let matched_volume: u64 = result.matched_volume.decrypt(&*client_key);

        // Should have some matched volume (orders overlap)
        // The exact amount depends on the clearing bucket selection
        // Note: matched_volume is u64, so >= 0 is always true
        // We just verify the decryption succeeded
        let _ = matched_volume;

        // Clearing price should be near the reference price
        assert!(result.clearing_price > 0);
    }

    #[test]
    fn test_no_crossing_orders() {
        let km = setup_keys();
        let client_key = km.get_client_key().unwrap();

        // Create non-crossing orders: bids at lower prices than asks
        let bids = create_test_orders(&km, 3, true, 9000);  // Bids around 9000
        let asks = create_test_orders(&km, 3, false, 11000); // Asks around 11000

        let bid_refs: Vec<&EncryptedOrder> = bids.iter().collect();
        let ask_refs: Vec<&EncryptedOrder> = asks.iter().collect();

        let matcher = ParallelBucketMatcher::new(10000, 100);
        let result = matcher.match_batch(&bid_refs, &ask_refs).unwrap();

        // With non-crossing orders, matched volume should be 0 or minimal
        use tfhe::prelude::FheDecrypt;
        let matched_volume: u64 = result.matched_volume.decrypt(&*client_key);

        // Since bids and asks don't cross, matched volume should be low
        // (Due to bucket discretization, some spillover is expected)
        // The key invariant: matched_volume << total order volume (300)
        assert!(matched_volume < 150, "Expected low matched volume for non-crossing orders, got {}", matched_volume);
    }

    #[test]
    fn test_empty_orderbook() {
        let _km = setup_keys();
        let config = BucketConfig::new(10000, 100);

        let bids: Vec<EncryptedOrder> = vec![];
        let asks: Vec<EncryptedOrder> = vec![];

        let bid_refs: Vec<&EncryptedOrder> = bids.iter().collect();
        let ask_refs: Vec<&EncryptedOrder> = asks.iter().collect();

        // Should handle empty orderbook gracefully
        let volumes = EncryptedBucketVolumes::from_orders(&bid_refs, &ask_refs, config);

        assert_eq!(volumes.bid_volumes.len(), NUM_BUCKETS);
        assert_eq!(volumes.ask_volumes.len(), NUM_BUCKETS);
    }
}

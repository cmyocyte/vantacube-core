//! HEonGPU Bucket Matcher
//!
//! High-performance bucket-based order matching using HEonGPU's
//! multi-stream parallelism for true GPU acceleration.
//!
//! # Performance Advantage
//!
//! | Operation | tfhe-rs (sequential) | HEonGPU (parallel) |
//! |-----------|---------------------|-------------------|
//! | 128 bucket adds | 128 × 90ms = 11.5s | ~100ms (parallel) |
//! | Prefix sum (128) | 14 levels × 64 ops = ~80s | ~1s (parallel) |
//! | Clearing detection | ~10s | ~100ms |
//! | **Total clearing** | **~100s** | **~1.5s** |

use std::sync::Arc;
use std::collections::HashMap;
use super::context::BfvContext;
use super::keys::{PublicKey, SecretKey, RelinKey};
use super::ciphertext::EncryptedInt;
use super::operators::BatchedOperator;
use super::comparison::ComparisonOperator;
use super::order::{HEonGpuOrder, OrderSide};
use super::{Result, HEonGpuError};

// Re-export the default for backward compatibility
pub use crate::config::buckets::DEFAULT_NUM_BUCKETS;

/// Bucket configuration for price mapping
///
/// All bucket-count-derived values (center, sentinel, max index) are computed
/// from `num_buckets` at runtime, enabling 128–4096 bucket configurations
/// without recompilation.
#[derive(Clone, Debug)]
pub struct BucketConfig {
    /// Reference price (center of the bucket range)
    pub reference_price: u64,
    /// Tick size in basis points
    pub tick_size_bps: u64,
    /// Number of buckets (must be power of 2, 8..=4096)
    pub num_buckets: usize,
}

impl BucketConfig {
    /// Create a new bucket configuration with the default bucket count (128).
    pub fn new(reference_price: u64, tick_size_bps: u64) -> Self {
        Self {
            reference_price,
            tick_size_bps,
            num_buckets: DEFAULT_NUM_BUCKETS,
        }
    }

    /// Create a new bucket configuration with a custom bucket count.
    ///
    /// # Panics
    /// Panics if `num_buckets` is not a power of 2 or outside [8, 4096].
    pub fn with_num_buckets(reference_price: u64, tick_size_bps: u64, num_buckets: usize) -> Self {
        assert!(num_buckets.is_power_of_two(), "num_buckets must be a power of 2");
        assert!(num_buckets >= 8 && num_buckets <= 4096, "num_buckets must be in [8, 4096]");
        Self {
            reference_price,
            tick_size_bps,
            num_buckets,
        }
    }

    /// Center bucket index (num_buckets / 2).
    #[inline]
    pub fn center_bucket(&self) -> usize {
        self.num_buckets / 2
    }

    /// Sentinel value indicating no match (= num_buckets).
    #[inline]
    pub fn no_match_sentinel(&self) -> u64 {
        self.num_buckets as u64
    }

    /// Convert a price to bucket index
    pub fn price_to_bucket(&self, price: u64) -> usize {
        let center = self.reference_price;
        let tick_value = center * self.tick_size_bps / 10000;
        let center_bucket = self.center_bucket();

        if tick_value == 0 {
            return center_bucket;
        }

        if price >= center {
            let ticks_above = (price - center) / tick_value;
            let bucket = center_bucket + ticks_above as usize;
            bucket.min(self.num_buckets - 1)
        } else {
            let ticks_below = (center - price) / tick_value;
            if ticks_below as usize > center_bucket {
                0
            } else {
                center_bucket - ticks_below as usize
            }
        }
    }

    /// Convert bucket index to representative price
    pub fn bucket_to_price(&self, bucket: usize) -> u64 {
        let center = self.reference_price;
        let tick_value = center * self.tick_size_bps / 10000;
        let center_bucket = self.center_bucket();

        if bucket >= center_bucket {
            center + (bucket - center_bucket) as u64 * tick_value
        } else {
            center.saturating_sub((center_bucket - bucket) as u64 * tick_value)
        }
    }
}

/// GPU-resident bucket volumes using HEonGPU
pub struct HEonGpuBucketVolumes {
    /// Encrypted bid volumes per bucket
    pub bid_volumes: Vec<EncryptedInt>,
    /// Encrypted ask volumes per bucket
    pub ask_volumes: Vec<EncryptedInt>,
    /// Bucket configuration
    pub config: BucketConfig,
    /// BFV context
    ctx: Arc<BfvContext>,
    /// Cached cumulative bids (invalidated on update)
    cached_cumulative_bids: Option<Vec<EncryptedInt>>,
    /// Cached cumulative asks (invalidated on update)
    cached_cumulative_asks: Option<Vec<EncryptedInt>>,
}

impl HEonGpuBucketVolumes {
    /// Create new bucket volumes with encrypted zeros
    pub fn new(
        ctx: Arc<BfvContext>,
        public_key: &PublicKey,
        config: BucketConfig,
    ) -> Result<Self> {
        let num_buckets = config.num_buckets;

        // Initialize all buckets with encrypted zero
        let mut bid_volumes = Vec::with_capacity(num_buckets);
        let mut ask_volumes = Vec::with_capacity(num_buckets);

        for _ in 0..num_buckets {
            bid_volumes.push(EncryptedInt::encrypt_single(public_key, 0)?);
            ask_volumes.push(EncryptedInt::encrypt_single(public_key, 0)?);
        }

        Ok(Self {
            bid_volumes,
            ask_volumes,
            config,
            ctx,
            cached_cumulative_bids: None,
            cached_cumulative_asks: None,
        })
    }

    /// Add volume to a bid bucket
    pub fn add_bid_volume(&mut self, bucket_idx: usize, amount: &EncryptedInt, operator: &BatchedOperator) -> Result<()> {
        if bucket_idx >= self.config.num_buckets {
            return Err(HEonGpuError::InvalidParameter("Bucket index out of range".to_string()));
        }

        // Single addition using batched operator (still benefits from GPU)
        let pairs = vec![(&self.bid_volumes[bucket_idx], amount)];
        let results = operator.add_batch(&pairs)?;
        self.bid_volumes[bucket_idx] = results.into_iter().next().unwrap();

        // Invalidate cache
        self.cached_cumulative_bids = None;
        Ok(())
    }

    /// Add volume to an ask bucket
    pub fn add_ask_volume(&mut self, bucket_idx: usize, amount: &EncryptedInt, operator: &BatchedOperator) -> Result<()> {
        if bucket_idx >= self.config.num_buckets {
            return Err(HEonGpuError::InvalidParameter("Bucket index out of range".to_string()));
        }

        let pairs = vec![(&self.ask_volumes[bucket_idx], amount)];
        let results = operator.add_batch(&pairs)?;
        self.ask_volumes[bucket_idx] = results.into_iter().next().unwrap();

        self.cached_cumulative_asks = None;
        Ok(())
    }

    /// Get cumulative bid volumes (demand curve — suffix sum)
    ///
    /// demand[b] = sum(bid_volumes[b..]) — total bid volume at bucket b or higher.
    /// A bid at bucket B means "willing to buy at price B or lower", so all bids
    /// at buckets >= b contribute to demand at price level b.
    pub fn get_cumulative_bids(&mut self, operator: &BatchedOperator) -> Result<&Vec<EncryptedInt>> {
        if self.cached_cumulative_bids.is_none() {
            // Suffix sum: reverse → prefix_sum → reverse
            let mut reversed = Vec::with_capacity(self.bid_volumes.len());
            for item in self.bid_volumes.iter().rev() {
                reversed.push(item.deep_clone()?);
            }
            let prefix_sum = operator.prefix_sum(&reversed)?;
            let suffix_sum: Vec<_> = prefix_sum.into_iter().rev().collect();
            self.cached_cumulative_bids = Some(suffix_sum);
        }
        Ok(self.cached_cumulative_bids.as_ref().unwrap())
    }

    /// Get cumulative ask volumes (supply curve — prefix sum)
    ///
    /// supply[b] = sum(ask_volumes[0..=b]) — total ask volume at bucket b or lower.
    /// An ask at bucket A means "willing to sell at price A or higher", so all asks
    /// at buckets <= b contribute to supply at price level b.
    pub fn get_cumulative_asks(&mut self, operator: &BatchedOperator) -> Result<&Vec<EncryptedInt>> {
        if self.cached_cumulative_asks.is_none() {
            let cumulative = operator.prefix_sum(&self.ask_volumes)?;
            self.cached_cumulative_asks = Some(cumulative);
        }
        Ok(self.cached_cumulative_asks.as_ref().unwrap())
    }

    /// Find the clearing bucket using parallel operations
    ///
    /// Returns the highest bucket where demand >= supply (the clearing price).
    ///
    /// # Algorithm
    /// 1. Compute demand curve (suffix sum of bids — decreasing left to right)
    /// 2. Compute supply curve (prefix sum of asks — increasing left to right)
    /// 3. Compare at each bucket: demand[b] >= supply[b]
    /// 4. Find last TRUE bucket (highest clearing price where demand meets supply)
    ///
    /// # Complexity
    /// - Cumulative sums: 2 × O(log n) parallel levels
    /// - Comparisons: n parallel operations
    /// - Find first true: O(log n) parallel levels + O(n) for index computation
    /// - **Total: ~3n + O(n log n) FHE operations** in O(log n) depth
    pub fn find_clearing_bucket(
        &mut self,
        operator: &BatchedOperator,
        comparator: &ComparisonOperator,
    ) -> Result<ClearingResult> {
        // Get cumulative bids first, then clone to release borrow
        let cumulative_bids: Vec<EncryptedInt> = self.get_cumulative_bids(operator)?
            .iter()
            .map(|x| x.deep_clone())
            .collect::<Result<Vec<_>>>()?;

        // Now we can get cumulative asks
        let cumulative_asks: Vec<EncryptedInt> = self.get_cumulative_asks(operator)?
            .iter()
            .map(|x| x.deep_clone())
            .collect::<Result<Vec<_>>>()?;

        // Step 1: Parallel crossing detection
        // All n comparisons execute in parallel
        // crossing_flags[b] = true if cum_bids[b] >= cum_asks[b]
        let comparison_pairs: Vec<_> = cumulative_bids.iter()
            .zip(cumulative_asks.iter())
            .collect();

        let crossing_flags = comparator.ge_batch(&comparison_pairs)?;

        // Step 2: Find first true flag (clearing bucket)
        // Uses parallel prefix OR + transition detection
        let (clearing_bucket_index, has_clearing) = comparator.find_first_true(&crossing_flags)?;

        Ok(ClearingResult {
            crossing_flags,
            clearing_bucket_index,
            has_clearing,
            cumulative_bids,
            cumulative_asks,
            config: self.config.clone(),
        })
    }
}

/// Result of clearing bucket detection
pub struct ClearingResult {
    /// Per-bucket crossing flags (true if cum_bids >= cum_asks at that bucket)
    pub crossing_flags: Vec<super::ciphertext::EncryptedBool>,
    /// Encrypted clearing bucket index (first bucket where crossing occurs)
    pub clearing_bucket_index: EncryptedInt,
    /// Encrypted flag indicating whether any crossing was found
    pub has_clearing: super::ciphertext::EncryptedBool,
    /// Cumulative bid volumes
    pub cumulative_bids: Vec<EncryptedInt>,
    /// Cumulative asks volumes
    pub cumulative_asks: Vec<EncryptedInt>,
    /// Bucket configuration
    pub config: BucketConfig,
}

impl ClearingResult {
    /// Decrypt the clearing result
    ///
    /// Decrypts the crossing flags and computes the clearing bucket from them.
    /// The encrypted clearing_bucket_index is for reference but the authoritative
    /// result comes from the crossing flags with threshold interpretation.
    pub fn decrypt(&self, secret_key: &SecretKey) -> Result<DecryptedClearingResult> {
        let num_buckets = self.config.num_buckets;
        let no_match_sentinel = self.config.no_match_sentinel() as usize;

        // Decrypt crossing flags using strict 0/1 interpretation.
        // The sign extraction polynomial outputs:
        //   1 for demand[b] >= supply[b] (positive diff → crossing)
        //   0 for demand[b] < supply[b]  (negative diff → no crossing)
        // We use decrypt_strict (value != 0) rather than threshold (value < p/2)
        // because 0 < p/2 would incorrectly return true.
        let mut crossing_flags = Vec::with_capacity(self.crossing_flags.len());
        for flag in &self.crossing_flags {
            crossing_flags.push(flag.decrypt_strict(secret_key)?);
        }

        // Find last crossing bucket from decrypted flags (highest clearing price)
        // The clearing price is the highest bucket where demand >= supply.
        // Note: the encrypted find_first_true gives the first TRUE for efficiency,
        // but the authoritative result uses rposition (last TRUE) after decryption.
        let clearing_bucket = crossing_flags.iter()
            .rposition(|&f| f)
            .unwrap_or(no_match_sentinel);

        let has_clearing = clearing_bucket < num_buckets;

        // Optional: Also decrypt the encrypted index for debugging
        // (Note: This may not match due to algorithmic limitations with threshold values)
        #[cfg(debug_assertions)]
        {
            let clearing_bucket_encrypted = self.clearing_bucket_index.decrypt_single(secret_key)?;
            if has_clearing && clearing_bucket_encrypted as usize != clearing_bucket {
                eprintln!(
                    "Debug: encrypted index ({}) differs from flag-based bucket ({})",
                    clearing_bucket_encrypted, clearing_bucket
                );
            }
        }

        // Get matched volume at clearing bucket
        let matched_volume = if clearing_bucket < num_buckets {
            let bid_vol = self.cumulative_bids[clearing_bucket].decrypt_single(secret_key)?;
            let ask_vol = self.cumulative_asks[clearing_bucket].decrypt_single(secret_key)?;
            bid_vol.min(ask_vol)
        } else {
            0
        };

        let clearing_price = if clearing_bucket < num_buckets {
            self.config.bucket_to_price(clearing_bucket)
        } else {
            0
        };

        Ok(DecryptedClearingResult {
            clearing_bucket,
            matched_volume,
            clearing_price,
            is_valid: has_clearing && clearing_bucket < num_buckets && matched_volume > 0,
            crossing_flags,
        })
    }
}

/// Decrypted clearing result
#[derive(Debug, Clone)]
pub struct DecryptedClearingResult {
    /// Clearing bucket index
    pub clearing_bucket: usize,
    /// Matched volume
    pub matched_volume: u64,
    /// Clearing price
    pub clearing_price: u64,
    /// Whether clearing is valid
    pub is_valid: bool,
    /// Per-bucket crossing flags
    pub crossing_flags: Vec<bool>,
}

/// HEonGPU-based bucket matcher
pub struct HEonGpuBucketMatcher {
    /// BFV context
    ctx: Arc<BfvContext>,
    /// Public key for encryption
    public_key: Arc<PublicKey>,
    /// Relin key for multiplication
    relin_key: Arc<RelinKey>,
    /// Batched operator
    operator: BatchedOperator,
    /// Comparison operator
    comparator: ComparisonOperator,
    /// Bucket volumes per trading pair
    bucket_volumes: HashMap<(String, String), HEonGpuBucketVolumes>,
    /// Orders by ID
    orders: HashMap<String, HEonGpuOrder>,
    /// Bucket configuration
    config: BucketConfig,
}

impl HEonGpuBucketMatcher {
    /// Create a new HEonGPU bucket matcher
    pub fn new(
        ctx: Arc<BfvContext>,
        public_key: Arc<PublicKey>,
        relin_key: Arc<RelinKey>,
        reference_price: u64,
        tick_size_bps: u64,
        num_streams: usize,
    ) -> Result<Self> {
        let operator = BatchedOperator::with_relin_key(ctx.clone(), relin_key.clone(), num_streams)?;
        let comparator = ComparisonOperator::new(ctx.clone(), relin_key.clone(), num_streams)?;
        let config = BucketConfig::new(reference_price, tick_size_bps);

        Ok(Self {
            ctx,
            public_key,
            relin_key,
            operator,
            comparator,
            bucket_volumes: HashMap::new(),
            orders: HashMap::new(),
            config,
        })
    }

    /// Create a new HEonGPU bucket matcher with a custom bucket count.
    pub fn with_num_buckets(
        ctx: Arc<BfvContext>,
        public_key: Arc<PublicKey>,
        relin_key: Arc<RelinKey>,
        reference_price: u64,
        tick_size_bps: u64,
        num_buckets: usize,
        num_streams: usize,
    ) -> Result<Self> {
        let operator = BatchedOperator::with_relin_key(ctx.clone(), relin_key.clone(), num_streams)?;
        let comparator = ComparisonOperator::new(ctx.clone(), relin_key.clone(), num_streams)?;
        let config = BucketConfig::with_num_buckets(reference_price, tick_size_bps, num_buckets);

        Ok(Self {
            ctx,
            public_key,
            relin_key,
            operator,
            comparator,
            bucket_volumes: HashMap::new(),
            orders: HashMap::new(),
            config,
        })
    }

    /// Add an order to the matcher
    pub fn add_order(&mut self, order_id: String, order: HEonGpuOrder) -> Result<()> {
        let pair_key = match order.side {
            OrderSide::Buy => (order.output_mint.clone(), order.input_mint.clone()),
            OrderSide::Sell => (order.input_mint.clone(), order.output_mint.clone()),
        };

        // Get or create bucket volumes for this pair
        if !self.bucket_volumes.contains_key(&pair_key) {
            let volumes = HEonGpuBucketVolumes::new(
                self.ctx.clone(),
                &self.public_key,
                self.config.clone(),
            )?;
            self.bucket_volumes.insert(pair_key.clone(), volumes);
        }

        let volumes = self.bucket_volumes.get_mut(&pair_key).unwrap();
        let bucket_idx = order.bucket_index as usize;

        // Update bucket volumes
        match order.side {
            OrderSide::Buy => {
                volumes.add_bid_volume(bucket_idx, order.amount(), &self.operator)?;
            }
            OrderSide::Sell => {
                volumes.add_ask_volume(bucket_idx, order.amount(), &self.operator)?;
            }
        }

        // Store order
        self.orders.insert(order_id, order);

        Ok(())
    }

    /// Execute clearing for a trading pair
    pub fn execute_clearing(&mut self, base_mint: &str, quote_mint: &str) -> Result<ClearingResult> {
        let pair_key = (base_mint.to_string(), quote_mint.to_string());

        let volumes = self.bucket_volumes.get_mut(&pair_key)
            .ok_or_else(|| HEonGpuError::InvalidParameter(
                format!("No orders for pair {}/{}", base_mint, quote_mint)
            ))?;

        volumes.find_clearing_bucket(&self.operator, &self.comparator)
    }

    /// Compute per-order fill status from an aggregate clearing result.
    ///
    /// After bucket-level clearing determines `clearing_bucket` and `matched_volume`,
    /// this method allocates fills to individual orders:
    /// - Bids at buckets >= clearing_bucket are on the crossing side
    /// - Asks at buckets <= clearing_bucket are on the crossing side
    /// - Volume is allocated greedily from the clearing bucket outward
    ///
    /// Returns a list of (order_id, order_type_u8, fully_filled) tuples.
    pub fn compute_per_order_fill_status(
        &self,
        decrypted: &DecryptedClearingResult,
        base_mint: &str,
        quote_mint: &str,
        secret_key: &super::keys::SecretKey,
    ) -> Result<Vec<OrderFillStatus>> {
        if !decrypted.is_valid {
            // No clearing — all orders are unfilled but we still decrypt volumes
            // so that order_enforcement can correctly identify Market/IOC/etc.
            let mut results = Vec::with_capacity(self.orders.len());
            for (id, order) in &self.orders {
                let volume = order.encrypted_amount.decrypt_single(secret_key)?;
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

        let clearing_bucket = decrypted.clearing_bucket;
        let matched_volume = decrypted.matched_volume;

        // Collect crossing bids (bucket >= clearing_bucket) and asks (bucket <= clearing_bucket)
        let mut crossing_bids: Vec<(&str, u16, u64)> = Vec::new();
        let mut crossing_asks: Vec<(&str, u16, u64)> = Vec::new();

        for (id, order) in &self.orders {
            // Decrypt order volume for fill allocation
            let volume = order.encrypted_amount.decrypt_single(secret_key)?;

            match order.side {
                OrderSide::Buy if (order.bucket_index as usize) >= clearing_bucket => {
                    crossing_bids.push((id.as_str(), order.bucket_index, volume));
                }
                OrderSide::Sell if (order.bucket_index as usize) <= clearing_bucket => {
                    crossing_asks.push((id.as_str(), order.bucket_index, volume));
                }
                _ => {} // Not on crossing side
            }
        }

        // Total crossing volume on each side
        let total_bid_volume: u64 = crossing_bids.iter().map(|(_, _, v)| v).sum();
        let total_ask_volume: u64 = crossing_asks.iter().map(|(_, _, v)| v).sum();

        // Build fill status for all orders
        let mut results = Vec::with_capacity(self.orders.len());

        for (id, order) in &self.orders {
            let volume = order.encrypted_amount.decrypt_single(secret_key)?;
            let is_crossing = match order.side {
                OrderSide::Buy => (order.bucket_index as usize) >= clearing_bucket,
                OrderSide::Sell => (order.bucket_index as usize) <= clearing_bucket,
            };

            let (fully_filled, fill_amount) = if !is_crossing {
                (false, 0)
            } else {
                // Pro-rata fill: if total crossing volume on this side <= matched_volume,
                // all orders on this side are fully filled. Otherwise, partial.
                let total_on_side = match order.side {
                    OrderSide::Buy => total_bid_volume,
                    OrderSide::Sell => total_ask_volume,
                };

                if total_on_side <= matched_volume {
                    // All crossing orders on this side are fully filled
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

    /// Get matcher statistics
    pub fn stats(&self) -> MatcherStats {
        MatcherStats {
            total_orders: self.orders.len(),
            trading_pairs: self.bucket_volumes.len(),
            num_buckets: self.config.num_buckets,
        }
    }

    /// Get the bucket configuration
    pub fn bucket_config(&self) -> &BucketConfig {
        &self.config
    }

    /// Reset the matcher for a new clearing round.
    ///
    /// Clears all orders and bucket volumes while reusing the expensive
    /// GPU operator/comparator allocations (CUDA streams).
    pub fn reset(&mut self) {
        self.orders.clear();
        self.bucket_volumes.clear();
    }

    /// Get a reference to the orders map
    pub fn orders(&self) -> &HashMap<String, HEonGpuOrder> {
        &self.orders
    }
}

/// Per-order fill status after clearing
#[derive(Debug, Clone)]
pub struct OrderFillStatus {
    pub order_id: String,
    pub order_type: u32,
    pub side: OrderSide,
    pub fully_filled: bool,
    pub fill_amount: u64,
    pub original_volume: u64,
}

/// Matcher statistics
#[derive(Debug, Clone)]
pub struct MatcherStats {
    pub total_orders: usize,
    pub trading_pairs: usize,
    pub num_buckets: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bucket_config() {
        let config = BucketConfig::new(10000, 100); // 1% tick size

        // Center price should map to center bucket
        let center_bucket = config.price_to_bucket(10000);
        assert_eq!(center_bucket, config.center_bucket());

        // Price above center should map to higher bucket
        let high_bucket = config.price_to_bucket(10500);
        assert!(high_bucket > config.center_bucket());

        // Price below center should map to lower bucket
        let low_bucket = config.price_to_bucket(9500);
        assert!(low_bucket < config.center_bucket());
    }

    #[test]
    fn test_bucket_config_default_values() {
        let config = BucketConfig::new(10000, 100);
        assert_eq!(config.num_buckets, 128);
        assert_eq!(config.center_bucket(), 64);
        assert_eq!(config.no_match_sentinel(), 128);
    }

    #[test]
    fn test_bucket_config_custom_4096() {
        let config = BucketConfig::with_num_buckets(10000, 100, 4096);
        assert_eq!(config.num_buckets, 4096);
        assert_eq!(config.center_bucket(), 2048);
        assert_eq!(config.no_match_sentinel(), 4096);

        // Center price maps to center bucket
        assert_eq!(config.price_to_bucket(10000), 2048);

        // Round-trip at a few buckets
        for bucket in [0, 1024, 2048, 3072, 4095] {
            let price = config.bucket_to_price(bucket);
            let recovered = config.price_to_bucket(price);
            assert!((recovered as i32 - bucket as i32).abs() <= 1,
                "bucket {} -> price {} -> bucket {}", bucket, price, recovered);
        }
    }

    #[test]
    fn test_bucket_config_custom_256() {
        let config = BucketConfig::with_num_buckets(10000, 100, 256);
        assert_eq!(config.num_buckets, 256);
        assert_eq!(config.center_bucket(), 128);
        assert_eq!(config.no_match_sentinel(), 256);
    }

    #[test]
    #[should_panic(expected = "power of 2")]
    fn test_bucket_config_non_power_of_two() {
        BucketConfig::with_num_buckets(10000, 100, 100);
    }

    #[test]
    #[should_panic(expected = "[8, 4096]")]
    fn test_bucket_config_too_large() {
        BucketConfig::with_num_buckets(10000, 100, 8192);
    }

    #[test]
    fn test_bucket_price_roundtrip() {
        let config = BucketConfig::new(10000, 100);

        for bucket in 0..config.num_buckets {
            let price = config.bucket_to_price(bucket);
            let recovered_bucket = config.price_to_bucket(price);
            // Should be close (within 1 bucket due to rounding)
            assert!((recovered_bucket as i32 - bucket as i32).abs() <= 1);
        }
    }

    #[test]
    fn test_bucket_price_roundtrip_4096() {
        let config = BucketConfig::with_num_buckets(100_000, 10, 4096); // 0.1% ticks

        // Test a sample of buckets (not all 4096 for speed)
        for bucket in (0..4096).step_by(100) {
            let price = config.bucket_to_price(bucket);
            let recovered_bucket = config.price_to_bucket(price);
            assert!((recovered_bucket as i32 - bucket as i32).abs() <= 1,
                "bucket {} -> price {} -> bucket {}", bucket, price, recovered_bucket);
        }
    }
}

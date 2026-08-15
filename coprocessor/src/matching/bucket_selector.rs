//! Encrypted Bucket Selection via PBS
//!
//! Implements price-to-bucket conversion and encrypted scatter operations
//! for fully private bucket volume aggregation.
//!
//! # Privacy Properties
//!
//! With encrypted bucket selection:
//! - Price levels are never revealed (not even bucket indices)
//! - Volume aggregation happens entirely on encrypted data
//! - Only the final clearing result is decrypted
//!
//! # Performance
//!
//! Encrypted scatter: O(orders × buckets) = O(n × 128) operations
//! But all 128 bucket updates per order are independent → parallelizable on GPU

use tfhe::{FheBool, FheUint64};
use tfhe::prelude::*;

use super::comparators::EncryptedComparators;
use super::{BucketConfig, NUM_BUCKETS, CENTER_BUCKET};

/// Encrypted bucket selector using PBS
///
/// Converts encrypted prices to encrypted bucket indices and performs
/// encrypted scatter operations for volume aggregation.
pub struct EncryptedBucketSelector {
    /// Bucket configuration
    config: BucketConfig,
}

impl EncryptedBucketSelector {
    /// Create a new encrypted bucket selector
    pub fn new(config: BucketConfig) -> Self {
        Self { config }
    }

    /// Convert encrypted price to encrypted bucket index
    ///
    /// Uses arithmetic operations to compute bucket index from price:
    /// bucket = clamp((price - min_price) / tick_value, 0, 127)
    ///
    /// Note: Division in FHE is expensive. We use bit shift approximation
    /// when tick_value is a power of 2, otherwise use full division.
    pub fn price_to_bucket(&self, encrypted_price: &FheUint64) -> FheUint64 {
        let min_price = EncryptedComparators::trivial(self.config.min_price);
        let max_bucket = EncryptedComparators::trivial((NUM_BUCKETS - 1) as u64);

        // Compute offset from minimum price
        // offset = max(0, price - min_price) to handle underflow
        let offset = self.saturating_sub(encrypted_price, &min_price);

        // Compute tick value
        let tick_value = self.config.reference_price * self.config.tick_size_bps / 10000;

        if tick_value == 0 {
            // Edge case: return center bucket
            return EncryptedComparators::trivial(CENTER_BUCKET as u64);
        }

        // Divide by tick value to get bucket index
        // Use bit shift if tick_value is power of 2, otherwise full division
        let bucket_idx = if tick_value.is_power_of_two() {
            let shift = tick_value.trailing_zeros() as u8;
            &offset >> shift
        } else {
            // Full FHE division (expensive but accurate)
            let tick_enc = EncryptedComparators::trivial(tick_value);
            &offset / &tick_enc
        };

        // Clamp to [0, 127]
        bucket_idx.min(&max_bucket)
    }

    /// Saturating subtraction: max(0, a - b)
    fn saturating_sub(&self, a: &FheUint64, b: &FheUint64) -> FheUint64 {
        let zero = EncryptedComparators::zero();
        let a_ge_b = a.ge(b);
        let diff = a - b;
        EncryptedComparators::select(&a_ge_b, &diff, &zero)
    }

    /// Encrypted scatter: add amount to volumes at encrypted bucket index
    ///
    /// This is the core operation for encrypted volume aggregation.
    /// For each bucket b, computes: volumes[b] += (bucket_idx == b) ? amount : 0
    ///
    /// # Arguments
    /// * `volumes` - Current bucket volumes (mutable)
    /// * `bucket_idx` - Encrypted bucket index (0-127)
    /// * `amount` - Encrypted amount to add
    ///
    /// # Performance
    /// 128 independent conditional additions → fully parallelizable on GPU
    pub fn encrypted_scatter(
        &self,
        volumes: &mut [FheUint64],
        bucket_idx: &FheUint64,
        amount: &FheUint64,
    ) {
        assert_eq!(volumes.len(), NUM_BUCKETS);

        // For each bucket, conditionally add the amount
        // These operations are independent and can run in parallel
        for (b, vol) in volumes.iter_mut().enumerate() {
            let is_this_bucket = bucket_idx.eq(b as u64);
            let conditional_amount = EncryptedComparators::select(&is_this_bucket, amount, &EncryptedComparators::zero());
            *vol = &*vol + &conditional_amount;
        }
    }

    /// Batch encrypted scatter for multiple orders
    ///
    /// More efficient than individual scatters when processing many orders.
    /// Groups operations to maximize GPU parallelism.
    ///
    /// # Arguments
    /// * `volumes` - Current bucket volumes (mutable)
    /// * `orders` - List of (bucket_idx, amount) pairs
    pub fn batch_encrypted_scatter(
        &self,
        volumes: &mut [FheUint64],
        orders: &[(FheUint64, FheUint64)],
    ) {
        assert_eq!(volumes.len(), NUM_BUCKETS);

        // For each bucket, compute total contribution from all orders
        // This restructuring enables better parallelism
        for (b, vol) in volumes.iter_mut().enumerate() {
            let bucket_trivial = b as u64;

            // Sum contributions from all orders for this bucket
            let mut total_contribution = EncryptedComparators::zero();

            for (bucket_idx, amount) in orders {
                let is_this_bucket = bucket_idx.eq(bucket_trivial);
                let conditional_amount = EncryptedComparators::select(
                    &is_this_bucket,
                    amount,
                    &EncryptedComparators::zero(),
                );
                total_contribution = &total_contribution + &conditional_amount;
            }

            *vol = &*vol + &total_contribution;
        }
    }

    /// Create encrypted one-hot vector for bucket index
    ///
    /// Returns a vector of 128 encrypted booleans where only the
    /// bucket at the encrypted index is TRUE.
    ///
    /// Useful for operations that need to mask by bucket.
    pub fn create_one_hot(&self, bucket_idx: &FheUint64) -> Vec<FheBool> {
        (0..NUM_BUCKETS)
            .map(|b| bucket_idx.eq(b as u64))
            .collect()
    }
}

/// Volume aggregator using encrypted bucket selection
///
/// Provides a higher-level API for aggregating order volumes into buckets
/// while keeping bucket assignments encrypted.
pub struct EncryptedVolumeAggregator {
    selector: EncryptedBucketSelector,
}

impl EncryptedVolumeAggregator {
    /// Create a new volume aggregator
    pub fn new(config: BucketConfig) -> Self {
        Self {
            selector: EncryptedBucketSelector::new(config),
        }
    }

    /// Aggregate order volumes into buckets using encrypted bucket selection
    ///
    /// This is the fully-encrypted version of from_orders in buckets.rs.
    /// Bucket indices are never revealed.
    ///
    /// # Arguments
    /// * `prices` - Encrypted prices for each order
    /// * `amounts` - Encrypted amounts for each order
    ///
    /// # Returns
    /// * Vector of 128 encrypted bucket volumes
    pub fn aggregate_volumes(
        &self,
        prices: &[FheUint64],
        amounts: &[FheUint64],
    ) -> Vec<FheUint64> {
        assert_eq!(prices.len(), amounts.len());

        // Initialize bucket volumes to encrypted zeros
        let mut volumes: Vec<FheUint64> = (0..NUM_BUCKETS)
            .map(|_| EncryptedComparators::zero())
            .collect();

        // Convert prices to bucket indices
        let bucket_indices: Vec<FheUint64> = prices
            .iter()
            .map(|p| self.selector.price_to_bucket(p))
            .collect();

        // Pair up bucket indices with amounts
        let orders: Vec<(FheUint64, FheUint64)> = bucket_indices
            .into_iter()
            .zip(amounts.iter().cloned())
            .collect();

        // Perform batch scatter
        self.selector.batch_encrypted_scatter(&mut volumes, &orders);

        volumes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encryption::keys::KeyManager;

    fn setup_keys() -> KeyManager {
        let mut km = KeyManager::new().unwrap();
        km.generate_keys().unwrap();
        km.set_server_key_global().unwrap();
        km
    }

    fn encrypt_u64(km: &KeyManager, value: u64) -> FheUint64 {
        let ck = km.get_client_key().unwrap();
        FheUint64::encrypt(value, &*ck)
    }

    fn decrypt_u64(km: &KeyManager, value: &FheUint64) -> u64 {
        let ck = km.get_client_key().unwrap();
        value.decrypt(&*ck)
    }

    #[test]
    fn test_price_to_bucket_center() {
        let km = setup_keys();
        let config = BucketConfig::new(10000, 100); // 1% ticks
        let selector = EncryptedBucketSelector::new(config.clone());

        // Reference price should map to center bucket
        let price = encrypt_u64(&km, 10000);
        let bucket = selector.price_to_bucket(&price);
        let decrypted = decrypt_u64(&km, &bucket);

        // Should be near CENTER_BUCKET (64)
        assert!(
            (decrypted as i64 - CENTER_BUCKET as i64).abs() <= 2,
            "Expected near center bucket, got {}",
            decrypted
        );
    }

    #[test]
    fn test_price_to_bucket_higher() {
        let km = setup_keys();
        let config = BucketConfig::new(10000, 100);
        let selector = EncryptedBucketSelector::new(config);

        // Higher price should map to higher bucket
        let price = encrypt_u64(&km, 10500);
        let bucket = selector.price_to_bucket(&price);
        let decrypted = decrypt_u64(&km, &bucket);

        assert!(
            decrypted > CENTER_BUCKET as u64,
            "Expected higher than center bucket, got {}",
            decrypted
        );
    }

    #[test]
    fn test_price_to_bucket_lower() {
        let km = setup_keys();
        let config = BucketConfig::new(10000, 100);
        let selector = EncryptedBucketSelector::new(config);

        // Lower price should map to lower bucket
        let price = encrypt_u64(&km, 9500);
        let bucket = selector.price_to_bucket(&price);
        let decrypted = decrypt_u64(&km, &bucket);

        assert!(
            decrypted < CENTER_BUCKET as u64,
            "Expected lower than center bucket, got {}",
            decrypted
        );
    }

    #[test]
    fn test_encrypted_scatter() {
        let km = setup_keys();
        let config = BucketConfig::new(10000, 100);
        let selector = EncryptedBucketSelector::new(config);

        // Initialize volumes to zero
        let mut volumes: Vec<FheUint64> = (0..NUM_BUCKETS)
            .map(|_| EncryptedComparators::zero())
            .collect();

        // Scatter amount 100 to bucket 42
        let bucket_idx = encrypt_u64(&km, 42);
        let amount = encrypt_u64(&km, 100);

        selector.encrypted_scatter(&mut volumes, &bucket_idx, &amount);

        // Verify bucket 42 has the amount
        let decrypted_42 = decrypt_u64(&km, &volumes[42]);
        assert_eq!(decrypted_42, 100, "Bucket 42 should have 100");

        // Verify other buckets are still zero
        let decrypted_41 = decrypt_u64(&km, &volumes[41]);
        assert_eq!(decrypted_41, 0, "Bucket 41 should be 0");
    }

    #[test]
    fn test_one_hot() {
        let km = setup_keys();
        let config = BucketConfig::new(10000, 100);
        let selector = EncryptedBucketSelector::new(config);

        let bucket_idx = encrypt_u64(&km, 50);
        let one_hot = selector.create_one_hot(&bucket_idx);

        let ck = km.get_client_key().unwrap();

        // Bucket 50 should be TRUE
        let is_50: bool = one_hot[50].decrypt(&*ck);
        assert!(is_50, "Bucket 50 should be TRUE");

        // Bucket 49 should be FALSE
        let is_49: bool = one_hot[49].decrypt(&*ck);
        assert!(!is_49, "Bucket 49 should be FALSE");
    }
}

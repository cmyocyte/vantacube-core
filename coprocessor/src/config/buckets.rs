//! Bucket Configuration
//!
//! Single source of truth for price bucket parameters across the matching engine.
//! Changing `DEFAULT_NUM_BUCKETS` here propagates to all modules.
//!
//! # Constraints
//!
//! - `num_buckets` must be a power of 2
//! - `num_buckets` <= 4096 (SIMD slot ceiling: N/2 = 4096 for N=8192)
//! - Prefix sum rounds = log2(num_buckets)

/// Default number of price buckets.
///
/// 128 buckets covers ~±64% price range with ~1% tick size.
/// Can be increased up to 4,096 for finer resolution (0.025% ticks).
pub const DEFAULT_NUM_BUCKETS: usize = 128;

/// Bucket parameters derived from a bucket count.
///
/// All fields are computed from `num_buckets` to ensure consistency.
#[derive(Clone, Debug)]
pub struct BucketParams {
    /// Number of price buckets (power of 2, max 4096)
    pub num_buckets: usize,
    /// Center bucket index (num_buckets / 2)
    pub center_bucket: usize,
    /// Sentinel value indicating no match (= num_buckets)
    pub no_match_sentinel: u64,
    /// Number of prefix/suffix sum rounds (log2(num_buckets))
    pub prefix_rounds: usize,
    /// Chunk size for hierarchical argmin
    pub chunk_size: usize,
    /// Number of chunks (num_buckets / chunk_size)
    pub num_chunks: usize,
    /// Maximum valid bucket index (num_buckets - 1)
    pub max_bucket_index: usize,
}

impl BucketParams {
    /// Create bucket params from a bucket count.
    ///
    /// # Panics
    /// Panics if `num_buckets` is not a power of 2 or exceeds 4096.
    pub fn new(num_buckets: usize) -> Self {
        assert!(num_buckets.is_power_of_two(), "num_buckets must be a power of 2");
        assert!(num_buckets <= 4096, "num_buckets must be <= 4096 (SIMD slot limit)");
        assert!(num_buckets >= 8, "num_buckets must be >= 8");

        let prefix_rounds = (num_buckets as f64).log2().ceil() as usize;

        // Chunk size: 8 for buckets <= 128, scale up for larger counts
        let chunk_size = if num_buckets <= 128 { 8 } else { 16 };
        let num_chunks = num_buckets / chunk_size;

        Self {
            num_buckets,
            center_bucket: num_buckets / 2,
            no_match_sentinel: num_buckets as u64,
            prefix_rounds,
            chunk_size,
            num_chunks,
            max_bucket_index: num_buckets - 1,
        }
    }

    /// Create default bucket params (128 buckets).
    pub fn default_128() -> Self {
        Self::new(DEFAULT_NUM_BUCKETS)
    }
}

impl Default for BucketParams {
    fn default() -> Self {
        Self::default_128()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_128() {
        let params = BucketParams::default();
        assert_eq!(params.num_buckets, 128);
        assert_eq!(params.center_bucket, 64);
        assert_eq!(params.no_match_sentinel, 128);
        assert_eq!(params.prefix_rounds, 7);
        assert_eq!(params.chunk_size, 8);
        assert_eq!(params.num_chunks, 16);
        assert_eq!(params.max_bucket_index, 127);
    }

    #[test]
    fn test_1024_buckets() {
        let params = BucketParams::new(1024);
        assert_eq!(params.num_buckets, 1024);
        assert_eq!(params.center_bucket, 512);
        assert_eq!(params.no_match_sentinel, 1024);
        assert_eq!(params.prefix_rounds, 10);
        assert_eq!(params.chunk_size, 16);
        assert_eq!(params.num_chunks, 64);
        assert_eq!(params.max_bucket_index, 1023);
    }

    #[test]
    fn test_4096_buckets() {
        let params = BucketParams::new(4096);
        assert_eq!(params.num_buckets, 4096);
        assert_eq!(params.center_bucket, 2048);
        assert_eq!(params.prefix_rounds, 12);
        assert_eq!(params.max_bucket_index, 4095);
    }

    #[test]
    #[should_panic(expected = "power of 2")]
    fn test_non_power_of_two_panics() {
        BucketParams::new(100);
    }

    #[test]
    #[should_panic(expected = "4096")]
    fn test_exceeds_simd_limit_panics() {
        BucketParams::new(8192);
    }

    #[test]
    #[should_panic(expected = ">= 8")]
    fn test_too_small_panics() {
        BucketParams::new(4);
    }
}

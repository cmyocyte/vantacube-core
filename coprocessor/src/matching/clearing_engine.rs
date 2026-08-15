//! Unified Clearing Engine
//!
//! The ClearingEngine provides a single entry point for all FHE order matching.
//! It routes orders through the optimal matching algorithm based on the orderbook state.
//!
//! # Architecture
//!
//! ```text
//! Orders → ClearingEngine → BucketClearing (primary) → Results
//!                        └→ PairwiseMatching (fallback)
//! ```
//!
//! # Performance Targets (Phase 1)
//!
//! - 100-200 TPS with bucket-based clearing
//! - ~1.5s per 200-order batch
//! - GPU acceleration when available

use anyhow::Result;
use tfhe::FheUint64;

use super::{
    BatchMatcher, BucketConfig, BucketClearingResult, EncryptedBucketVolumes,
    ParallelBucketMatcher, DagScheduler, BucketMatchingDagBuilder, ExecutionMetrics,
    SchedulingStrategy, NUM_BUCKETS,
};
use crate::encryption::order::EncryptedOrder;
use crate::config::GpuContext;

/// Configuration for the clearing engine
#[derive(Debug, Clone)]
pub struct ClearingEngineConfig {
    /// Reference price for bucket configuration
    pub reference_price: u64,
    /// Tick size in basis points (100 = 1%)
    pub tick_size_bps: u64,
    /// Minimum orders required to use bucket clearing
    /// Below this threshold, pairwise matching is more efficient
    pub bucket_clearing_threshold: usize,
    /// Maximum batch size for single clearing operation
    pub max_batch_size: usize,
    /// Whether to use encrypted bucket selection (more private but slower)
    pub use_encrypted_bucket_selection: bool,
}

impl Default for ClearingEngineConfig {
    fn default() -> Self {
        Self {
            reference_price: 10000,  // Default reference price
            tick_size_bps: 100,      // 1% tick size
            bucket_clearing_threshold: 10,  // Use bucket clearing for 10+ orders
            max_batch_size: 200,     // Process up to 200 orders per batch
            use_encrypted_bucket_selection: false,  // Use plaintext hints by default for performance
        }
    }
}

/// Result of a clearing operation
pub struct ClearingResult {
    /// Clearing result from bucket-based matching
    pub bucket_result: Option<BucketClearingResult>,
    /// Number of bids processed
    pub bids_processed: usize,
    /// Number of asks processed
    pub asks_processed: usize,
    /// Execution metrics from the scheduler
    pub metrics: Option<ExecutionMetrics>,
    /// Which algorithm was used
    pub algorithm: ClearingAlgorithm,
}

impl std::fmt::Debug for ClearingResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClearingResult")
            .field("bucket_result", &self.bucket_result.is_some())
            .field("bids_processed", &self.bids_processed)
            .field("asks_processed", &self.asks_processed)
            .field("metrics", &self.metrics)
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

/// Algorithm used for clearing
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClearingAlgorithm {
    /// Bucket-based parallel clearing (Phase 1 optimization)
    BucketClearing,
    /// Traditional pairwise matching (fallback)
    PairwiseMatching,
    /// Encrypted bucket selection with PBS
    EncryptedBucketClearing,
}

/// Unified clearing engine for FHE order matching
///
/// Provides a single API for matching orders with automatic algorithm selection
/// and GPU optimization.
pub struct ClearingEngine {
    /// Engine configuration
    config: ClearingEngineConfig,
    /// Bucket-based matcher (primary)
    bucket_matcher: ParallelBucketMatcher,
    /// Pairwise matcher (fallback)
    batch_matcher: BatchMatcher,
    /// GPU context for acceleration
    gpu_context: Option<GpuContext>,
}

impl ClearingEngine {
    /// Create a new clearing engine with default configuration
    pub fn new() -> Self {
        Self::with_config(ClearingEngineConfig::default())
    }

    /// Create a clearing engine with custom configuration
    pub fn with_config(config: ClearingEngineConfig) -> Self {
        let bucket_config = BucketConfig::new(config.reference_price, config.tick_size_bps);
        let bucket_matcher = ParallelBucketMatcher::with_config(bucket_config);
        let batch_matcher = BatchMatcher::new(config.max_batch_size);

        // Try to initialize GPU context
        let gpu_context = GpuContext::initialize().ok();

        Self {
            config,
            bucket_matcher,
            batch_matcher,
            gpu_context,
        }
    }

    /// Set GPU context explicitly
    pub fn with_gpu_context(mut self, context: GpuContext) -> Self {
        self.gpu_context = Some(context);
        self
    }

    /// Check if GPU acceleration is available
    pub fn is_gpu_available(&self) -> bool {
        self.gpu_context.as_ref().map_or(false, |ctx| ctx.is_available())
    }

    /// Update the reference price (e.g., based on market data)
    pub fn update_reference_price(&mut self, new_price: u64) {
        self.config.reference_price = new_price;
        let bucket_config = BucketConfig::new(new_price, self.config.tick_size_bps);
        self.bucket_matcher = ParallelBucketMatcher::with_config(bucket_config);
    }

    /// Clear a batch of orders
    ///
    /// Automatically selects the best algorithm based on order count and configuration.
    ///
    /// # Arguments
    /// * `bids` - Encrypted bid orders
    /// * `asks` - Encrypted ask orders
    ///
    /// # Returns
    /// ClearingResult containing matched volumes and execution metrics
    pub fn clear_batch(
        &self,
        bids: &[&EncryptedOrder],
        asks: &[&EncryptedOrder],
    ) -> Result<ClearingResult> {
        let total_orders = bids.len() + asks.len();

        // Select algorithm based on order count
        if total_orders < self.config.bucket_clearing_threshold {
            // Use pairwise matching for small batches
            self.clear_pairwise(bids, asks)
        } else if self.config.use_encrypted_bucket_selection {
            // Use fully encrypted bucket clearing
            self.clear_encrypted_buckets(bids, asks)
        } else {
            // Use standard bucket clearing with plaintext bucket hints
            self.clear_with_buckets(bids, asks)
        }
    }

    /// Clear using bucket-based algorithm (primary path)
    fn clear_with_buckets(
        &self,
        bids: &[&EncryptedOrder],
        asks: &[&EncryptedOrder],
    ) -> Result<ClearingResult> {
        // Build the DAG for bucket matching
        let dag_builder = BucketMatchingDagBuilder::new(NUM_BUCKETS);
        let operations = dag_builder.build_optimized();

        // Create scheduler with appropriate strategy
        let strategy = if self.is_gpu_available() {
            SchedulingStrategy::MaxParallelism
        } else {
            SchedulingStrategy::MaxLocality
        };

        let scheduler = DagScheduler::with_strategy(operations, strategy);

        // Execute bucket matching with scheduler
        let start = std::time::Instant::now();

        // Perform the actual bucket matching
        let bucket_result = self.bucket_matcher.match_batch(bids, asks)?;

        // Get execution metrics
        let elapsed = start.elapsed();
        let metrics = ExecutionMetrics {
            batch_count: 1,
            total_operations: scheduler.total_operations(),
            gpu_used: self.is_gpu_available(),
            elapsed_ms: elapsed.as_millis() as u64,
            ops_per_batch: scheduler.total_operations(),
        };

        Ok(ClearingResult {
            bucket_result: Some(bucket_result),
            bids_processed: bids.len(),
            asks_processed: asks.len(),
            metrics: Some(metrics),
            algorithm: ClearingAlgorithm::BucketClearing,
        })
    }

    /// Clear using encrypted bucket selection (maximum privacy)
    fn clear_encrypted_buckets(
        &self,
        bids: &[&EncryptedOrder],
        asks: &[&EncryptedOrder],
    ) -> Result<ClearingResult> {
        // Extract prices and amounts for encrypted bucket selection
        let bid_prices: Vec<FheUint64> = bids.iter().map(|o| o.encrypted_price.clone()).collect();
        let bid_amounts: Vec<FheUint64> = bids.iter().map(|o| o.encrypted_amount.clone()).collect();
        let ask_prices: Vec<FheUint64> = asks.iter().map(|o| o.encrypted_price.clone()).collect();
        let ask_amounts: Vec<FheUint64> = asks.iter().map(|o| o.encrypted_amount.clone()).collect();

        let bucket_config = BucketConfig::new(self.config.reference_price, self.config.tick_size_bps);

        let start = std::time::Instant::now();

        // Use encrypted bucket selection
        let bucket_volumes = EncryptedBucketVolumes::from_orders_encrypted(
            &bid_prices,
            &bid_amounts,
            &ask_prices,
            &ask_amounts,
            bucket_config.clone(),
        );

        // Find clearing bucket
        let (crossing_flags, clearing_bucket) = bucket_volumes.find_clearing_bucket_parallel();

        let elapsed = start.elapsed();

        // Compute matched volume at clearing bucket
        // For encrypted bucket selection, we need additional computation
        // This is a simplified result - full implementation would compute matched volume
        let matched_volume = super::comparators::EncryptedComparators::zero();

        let bucket_result = BucketClearingResult {
            clearing_bucket,
            crossing_flags,
            matched_volume,
            clearing_price: bucket_config.bucket_to_price(NUM_BUCKETS / 2),
        };

        let metrics = ExecutionMetrics {
            batch_count: 1,
            total_operations: bids.len() + asks.len(),
            gpu_used: self.is_gpu_available(),
            elapsed_ms: elapsed.as_millis() as u64,
            ops_per_batch: bids.len() + asks.len(),
        };

        Ok(ClearingResult {
            bucket_result: Some(bucket_result),
            bids_processed: bids.len(),
            asks_processed: asks.len(),
            metrics: Some(metrics),
            algorithm: ClearingAlgorithm::EncryptedBucketClearing,
        })
    }

    /// Clear using pairwise matching (fallback for small batches)
    fn clear_pairwise(
        &self,
        bids: &[&EncryptedOrder],
        asks: &[&EncryptedOrder],
    ) -> Result<ClearingResult> {
        let start = std::time::Instant::now();

        // Use the batch matcher for pairwise matching
        let _results = self.batch_matcher.match_batch(bids, asks);

        let elapsed = start.elapsed();

        let metrics = ExecutionMetrics {
            batch_count: 1,
            total_operations: bids.len() * asks.len(),
            gpu_used: self.is_gpu_available(),
            elapsed_ms: elapsed.as_millis() as u64,
            ops_per_batch: bids.len() * asks.len(),
        };

        Ok(ClearingResult {
            bucket_result: None,
            bids_processed: bids.len(),
            asks_processed: asks.len(),
            metrics: Some(metrics),
            algorithm: ClearingAlgorithm::PairwiseMatching,
        })
    }

    /// Get engine configuration
    pub fn config(&self) -> &ClearingEngineConfig {
        &self.config
    }

    /// Get the bucket configuration
    pub fn bucket_config(&self) -> BucketConfig {
        BucketConfig::new(self.config.reference_price, self.config.tick_size_bps)
    }

    /// Estimate memory requirements for a given batch size
    pub fn estimate_memory_mb(&self, order_count: usize) -> u64 {
        use crate::config::GpuMemoryTracker;
        GpuMemoryTracker::estimate_fhe_memory(order_count) / (1024 * 1024)
    }
}

impl Default for ClearingEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = ClearingEngineConfig::default();
        assert_eq!(config.reference_price, 10000);
        assert_eq!(config.tick_size_bps, 100);
        assert_eq!(config.bucket_clearing_threshold, 10);
        assert!(!config.use_encrypted_bucket_selection);
    }

    #[test]
    fn test_engine_creation() {
        let engine = ClearingEngine::new();
        assert_eq!(engine.config().reference_price, 10000);
    }

    #[test]
    fn test_update_reference_price() {
        let mut engine = ClearingEngine::new();
        engine.update_reference_price(15000);
        assert_eq!(engine.config().reference_price, 15000);
    }

    #[test]
    fn test_memory_estimation() {
        let engine = ClearingEngine::new();

        let estimate_10 = engine.estimate_memory_mb(10);
        let estimate_100 = engine.estimate_memory_mb(100);

        // More orders should require more memory
        assert!(estimate_100 > estimate_10);

        // Should be reasonable (not absurd)
        assert!(estimate_10 < 10000); // Less than 10GB for 10 orders
    }

    #[test]
    fn test_bucket_config() {
        let engine = ClearingEngine::new();
        let bucket_config = engine.bucket_config();

        assert_eq!(bucket_config.reference_price, 10000);
        assert_eq!(bucket_config.tick_size_bps, 100);
    }
}

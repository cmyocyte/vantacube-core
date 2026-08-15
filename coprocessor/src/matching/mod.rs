//! Encrypted Matching Module
//!
//! Implements order matching on FHE ciphertexts without revealing order details.
//!
//! # Matching Algorithms
//!
//! ## Pairwise Matching (Original)
//! - O(n*m) complexity for n bids and m asks
//! - ~0.7 TPS baseline performance
//!
//! ## Bucket-Based Parallel Clearing (Phase 1 Optimization)
//! - 128 discrete price buckets
//! - Parallel crossing detection (all comparisons independent)
//! - PBS argmin for clearing bucket selection
//! - Measured: ~0.7 TPS on CPU, ~1.2 TPS on GPU
//!
//! ## DAG-Based Scheduling (Phase 2 - Zama-Inspired)
//! - Dependency-aware operation scheduling
//! - MAX_PARALLELISM strategy for GPU optimization
//! - Identifies independent FHE ops for concurrent execution
//!
//! ## GPU-Resident Orderbook (Phase 2b Innovation)
//! - Keep encrypted orders on GPU memory permanently
//! - Minimize CPU↔GPU transfer overhead (observed as bottleneck)
//! - Only transfer: new orders IN, settlement amounts OUT
//! - Target: 5-10x improvement over current GPU implementation
//!
//! ## tfhe-rs GPU Integration (Phase 2d)
//! - `TfheGpuOrderbook`: Stores actual FheUint64/FheBool ciphertexts
//! - When GPU server key is active, ciphertexts are automatically GPU-resident
//! - All matching operations chain together on GPU without CPU round-trips
//! - Uses tfhe-rs native GPU acceleration via `set_server_key(gpu_key)`
//!
//! ## Hybrid GPU-Resident Bucket Matching (Phase 3)
//! - `HybridGpuBucketMatcher`: Combines GPU-resident storage with O(1) bucket matching
//! - `GpuResidentBucketVolumes`: 128 FheUint64 bid/ask volumes per trading pair
//! - O(1) complexity: 5 + log(128) FHE ops regardless of order count
//! - Replaces O(n²) pairwise matching with O(1) bucket algorithm
//! - Expected: 3-4x improvement over Phase 2d (target 4-5 TPS)
//!
//! ## Blelloch Parallel Prefix (Phase 3b)
//! - `ParallelPrefix`: Converts O(n) sequential ops to O(log n) parallel rounds
//! - Enables GPU parallelization of cumulative sums and prefix-OR
//! - Expected: 8x speedup over sequential implementation (target 10-15 TPS)
//!
//! ## Batch Processing Windows (Phase 4)
//! - `BatchWindow`: Accumulates orders over time windows for batch processing
//! - Amortizes fixed O(1) clearing cost across many orders
//! - 100 orders in 56s = 1.79 TPS, 1000 orders in 56s = 17.9 TPS
//! - Configurable window interval (default 100ms)

pub mod batch;
pub mod batch_window;
pub mod bucket_selector;
pub mod buckets;
pub mod clearing_engine;
pub mod comparators;
pub mod concurrency;
pub mod gpu_orderbook;
pub mod gpu_resident;
pub mod hybrid_matcher;
pub mod order_types;
pub mod orderbook;
pub mod parallel_prefix;
pub mod pbs_argmin;
pub mod resting_book;
pub mod scheduler;

pub use batch::{BatchMatcher, EncryptedBatchMatchResult, DecryptedBatchMatchResult};
pub use bucket_selector::{EncryptedBucketSelector, EncryptedVolumeAggregator};
pub use buckets::{BucketConfig, EncryptedBucketVolumes, ParallelBucketMatcher, BucketClearingResult, NUM_BUCKETS, CENTER_BUCKET};
pub use clearing_engine::{ClearingEngine, ClearingEngineConfig, ClearingResult, ClearingAlgorithm};
pub use comparators::EncryptedComparators;
pub use concurrency::{ConcurrencyController, ConcurrencyConfig, ConcurrentClearingResult, ClearingHandle, GpuRoutingStrategy};
#[cfg(feature = "heongpu")]
pub use concurrency::{MultiGpuRouter, MultiGpuClearingConfig, MultiGpuClearingController};
pub use orderbook::{EncryptedOrderbook, MatchResult, DecryptedMatchResult};
pub use pbs_argmin::{PbsArgMin, NO_MATCH_SENTINEL};
pub use scheduler::{DagScheduler, FheOperation, FheOpType, SchedulingStrategy, BucketMatchingDagBuilder, ExecutionMetrics};
pub use gpu_orderbook::{GpuResidentOrderbook, GpuOrderHandle, GpuMatchResult, Settlement, GpuMemoryStats};
pub use gpu_resident::{TfheGpuOrderbook, GpuResidentOrder, GpuResidentMatchResult, GpuOrderbookStats};
pub use hybrid_matcher::{HybridGpuBucketMatcher, GpuResidentBucketVolumes, HybridClearingResult, DecryptedClearingResult, HybridMatcherStats};
pub use parallel_prefix::ParallelPrefix;
pub use order_types::{OrderType, OrderTypeBehavior};
pub use resting_book::{RestingBook, RestingBookConfig, RestingOrder, RestingBookStats};
pub use batch_window::{BatchWindow, OrderId, OrderStatus, QueuedOrder, BatchWindowMetrics, BatchClearingResult, ClearingStatus};

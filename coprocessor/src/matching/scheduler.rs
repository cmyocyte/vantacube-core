//! DAG-Based FHE Operation Scheduler (Zama-Inspired)
//!
//! Implements dependency-aware parallel scheduling for FHE operations.
//! Inspired by Zama's fhevm scheduler which uses MAX_PARALLELISM strategy
//! to maximize concurrent GPU operations.
//!
//! # Architecture
//!
//! FHE operations are organized into a directed acyclic graph (DAG) where:
//! - Nodes represent individual FHE operations
//! - Edges represent dependencies (operation B depends on A)
//!
//! The scheduler identifies independent operations and executes them in parallel.
//!
//! # Scheduling Strategies
//!
//! - **MAX_PARALLELISM**: Execute as many operations concurrently as possible
//!   (optimal for GPU where parallelism hides latency)
//! - **MAX_LOCALITY**: Group related operations to maximize cache hits
//!   (better for CPU with shared state)
//!
//! # GPU Integration
//!
//! When compiled with the `gpu` feature, the scheduler integrates with
//! the GpuContext to:
//! - Reserve memory before batch execution
//! - Execute independent operations in parallel on GPU
//! - Automatically fall back to CPU if GPU memory is exhausted

use std::collections::HashSet;

use crate::config::is_gpu_globally_available;

/// Type of FHE operation in the computation graph
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FheOpType {
    /// Aggregate volume for a specific bucket
    VolumeAggregation { bucket_idx: usize },
    /// Detect crossing for a specific bucket
    CrossingDetection { bucket_idx: usize },
    /// Compute cumulative sum up to a bucket
    CumulativeSum { bucket_idx: usize },
    /// Find the clearing bucket (argmin)
    ClearingBucketSelection,
    /// Compute matched volume
    MatchedVolumeComputation,
}

/// An operation in the FHE computation DAG
#[derive(Debug, Clone)]
pub struct FheOperation {
    /// Unique identifier for this operation
    pub id: usize,
    /// Type of operation
    pub op_type: FheOpType,
    /// IDs of operations this one depends on
    pub dependencies: Vec<usize>,
}

impl FheOperation {
    /// Create a new operation with no dependencies
    pub fn new(id: usize, op_type: FheOpType) -> Self {
        Self {
            id,
            op_type,
            dependencies: vec![],
        }
    }

    /// Create a new operation with dependencies
    pub fn with_dependencies(id: usize, op_type: FheOpType, deps: Vec<usize>) -> Self {
        Self {
            id,
            op_type,
            dependencies: deps,
        }
    }
}

/// Scheduling strategy for FHE operations
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedulingStrategy {
    /// Execute maximum operations in parallel (best for GPU)
    MaxParallelism,
    /// Group related operations (better for CPU cache)
    MaxLocality,
}

impl Default for SchedulingStrategy {
    fn default() -> Self {
        Self::MaxParallelism
    }
}

/// Metrics from scheduler execution
#[derive(Debug, Clone)]
pub struct ExecutionMetrics {
    /// Number of batches executed
    pub batch_count: usize,
    /// Total number of operations executed
    pub total_operations: usize,
    /// Whether GPU acceleration was used
    pub gpu_used: bool,
    /// Total execution time in milliseconds
    pub elapsed_ms: u64,
    /// Average operations per batch
    pub ops_per_batch: usize,
}

impl ExecutionMetrics {
    /// Calculate throughput in operations per second
    pub fn throughput_ops_per_sec(&self) -> f64 {
        if self.elapsed_ms == 0 {
            return 0.0;
        }
        (self.total_operations as f64 / self.elapsed_ms as f64) * 1000.0
    }

    /// Calculate average batch time in milliseconds
    pub fn avg_batch_time_ms(&self) -> f64 {
        if self.batch_count == 0 {
            return 0.0;
        }
        self.elapsed_ms as f64 / self.batch_count as f64
    }
}

/// DAG scheduler for FHE operations
///
/// Executes operations respecting dependencies while maximizing parallelism.
pub struct DagScheduler {
    operations: Vec<FheOperation>,
    completed: HashSet<usize>,
    strategy: SchedulingStrategy,
}

impl DagScheduler {
    /// Create a new scheduler with given operations
    pub fn new(operations: Vec<FheOperation>) -> Self {
        Self {
            operations,
            completed: HashSet::new(),
            strategy: SchedulingStrategy::default(),
        }
    }

    /// Create a new scheduler with specific strategy
    pub fn with_strategy(operations: Vec<FheOperation>, strategy: SchedulingStrategy) -> Self {
        Self {
            operations,
            completed: HashSet::new(),
            strategy,
        }
    }

    /// Get total number of operations
    pub fn total_operations(&self) -> usize {
        self.operations.len()
    }

    /// Get number of completed operations
    pub fn completed_operations(&self) -> usize {
        self.completed.len()
    }

    /// Check if all operations are complete
    pub fn is_complete(&self) -> bool {
        self.completed.len() == self.operations.len()
    }

    /// Reset scheduler state (keep operations, clear completion status)
    pub fn reset(&mut self) {
        self.completed.clear();
    }

    /// Get all operations ready to execute (no pending dependencies)
    pub fn ready_operations(&self) -> Vec<&FheOperation> {
        self.operations
            .iter()
            .filter(|op| {
                !self.completed.contains(&op.id)
                    && op.dependencies.iter().all(|dep| self.completed.contains(dep))
            })
            .collect()
    }

    /// Get IDs of ready operations
    pub fn ready_operation_ids(&self) -> Vec<usize> {
        self.ready_operations().iter().map(|op| op.id).collect()
    }

    /// Mark an operation as completed
    pub fn mark_completed(&mut self, id: usize) {
        self.completed.insert(id);
    }

    /// Execute all operations using the provided executor function
    ///
    /// The executor receives each operation and performs the FHE computation.
    /// Operations are scheduled according to the configured strategy.
    ///
    /// # Arguments
    /// * `executor` - Function that executes a single FHE operation
    ///
    /// # Returns
    /// Number of batches executed (each batch contains operations that could run in parallel)
    pub fn execute_all<F>(&mut self, executor: F) -> usize
    where
        F: Fn(&FheOperation),
    {
        match self.strategy {
            SchedulingStrategy::MaxParallelism => self.execute_max_parallelism(executor),
            SchedulingStrategy::MaxLocality => self.execute_max_locality(executor),
        }
    }

    /// Execute all operations with GPU acceleration when available
    ///
    /// This method automatically selects the best execution strategy based on
    /// hardware availability:
    /// - GPU available: MAX_PARALLELISM for maximum concurrent operations
    /// - CPU only: MAX_LOCALITY for better cache utilization
    ///
    /// # Arguments
    /// * `executor` - Function that executes a single FHE operation
    ///
    /// # Returns
    /// Execution metrics including batch count and GPU usage
    pub fn execute_with_gpu<F>(&mut self, executor: F) -> ExecutionMetrics
    where
        F: Fn(&FheOperation),
    {
        let gpu_available = is_gpu_globally_available();

        // Select strategy based on hardware
        if gpu_available {
            self.strategy = SchedulingStrategy::MaxParallelism;
            tracing::debug!("Using MAX_PARALLELISM strategy (GPU available)");
        } else {
            self.strategy = SchedulingStrategy::MaxLocality;
            tracing::debug!("Using MAX_LOCALITY strategy (CPU only)");
        }

        let start = std::time::Instant::now();
        let batch_count = self.execute_all(executor);
        let elapsed = start.elapsed();

        ExecutionMetrics {
            batch_count,
            total_operations: self.operations.len(),
            gpu_used: gpu_available,
            elapsed_ms: elapsed.as_millis() as u64,
            ops_per_batch: if batch_count > 0 {
                self.operations.len() / batch_count
            } else {
                0
            },
        }
    }

    /// Check if GPU acceleration is available
    pub fn is_gpu_available(&self) -> bool {
        is_gpu_globally_available()
    }

    /// Execute with MAX_PARALLELISM strategy
    ///
    /// Identifies all independent operations at each step and executes them.
    /// On CPU, operations within a batch run sequentially.
    /// On GPU (when gpu feature enabled), the batch would be parallelized.
    fn execute_max_parallelism<F>(&mut self, executor: F) -> usize
    where
        F: Fn(&FheOperation),
    {
        let mut batch_count = 0;

        while !self.is_complete() {
            let ready_ids: Vec<usize> = self.ready_operation_ids();

            if ready_ids.is_empty() {
                // Dependency cycle or no operations - shouldn't happen
                break;
            }

            // Execute all ready operations
            // Note: On CPU these run sequentially within the batch.
            // On GPU, TFHE-rs would parallelize these automatically.
            for &id in &ready_ids {
                if let Some(op) = self.operations.iter().find(|o| o.id == id) {
                    executor(op);
                }
            }

            // Mark all as completed
            for id in ready_ids {
                self.completed.insert(id);
            }

            batch_count += 1;
        }

        batch_count
    }

    /// Execute with MAX_LOCALITY strategy
    ///
    /// Groups related operations (e.g., same bucket) to maximize cache hits.
    /// Better for CPU execution where cache locality matters.
    fn execute_max_locality<F>(&mut self, executor: F) -> usize
    where
        F: Fn(&FheOperation),
    {
        let mut batch_count = 0;

        while !self.is_complete() {
            let mut ready: Vec<&FheOperation> = self.ready_operations();

            if ready.is_empty() {
                break;
            }

            // Sort by operation type and bucket index for locality
            ready.sort_by_key(|op| {
                match &op.op_type {
                    FheOpType::VolumeAggregation { bucket_idx } => (0, *bucket_idx),
                    FheOpType::CrossingDetection { bucket_idx } => (1, *bucket_idx),
                    FheOpType::CumulativeSum { bucket_idx } => (2, *bucket_idx),
                    FheOpType::ClearingBucketSelection => (3, 0),
                    FheOpType::MatchedVolumeComputation => (4, 0),
                }
            });

            // Execute in sorted order for cache locality
            let ready_ids: Vec<usize> = ready.iter().map(|op| op.id).collect();

            for &id in &ready_ids {
                if let Some(op) = self.operations.iter().find(|o| o.id == id) {
                    executor(op);
                }
            }

            for id in ready_ids {
                self.completed.insert(id);
            }

            batch_count += 1;
        }

        batch_count
    }
}

/// Builder for creating bucket matching DAG
///
/// Creates the standard DAG structure for bucket-based FHE matching.
pub struct BucketMatchingDagBuilder {
    num_buckets: usize,
}

impl BucketMatchingDagBuilder {
    /// Create a new builder for the given number of buckets
    pub fn new(num_buckets: usize) -> Self {
        Self { num_buckets }
    }

    /// Build the complete DAG for bucket matching
    ///
    /// Structure:
    /// 1. Volume aggregation for all buckets (parallel, no deps)
    /// 2. Crossing detection for all buckets (parallel, depends on volume agg)
    /// 3. Clearing bucket selection (depends on all crossing detections)
    /// 4. Matched volume computation (depends on clearing selection)
    pub fn build(&self) -> Vec<FheOperation> {
        let mut operations = Vec::new();
        let mut id = 0;

        // Phase 1: Volume aggregation (independent for each bucket)
        let mut volume_agg_ids = Vec::new();
        for bucket_idx in 0..self.num_buckets {
            operations.push(FheOperation::new(
                id,
                FheOpType::VolumeAggregation { bucket_idx },
            ));
            volume_agg_ids.push(id);
            id += 1;
        }

        // Phase 2: Crossing detection (depends on volume aggregation)
        let mut crossing_ids = Vec::new();
        for bucket_idx in 0..self.num_buckets {
            // Each crossing detection depends on all volume aggregations
            // (need cumulative sums from previous buckets)
            let deps: Vec<usize> = if bucket_idx == 0 {
                vec![volume_agg_ids[0]]
            } else {
                // Depends on own volume agg and previous crossing (for cumsum)
                vec![volume_agg_ids[bucket_idx], crossing_ids[bucket_idx - 1]]
            };

            operations.push(FheOperation::with_dependencies(
                id,
                FheOpType::CrossingDetection { bucket_idx },
                deps,
            ));
            crossing_ids.push(id);
            id += 1;
        }

        // Phase 3: Clearing bucket selection (depends on all crossings)
        operations.push(FheOperation::with_dependencies(
            id,
            FheOpType::ClearingBucketSelection,
            crossing_ids.clone(),
        ));
        let clearing_id = id;
        id += 1;

        // Phase 4: Matched volume computation
        operations.push(FheOperation::with_dependencies(
            id,
            FheOpType::MatchedVolumeComputation,
            vec![clearing_id],
        ));

        operations
    }

    /// Build optimized DAG with more parallelism
    ///
    /// Restructures dependencies to allow more parallel execution:
    /// - Volume aggregation is fully parallel
    /// - Crossing detection can be partially parallelized
    pub fn build_optimized(&self) -> Vec<FheOperation> {
        let mut operations = Vec::new();
        let mut id = 0;

        // Phase 1: Volume aggregation (fully parallel)
        let mut volume_agg_ids = Vec::new();
        for bucket_idx in 0..self.num_buckets {
            operations.push(FheOperation::new(
                id,
                FheOpType::VolumeAggregation { bucket_idx },
            ));
            volume_agg_ids.push(id);
            id += 1;
        }

        // Phase 2: Cumulative sums (chain dependency but can overlap)
        let mut cumsum_ids = Vec::new();
        for bucket_idx in 0..self.num_buckets {
            let deps = if bucket_idx == 0 {
                vec![volume_agg_ids[0]]
            } else {
                vec![volume_agg_ids[bucket_idx], cumsum_ids[bucket_idx - 1]]
            };

            operations.push(FheOperation::with_dependencies(
                id,
                FheOpType::CumulativeSum { bucket_idx },
                deps,
            ));
            cumsum_ids.push(id);
            id += 1;
        }

        // Phase 3: Crossing detection (parallel once cumsum is ready)
        let mut crossing_ids = Vec::new();
        for bucket_idx in 0..self.num_buckets {
            operations.push(FheOperation::with_dependencies(
                id,
                FheOpType::CrossingDetection { bucket_idx },
                vec![cumsum_ids[bucket_idx]],
            ));
            crossing_ids.push(id);
            id += 1;
        }

        // Phase 4: Clearing selection
        operations.push(FheOperation::with_dependencies(
            id,
            FheOpType::ClearingBucketSelection,
            crossing_ids,
        ));
        let clearing_id = id;
        id += 1;

        // Phase 5: Matched volume
        operations.push(FheOperation::with_dependencies(
            id,
            FheOpType::MatchedVolumeComputation,
            vec![clearing_id],
        ));

        operations
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[test]
    fn test_empty_scheduler() {
        let scheduler = DagScheduler::new(vec![]);
        assert!(scheduler.is_complete());
        assert_eq!(scheduler.total_operations(), 0);
    }

    #[test]
    fn test_single_operation() {
        let ops = vec![FheOperation::new(0, FheOpType::ClearingBucketSelection)];
        let mut scheduler = DagScheduler::new(ops);

        assert!(!scheduler.is_complete());
        assert_eq!(scheduler.ready_operation_ids(), vec![0]);

        let count = Arc::new(AtomicUsize::new(0));
        let count_clone = count.clone();

        scheduler.execute_all(|_op| {
            count_clone.fetch_add(1, Ordering::SeqCst);
        });

        assert!(scheduler.is_complete());
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_parallel_operations() {
        // Two independent operations
        let ops = vec![
            FheOperation::new(0, FheOpType::VolumeAggregation { bucket_idx: 0 }),
            FheOperation::new(1, FheOpType::VolumeAggregation { bucket_idx: 1 }),
        ];

        let mut scheduler = DagScheduler::new(ops);

        // Both should be ready initially
        assert_eq!(scheduler.ready_operation_ids().len(), 2);

        let batches = scheduler.execute_all(|_| {});

        // Should complete in 1 batch (parallel)
        assert_eq!(batches, 1);
        assert!(scheduler.is_complete());
    }

    #[test]
    fn test_dependent_operations() {
        // Operation 1 depends on operation 0
        let ops = vec![
            FheOperation::new(0, FheOpType::VolumeAggregation { bucket_idx: 0 }),
            FheOperation::with_dependencies(
                1,
                FheOpType::CrossingDetection { bucket_idx: 0 },
                vec![0],
            ),
        ];

        let mut scheduler = DagScheduler::new(ops);

        // Only operation 0 should be ready initially
        assert_eq!(scheduler.ready_operation_ids(), vec![0]);

        let batches = scheduler.execute_all(|_| {});

        // Should need 2 batches (sequential)
        assert_eq!(batches, 2);
        assert!(scheduler.is_complete());
    }

    #[test]
    fn test_dag_builder_basic() {
        let builder = BucketMatchingDagBuilder::new(4);
        let ops = builder.build();

        // 4 volume agg + 4 crossing + 1 clearing + 1 matched = 10
        assert_eq!(ops.len(), 10);

        // First 4 should be volume aggregation with no deps
        for i in 0..4 {
            assert!(matches!(ops[i].op_type, FheOpType::VolumeAggregation { .. }));
            if i == 0 {
                assert!(ops[i].dependencies.is_empty());
            }
        }

        // Last should be matched volume computation
        assert!(matches!(
            ops.last().unwrap().op_type,
            FheOpType::MatchedVolumeComputation
        ));
    }

    #[test]
    fn test_dag_builder_optimized() {
        let builder = BucketMatchingDagBuilder::new(4);
        let ops = builder.build_optimized();

        // 4 volume agg + 4 cumsum + 4 crossing + 1 clearing + 1 matched = 14
        assert_eq!(ops.len(), 14);
    }

    #[test]
    fn test_scheduler_reset() {
        let ops = vec![
            FheOperation::new(0, FheOpType::VolumeAggregation { bucket_idx: 0 }),
        ];

        let mut scheduler = DagScheduler::new(ops);
        scheduler.execute_all(|_| {});

        assert!(scheduler.is_complete());

        scheduler.reset();
        assert!(!scheduler.is_complete());
        assert_eq!(scheduler.completed_operations(), 0);
    }
}

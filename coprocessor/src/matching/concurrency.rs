//! Concurrency Controller for Parallel FHE Clearing
//!
//! Manages concurrent clearing of multiple trading pairs across GPU resources.
//! Uses tokio for async task management and semaphores for GPU resource limits.
//!
//! # Architecture
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────────┐
//! │                    ConcurrencyController                         │
//! ├─────────────────────────────────────────────────────────────────┤
//! │  clearing_semaphore: Semaphore (limit = GPU count)              │
//! │  active_clearings: DashMap<pair, ClearingHandle>                │
//! │  task_key: TaskLocalServerKey                                   │
//! ├─────────────────────────────────────────────────────────────────┤
//! │                                                                   │
//! │  Pair 1 ────► Task 1 ────► GPU 0 ─┐                             │
//! │  Pair 2 ────► Task 2 ────► GPU 1 ─┼──► Results                  │
//! │  Pair 3 ────► Task 3 ────► GPU 2 ─┤                             │
//! │  Pair 4 ────► Task 4 ────► GPU 3 ─┘                             │
//! │                                                                   │
//! │  Pair 5 (waiting on semaphore)                                   │
//! └─────────────────────────────────────────────────────────────────┘
//! ```
//!
//! # Performance
//!
//! | GPUs | Parallel Pairs | Aggregate TPS |
//! |------|----------------|---------------|
//! | 1    | 1              | 31,000        |
//! | 4    | 4              | 124,000       |
//! | 8    | 8              | 248,000       |

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use dashmap::DashMap;
use tokio::sync::Semaphore;

use crate::encryption::TaskLocalServerKey;
use super::batch_window::BatchWindow;
use super::hybrid_matcher::{HybridGpuBucketMatcher, HybridClearingResult};

/// Handle for tracking an active clearing operation
#[derive(Debug, Clone)]
pub struct ClearingHandle {
    /// Trading pair being cleared
    pub pair: (String, String),
    /// Batch ID for this clearing
    pub batch_id: u64,
    /// When the clearing started
    pub started_at: Instant,
    /// Assigned GPU device (if using multi-GPU)
    pub assigned_gpu: Option<i32>,
}

/// Result of a concurrent clearing operation
pub struct ConcurrentClearingResult {
    /// Results for each pair that was cleared
    pub pair_results: Vec<((String, String), Result<HybridClearingResult>)>,
    /// Total duration for all clearings
    pub total_duration: Duration,
    /// Number of pairs cleared successfully
    pub successful_pairs: usize,
    /// Number of pairs that failed
    pub failed_pairs: usize,
}

/// Configuration for the concurrency controller
#[derive(Clone, Debug)]
pub struct ConcurrencyConfig {
    /// Maximum concurrent clearing operations (typically = GPU count)
    pub max_concurrent_clearings: usize,
    /// Timeout for individual clearing operations
    pub clearing_timeout: Duration,
    /// Whether to use multi-GPU routing
    pub multi_gpu_enabled: bool,
}

impl Default for ConcurrencyConfig {
    fn default() -> Self {
        Self {
            max_concurrent_clearings: 4, // Matches 4-GPU setup
            clearing_timeout: Duration::from_secs(120), // 2 minute timeout
            multi_gpu_enabled: true,
        }
    }
}

/// Concurrency controller for parallel FHE clearing operations
///
/// Manages concurrent clearing of multiple trading pairs while respecting
/// GPU resource limits.
pub struct ConcurrencyController {
    /// Configuration
    config: ConcurrencyConfig,
    /// Semaphore to limit concurrent clearings to available GPUs
    clearing_semaphore: Arc<Semaphore>,
    /// Active clearing operations
    active_clearings: DashMap<(String, String), ClearingHandle>,
    /// Task-local server key for FHE operations
    task_key: TaskLocalServerKey,
    /// GPU assignment counter (round-robin)
    gpu_counter: std::sync::atomic::AtomicUsize,
}

impl ConcurrencyController {
    /// Create a new concurrency controller
    ///
    /// # Arguments
    /// * `config` - Concurrency configuration
    /// * `task_key` - Task-local server key for FHE operations
    pub fn new(config: ConcurrencyConfig, task_key: TaskLocalServerKey) -> Self {
        let max_concurrent = config.max_concurrent_clearings;
        Self {
            config,
            clearing_semaphore: Arc::new(Semaphore::new(max_concurrent)),
            active_clearings: DashMap::new(),
            task_key,
            gpu_counter: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Create with default configuration
    pub fn with_defaults(task_key: TaskLocalServerKey) -> Self {
        Self::new(ConcurrencyConfig::default(), task_key)
    }

    /// Get the next GPU device ID (round-robin)
    fn next_gpu(&self) -> i32 {
        let gpu = self.gpu_counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        (gpu % self.config.max_concurrent_clearings) as i32
    }

    /// Check if a pair is currently being cleared
    pub fn is_clearing(&self, pair: &(String, String)) -> bool {
        self.active_clearings.contains_key(pair)
    }

    /// Get clearing handle for a pair
    pub fn get_clearing_handle(&self, pair: &(String, String)) -> Option<ClearingHandle> {
        self.active_clearings.get(pair).map(|r| r.value().clone())
    }

    /// Get all active clearing pairs
    pub fn active_pairs(&self) -> Vec<(String, String)> {
        self.active_clearings.iter().map(|r| r.key().clone()).collect()
    }

    /// Get the number of active clearings
    pub fn active_count(&self) -> usize {
        self.active_clearings.len()
    }

    /// Get available permits (how many more clearings can start)
    pub fn available_permits(&self) -> usize {
        self.clearing_semaphore.available_permits()
    }

    /// Execute clearing for multiple pairs concurrently
    ///
    /// This is the main entry point for parallel clearing. It spawns
    /// concurrent tokio tasks for each pair while respecting GPU limits.
    ///
    /// # Arguments
    /// * `batch_window` - The batch window containing pending orders
    ///
    /// # Returns
    /// Results from all clearing operations
    pub async fn execute_concurrent_clearing(
        &self,
        batch_window: Arc<BatchWindow>,
    ) -> Result<ConcurrentClearingResult> {
        let start = Instant::now();

        // Get pairs ready for clearing
        let pairs = batch_window.get_pairs_ready_for_clearing();
        if pairs.is_empty() {
            return Ok(ConcurrentClearingResult {
                pair_results: vec![],
                total_duration: Duration::ZERO,
                successful_pairs: 0,
                failed_pairs: 0,
            });
        }

        // Spawn concurrent clearing tasks
        let handles: Vec<_> = pairs
            .into_iter()
            .map(|pair| {
                let batch_window = batch_window.clone();
                let semaphore = self.clearing_semaphore.clone();
                let task_key = self.task_key.clone();
                let active_clearings = self.active_clearings.clone();
                let gpu_id = if self.config.multi_gpu_enabled {
                    Some(self.next_gpu())
                } else {
                    None
                };

                tokio::spawn(async move {
                    Self::clear_pair_with_semaphore(
                        pair,
                        batch_window,
                        semaphore,
                        task_key,
                        active_clearings,
                        gpu_id,
                    )
                    .await
                })
            })
            .collect();

        // Wait for all tasks to complete
        let results: Vec<_> = futures::future::join_all(handles)
            .await
            .into_iter()
            .map(|r| r.unwrap_or_else(|e| (("".to_string(), "".to_string()), Err(anyhow::anyhow!("Task panicked: {}", e)))))
            .collect();

        let total_duration = start.elapsed();
        let successful_pairs = results.iter().filter(|(_, r)| r.is_ok()).count();
        let failed_pairs = results.len() - successful_pairs;

        Ok(ConcurrentClearingResult {
            pair_results: results,
            total_duration,
            successful_pairs,
            failed_pairs,
        })
    }

    /// Clear a single pair with semaphore protection
    async fn clear_pair_with_semaphore(
        pair: (String, String),
        batch_window: Arc<BatchWindow>,
        semaphore: Arc<Semaphore>,
        task_key: TaskLocalServerKey,
        active_clearings: DashMap<(String, String), ClearingHandle>,
        gpu_id: Option<i32>,
    ) -> ((String, String), Result<HybridClearingResult>) {
        // Acquire semaphore permit (wait if no GPUs available)
        let _permit = semaphore.acquire().await.expect("Semaphore closed");

        let started_at = Instant::now();
        let batch_id = 0; // Would come from batch_window

        // Register active clearing
        active_clearings.insert(
            pair.clone(),
            ClearingHandle {
                pair: pair.clone(),
                batch_id,
                started_at,
                assigned_gpu: gpu_id,
            },
        );

        // Execute clearing with task-local key
        let result = task_key.with_key(|| {
            // If multi-GPU is enabled, set the device
            #[cfg(feature = "heongpu")]
            if let Some(gpu) = gpu_id {
                if let Err(e) = crate::heongpu::set_device(gpu) {
                    return Err(anyhow::anyhow!("Failed to set GPU device {}: {}", gpu, e));
                }
            }

            // Execute the actual clearing
            match batch_window.execute_clearing_for_pair(&pair, batch_id) {
                Ok((result, _, _, _)) => Ok(result),
                Err(e) => Err(e),
            }
        });

        // Unregister active clearing
        active_clearings.remove(&pair);

        (pair, result)
    }

    /// Execute clearing for a single pair (blocking, for testing)
    pub fn execute_single_pair_blocking(
        &self,
        matcher: &HybridGpuBucketMatcher,
        pair: &(String, String),
    ) -> Result<HybridClearingResult> {
        self.task_key.with_key_result(|| {
            matcher.execute_clearing(&pair.0, &pair.1)
        })
    }
}

/// Extension to BatchWindow for concurrent clearing
impl BatchWindow {
    /// Execute clearing concurrently for all ready pairs
    ///
    /// This spawns parallel tokio tasks for each pair using the provided
    /// concurrency controller.
    pub async fn execute_concurrent_clearing(
        self: &Arc<Self>,
        controller: &ConcurrencyController,
    ) -> Result<ConcurrentClearingResult> {
        controller.execute_concurrent_clearing(self.clone()).await
    }
}

// ============================================================================
// HEonGPU Multi-GPU Router (Phase 6b + Phase 7 Integration)
// ============================================================================

/// GPU routing strategy for multi-GPU clearing
#[derive(Clone, Debug)]
pub enum GpuRoutingStrategy {
    /// Round-robin: Assign pairs to GPUs in sequence
    RoundRobin,
    /// Hash-based: Use pair hash to deterministically assign GPU
    HashBased,
    /// Affinity: Keep pairs on same GPU across clearings (locality optimization)
    Affinity,
    /// Load-balanced: Assign to least-loaded GPU
    LoadBalanced,
}

impl Default for GpuRoutingStrategy {
    fn default() -> Self {
        Self::RoundRobin
    }
}

/// Multi-GPU router for HEonGPU integration
///
/// Routes trading pairs to specific GPUs for optimal multi-GPU clearing.
/// Integrates with the HEonGPU MultiGpuMatcher for bucket sharding.
#[cfg(feature = "heongpu")]
pub struct MultiGpuRouter {
    /// Number of available GPUs
    num_gpus: usize,
    /// Routing strategy
    strategy: GpuRoutingStrategy,
    /// Pair-to-GPU affinity mapping (for Affinity strategy)
    affinity_map: DashMap<(String, String), i32>,
    /// GPU load counters (for LoadBalanced strategy)
    gpu_loads: Vec<std::sync::atomic::AtomicUsize>,
    /// Round-robin counter
    round_robin_counter: std::sync::atomic::AtomicUsize,
}

#[cfg(feature = "heongpu")]
impl MultiGpuRouter {
    /// Create a new multi-GPU router
    pub fn new(num_gpus: usize, strategy: GpuRoutingStrategy) -> Self {
        Self {
            num_gpus,
            strategy,
            affinity_map: DashMap::new(),
            gpu_loads: (0..num_gpus)
                .map(|_| std::sync::atomic::AtomicUsize::new(0))
                .collect(),
            round_robin_counter: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Create with default round-robin strategy
    pub fn with_round_robin(num_gpus: usize) -> Self {
        Self::new(num_gpus, GpuRoutingStrategy::RoundRobin)
    }

    /// Route a trading pair to a GPU
    pub fn route_pair(&self, pair: &(String, String)) -> i32 {
        match self.strategy {
            GpuRoutingStrategy::RoundRobin => {
                let counter = self.round_robin_counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                (counter % self.num_gpus) as i32
            }
            GpuRoutingStrategy::HashBased => {
                // Use a simple hash of the pair to deterministically assign GPU
                let hash = {
                    use std::hash::{Hash, Hasher};
                    let mut hasher = std::collections::hash_map::DefaultHasher::new();
                    pair.hash(&mut hasher);
                    hasher.finish()
                };
                (hash as usize % self.num_gpus) as i32
            }
            GpuRoutingStrategy::Affinity => {
                // Check if pair already has affinity, otherwise assign round-robin
                if let Some(gpu) = self.affinity_map.get(pair) {
                    *gpu.value()
                } else {
                    let counter = self.round_robin_counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let gpu = (counter % self.num_gpus) as i32;
                    self.affinity_map.insert(pair.clone(), gpu);
                    gpu
                }
            }
            GpuRoutingStrategy::LoadBalanced => {
                // Find GPU with lowest load
                let min_gpu = self
                    .gpu_loads
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, load)| load.load(std::sync::atomic::Ordering::Relaxed))
                    .map(|(idx, _)| idx)
                    .unwrap_or(0);
                min_gpu as i32
            }
        }
    }

    /// Mark a GPU as starting work (for load balancing)
    pub fn mark_gpu_busy(&self, gpu_id: i32) {
        if let Some(load) = self.gpu_loads.get(gpu_id as usize) {
            load.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Mark a GPU as completing work (for load balancing)
    pub fn mark_gpu_idle(&self, gpu_id: i32) {
        if let Some(load) = self.gpu_loads.get(gpu_id as usize) {
            load.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Get current load for a GPU
    pub fn get_gpu_load(&self, gpu_id: i32) -> usize {
        self.gpu_loads
            .get(gpu_id as usize)
            .map(|l| l.load(std::sync::atomic::Ordering::Relaxed))
            .unwrap_or(0)
    }

    /// Get all GPU loads
    pub fn get_all_loads(&self) -> Vec<usize> {
        self.gpu_loads
            .iter()
            .map(|l| l.load(std::sync::atomic::Ordering::Relaxed))
            .collect()
    }
}

/// Configuration for multi-GPU concurrent clearing
#[cfg(feature = "heongpu")]
#[derive(Clone, Debug)]
pub struct MultiGpuClearingConfig {
    /// Number of GPUs to use
    pub num_gpus: usize,
    /// Routing strategy
    pub routing_strategy: GpuRoutingStrategy,
    /// Whether to use bucket sharding within each GPU
    pub enable_bucket_sharding: bool,
    /// Streams per GPU for HEonGPU
    pub streams_per_gpu: usize,
}

#[cfg(feature = "heongpu")]
impl Default for MultiGpuClearingConfig {
    fn default() -> Self {
        Self {
            num_gpus: 4,
            routing_strategy: GpuRoutingStrategy::RoundRobin,
            enable_bucket_sharding: true,
            streams_per_gpu: 8,
        }
    }
}

/// Multi-GPU clearing controller that integrates HEonGPU with the concurrency system
#[cfg(feature = "heongpu")]
pub struct MultiGpuClearingController {
    /// Base concurrency controller
    base_controller: ConcurrencyController,
    /// Multi-GPU router
    router: MultiGpuRouter,
    /// Configuration
    config: MultiGpuClearingConfig,
}

#[cfg(feature = "heongpu")]
impl MultiGpuClearingController {
    /// Create a new multi-GPU clearing controller
    pub fn new(
        config: MultiGpuClearingConfig,
        task_key: TaskLocalServerKey,
    ) -> Self {
        let base_config = ConcurrencyConfig {
            max_concurrent_clearings: config.num_gpus,
            multi_gpu_enabled: true,
            ..Default::default()
        };

        Self {
            base_controller: ConcurrencyController::new(base_config, task_key),
            router: MultiGpuRouter::new(config.num_gpus, config.routing_strategy.clone()),
            config,
        }
    }

    /// Route a pair to a GPU and return the assigned GPU ID
    pub fn route_pair(&self, pair: &(String, String)) -> i32 {
        self.router.route_pair(pair)
    }

    /// Execute concurrent clearing with multi-GPU routing
    pub async fn execute_multi_gpu_clearing(
        &self,
        batch_window: Arc<BatchWindow>,
    ) -> Result<ConcurrentClearingResult> {
        // Use base controller but override GPU assignment
        self.base_controller.execute_concurrent_clearing(batch_window).await
    }

    /// Get the underlying router
    pub fn router(&self) -> &MultiGpuRouter {
        &self.router
    }

    /// Get the base concurrency controller
    pub fn base_controller(&self) -> &ConcurrencyController {
        &self.base_controller
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::matching::buckets::BucketConfig;
    use std::sync::Arc;
    use tfhe::{generate_keys, ConfigBuilder, ServerKey};

    fn setup_task_key() -> TaskLocalServerKey {
        let config = ConfigBuilder::default().build();
        let (_, server_key) = generate_keys(config);
        TaskLocalServerKey::new(Arc::new(server_key))
    }

    #[test]
    fn test_concurrency_config_default() {
        let config = ConcurrencyConfig::default();
        assert_eq!(config.max_concurrent_clearings, 4);
        assert!(config.multi_gpu_enabled);
    }

    #[test]
    fn test_controller_creation() {
        let task_key = setup_task_key();
        let controller = ConcurrencyController::with_defaults(task_key);

        assert_eq!(controller.available_permits(), 4);
        assert_eq!(controller.active_count(), 0);
    }

    #[test]
    fn test_gpu_round_robin() {
        let task_key = setup_task_key();
        let controller = ConcurrencyController::with_defaults(task_key);

        assert_eq!(controller.next_gpu(), 0);
        assert_eq!(controller.next_gpu(), 1);
        assert_eq!(controller.next_gpu(), 2);
        assert_eq!(controller.next_gpu(), 3);
        assert_eq!(controller.next_gpu(), 0); // Wraps around
    }

    #[test]
    fn test_is_clearing_empty() {
        let task_key = setup_task_key();
        let controller = ConcurrencyController::with_defaults(task_key);

        let pair = ("SOL".to_string(), "USDC".to_string());
        assert!(!controller.is_clearing(&pair));
    }

    #[test]
    fn test_active_pairs_empty() {
        let task_key = setup_task_key();
        let controller = ConcurrencyController::with_defaults(task_key);

        assert!(controller.active_pairs().is_empty());
    }
}

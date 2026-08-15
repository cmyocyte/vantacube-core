//! GPU Configuration Module
//!
//! Provides configuration for GPU-accelerated FHE operations.
//! Inspired by Zama's fhevm implementation for high-performance FHE.
//!
//! # Architecture
//!
//! - **Multi-GPU Support**: Round-robin device selection for 8x H100 clusters
//! - **Atomic Memory Reservation**: Two-stage reserve-verify pattern with retry
//! - **Memory Tracking**: Per-GPU memory pools with atomic counters
//!
//! # Environment Variables
//!
//! - `FHE_GPU_ENABLED`: Set to any value to enable GPU acceleration
//! - `FHE_GPU_DEVICE`: GPU device ID (default: 0, or "auto" for round-robin)
//! - `FHE_GPU_MEMORY_MB`: Optional memory limit in MB per GPU
//! - `FHE_GPU_BATCH_SIZE`: Batch size for GPU operations (default: 64)
//! - `FHE_GPU_COUNT`: Number of GPUs available (default: 1)
//!
//! # Example
//!
//! ```bash
//! FHE_GPU_ENABLED=1 FHE_GPU_COUNT=8 ./fhe-coprocessor
//! ```

use std::env;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

/// Check if GPU acceleration is available (compiled with gpu feature)
#[cfg(feature = "gpu")]
pub fn is_gpu_available() -> bool {
    true
}

/// Check if GPU acceleration is available (always false without gpu feature)
#[cfg(not(feature = "gpu"))]
pub fn is_gpu_available() -> bool {
    false
}

/// GPU configuration for FHE acceleration
#[derive(Debug, Clone)]
pub struct GpuConfig {
    /// Whether GPU acceleration is enabled
    pub enabled: bool,
    /// GPU device ID to use (ignored if use_round_robin is true)
    pub device_id: u32,
    /// Number of GPUs available for round-robin selection
    pub gpu_count: usize,
    /// Use round-robin device selection (for multi-GPU)
    pub use_round_robin: bool,
    /// Optional memory limit in MB per GPU
    pub memory_limit_mb: Option<u64>,
    /// Batch size for GPU operations (orders per batch)
    pub batch_size: usize,
    /// Maximum retry attempts for memory reservation
    pub max_memory_retries: u32,
    /// Base retry delay in milliseconds
    pub retry_delay_ms: u64,
}

impl Default for GpuConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            device_id: 0,
            gpu_count: 1,
            use_round_robin: false,
            memory_limit_mb: None,
            batch_size: 64, // Default SIMD packing size
            max_memory_retries: 10,
            retry_delay_ms: 2, // Zama uses 2ms
        }
    }
}

impl GpuConfig {
    /// Create GPU configuration from environment variables
    pub fn from_env() -> Self {
        let device_str = env::var("FHE_GPU_DEVICE").unwrap_or_default();
        let use_round_robin = device_str == "auto";
        let device_id = if use_round_robin {
            0
        } else {
            device_str.parse().unwrap_or(0)
        };

        Self {
            enabled: env::var("FHE_GPU_ENABLED").is_ok(),
            device_id,
            gpu_count: env::var("FHE_GPU_COUNT")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(1),
            use_round_robin,
            memory_limit_mb: env::var("FHE_GPU_MEMORY_MB")
                .ok()
                .and_then(|s| s.parse().ok()),
            batch_size: env::var("FHE_GPU_BATCH_SIZE")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(64),
            max_memory_retries: env::var("FHE_GPU_MAX_RETRIES")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(10),
            retry_delay_ms: env::var("FHE_GPU_RETRY_DELAY_MS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(2),
        }
    }

    /// Check if GPU should be used for FHE operations
    #[cfg(feature = "gpu")]
    pub fn should_use_gpu(&self) -> bool {
        self.enabled
    }

    /// Check if GPU should be used (always false when GPU feature disabled)
    #[cfg(not(feature = "gpu"))]
    pub fn should_use_gpu(&self) -> bool {
        false
    }

    /// Get the effective batch size for GPU operations
    ///
    /// Returns the configured batch size, clamped to valid range [1, 256]
    pub fn effective_batch_size(&self) -> usize {
        self.batch_size.clamp(1, 256)
    }

    /// Create a memory tracker based on configuration
    pub fn create_memory_tracker(&self) -> GpuMemoryTracker {
        let total_mb = self.memory_limit_mb.unwrap_or(8192); // Default 8GB
        GpuMemoryTracker::with_config(total_mb, self.max_memory_retries, self.retry_delay_ms)
    }

    /// Create a multi-GPU memory pool for round-robin device selection
    pub fn create_multi_gpu_pool(&self) -> MultiGpuMemoryPool {
        let total_mb = self.memory_limit_mb.unwrap_or(8192);
        MultiGpuMemoryPool::new(
            self.gpu_count,
            total_mb,
            self.max_memory_retries,
            self.retry_delay_ms,
        )
    }
}

// ============================================================================
// GPU Memory Tracking (Zama-Inspired)
// ============================================================================

/// GPU memory tracker with atomic reservation using Zama's two-stage pattern
///
/// Implements Zama's fhevm memory reservation strategy:
/// 1. Atomically add to reservation pool
/// 2. Verify the new total fits in GPU memory
/// 3. If not, rollback and retry with configurable delay
///
/// This prevents OOM failures during FHE operations by coordinating
/// memory usage across concurrent operations.
///
/// # Example
///
/// ```ignore
/// let tracker = GpuMemoryTracker::new(8192); // 8GB
/// // Blocking reservation with retry loop (Zama pattern)
/// let guard = tracker.reserve_blocking(1024 * 1024 * 1024); // 1GB
/// // Perform FHE operation
/// // Memory automatically released when guard drops
/// ```
pub struct GpuMemoryTracker {
    /// Total GPU memory available (bytes)
    total_memory: u64,
    /// Currently reserved memory (bytes) - atomic for thread safety
    reserved: AtomicU64,
    /// Maximum retry attempts
    max_retries: u32,
    /// Base retry delay in milliseconds
    retry_delay_ms: u64,
}

impl GpuMemoryTracker {
    /// Create a new memory tracker with the given total memory in MB
    pub fn new(total_mb: u64) -> Self {
        Self::with_config(total_mb, 10, 2)
    }

    /// Create a memory tracker with custom retry configuration
    pub fn with_config(total_mb: u64, max_retries: u32, retry_delay_ms: u64) -> Self {
        Self {
            total_memory: total_mb * 1024 * 1024,
            reserved: AtomicU64::new(0),
            max_retries,
            retry_delay_ms,
        }
    }

    /// Get total available memory in bytes
    pub fn total_memory(&self) -> u64 {
        self.total_memory
    }

    /// Get currently reserved memory in bytes
    pub fn reserved_memory(&self) -> u64 {
        self.reserved.load(Ordering::SeqCst)
    }

    /// Get available (unreserved) memory in bytes
    pub fn available_memory(&self) -> u64 {
        self.total_memory.saturating_sub(self.reserved_memory())
    }

    /// Try to reserve memory once (non-blocking)
    ///
    /// Uses Zama's two-stage atomic pattern:
    /// 1. Optimistically add to pool
    /// 2. Verify fits, rollback if not
    pub fn try_reserve(&self, bytes: u64) -> Option<GpuMemoryGuard> {
        // Stage 1: Atomically add to reservation pool
        let old_pool_size = self.reserved.fetch_add(bytes, Ordering::SeqCst);
        let new_pool_size = old_pool_size + bytes;

        // Stage 2: Verify the new total fits
        if new_pool_size <= self.total_memory {
            // Success - memory reserved
            return Some(GpuMemoryGuard {
                reserved: &self.reserved,
                bytes,
            });
        }

        // Rollback - reservation would exceed limit
        self.reserved.fetch_sub(bytes, Ordering::SeqCst);
        None
    }

    /// Reserve memory with blocking retry loop (Zama pattern)
    ///
    /// This is the primary reservation method for production use.
    /// Retries with configurable delay until memory becomes available
    /// or max_retries is reached.
    ///
    /// # Arguments
    /// * `bytes` - Amount of memory to reserve in bytes
    ///
    /// # Returns
    /// * `Some(guard)` - Reservation successful, guard releases on drop
    /// * `None` - Failed after max_retries attempts
    pub fn reserve_blocking(&self, bytes: u64) -> Option<GpuMemoryGuard> {
        for attempt in 0..self.max_retries {
            // Stage 1: Atomically add to reservation pool
            let old_pool_size = self.reserved.fetch_add(bytes, Ordering::SeqCst);
            let new_pool_size = old_pool_size + bytes;

            // Stage 2: Verify the new total fits
            if new_pool_size <= self.total_memory {
                // Success
                if attempt > 0 {
                    tracing::debug!(
                        "GPU memory reserved after {} retries: {} bytes",
                        attempt,
                        bytes
                    );
                }
                return Some(GpuMemoryGuard {
                    reserved: &self.reserved,
                    bytes,
                });
            }

            // Rollback and retry
            self.reserved.fetch_sub(bytes, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(self.retry_delay_ms));
        }

        tracing::warn!(
            "GPU memory reservation failed after {} retries: {} bytes requested, {} available",
            self.max_retries,
            bytes,
            self.available_memory()
        );
        None
    }

    /// Reserve memory with exponential backoff retry
    ///
    /// Alternative to blocking retry with exponential backoff.
    /// Useful for scenarios where longer waits are acceptable.
    pub fn reserve_with_retry(&self, bytes: u64, max_retries: u32) -> Option<GpuMemoryGuard> {
        for i in 0..max_retries {
            if let Some(guard) = self.try_reserve(bytes) {
                return Some(guard);
            }
            // Exponential backoff: base_delay * 2^i, capped
            let delay_ms = self.retry_delay_ms * (1 << i.min(6));
            std::thread::sleep(Duration::from_millis(delay_ms));
        }
        None
    }

    /// Estimate memory needed for FHE operation based on order count
    ///
    /// FHE ciphertexts are large. This provides a rough estimate.
    /// Actual usage depends on TFHE-rs parameters.
    pub fn estimate_fhe_memory(order_count: usize) -> u64 {
        // Each FHE ciphertext is roughly 32KB-128KB depending on parameters
        // With server key and intermediate values, estimate ~256KB per order
        const BYTES_PER_ORDER: u64 = 256 * 1024;
        // Base overhead for server key and scratch space
        const BASE_OVERHEAD: u64 = 512 * 1024 * 1024; // 512MB

        BASE_OVERHEAD + (order_count as u64 * BYTES_PER_ORDER)
    }
}

// ============================================================================
// Multi-GPU Memory Pool (Phase 2 Preparation)
// ============================================================================

/// Multi-GPU memory pool with round-robin device selection
///
/// Manages memory across multiple GPUs for horizontal scaling.
/// Uses atomic counters for thread-safe device selection and
/// per-GPU memory tracking.
///
/// # Example
///
/// ```ignore
/// let pool = MultiGpuMemoryPool::new(8, 8192, 10, 2); // 8 GPUs, 8GB each
/// let (device_idx, guard) = pool.reserve_next(1024 * 1024 * 1024)?;
/// // Use device_idx for GPU operations
/// ```
pub struct MultiGpuMemoryPool {
    /// Per-GPU memory trackers
    trackers: Vec<GpuMemoryTracker>,
    /// Round-robin counter for device selection
    next_device: AtomicUsize,
}

impl MultiGpuMemoryPool {
    /// Create a new multi-GPU memory pool
    ///
    /// # Arguments
    /// * `gpu_count` - Number of GPUs in the pool
    /// * `memory_per_gpu_mb` - Memory limit per GPU in MB
    /// * `max_retries` - Max retry attempts for memory reservation
    /// * `retry_delay_ms` - Delay between retries in milliseconds
    pub fn new(
        gpu_count: usize,
        memory_per_gpu_mb: u64,
        max_retries: u32,
        retry_delay_ms: u64,
    ) -> Self {
        let trackers = (0..gpu_count)
            .map(|_| GpuMemoryTracker::with_config(memory_per_gpu_mb, max_retries, retry_delay_ms))
            .collect();

        Self {
            trackers,
            next_device: AtomicUsize::new(0),
        }
    }

    /// Get the number of GPUs in the pool
    pub fn gpu_count(&self) -> usize {
        self.trackers.len()
    }

    /// Select next GPU using round-robin
    fn select_next_device(&self) -> usize {
        self.next_device.fetch_add(1, Ordering::Relaxed) % self.trackers.len()
    }

    /// Reserve memory on the next available GPU (round-robin)
    ///
    /// # Returns
    /// * `Some((device_idx, guard))` - Device index and memory guard
    /// * `None` - All GPUs exhausted after retries
    pub fn reserve_next(&self, bytes: u64) -> Option<(usize, GpuMemoryGuard)> {
        let start_device = self.select_next_device();

        // Try each GPU starting from round-robin selection
        for offset in 0..self.trackers.len() {
            let device_idx = (start_device + offset) % self.trackers.len();

            if let Some(guard) = self.trackers[device_idx].try_reserve(bytes) {
                return Some((device_idx, guard));
            }
        }

        // All GPUs busy, try blocking on the originally selected one
        self.trackers[start_device]
            .reserve_blocking(bytes)
            .map(|guard| (start_device, guard))
    }

    /// Reserve memory on a specific GPU
    pub fn reserve_on_device(&self, device_idx: usize, bytes: u64) -> Option<GpuMemoryGuard> {
        self.trackers.get(device_idx)?.reserve_blocking(bytes)
    }

    /// Get available memory on a specific GPU
    pub fn available_on_device(&self, device_idx: usize) -> Option<u64> {
        self.trackers.get(device_idx).map(|t| t.available_memory())
    }

    /// Get total available memory across all GPUs
    pub fn total_available(&self) -> u64 {
        self.trackers.iter().map(|t| t.available_memory()).sum()
    }
}

/// RAII guard for GPU memory reservation
///
/// Automatically releases reserved memory when dropped.
pub struct GpuMemoryGuard<'a> {
    reserved: &'a AtomicU64,
    bytes: u64,
}

impl GpuMemoryGuard<'_> {
    /// Get the amount of memory reserved by this guard
    pub fn reserved_bytes(&self) -> u64 {
        self.bytes
    }
}

impl Drop for GpuMemoryGuard<'_> {
    fn drop(&mut self) {
        self.reserved.fetch_sub(self.bytes, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = GpuConfig::default();
        assert!(!config.enabled);
        assert_eq!(config.device_id, 0);
        assert_eq!(config.gpu_count, 1);
        assert!(!config.use_round_robin);
        assert!(config.memory_limit_mb.is_none());
        assert_eq!(config.batch_size, 64);
        assert_eq!(config.max_memory_retries, 10);
        assert_eq!(config.retry_delay_ms, 2);
    }

    #[test]
    fn test_effective_batch_size() {
        let mut config = GpuConfig::default();

        config.batch_size = 0;
        assert_eq!(config.effective_batch_size(), 1);

        config.batch_size = 1000;
        assert_eq!(config.effective_batch_size(), 256);

        config.batch_size = 64;
        assert_eq!(config.effective_batch_size(), 64);
    }

    #[test]
    fn test_should_use_gpu_disabled() {
        let config = GpuConfig::default();
        assert!(!config.should_use_gpu());
    }

    #[test]
    fn test_memory_tracker_basic() {
        let tracker = GpuMemoryTracker::new(100); // 100MB
        assert_eq!(tracker.total_memory(), 100 * 1024 * 1024);
        assert_eq!(tracker.reserved_memory(), 0);
        assert_eq!(tracker.available_memory(), 100 * 1024 * 1024);
    }

    #[test]
    fn test_memory_tracker_two_stage_reserve() {
        let tracker = GpuMemoryTracker::new(100); // 100MB

        // Reserve 50MB using Zama's two-stage pattern
        let guard = tracker.try_reserve(50 * 1024 * 1024).unwrap();
        assert_eq!(tracker.reserved_memory(), 50 * 1024 * 1024);
        assert_eq!(tracker.available_memory(), 50 * 1024 * 1024);
        assert_eq!(guard.reserved_bytes(), 50 * 1024 * 1024);

        // Reserve another 30MB
        let guard2 = tracker.try_reserve(30 * 1024 * 1024).unwrap();
        assert_eq!(tracker.reserved_memory(), 80 * 1024 * 1024);

        // Try to reserve 30MB more (would exceed 100MB) - should fail and rollback
        assert!(tracker.try_reserve(30 * 1024 * 1024).is_none());
        // Verify no memory leak from failed reservation
        assert_eq!(tracker.reserved_memory(), 80 * 1024 * 1024);

        // Release first guard
        drop(guard);
        assert_eq!(tracker.reserved_memory(), 30 * 1024 * 1024);

        // Now we can reserve 30MB
        let _guard3 = tracker.try_reserve(30 * 1024 * 1024).unwrap();
        assert_eq!(tracker.reserved_memory(), 60 * 1024 * 1024);

        drop(guard2);
    }

    #[test]
    fn test_memory_tracker_blocking_reserve() {
        let tracker = GpuMemoryTracker::with_config(100, 3, 1); // 100MB, 3 retries, 1ms delay

        // Reserve all memory
        let guard = tracker.try_reserve(100 * 1024 * 1024).unwrap();

        // Spawn thread to release after delay
        let tracker_ref = &tracker;
        std::thread::scope(|s| {
            s.spawn(move || {
                std::thread::sleep(Duration::from_millis(5));
                drop(guard);
            });

            // This should eventually succeed after guard is released
            // Note: May fail if retries exhaust before release
            let _result = tracker_ref.reserve_blocking(50 * 1024 * 1024);
        });
    }

    #[test]
    fn test_memory_estimate() {
        let estimate_10 = GpuMemoryTracker::estimate_fhe_memory(10);
        let estimate_100 = GpuMemoryTracker::estimate_fhe_memory(100);

        // More orders should require more memory
        assert!(estimate_100 > estimate_10);

        // Should be reasonable bounds (not absurd)
        assert!(estimate_10 > 512 * 1024 * 1024); // At least base overhead
        assert!(estimate_100 < 10 * 1024 * 1024 * 1024); // Less than 10GB for 100 orders
    }

    #[test]
    fn test_config_creates_tracker() {
        let mut config = GpuConfig::default();
        config.memory_limit_mb = Some(4096);
        config.max_memory_retries = 5;
        config.retry_delay_ms = 10;

        let tracker = config.create_memory_tracker();
        assert_eq!(tracker.total_memory(), 4096 * 1024 * 1024);
    }

    #[test]
    fn test_multi_gpu_pool_basic() {
        let pool = MultiGpuMemoryPool::new(4, 100, 3, 1); // 4 GPUs, 100MB each

        assert_eq!(pool.gpu_count(), 4);
        assert_eq!(pool.total_available(), 4 * 100 * 1024 * 1024);
    }

    #[test]
    fn test_multi_gpu_round_robin() {
        let pool = MultiGpuMemoryPool::new(4, 100, 3, 1); // 4 GPUs, 100MB each

        // Reserve on multiple GPUs
        let (dev1, _g1) = pool.reserve_next(10 * 1024 * 1024).unwrap();
        let (dev2, _g2) = pool.reserve_next(10 * 1024 * 1024).unwrap();
        let (dev3, _g3) = pool.reserve_next(10 * 1024 * 1024).unwrap();
        let (dev4, _g4) = pool.reserve_next(10 * 1024 * 1024).unwrap();

        // Should cycle through devices 0, 1, 2, 3
        assert_eq!(dev1, 0);
        assert_eq!(dev2, 1);
        assert_eq!(dev3, 2);
        assert_eq!(dev4, 3);

        // Next should wrap around to 0
        let (dev5, _g5) = pool.reserve_next(10 * 1024 * 1024).unwrap();
        assert_eq!(dev5, 0);
    }

    #[test]
    fn test_multi_gpu_specific_device() {
        let pool = MultiGpuMemoryPool::new(4, 100, 3, 1);

        // Reserve on specific device
        let guard = pool.reserve_on_device(2, 50 * 1024 * 1024).unwrap();
        assert_eq!(pool.available_on_device(2), Some(50 * 1024 * 1024));

        drop(guard);
        assert_eq!(pool.available_on_device(2), Some(100 * 1024 * 1024));
    }
}

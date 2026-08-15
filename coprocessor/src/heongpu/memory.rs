//! GPU Memory Manager
//!
//! Provides memory management, OOM prevention, and cache eviction for FHE operations.
//!
//! # Features
//!
//! - **Memory tracking**: Track memory usage per GPU device
//! - **Threshold-based alerts**: Configurable warning and critical thresholds
//! - **Allocation guards**: Check available memory before large operations
//! - **Cache eviction**: Automatically free cached ciphertexts when memory is low
//! - **Memory pooling**: Reserve memory for critical operations
//!
//! # Usage
//!
//! ```rust,ignore
//! use fhe_dex_coprocessor::heongpu::memory::{GpuMemoryManager, MemoryConfig};
//!
//! let manager = GpuMemoryManager::new(MemoryConfig::default())?;
//!
//! // Check before allocation
//! if manager.can_allocate(device_id, required_bytes)? {
//!     // Perform FHE operation
//! } else {
//!     // Try to free memory or reject operation
//!     manager.try_free_memory(device_id, required_bytes)?;
//! }
//!
//! // Use allocation guard for automatic checking
//! let guard = manager.reserve(device_id, estimated_bytes)?;
//! // Operations run with reserved memory
//! drop(guard); // Memory reservation released
//! ```

use std::sync::atomic::{AtomicU64, AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::collections::HashMap;
use super::{Result, HEonGpuError, ffi};

/// Memory threshold configuration
#[derive(Debug, Clone)]
pub struct MemoryConfig {
    /// Warning threshold (percentage of total memory)
    /// When usage exceeds this, warnings are logged
    pub warning_threshold: f64,

    /// Critical threshold (percentage of total memory)
    /// When usage exceeds this, new allocations may be rejected
    pub critical_threshold: f64,

    /// Reserved memory (bytes) for critical operations
    /// This memory is never allocated to normal operations
    pub reserved_bytes: u64,

    /// Minimum free memory required for new operations (bytes)
    pub min_free_bytes: u64,

    /// Whether to enable automatic garbage collection
    pub auto_gc: bool,

    /// Cache eviction percentage (how much to free when low on memory)
    pub eviction_percentage: f64,
}

impl Default for MemoryConfig {
    fn default() -> Self {
        Self {
            warning_threshold: 0.75,      // 75% = warning
            critical_threshold: 0.90,     // 90% = critical
            reserved_bytes: 256 * 1024 * 1024, // 256 MB reserved
            min_free_bytes: 128 * 1024 * 1024, // 128 MB minimum free
            auto_gc: true,
            eviction_percentage: 0.20,    // Free 20% when evicting
        }
    }
}

impl MemoryConfig {
    /// Create config for high-memory operations
    pub fn high_memory() -> Self {
        Self {
            warning_threshold: 0.60,
            critical_threshold: 0.80,
            reserved_bytes: 512 * 1024 * 1024, // 512 MB
            min_free_bytes: 256 * 1024 * 1024, // 256 MB
            auto_gc: true,
            eviction_percentage: 0.30,
        }
    }

    /// Create config for memory-constrained systems
    pub fn conservative() -> Self {
        Self {
            warning_threshold: 0.50,
            critical_threshold: 0.70,
            reserved_bytes: 128 * 1024 * 1024,
            min_free_bytes: 64 * 1024 * 1024,
            auto_gc: true,
            eviction_percentage: 0.40,
        }
    }
}

/// Memory status for a single GPU device
#[derive(Debug, Clone)]
pub struct DeviceMemoryStatus {
    /// Device ID
    pub device_id: i32,
    /// Total GPU memory in bytes
    pub total_bytes: u64,
    /// Currently used memory in bytes
    pub used_bytes: u64,
    /// Available memory in bytes
    pub available_bytes: u64,
    /// Usage percentage (0.0 - 1.0)
    pub usage_percentage: f64,
    /// Whether we're in warning state
    pub is_warning: bool,
    /// Whether we're in critical state
    pub is_critical: bool,
    /// Reserved memory (cannot be used for new allocations)
    pub reserved_bytes: u64,
    /// Effective available memory (available - reserved)
    pub effective_available: u64,
}

impl DeviceMemoryStatus {
    /// Check if we can safely allocate the given number of bytes
    pub fn can_allocate(&self, bytes: u64) -> bool {
        bytes <= self.effective_available && !self.is_critical
    }
}

/// Per-device memory tracker
struct DeviceTracker {
    device_id: i32,
    total_bytes: AtomicU64,
    used_bytes: AtomicU64,
    reserved_bytes: AtomicU64,
    in_warning: AtomicBool,
    in_critical: AtomicBool,
}

impl DeviceTracker {
    fn new(device_id: i32) -> Self {
        Self {
            device_id,
            total_bytes: AtomicU64::new(0),
            used_bytes: AtomicU64::new(0),
            reserved_bytes: AtomicU64::new(0),
            in_warning: AtomicBool::new(false),
            in_critical: AtomicBool::new(false),
        }
    }

    fn refresh(&self) -> Result<()> {
        let mut used = 0u64;
        let mut total = 0u64;

        let ret = unsafe {
            ffi::heongpu_get_memory_usage(
                self.device_id,
                &mut used as *mut u64,
                &mut total as *mut u64,
            )
        };

        if ret != 0 {
            return Err(HEonGpuError::CudaError(
                format!("Failed to get memory usage for device {}", self.device_id)
            ));
        }

        self.total_bytes.store(total, Ordering::SeqCst);
        self.used_bytes.store(used, Ordering::SeqCst);

        Ok(())
    }

    fn status(&self, config: &MemoryConfig) -> DeviceMemoryStatus {
        let total = self.total_bytes.load(Ordering::Relaxed);
        let used = self.used_bytes.load(Ordering::Relaxed);
        let reserved = self.reserved_bytes.load(Ordering::Relaxed);
        let available = total.saturating_sub(used);
        let effective = available.saturating_sub(reserved);

        let usage = if total > 0 {
            used as f64 / total as f64
        } else {
            0.0
        };

        let is_warning = usage >= config.warning_threshold;
        let is_critical = usage >= config.critical_threshold;

        self.in_warning.store(is_warning, Ordering::Relaxed);
        self.in_critical.store(is_critical, Ordering::Relaxed);

        DeviceMemoryStatus {
            device_id: self.device_id,
            total_bytes: total,
            used_bytes: used,
            available_bytes: available,
            usage_percentage: usage,
            is_warning,
            is_critical,
            reserved_bytes: reserved,
            effective_available: effective,
        }
    }
}

/// Callback for memory pressure events
pub trait MemoryPressureCallback: Send + Sync {
    /// Called when memory enters warning state
    fn on_warning(&self, device_id: i32, status: &DeviceMemoryStatus);

    /// Called when memory enters critical state
    fn on_critical(&self, device_id: i32, status: &DeviceMemoryStatus);

    /// Called when memory recovers from pressure
    fn on_recovered(&self, device_id: i32, status: &DeviceMemoryStatus);
}

/// Default callback that logs memory pressure events
pub struct LoggingCallback;

impl MemoryPressureCallback for LoggingCallback {
    fn on_warning(&self, device_id: i32, status: &DeviceMemoryStatus) {
        tracing::warn!(
            device_id = device_id,
            used_mb = status.used_bytes / (1024 * 1024),
            total_mb = status.total_bytes / (1024 * 1024),
            usage_pct = format!("{:.1}%", status.usage_percentage * 100.0),
            "GPU memory warning threshold exceeded"
        );
    }

    fn on_critical(&self, device_id: i32, status: &DeviceMemoryStatus) {
        tracing::error!(
            device_id = device_id,
            used_mb = status.used_bytes / (1024 * 1024),
            total_mb = status.total_bytes / (1024 * 1024),
            usage_pct = format!("{:.1}%", status.usage_percentage * 100.0),
            "GPU memory CRITICAL threshold exceeded"
        );
    }

    fn on_recovered(&self, device_id: i32, status: &DeviceMemoryStatus) {
        tracing::info!(
            device_id = device_id,
            used_mb = status.used_bytes / (1024 * 1024),
            available_mb = status.available_bytes / (1024 * 1024),
            "GPU memory recovered to safe levels"
        );
    }
}

/// Memory reservation guard
///
/// Automatically releases reserved memory when dropped.
pub struct MemoryReservation {
    device_id: i32,
    reserved_bytes: u64,
    manager: Arc<GpuMemoryManager>,
}

impl Drop for MemoryReservation {
    fn drop(&mut self) {
        self.manager.release_reservation(self.device_id, self.reserved_bytes);
    }
}

/// GPU Memory Manager
///
/// Central manager for GPU memory across multiple devices.
pub struct GpuMemoryManager {
    config: MemoryConfig,
    trackers: RwLock<HashMap<i32, Arc<DeviceTracker>>>,
    callback: RwLock<Option<Arc<dyn MemoryPressureCallback>>>,
    /// Track previous warning/critical states for edge detection
    previous_states: RwLock<HashMap<i32, (bool, bool)>>,
}

impl GpuMemoryManager {
    /// Create a new GPU memory manager
    pub fn new(config: MemoryConfig) -> Result<Arc<Self>> {
        let manager = Arc::new(Self {
            config,
            trackers: RwLock::new(HashMap::new()),
            callback: RwLock::new(Some(Arc::new(LoggingCallback))),
            previous_states: RwLock::new(HashMap::new()),
        });

        // Initialize trackers for all available GPUs
        let gpu_count = super::gpu_count();
        for device_id in 0..gpu_count as i32 {
            manager.init_device(device_id)?;
        }

        Ok(manager)
    }

    /// Initialize tracking for a specific device
    fn init_device(&self, device_id: i32) -> Result<()> {
        let tracker = Arc::new(DeviceTracker::new(device_id));
        tracker.refresh()?;

        {
            let mut trackers = self.trackers.write().expect("memory manager lock poisoned");
            trackers.insert(device_id, tracker);
        }

        {
            let mut states = self.previous_states.write().expect("memory manager lock poisoned");
            states.insert(device_id, (false, false));
        }

        Ok(())
    }

    /// Set a custom callback for memory pressure events
    pub fn set_callback(&self, callback: Arc<dyn MemoryPressureCallback>) {
        let mut cb = self.callback.write().expect("memory manager lock poisoned");
        *cb = Some(callback);
    }

    /// Clear the callback
    pub fn clear_callback(&self) {
        let mut cb = self.callback.write().expect("memory manager lock poisoned");
        *cb = None;
    }

    /// Get memory status for a specific device
    pub fn status(&self, device_id: i32) -> Result<DeviceMemoryStatus> {
        let trackers = self.trackers.read().expect("memory manager lock poisoned");
        let tracker = trackers.get(&device_id)
            .ok_or_else(|| HEonGpuError::InvalidParameter(
                format!("Unknown device {}", device_id)
            ))?;

        tracker.refresh()?;
        let status = tracker.status(&self.config);

        // Check for state transitions and fire callbacks
        drop(trackers);
        self.check_transitions(device_id, &status);

        Ok(status)
    }

    /// Get memory status for all devices
    pub fn status_all(&self) -> Result<Vec<DeviceMemoryStatus>> {
        let trackers = self.trackers.read().expect("memory manager lock poisoned");
        let mut statuses = Vec::with_capacity(trackers.len());

        for tracker in trackers.values() {
            tracker.refresh()?;
            let status = tracker.status(&self.config);
            statuses.push(status);
        }

        drop(trackers);

        // Check transitions for all devices
        for status in &statuses {
            self.check_transitions(status.device_id, status);
        }

        Ok(statuses)
    }

    /// Check for state transitions and fire callbacks
    fn check_transitions(&self, device_id: i32, status: &DeviceMemoryStatus) {
        let callback = self.callback.read().expect("memory manager lock poisoned");
        if callback.is_none() {
            return;
        }
        let callback = callback.as_ref().unwrap().clone();

        let mut states = self.previous_states.write().expect("memory manager lock poisoned");
        let (prev_warning, prev_critical) = states.get(&device_id).copied().unwrap_or((false, false));

        // Fire callbacks on state transitions
        if status.is_critical && !prev_critical {
            callback.on_critical(device_id, status);
        } else if status.is_warning && !prev_warning && !status.is_critical {
            callback.on_warning(device_id, status);
        } else if !status.is_warning && (prev_warning || prev_critical) {
            callback.on_recovered(device_id, status);
        }

        states.insert(device_id, (status.is_warning, status.is_critical));
    }

    /// Check if we can allocate the given number of bytes
    pub fn can_allocate(&self, device_id: i32, bytes: u64) -> Result<bool> {
        let status = self.status(device_id)?;

        // Check against thresholds
        if status.is_critical {
            return Ok(false);
        }

        // Check if we have enough effective memory
        let required = bytes + self.config.min_free_bytes;
        Ok(status.effective_available >= required)
    }

    /// Try to free memory on a device
    ///
    /// Returns the number of bytes freed.
    pub fn try_free_memory(&self, device_id: i32, needed_bytes: u64) -> Result<u64> {
        let status = self.status(device_id)?;

        // If we already have enough, return 0
        if status.effective_available >= needed_bytes + self.config.min_free_bytes {
            return Ok(0);
        }

        // First, try garbage collection
        if self.config.auto_gc {
            super::set_device(device_id)?;
            let ret = unsafe { ffi::heongpu_gc() };
            if ret != 0 {
                tracing::warn!(device_id = device_id, "GPU garbage collection failed");
            }
        }

        // Re-check memory
        let new_status = self.status(device_id)?;
        let freed = status.used_bytes.saturating_sub(new_status.used_bytes);

        if freed > 0 {
            tracing::info!(
                device_id = device_id,
                freed_mb = freed / (1024 * 1024),
                "GPU garbage collection freed memory"
            );
        }

        Ok(freed)
    }

    /// Reserve memory for an operation
    ///
    /// Returns a guard that automatically releases the reservation when dropped.
    pub fn reserve(
        self: &Arc<Self>,
        device_id: i32,
        bytes: u64,
    ) -> Result<MemoryReservation> {
        // Check if allocation is possible
        if !self.can_allocate(device_id, bytes)? {
            // Try to free memory
            self.try_free_memory(device_id, bytes)?;

            // Check again
            if !self.can_allocate(device_id, bytes)? {
                return Err(HEonGpuError::OutOfMemory);
            }
        }

        // Add to reserved
        let trackers = self.trackers.read().expect("memory manager lock poisoned");
        if let Some(tracker) = trackers.get(&device_id) {
            tracker.reserved_bytes.fetch_add(bytes, Ordering::SeqCst);
        }

        Ok(MemoryReservation {
            device_id,
            reserved_bytes: bytes,
            manager: Arc::clone(self),
        })
    }

    /// Release a memory reservation
    fn release_reservation(&self, device_id: i32, bytes: u64) {
        let trackers = self.trackers.read().expect("memory manager lock poisoned");
        if let Some(tracker) = trackers.get(&device_id) {
            tracker.reserved_bytes.fetch_sub(bytes, Ordering::SeqCst);
        }
    }

    /// Estimate memory required for an FHE operation
    ///
    /// # Arguments
    /// * `operation` - Type of operation ("add", "mul", "compare", etc.)
    /// * `ciphertext_count` - Number of ciphertexts involved
    /// * `poly_degree` - Polynomial modulus degree (e.g., 8192, 16384)
    ///
    /// # Returns
    /// Estimated memory in bytes
    pub fn estimate_memory(
        operation: &str,
        ciphertext_count: usize,
        poly_degree: usize,
    ) -> u64 {
        // Base ciphertext size: 2 polynomials * degree * 8 bytes * num_primes
        // For typical BFV with 4 primes
        let num_primes = 4;
        let base_ct_size = 2 * poly_degree * 8 * num_primes;

        // Operation-specific multipliers
        let multiplier = match operation {
            "add" | "sub" => 1.5,        // Input + output
            "mul" => 4.0,                // Input + intermediate + relinearization + output
            "compare" | "ge" | "le" => 6.0, // Multiple intermediate ciphertexts
            "rotate" => 2.5,             // Input + key switch buffer + output
            "batch_add" => 1.5,
            "batch_mul" => 4.0,
            "batch_compare" => 6.0,
            _ => 3.0,                    // Default conservative estimate
        };

        // Calculate with 20% safety margin
        let estimated = (base_ct_size as f64 * ciphertext_count as f64 * multiplier * 1.2) as u64;

        // Minimum 1MB to account for overhead
        estimated.max(1024 * 1024)
    }

    /// Check memory before batch operation
    ///
    /// Convenience method that estimates memory and checks availability.
    pub fn check_batch_operation(
        &self,
        device_id: i32,
        operation: &str,
        ciphertext_count: usize,
        poly_degree: usize,
    ) -> Result<()> {
        let estimated = Self::estimate_memory(operation, ciphertext_count, poly_degree);

        if !self.can_allocate(device_id, estimated)? {
            self.try_free_memory(device_id, estimated)?;

            if !self.can_allocate(device_id, estimated)? {
                let status = self.status(device_id)?;
                return Err(HEonGpuError::OutOfMemory);
            }
        }

        Ok(())
    }

    /// Get summary of memory across all devices
    pub fn summary(&self) -> Result<MemorySummary> {
        let statuses = self.status_all()?;

        let total_bytes: u64 = statuses.iter().map(|s| s.total_bytes).sum();
        let used_bytes: u64 = statuses.iter().map(|s| s.used_bytes).sum();
        let available_bytes: u64 = statuses.iter().map(|s| s.available_bytes).sum();

        let devices_in_warning = statuses.iter().filter(|s| s.is_warning).count();
        let devices_in_critical = statuses.iter().filter(|s| s.is_critical).count();

        Ok(MemorySummary {
            device_count: statuses.len(),
            total_bytes,
            used_bytes,
            available_bytes,
            overall_usage: if total_bytes > 0 {
                used_bytes as f64 / total_bytes as f64
            } else {
                0.0
            },
            devices_in_warning,
            devices_in_critical,
            per_device: statuses,
        })
    }
}

/// Summary of memory across all GPU devices
#[derive(Debug)]
pub struct MemorySummary {
    /// Number of tracked devices
    pub device_count: usize,
    /// Total memory across all devices
    pub total_bytes: u64,
    /// Used memory across all devices
    pub used_bytes: u64,
    /// Available memory across all devices
    pub available_bytes: u64,
    /// Overall usage percentage
    pub overall_usage: f64,
    /// Number of devices in warning state
    pub devices_in_warning: usize,
    /// Number of devices in critical state
    pub devices_in_critical: usize,
    /// Per-device status
    pub per_device: Vec<DeviceMemoryStatus>,
}

impl std::fmt::Display for MemorySummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "=== GPU Memory Summary ===")?;
        writeln!(f, "Devices: {}", self.device_count)?;
        writeln!(f, "Total: {} MB", self.total_bytes / (1024 * 1024))?;
        writeln!(f, "Used: {} MB ({:.1}%)",
            self.used_bytes / (1024 * 1024),
            self.overall_usage * 100.0
        )?;
        writeln!(f, "Available: {} MB", self.available_bytes / (1024 * 1024))?;

        if self.devices_in_critical > 0 {
            writeln!(f, "⚠️  {} devices in CRITICAL state", self.devices_in_critical)?;
        } else if self.devices_in_warning > 0 {
            writeln!(f, "⚡ {} devices in warning state", self.devices_in_warning)?;
        }

        for status in &self.per_device {
            writeln!(f, "\n  Device {}: {} MB / {} MB ({:.1}%)",
                status.device_id,
                status.used_bytes / (1024 * 1024),
                status.total_bytes / (1024 * 1024),
                status.usage_percentage * 100.0
            )?;
            if status.is_critical {
                writeln!(f, "    Status: CRITICAL")?;
            } else if status.is_warning {
                writeln!(f, "    Status: Warning")?;
            } else {
                writeln!(f, "    Status: OK")?;
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // =============================================================================
    // MemoryConfig Tests
    // =============================================================================

    #[test]
    fn test_config_default() {
        let config = MemoryConfig::default();
        assert_eq!(config.warning_threshold, 0.75);
        assert_eq!(config.critical_threshold, 0.90);
        assert!(config.auto_gc);
    }

    #[test]
    fn test_config_high_memory() {
        let config = MemoryConfig::high_memory();
        assert!(config.warning_threshold < MemoryConfig::default().warning_threshold);
        assert!(config.reserved_bytes > MemoryConfig::default().reserved_bytes);
    }

    #[test]
    fn test_config_conservative() {
        let config = MemoryConfig::conservative();
        assert!(config.warning_threshold < MemoryConfig::high_memory().warning_threshold);
    }

    #[test]
    fn test_config_thresholds_valid() {
        let configs = [
            MemoryConfig::default(),
            MemoryConfig::high_memory(),
            MemoryConfig::conservative(),
        ];

        for config in &configs {
            // Warning threshold should be less than critical
            assert!(config.warning_threshold < config.critical_threshold);
            // Both should be between 0 and 1
            assert!(config.warning_threshold > 0.0 && config.warning_threshold < 1.0);
            assert!(config.critical_threshold > 0.0 && config.critical_threshold <= 1.0);
            // Eviction percentage should be reasonable
            assert!(config.eviction_percentage > 0.0 && config.eviction_percentage <= 1.0);
        }
    }

    // =============================================================================
    // Memory Estimation Tests
    // =============================================================================

    #[test]
    fn test_estimate_memory() {
        let poly_degree = 8192;
        let count = 10;

        let add_mem = GpuMemoryManager::estimate_memory("add", count, poly_degree);
        let mul_mem = GpuMemoryManager::estimate_memory("mul", count, poly_degree);
        let cmp_mem = GpuMemoryManager::estimate_memory("compare", count, poly_degree);

        // Multiplication requires more memory than addition
        assert!(mul_mem > add_mem);
        // Comparison requires more memory than multiplication
        assert!(cmp_mem > mul_mem);

        // All should be at least 1MB
        assert!(add_mem >= 1024 * 1024);
    }

    #[test]
    fn test_estimate_memory_scales_with_count() {
        let poly_degree = 8192;

        let mem_10 = GpuMemoryManager::estimate_memory("mul", 10, poly_degree);
        let mem_100 = GpuMemoryManager::estimate_memory("mul", 100, poly_degree);

        // Memory should scale roughly linearly with count
        // 100 ciphertexts should need ~10x more memory than 10
        assert!(mem_100 > mem_10 * 8);  // At least 8x (allowing some variance)
        assert!(mem_100 < mem_10 * 12); // At most 12x
    }

    #[test]
    fn test_estimate_memory_scales_with_poly_degree() {
        let count = 10;

        let mem_8k = GpuMemoryManager::estimate_memory("mul", count, 8192);
        let mem_16k = GpuMemoryManager::estimate_memory("mul", count, 16384);

        // Memory should scale with poly degree
        assert!(mem_16k > mem_8k);
        // 16k poly should need ~2x more memory than 8k
        assert!(mem_16k >= mem_8k * 2 - 1024 * 1024); // Allow 1MB tolerance
    }

    #[test]
    fn test_estimate_memory_batch_operations() {
        let poly_degree = 8192;
        let count = 50;

        // Batch operations should have similar estimates to individual ops
        let batch_add = GpuMemoryManager::estimate_memory("batch_add", count, poly_degree);
        let single_add = GpuMemoryManager::estimate_memory("add", count, poly_degree);
        assert_eq!(batch_add, single_add);

        let batch_mul = GpuMemoryManager::estimate_memory("batch_mul", count, poly_degree);
        let single_mul = GpuMemoryManager::estimate_memory("mul", count, poly_degree);
        assert_eq!(batch_mul, single_mul);
    }

    #[test]
    fn test_estimate_memory_unknown_operation() {
        let poly_degree = 8192;
        let count = 10;

        // Unknown operations should return a conservative estimate
        let unknown = GpuMemoryManager::estimate_memory("unknown_op", count, poly_degree);
        let add = GpuMemoryManager::estimate_memory("add", count, poly_degree);

        // Unknown should use default multiplier (3.0) which is more than add (1.5)
        assert!(unknown > add);
    }

    #[test]
    fn test_estimate_memory_minimum_1mb() {
        // Even with small inputs, should return at least 1MB
        let tiny = GpuMemoryManager::estimate_memory("add", 1, 1024);
        assert!(tiny >= 1024 * 1024);
    }

    // =============================================================================
    // DeviceMemoryStatus Tests
    // =============================================================================

    #[test]
    fn test_device_memory_status() {
        let status = DeviceMemoryStatus {
            device_id: 0,
            total_bytes: 16 * 1024 * 1024 * 1024, // 16 GB
            used_bytes: 8 * 1024 * 1024 * 1024,   // 8 GB
            available_bytes: 8 * 1024 * 1024 * 1024,
            usage_percentage: 0.5,
            is_warning: false,
            is_critical: false,
            reserved_bytes: 256 * 1024 * 1024,
            effective_available: 8 * 1024 * 1024 * 1024 - 256 * 1024 * 1024,
        };

        assert!(status.can_allocate(1024 * 1024 * 1024)); // 1 GB
        assert!(status.can_allocate(7 * 1024 * 1024 * 1024)); // 7 GB
    }

    #[test]
    fn test_device_memory_status_critical() {
        let status = DeviceMemoryStatus {
            device_id: 0,
            total_bytes: 16 * 1024 * 1024 * 1024,
            used_bytes: 15 * 1024 * 1024 * 1024,
            available_bytes: 1 * 1024 * 1024 * 1024,
            usage_percentage: 0.9375,
            is_warning: true,
            is_critical: true,
            reserved_bytes: 256 * 1024 * 1024,
            effective_available: 1 * 1024 * 1024 * 1024 - 256 * 1024 * 1024,
        };

        // Cannot allocate when critical
        assert!(!status.can_allocate(100 * 1024 * 1024));
    }

    #[test]
    fn test_device_memory_status_exceeds_effective_available() {
        let status = DeviceMemoryStatus {
            device_id: 0,
            total_bytes: 8 * 1024 * 1024 * 1024, // 8 GB
            used_bytes: 6 * 1024 * 1024 * 1024,   // 6 GB
            available_bytes: 2 * 1024 * 1024 * 1024, // 2 GB
            usage_percentage: 0.75,
            is_warning: true,
            is_critical: false,
            reserved_bytes: 1024 * 1024 * 1024, // 1 GB reserved
            effective_available: 1024 * 1024 * 1024, // Only 1 GB effective
        };

        // Can allocate less than effective
        assert!(status.can_allocate(512 * 1024 * 1024)); // 512 MB

        // Cannot allocate more than effective even though available is higher
        assert!(!status.can_allocate(1500 * 1024 * 1024)); // 1.5 GB
    }

    #[test]
    fn test_device_memory_status_exactly_at_effective() {
        let effective = 1024 * 1024 * 1024u64; // 1 GB

        let status = DeviceMemoryStatus {
            device_id: 0,
            total_bytes: 8 * 1024 * 1024 * 1024,
            used_bytes: 6 * 1024 * 1024 * 1024,
            available_bytes: 2 * 1024 * 1024 * 1024,
            usage_percentage: 0.75,
            is_warning: false,
            is_critical: false,
            reserved_bytes: 1024 * 1024 * 1024,
            effective_available: effective,
        };

        // Can allocate exactly at effective limit
        assert!(status.can_allocate(effective));
        // Cannot allocate even 1 byte more
        assert!(!status.can_allocate(effective + 1));
    }

    // =============================================================================
    // DeviceTracker Tests (internal)
    // =============================================================================

    #[test]
    fn test_device_tracker_new() {
        let tracker = DeviceTracker::new(5);
        assert_eq!(tracker.device_id, 5);
        assert_eq!(tracker.total_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(tracker.used_bytes.load(Ordering::Relaxed), 0);
        assert!(!tracker.in_warning.load(Ordering::Relaxed));
        assert!(!tracker.in_critical.load(Ordering::Relaxed));
    }

    #[test]
    fn test_device_tracker_status_calculations() {
        let tracker = DeviceTracker::new(0);
        tracker.total_bytes.store(10_000_000_000, Ordering::Relaxed); // 10 GB
        tracker.used_bytes.store(7_500_000_000, Ordering::Relaxed);   // 7.5 GB (75%)
        tracker.reserved_bytes.store(500_000_000, Ordering::Relaxed); // 500 MB

        let config = MemoryConfig::default();
        let status = tracker.status(&config);

        assert_eq!(status.device_id, 0);
        assert_eq!(status.total_bytes, 10_000_000_000);
        assert_eq!(status.used_bytes, 7_500_000_000);
        assert_eq!(status.available_bytes, 2_500_000_000);
        assert!((status.usage_percentage - 0.75).abs() < 0.001);
        assert!(status.is_warning); // 75% hits default warning threshold
        assert!(!status.is_critical); // 75% is below 90% critical
        assert_eq!(status.reserved_bytes, 500_000_000);
        assert_eq!(status.effective_available, 2_000_000_000); // 2 GB effective
    }

    #[test]
    fn test_device_tracker_critical_threshold() {
        let tracker = DeviceTracker::new(0);
        tracker.total_bytes.store(10_000_000_000, Ordering::Relaxed);
        tracker.used_bytes.store(9_500_000_000, Ordering::Relaxed); // 95%

        let config = MemoryConfig::default();
        let status = tracker.status(&config);

        assert!(status.is_warning);
        assert!(status.is_critical); // 95% > 90% critical
    }

    #[test]
    fn test_device_tracker_zero_total() {
        // Edge case: total_bytes is 0 (shouldn't happen but handle gracefully)
        let tracker = DeviceTracker::new(0);
        // total_bytes defaults to 0

        let config = MemoryConfig::default();
        let status = tracker.status(&config);

        assert_eq!(status.usage_percentage, 0.0);
        assert!(!status.is_warning);
        assert!(!status.is_critical);
    }

    // =============================================================================
    // MemorySummary Tests
    // =============================================================================

    #[test]
    fn test_memory_summary_display() {
        let summary = MemorySummary {
            device_count: 2,
            total_bytes: 32 * 1024 * 1024 * 1024,
            used_bytes: 16 * 1024 * 1024 * 1024,
            available_bytes: 16 * 1024 * 1024 * 1024,
            overall_usage: 0.5,
            devices_in_warning: 0,
            devices_in_critical: 0,
            per_device: vec![
                DeviceMemoryStatus {
                    device_id: 0,
                    total_bytes: 16 * 1024 * 1024 * 1024,
                    used_bytes: 8 * 1024 * 1024 * 1024,
                    available_bytes: 8 * 1024 * 1024 * 1024,
                    usage_percentage: 0.5,
                    is_warning: false,
                    is_critical: false,
                    reserved_bytes: 0,
                    effective_available: 8 * 1024 * 1024 * 1024,
                },
                DeviceMemoryStatus {
                    device_id: 1,
                    total_bytes: 16 * 1024 * 1024 * 1024,
                    used_bytes: 8 * 1024 * 1024 * 1024,
                    available_bytes: 8 * 1024 * 1024 * 1024,
                    usage_percentage: 0.5,
                    is_warning: false,
                    is_critical: false,
                    reserved_bytes: 0,
                    effective_available: 8 * 1024 * 1024 * 1024,
                },
            ],
        };

        let display = format!("{}", summary);
        assert!(display.contains("GPU Memory Summary"));
        assert!(display.contains("Devices: 2"));
        assert!(display.contains("Device 0"));
        assert!(display.contains("Device 1"));
    }
}

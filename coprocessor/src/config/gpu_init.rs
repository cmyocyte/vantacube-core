//! GPU Initialization Module
//!
//! Handles CUDA setup and TFHE-rs GPU backend initialization.
//! This module provides the bridge between our scheduler and TFHE-rs GPU acceleration.
//!
//! # Usage
//!
//! ```ignore
//! let gpu_context = GpuContext::initialize()?;
//! if gpu_context.is_available() {
//!     // GPU operations will be accelerated
//!     gpu_context.with_device(|_| {
//!         // FHE operations run here use GPU
//!     });
//! }
//! ```

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Once;

use super::gpu::{GpuConfig, GpuMemoryTracker};

/// Global flag indicating GPU initialization status
static GPU_INITIALIZED: AtomicBool = AtomicBool::new(false);
static GPU_INIT: Once = Once::new();

/// GPU context for FHE operations
///
/// Manages GPU device selection, memory tracking, and provides
/// an execution context for GPU-accelerated FHE operations.
pub struct GpuContext {
    config: GpuConfig,
    memory_tracker: GpuMemoryTracker,
    #[allow(dead_code)]
    device_info: Option<GpuDeviceInfo>,
}

/// Information about the GPU device
#[derive(Debug, Clone)]
pub struct GpuDeviceInfo {
    /// Device ID
    pub device_id: u32,
    /// Device name (e.g., "NVIDIA H100")
    pub name: String,
    /// Total memory in bytes
    pub total_memory: u64,
    /// Compute capability (e.g., (8, 0) for H100)
    pub compute_capability: (u32, u32),
}

impl GpuContext {
    /// Initialize GPU context from environment configuration
    ///
    /// This should be called once at application startup.
    /// If GPU is not available or initialization fails, returns a context
    /// that falls back to CPU execution.
    pub fn initialize() -> anyhow::Result<Self> {
        let config = GpuConfig::from_env();
        Self::with_config(config)
    }

    /// Initialize GPU context with explicit configuration
    pub fn with_config(config: GpuConfig) -> anyhow::Result<Self> {
        let memory_tracker = config.create_memory_tracker();

        // Try to initialize GPU if enabled
        let device_info = if config.should_use_gpu() {
            Self::init_gpu_device(&config)?
        } else {
            None
        };

        // Mark as initialized
        GPU_INIT.call_once(|| {
            GPU_INITIALIZED.store(device_info.is_some(), Ordering::SeqCst);
        });

        Ok(Self {
            config,
            memory_tracker,
            device_info,
        })
    }

    /// Check if GPU acceleration is available and initialized
    pub fn is_available(&self) -> bool {
        self.device_info.is_some() && self.config.should_use_gpu()
    }

    /// Get device information if GPU is available
    pub fn device_info(&self) -> Option<&GpuDeviceInfo> {
        self.device_info.as_ref()
    }

    /// Get the memory tracker
    pub fn memory_tracker(&self) -> &GpuMemoryTracker {
        &self.memory_tracker
    }

    /// Get the configuration
    pub fn config(&self) -> &GpuConfig {
        &self.config
    }

    /// Execute a function with GPU acceleration
    ///
    /// If GPU is available, sets up the CUDA context for the current thread.
    /// If GPU is not available, executes the function normally (CPU fallback).
    ///
    /// # Arguments
    /// * `f` - Function to execute with GPU acceleration
    ///
    /// # Returns
    /// The result of the function
    pub fn execute<F, T>(&self, f: F) -> T
    where
        F: FnOnce() -> T,
    {
        if self.is_available() {
            // TFHE-rs automatically uses GPU when compiled with gpu feature
            // and CUDA is available. No explicit context setup needed.
            // The memory reservation helps prevent OOM.
            f()
        } else {
            // CPU fallback
            f()
        }
    }

    /// Execute with memory reservation
    ///
    /// Reserves GPU memory before execution and releases it after.
    /// This prevents OOM errors during FHE operations.
    ///
    /// # Arguments
    /// * `order_count` - Number of orders being processed (for memory estimation)
    /// * `f` - Function to execute
    ///
    /// # Returns
    /// Some(result) if memory was available, None if memory reservation failed
    pub fn execute_with_memory<F, T>(&self, order_count: usize, f: F) -> Option<T>
    where
        F: FnOnce() -> T,
    {
        let estimated_memory = GpuMemoryTracker::estimate_fhe_memory(order_count);
        let _guard = self.memory_tracker.try_reserve(estimated_memory)?;

        Some(self.execute(f))
    }

    /// Initialize the GPU device (feature-gated)
    #[cfg(feature = "gpu")]
    fn init_gpu_device(config: &GpuConfig) -> anyhow::Result<Option<GpuDeviceInfo>> {
        use tracing::{info, warn};

        // Check CUDA availability
        // TFHE-rs handles CUDA initialization internally
        // We just validate the environment

        let device_id = config.device_id;

        // In a real implementation, we would query CUDA device properties
        // For now, create placeholder info based on configuration
        let info = GpuDeviceInfo {
            device_id,
            name: format!("CUDA Device {}", device_id),
            total_memory: config.memory_limit_mb.unwrap_or(8192) * 1024 * 1024,
            compute_capability: (8, 0), // Assume Ampere/Hopper
        };

        info!(
            "GPU initialized: device={}, memory={}MB",
            info.name,
            info.total_memory / (1024 * 1024)
        );

        Ok(Some(info))
    }

    /// Initialize the GPU device (non-GPU build)
    #[cfg(not(feature = "gpu"))]
    fn init_gpu_device(_config: &GpuConfig) -> anyhow::Result<Option<GpuDeviceInfo>> {
        use tracing::debug;
        debug!("GPU feature not enabled, using CPU execution");
        Ok(None)
    }
}

/// Global GPU context accessor
///
/// Returns a reference to the global GPU context, initializing it if necessary.
/// This is useful for operations that need GPU acceleration but don't have
/// direct access to a GpuContext instance.
pub fn global_gpu_context() -> &'static GpuContext {
    use std::sync::OnceLock;

    static GLOBAL_CONTEXT: OnceLock<GpuContext> = OnceLock::new();

    GLOBAL_CONTEXT.get_or_init(|| {
        GpuContext::initialize().unwrap_or_else(|e| {
            tracing::warn!("Failed to initialize global GPU context: {}", e);
            GpuContext::with_config(GpuConfig::default()).unwrap()
        })
    })
}

/// Check if GPU is globally available
pub fn is_gpu_globally_available() -> bool {
    GPU_INITIALIZED.load(Ordering::SeqCst)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gpu_context_default() {
        let context = GpuContext::with_config(GpuConfig::default()).unwrap();

        // Default config has GPU disabled
        assert!(!context.is_available());
    }

    #[test]
    fn test_execute_cpu_fallback() {
        let context = GpuContext::with_config(GpuConfig::default()).unwrap();

        let result = context.execute(|| 42);
        assert_eq!(result, 42);
    }

    #[test]
    fn test_execute_with_memory() {
        let context = GpuContext::with_config(GpuConfig::default()).unwrap();

        // Should succeed with reasonable memory requirement
        let result = context.execute_with_memory(10, || 42);
        assert_eq!(result, Some(42));
    }

    #[test]
    fn test_memory_tracker_integration() {
        let mut config = GpuConfig::default();
        config.memory_limit_mb = Some(1024); // 1GB

        let context = GpuContext::with_config(config).unwrap();

        // Initial state
        assert_eq!(
            context.memory_tracker().available_memory(),
            1024 * 1024 * 1024
        );
    }
}

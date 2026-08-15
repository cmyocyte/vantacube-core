//! Configuration Module
//!
//! Provides runtime configuration for the FHE coprocessor.

pub mod buckets;
pub mod gpu;
pub mod gpu_init;

pub use buckets::{BucketParams, DEFAULT_NUM_BUCKETS};
pub use gpu::{GpuConfig, GpuMemoryTracker, GpuMemoryGuard, MultiGpuMemoryPool, is_gpu_available};
pub use gpu_init::{GpuContext, GpuDeviceInfo, global_gpu_context, is_gpu_globally_available};

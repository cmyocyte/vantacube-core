//! GPU Acceleration Module
//!
//! Provides GPU-accelerated FHE operations through multiple backends.
//!
//! # Backends
//!
//! ## tfhe-rs GPU (Built-in)
//! - Intra-operation parallelism (GPU cores for single FHE op)
//! - Enabled via `set_server_key(gpu_key)`
//! - ~2-3x speedup over CPU
//!
//! ## HEonGPU (Optional)
//! - Inter-operation parallelism (multiple FHE ops in parallel)
//! - Requires external C++ library
//! - ~3-5x additional speedup
//! - Enable with `--features heongpu`
//!
//! # Performance Comparison
//!
//! | Backend | 128 additions | Speedup vs CPU |
//! |---------|---------------|----------------|
//! | CPU (tfhe-rs) | ~19.2s | 1x |
//! | GPU (tfhe-rs) | ~9.6s | 2x |
//! | GPU (HEonGPU) | ~2.4s | 8x |
//!
//! # Usage
//!
//! ```ignore
//! use crate::gpu::heongpu::{HEonGpuContext, create_shared_context};
//!
//! // Check if HEonGPU is available
//! let ctx = HEonGpuContext::new()?;
//! if ctx.is_available() {
//!     // Use HEonGPU batched operations
//!     let results = ctx.prefix_sum(&values)?;
//! } else {
//!     // Fall back to tfhe-rs
//!     let results = ParallelPrefix::inclusive_sum(&values);
//! }
//! ```

// Legacy HEonGPU FFI - only used when heongpu feature is NOT enabled
// When heongpu feature IS enabled, use the new crate::heongpu module instead
// This avoids FFI signature conflicts between old and new bindings
#[cfg(not(feature = "heongpu"))]
pub mod heongpu_ffi;
#[cfg(not(feature = "heongpu"))]
pub mod heongpu;

#[cfg(not(feature = "heongpu"))]
pub use heongpu::{HEonGpuContext, SharedHEonGpuContext, create_shared_context};
#[cfg(not(feature = "heongpu"))]
pub use heongpu_ffi::{HEonGpuConfig, HEonGpuError};

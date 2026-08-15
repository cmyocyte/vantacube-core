//! HEonGPU Integration Module
//!
//! This module provides native Rust bindings for HEonGPU's BFV scheme,
//! enabling true inter-operation GPU parallelism for FHE operations.
//!
//! # Architecture
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────┐
//! │                    Rust Application                          │
//! ├─────────────────────────────────────────────────────────────┤
//! │  context.rs   │  keys.rs    │  ciphertext.rs │  operators.rs │
//! │  BFV Context  │  Key Mgmt   │  Encrypted Int │  Batched Ops  │
//! ├─────────────────────────────────────────────────────────────┤
//! │                      ffi.rs (C FFI)                          │
//! ├─────────────────────────────────────────────────────────────┤
//! │                heongpu_wrapper.cpp (C++ Wrapper)             │
//! ├─────────────────────────────────────────────────────────────┤
//! │                    HEonGPU C++ Library                       │
//! ├─────────────────────────────────────────────────────────────┤
//! │                         CUDA                                 │
//! └─────────────────────────────────────────────────────────────┘
//! ```
//!
//! # Key Advantage: Multi-Stream Parallelism
//!
//! Unlike tfhe-rs which only provides intra-operation parallelism,
//! HEonGPU enables multiple FHE operations to execute in parallel
//! across different CUDA streams:
//!
//! ```text
//! tfhe-rs (sequential):
//!   Op1 ──────────────> Op2 ──────────────> Op3 ──────────────>
//!
//! HEonGPU (parallel):
//!   Stream 0: Op1 ──────────────>
//!   Stream 1:     Op2 ──────────────>
//!   Stream 2:         Op3 ──────────────>
//! ```
//!
//! # Performance Target
//!
//! | Metric | tfhe-rs | HEonGPU | Speedup |
//! |--------|---------|---------|---------|
//! | Clearing time (624 ops) | 56s | 5s | 11x |
//! | TPS (100 orders) | 1.79 | 20 | 11x |
//! | TPS (1000 orders) | 17.9 | 200 | 11x |

pub mod ffi;
pub mod context;
pub mod keys;
pub mod ciphertext;
pub mod operators;
pub mod comparison;
pub mod serializer;
pub mod order;
pub mod ciphertext_validity;
pub mod matcher;
pub mod volume_quantization;
pub mod simd_buckets;
pub mod simd_matcher;
pub mod shard;
pub mod multi_gpu_matcher;
pub mod memory;
pub mod resting_book;
pub mod oblivious_match;
pub mod simd_level_lookup;
pub mod encrypted_book_manager;
pub mod order_enforcement;
pub mod fhe_compat;
pub mod clob;
pub mod ciphertext_bridge;
pub mod perp_engine;
pub mod native_format;
pub mod batch_upload;

// Re-exports for convenience
pub use context::{BfvContext, BfvParams};
pub use keys::{SecretKey, PublicKey, RelinKey, GaloisKey, KeyPair};
pub use ciphertext::{EncryptedInt, EncryptedBool};
pub use operators::{BfvOperator, BatchedOperator};
pub use comparison::{ComparisonOperator, ComparisonMode, SAFE_RANGE_UPPER, COMPARISON_POLY_N, COMPARISON_POLY_COEFFS};
pub use serializer::{Serializable, Deserializable};
pub use order::{OrderSide, OrderType, PlaintextOrder, HEonGpuOrder, HEonGpuMatchResult, OrderBatch, ClientBfvOrder};
pub use matcher::{HEonGpuBucketMatcher, HEonGpuBucketVolumes, BucketConfig, ClearingResult, DecryptedClearingResult, OrderFillStatus, DEFAULT_NUM_BUCKETS};
pub use volume_quantization::{PendingOrder, QuantizationResult, BSGS_MAX_CUMULATIVE, quantize_order_batch};
pub use simd_buckets::{SimdBucketVolumes, SimdClearingResult, DecryptedSimdClearing, SIMD_NUM_BUCKETS};
pub use simd_matcher::{SimdMatcher, SimdMatcherConfig, SimdClearingOutput, DoubleBufferedSimdBook, StagedOrder, StagedOrderType, DrainedOrderMeta, RawV1Order};
pub use shard::{GpuShard, ShardConfig, ShardBoundary, NUM_BUCKETS};
pub use multi_gpu_matcher::{MultiGpuMatcher, MultiGpuConfig, MultiGpuClearingResult, ClearingTimingReport};
pub use ciphertext_validity::CiphertextValidator;
pub use memory::{GpuMemoryManager, MemoryConfig, DeviceMemoryStatus, MemorySummary, MemoryReservation};
pub use resting_book::{
    RestingBookConfig as HEonGpuRestingBookConfig,
    EncryptedPriceLevel, EncryptedRestingBook,
    PlaintextPriceLevel, PlaintextRestingBook,
    FallbackMode, RestingBookStats,
};
pub use oblivious_match::{
    PlaintextObliviousMatch, CostEstimate,
    MatchResult as ObliviousMatchResult,
    ObliviousOps, PlaintextOps, EncryptedOps,
    EncryptedObliviousMatch, EncryptedMatchResult2,
};
pub use simd_level_lookup::{
    PlaintextLevelLookup, LookupResult, BroadcastPipeline,
    EncryptedLevelLookup,
};
pub use encrypted_book_manager::{
    EncryptedBookManager, SimdPackedBook, DecryptedFillResult,
};
pub use order_enforcement::{
    OrderTypeEnforcementResult, enforce_order_types, should_reject_post_only,
};
pub use clob::{
    ClobOrderBook, IncomingOrder, RestingOrder, OrderFill,
    ClobMatchResult, BookDepth, BookLevel,
    ClobWithSimd, SimdCrossingResult,
};
pub use fhe_compat::{
    FheCompatKeys, FheCompatKeysSIMD, get_fhe_crate_primes_for_params,
    BFV_SIMD_POLY_DEGREE, BFV_SIMD_PLAIN_MODULUS, BFV_SIMD_MODULI_SIZES,
};
pub use native_format::{NttRootTables, ingest_native_ciphertext};
pub use batch_upload::BatchUploader;
pub use perp_engine::{
    PerpSide, EncryptedPosition, PlaintextPositionShadow,
    HealthCheckResult, ClosePositionResult, FundingRateResult,
    PerpPositionManager,
};

use std::sync::Once;

static INIT: Once = Once::new();
static mut HEONGPU_AVAILABLE: bool = false;

/// Initialize the HEonGPU library
///
/// Must be called before any HEonGPU operations.
/// Safe to call multiple times - only initializes once.
pub fn init() -> Result<()> {
    let mut result = Ok(());

    INIT.call_once(|| {
        match unsafe { ffi::heongpu_global_init() } {
            0 => {
                unsafe { HEONGPU_AVAILABLE = true };
            }
            code => {
                result = Err(HEonGpuError::from_code(code));
            }
        }
    });

    result
}

/// Check if HEonGPU is available and initialized
pub fn is_available() -> bool {
    unsafe { HEONGPU_AVAILABLE }
}

/// Get the number of available GPUs
pub fn gpu_count() -> usize {
    if is_available() {
        unsafe { ffi::heongpu_get_gpu_count() as usize }
    } else {
        0
    }
}

/// Synchronize all CUDA operations
///
/// Waits for all pending GPU operations to complete.
pub fn sync_all() -> Result<()> {
    if !is_available() {
        return Err(HEonGpuError::NotInitialized);
    }
    let ret = unsafe { ffi::heongpu_sync_all() };
    if ret == 0 {
        Ok(())
    } else {
        Err(HEonGpuError::from_code(ret))
    }
}

/// Set the active CUDA device for subsequent operations
///
/// # Arguments
/// * `device_id` - GPU device index (0-based)
///
/// # Returns
/// Ok(()) on success, Err if device doesn't exist or CUDA error
pub fn set_device(device_id: i32) -> Result<()> {
    if !is_available() {
        return Err(HEonGpuError::NotInitialized);
    }
    let ret = unsafe { ffi::heongpu_set_device(device_id) };
    if ret == 0 {
        Ok(())
    } else {
        Err(HEonGpuError::from_code(ret))
    }
}

/// Get the current active CUDA device
///
/// # Returns
/// Device index on success, -1 if not available
pub fn get_device() -> i32 {
    if !is_available() {
        return -1;
    }
    unsafe { ffi::heongpu_get_device() }
}

/// Synchronize a specific CUDA device
///
/// Waits for all pending GPU operations on the specified device to complete.
pub fn sync_device(device_id: i32) -> Result<()> {
    if !is_available() {
        return Err(HEonGpuError::NotInitialized);
    }
    let ret = unsafe { ffi::heongpu_sync_device(device_id) };
    if ret == 0 {
        Ok(())
    } else {
        Err(HEonGpuError::from_code(ret))
    }
}

/// HEonGPU error type
#[derive(Debug, Clone, thiserror::Error)]
pub enum HEonGpuError {
    #[error("HEonGPU not initialized")]
    NotInitialized,

    #[error("Invalid context")]
    InvalidContext,

    #[error("Invalid key")]
    InvalidKey,

    #[error("Invalid ciphertext")]
    InvalidCiphertext,

    #[error("CUDA error: {0}")]
    CudaError(String),

    #[error("Out of GPU memory")]
    OutOfMemory,

    #[error("Invalid parameter: {0}")]
    InvalidParameter(String),

    #[error("Serialization error: {0}")]
    SerializationError(String),

    #[error("Operation failed: {0}")]
    OperationFailed(String),

    #[error("Unknown error (code: {0})")]
    Unknown(i32),
}

impl HEonGpuError {
    pub fn from_code(code: i32) -> Self {
        match code {
            -1 => HEonGpuError::InvalidContext,
            -2 => HEonGpuError::InvalidKey,
            -3 => HEonGpuError::InvalidCiphertext,
            -4 => HEonGpuError::CudaError("Unknown CUDA error".to_string()),
            -5 => HEonGpuError::OutOfMemory,
            -6 => HEonGpuError::InvalidParameter("Unknown parameter error".to_string()),
            -7 => HEonGpuError::NotInitialized,
            _ => HEonGpuError::Unknown(code),
        }
    }
}

/// Result type for HEonGPU operations
pub type Result<T> = std::result::Result<T, HEonGpuError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_init() {
        // Init may succeed or fail depending on HEonGPU availability
        let _ = init();
    }

    #[test]
    fn test_is_available() {
        let _ = init();
        // Just check it doesn't panic
        let _available = is_available();
    }

    #[test]
    fn test_gpu_count() {
        let _ = init();
        let count = gpu_count();
        // Should be 0 if not available, or actual count
        assert!(count <= 16); // Reasonable upper bound
    }
}

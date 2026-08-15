//! HEonGPU FFI Bindings
//!
//! Low-level C FFI bindings for the HEonGPU library.
//! HEonGPU provides true inter-operation GPU parallelism for FHE.
//!
//! # Safety
//!
//! These are unsafe FFI bindings. Use the safe wrapper in `heongpu.rs` instead.
//!
//! # Setup
//!
//! HEonGPU must be compiled and installed on the system:
//!
//! ```bash
//! git clone https://github.com/Alisah-Ozcan/HEonGPU
//! cd HEonGPU && mkdir build && cd build
//! cmake .. -DCMAKE_BUILD_TYPE=Release
//! make -j
//! sudo make install
//! ```
//!
//! # References
//!
//! - HEonGPU: https://github.com/Alisah-Ozcan/HEonGPU
//! - Paper: "HEonGPU: Accelerating Homomorphic Encryption on GPUs"

use std::ffi::c_void;
use std::os::raw::{c_char, c_int, c_ulong};

/// Opaque handle to HEonGPU context
pub type HEonGpuContextHandle = *mut c_void;

/// Opaque handle to HEonGPU ciphertext
pub type HEonGpuCiphertextHandle = *mut c_void;

/// Opaque handle to HEonGPU key
pub type HEonGpuKeyHandle = *mut c_void;

/// Error codes returned by HEonGPU functions
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HEonGpuError {
    Success = 0,
    InvalidContext = -1,
    InvalidKey = -2,
    InvalidCiphertext = -3,
    CudaError = -4,
    OutOfMemory = -5,
    InvalidParameter = -6,
    NotInitialized = -7,
    IncompatibleFormat = -8,
    Unknown = -99,
}

impl From<c_int> for HEonGpuError {
    fn from(code: c_int) -> Self {
        match code {
            0 => HEonGpuError::Success,
            -1 => HEonGpuError::InvalidContext,
            -2 => HEonGpuError::InvalidKey,
            -3 => HEonGpuError::InvalidCiphertext,
            -4 => HEonGpuError::CudaError,
            -5 => HEonGpuError::OutOfMemory,
            -6 => HEonGpuError::InvalidParameter,
            -7 => HEonGpuError::NotInitialized,
            -8 => HEonGpuError::IncompatibleFormat,
            _ => HEonGpuError::Unknown,
        }
    }
}

impl std::fmt::Display for HEonGpuError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HEonGpuError::Success => write!(f, "Success"),
            HEonGpuError::InvalidContext => write!(f, "Invalid context handle"),
            HEonGpuError::InvalidKey => write!(f, "Invalid key handle"),
            HEonGpuError::InvalidCiphertext => write!(f, "Invalid ciphertext handle"),
            HEonGpuError::CudaError => write!(f, "CUDA runtime error"),
            HEonGpuError::OutOfMemory => write!(f, "Out of GPU memory"),
            HEonGpuError::InvalidParameter => write!(f, "Invalid parameter"),
            HEonGpuError::NotInitialized => write!(f, "HEonGPU not initialized"),
            HEonGpuError::IncompatibleFormat => write!(f, "Incompatible ciphertext format"),
            HEonGpuError::Unknown => write!(f, "Unknown error"),
        }
    }
}

impl std::error::Error for HEonGpuError {}

/// Configuration for HEonGPU initialization
#[repr(C)]
#[derive(Debug, Clone)]
pub struct HEonGpuConfig {
    /// Number of GPUs to use (0 = auto-detect)
    pub gpu_count: c_int,
    /// Polynomial degree for TFHE (default: 2048)
    pub poly_degree: c_ulong,
    /// Log of the coefficient modulus bits
    pub log_q: c_int,
    /// Enable multi-stream execution
    pub multi_stream: c_int,
    /// Number of CUDA streams per GPU
    pub streams_per_gpu: c_int,
}

impl Default for HEonGpuConfig {
    fn default() -> Self {
        Self {
            gpu_count: 0,           // Auto-detect
            poly_degree: 2048,      // Standard TFHE
            log_q: 64,              // 64-bit coefficients
            multi_stream: 1,        // Enable multi-stream
            streams_per_gpu: 4,     // 4 streams per GPU
        }
    }
}

// When HEonGPU is available, link against it
#[cfg(feature = "heongpu")]
#[link(name = "heongpu", kind = "dylib")]
extern "C" {
    //=========================================================================
    // Initialization and Cleanup
    //=========================================================================

    /// Initialize HEonGPU context with configuration
    ///
    /// # Returns
    /// - Success: Valid context handle
    /// - Error: null pointer
    pub fn heongpu_init(config: *const HEonGpuConfig) -> HEonGpuContextHandle;

    /// Cleanup and free HEonGPU context
    pub fn heongpu_cleanup(ctx: HEonGpuContextHandle);

    /// Get last error message
    pub fn heongpu_get_error(ctx: HEonGpuContextHandle, buffer: *mut c_char, buffer_size: c_ulong) -> c_int;

    //=========================================================================
    // Key Management
    //=========================================================================

    /// Import tfhe-rs serialized key into HEonGPU
    ///
    /// # Arguments
    /// * `ctx` - HEonGPU context
    /// * `key_data` - Pointer to serialized tfhe-rs server key
    /// * `key_size` - Size of key data in bytes
    ///
    /// # Returns
    /// - Success: Valid key handle
    /// - Error: null pointer
    pub fn heongpu_import_tfhe_key(
        ctx: HEonGpuContextHandle,
        key_data: *const u8,
        key_size: c_ulong,
    ) -> HEonGpuKeyHandle;

    /// Free a key handle
    pub fn heongpu_free_key(ctx: HEonGpuContextHandle, key: HEonGpuKeyHandle);

    //=========================================================================
    // Ciphertext Management
    //=========================================================================

    /// Import tfhe-rs serialized ciphertext into HEonGPU
    ///
    /// # Arguments
    /// * `ctx` - HEonGPU context
    /// * `ct_data` - Pointer to serialized tfhe-rs ciphertext
    /// * `ct_size` - Size of ciphertext data in bytes
    ///
    /// # Returns
    /// - Success: Valid ciphertext handle
    /// - Error: null pointer
    pub fn heongpu_import_tfhe_ciphertext(
        ctx: HEonGpuContextHandle,
        ct_data: *const u8,
        ct_size: c_ulong,
    ) -> HEonGpuCiphertextHandle;

    /// Export HEonGPU ciphertext to tfhe-rs format
    ///
    /// # Arguments
    /// * `ctx` - HEonGPU context
    /// * `ct` - Ciphertext handle
    /// * `buffer` - Output buffer for serialized data
    /// * `buffer_size` - Size of output buffer
    /// * `actual_size` - Output: actual size written
    ///
    /// # Returns
    /// - 0 on success
    /// - Negative error code on failure
    pub fn heongpu_export_tfhe_ciphertext(
        ctx: HEonGpuContextHandle,
        ct: HEonGpuCiphertextHandle,
        buffer: *mut u8,
        buffer_size: c_ulong,
        actual_size: *mut c_ulong,
    ) -> c_int;

    /// Free a ciphertext handle
    pub fn heongpu_free_ciphertext(ctx: HEonGpuContextHandle, ct: HEonGpuCiphertextHandle);

    //=========================================================================
    // Batched Operations - The Core of HEonGPU's Advantage
    //=========================================================================

    /// Batch addition: result[i] = ct_a[i] + ct_b[i]
    ///
    /// Executes all additions in parallel across multiple GPU streams.
    ///
    /// # Arguments
    /// * `ctx` - HEonGPU context
    /// * `key` - Server key
    /// * `ct_a` - Array of first operand ciphertexts
    /// * `ct_b` - Array of second operand ciphertexts
    /// * `result` - Output array for result ciphertexts
    /// * `count` - Number of operations
    ///
    /// # Returns
    /// - 0 on success
    /// - Negative error code on failure
    pub fn heongpu_add_batch(
        ctx: HEonGpuContextHandle,
        key: HEonGpuKeyHandle,
        ct_a: *const HEonGpuCiphertextHandle,
        ct_b: *const HEonGpuCiphertextHandle,
        result: *mut HEonGpuCiphertextHandle,
        count: c_ulong,
    ) -> c_int;

    /// Batch comparison: result[i] = ct_a[i] >= ct_b[i]
    ///
    /// Executes all comparisons in parallel across multiple GPU streams.
    ///
    /// # Arguments
    /// * `ctx` - HEonGPU context
    /// * `key` - Server key
    /// * `ct_a` - Array of first operand ciphertexts
    /// * `ct_b` - Array of second operand ciphertexts
    /// * `result` - Output array for boolean result ciphertexts
    /// * `count` - Number of operations
    ///
    /// # Returns
    /// - 0 on success
    /// - Negative error code on failure
    pub fn heongpu_compare_batch(
        ctx: HEonGpuContextHandle,
        key: HEonGpuKeyHandle,
        ct_a: *const HEonGpuCiphertextHandle,
        ct_b: *const HEonGpuCiphertextHandle,
        result: *mut HEonGpuCiphertextHandle,
        count: c_ulong,
    ) -> c_int;

    /// Batch OR: result[i] = ct_a[i] | ct_b[i]
    ///
    /// # Arguments
    /// * `ctx` - HEonGPU context
    /// * `key` - Server key
    /// * `ct_a` - Array of first operand boolean ciphertexts
    /// * `ct_b` - Array of second operand boolean ciphertexts
    /// * `result` - Output array for result ciphertexts
    /// * `count` - Number of operations
    pub fn heongpu_or_batch(
        ctx: HEonGpuContextHandle,
        key: HEonGpuKeyHandle,
        ct_a: *const HEonGpuCiphertextHandle,
        ct_b: *const HEonGpuCiphertextHandle,
        result: *mut HEonGpuCiphertextHandle,
        count: c_ulong,
    ) -> c_int;

    /// Batch conditional select: result[i] = cond[i] ? ct_true[i] : ct_false[i]
    ///
    /// # Arguments
    /// * `ctx` - HEonGPU context
    /// * `key` - Server key
    /// * `cond` - Array of boolean condition ciphertexts
    /// * `ct_true` - Array of true-branch ciphertexts
    /// * `ct_false` - Array of false-branch ciphertexts
    /// * `result` - Output array for result ciphertexts
    /// * `count` - Number of operations
    pub fn heongpu_select_batch(
        ctx: HEonGpuContextHandle,
        key: HEonGpuKeyHandle,
        cond: *const HEonGpuCiphertextHandle,
        ct_true: *const HEonGpuCiphertextHandle,
        ct_false: *const HEonGpuCiphertextHandle,
        result: *mut HEonGpuCiphertextHandle,
        count: c_ulong,
    ) -> c_int;

    //=========================================================================
    // Parallel Prefix Operations (Blelloch-style)
    //=========================================================================

    /// Parallel prefix sum: result[i] = sum(values[0..=i])
    ///
    /// Uses Blelloch's work-efficient parallel scan algorithm.
    /// Executes in O(log n) parallel rounds instead of O(n) sequential.
    ///
    /// # Arguments
    /// * `ctx` - HEonGPU context
    /// * `key` - Server key
    /// * `values` - Array of input ciphertexts
    /// * `result` - Output array for prefix sum ciphertexts
    /// * `count` - Number of elements
    pub fn heongpu_prefix_sum(
        ctx: HEonGpuContextHandle,
        key: HEonGpuKeyHandle,
        values: *const HEonGpuCiphertextHandle,
        result: *mut HEonGpuCiphertextHandle,
        count: c_ulong,
    ) -> c_int;

    /// Parallel prefix OR: result[i] = OR(values[0..=i])
    ///
    /// Uses Blelloch's parallel scan for boolean OR.
    ///
    /// # Arguments
    /// * `ctx` - HEonGPU context
    /// * `key` - Server key
    /// * `values` - Array of boolean input ciphertexts
    /// * `result` - Output array for prefix OR ciphertexts
    /// * `count` - Number of elements
    pub fn heongpu_prefix_or(
        ctx: HEonGpuContextHandle,
        key: HEonGpuKeyHandle,
        values: *const HEonGpuCiphertextHandle,
        result: *mut HEonGpuCiphertextHandle,
        count: c_ulong,
    ) -> c_int;

    //=========================================================================
    // Memory and Stats
    //=========================================================================

    /// Get GPU memory usage
    pub fn heongpu_get_memory_usage(
        ctx: HEonGpuContextHandle,
        used_bytes: *mut c_ulong,
        total_bytes: *mut c_ulong,
    ) -> c_int;

    /// Synchronize all GPU streams
    pub fn heongpu_sync(ctx: HEonGpuContextHandle) -> c_int;
}

// Stub implementations when HEonGPU is not available
#[cfg(not(feature = "heongpu"))]
pub mod stubs {
    use super::*;

    /// Stub: Returns null (not available)
    #[allow(clippy::missing_safety_doc)]
    pub unsafe fn heongpu_init(_config: *const HEonGpuConfig) -> HEonGpuContextHandle {
        std::ptr::null_mut()
    }

    /// Stub: No-op
    #[allow(clippy::missing_safety_doc)]
    pub unsafe fn heongpu_cleanup(_ctx: HEonGpuContextHandle) {}

    /// Stub: Returns error
    #[allow(clippy::missing_safety_doc)]
    pub unsafe fn heongpu_get_error(
        _ctx: HEonGpuContextHandle,
        _buffer: *mut c_char,
        _buffer_size: c_ulong,
    ) -> c_int {
        HEonGpuError::NotInitialized as c_int
    }

    /// Stub: Returns null
    #[allow(clippy::missing_safety_doc)]
    pub unsafe fn heongpu_import_tfhe_key(
        _ctx: HEonGpuContextHandle,
        _key_data: *const u8,
        _key_size: c_ulong,
    ) -> HEonGpuKeyHandle {
        std::ptr::null_mut()
    }

    /// Stub: No-op
    #[allow(clippy::missing_safety_doc)]
    pub unsafe fn heongpu_free_key(_ctx: HEonGpuContextHandle, _key: HEonGpuKeyHandle) {}

    /// Stub: Returns null
    #[allow(clippy::missing_safety_doc)]
    pub unsafe fn heongpu_import_tfhe_ciphertext(
        _ctx: HEonGpuContextHandle,
        _ct_data: *const u8,
        _ct_size: c_ulong,
    ) -> HEonGpuCiphertextHandle {
        std::ptr::null_mut()
    }

    /// Stub: Returns error
    #[allow(clippy::missing_safety_doc)]
    pub unsafe fn heongpu_export_tfhe_ciphertext(
        _ctx: HEonGpuContextHandle,
        _ct: HEonGpuCiphertextHandle,
        _buffer: *mut u8,
        _buffer_size: c_ulong,
        _actual_size: *mut c_ulong,
    ) -> c_int {
        HEonGpuError::NotInitialized as c_int
    }

    /// Stub: No-op
    #[allow(clippy::missing_safety_doc)]
    pub unsafe fn heongpu_free_ciphertext(_ctx: HEonGpuContextHandle, _ct: HEonGpuCiphertextHandle) {}

    /// Stub: Returns error
    #[allow(clippy::missing_safety_doc)]
    pub unsafe fn heongpu_add_batch(
        _ctx: HEonGpuContextHandle,
        _key: HEonGpuKeyHandle,
        _ct_a: *const HEonGpuCiphertextHandle,
        _ct_b: *const HEonGpuCiphertextHandle,
        _result: *mut HEonGpuCiphertextHandle,
        _count: c_ulong,
    ) -> c_int {
        HEonGpuError::NotInitialized as c_int
    }

    /// Stub: Returns error
    #[allow(clippy::missing_safety_doc)]
    pub unsafe fn heongpu_compare_batch(
        _ctx: HEonGpuContextHandle,
        _key: HEonGpuKeyHandle,
        _ct_a: *const HEonGpuCiphertextHandle,
        _ct_b: *const HEonGpuCiphertextHandle,
        _result: *mut HEonGpuCiphertextHandle,
        _count: c_ulong,
    ) -> c_int {
        HEonGpuError::NotInitialized as c_int
    }

    /// Stub: Returns error
    #[allow(clippy::missing_safety_doc)]
    pub unsafe fn heongpu_or_batch(
        _ctx: HEonGpuContextHandle,
        _key: HEonGpuKeyHandle,
        _ct_a: *const HEonGpuCiphertextHandle,
        _ct_b: *const HEonGpuCiphertextHandle,
        _result: *mut HEonGpuCiphertextHandle,
        _count: c_ulong,
    ) -> c_int {
        HEonGpuError::NotInitialized as c_int
    }

    /// Stub: Returns error
    #[allow(clippy::missing_safety_doc)]
    pub unsafe fn heongpu_select_batch(
        _ctx: HEonGpuContextHandle,
        _key: HEonGpuKeyHandle,
        _cond: *const HEonGpuCiphertextHandle,
        _ct_true: *const HEonGpuCiphertextHandle,
        _ct_false: *const HEonGpuCiphertextHandle,
        _result: *mut HEonGpuCiphertextHandle,
        _count: c_ulong,
    ) -> c_int {
        HEonGpuError::NotInitialized as c_int
    }

    /// Stub: Returns error
    #[allow(clippy::missing_safety_doc)]
    pub unsafe fn heongpu_prefix_sum(
        _ctx: HEonGpuContextHandle,
        _key: HEonGpuKeyHandle,
        _values: *const HEonGpuCiphertextHandle,
        _result: *mut HEonGpuCiphertextHandle,
        _count: c_ulong,
    ) -> c_int {
        HEonGpuError::NotInitialized as c_int
    }

    /// Stub: Returns error
    #[allow(clippy::missing_safety_doc)]
    pub unsafe fn heongpu_prefix_or(
        _ctx: HEonGpuContextHandle,
        _key: HEonGpuKeyHandle,
        _values: *const HEonGpuCiphertextHandle,
        _result: *mut HEonGpuCiphertextHandle,
        _count: c_ulong,
    ) -> c_int {
        HEonGpuError::NotInitialized as c_int
    }

    /// Stub: Returns error
    #[allow(clippy::missing_safety_doc)]
    pub unsafe fn heongpu_get_memory_usage(
        _ctx: HEonGpuContextHandle,
        _used_bytes: *mut c_ulong,
        _total_bytes: *mut c_ulong,
    ) -> c_int {
        HEonGpuError::NotInitialized as c_int
    }

    /// Stub: Returns error
    #[allow(clippy::missing_safety_doc)]
    pub unsafe fn heongpu_sync(_ctx: HEonGpuContextHandle) -> c_int {
        HEonGpuError::NotInitialized as c_int
    }
}

#[cfg(not(feature = "heongpu"))]
pub use stubs::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_display() {
        assert_eq!(format!("{}", HEonGpuError::Success), "Success");
        assert_eq!(format!("{}", HEonGpuError::CudaError), "CUDA runtime error");
        assert_eq!(format!("{}", HEonGpuError::OutOfMemory), "Out of GPU memory");
    }

    #[test]
    fn test_error_from_code() {
        assert_eq!(HEonGpuError::from(0), HEonGpuError::Success);
        assert_eq!(HEonGpuError::from(-4), HEonGpuError::CudaError);
        assert_eq!(HEonGpuError::from(-100), HEonGpuError::Unknown);
    }

    #[test]
    fn test_config_default() {
        let config = HEonGpuConfig::default();
        assert_eq!(config.gpu_count, 0);
        assert_eq!(config.poly_degree, 2048);
        assert_eq!(config.multi_stream, 1);
    }

    #[cfg(not(feature = "heongpu"))]
    #[test]
    fn test_stub_returns_null() {
        unsafe {
            let ctx = heongpu_init(std::ptr::null());
            assert!(ctx.is_null());
        }
    }
}

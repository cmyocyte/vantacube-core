//! BFV Context Management
//!
//! This module provides a safe Rust wrapper around HEonGPU's BFV context,
//! which holds the encryption parameters and manages GPU resources.

use std::sync::Arc;
use super::ffi::{self, ContextHandle, BfvParameters};
use super::{Result, HEonGpuError};

/// BFV encryption parameters
#[derive(Debug, Clone)]
pub struct BfvParams {
    /// Polynomial modulus degree (power of 2: 4096, 8192, 16384, 32768)
    /// Larger = more operations but slower
    pub poly_modulus_degree: usize,

    /// Plaintext modulus - determines the range of plaintext values
    /// Must be prime, typically ~20 bits for BFV
    pub plain_modulus: u64,

    /// Coefficient modulus bit sizes
    /// Affects noise budget and operation depth
    pub coeff_modulus_bits: Vec<i32>,

    /// Security level (128, 192, or 256 bits)
    pub security_level: u32,
}

impl Default for BfvParams {
    fn default() -> Self {
        Self {
            // 8192 is a good balance of performance and security
            poly_modulus_degree: 8192,
            // 786433 = 2^20 - 2^9 + 1, a common choice
            plain_modulus: 786433,
            // [60, 40, 40, 60] gives good noise budget for arithmetic
            coeff_modulus_bits: vec![60, 40, 40, 60],
            security_level: 128,
        }
    }
}

impl BfvParams {
    /// Create parameters optimized for 64-bit integer operations
    pub fn for_uint64() -> Self {
        Self {
            poly_modulus_degree: 8192,
            // Large enough for 64-bit values
            plain_modulus: 1032193,
            coeff_modulus_bits: vec![60, 40, 40, 60],
            security_level: 128,
        }
    }

    /// Create parameters with higher multiplicative depth
    /// (for complex comparisons)
    pub fn for_comparison() -> Self {
        Self {
            poly_modulus_degree: 16384,
            plain_modulus: 786433,
            // More primes = more multiplicative depth
            coeff_modulus_bits: vec![60, 40, 40, 40, 40, 60],
            security_level: 128,
        }
    }

    /// Create parameters with depth 6 for ranged comparison.
    ///
    /// Supports piecewise comparison that combines BSGS (depth 5) with a
    /// coarse magnitude test and selection step (+1 depth).
    ///
    /// This enables correct ge() for arbitrary volume differences, not just
    /// |diff| <= 15. The extra prime gives one additional multiplicative
    /// level for the select/combine step after the BSGS polynomial.
    ///
    /// Chain: [60, 40, 40, 40, 40, 40, 60] = 7 primes, depth 6.
    /// N=16384 for 128-bit security with 7 primes (320 total bits).
    pub fn for_ranged_comparison() -> Self {
        Self {
            poly_modulus_degree: 16384,
            plain_modulus: 786433,
            coeff_modulus_bits: vec![60, 40, 40, 40, 40, 40, 60],
            security_level: 128,
        }
    }

    /// Convert to FFI parameters
    fn to_ffi(&self) -> BfvParameters {
        let mut params = BfvParameters::default();
        params.poly_modulus_degree = self.poly_modulus_degree as u64;
        params.plain_modulus = self.plain_modulus as u64;
        params.coeff_modulus_count = self.coeff_modulus_bits.len() as i32;

        for (i, &bits) in self.coeff_modulus_bits.iter().enumerate() {
            if i < 16 {
                params.coeff_modulus_bits[i] = bits;
            }
        }

        params.security_level = self.security_level as i32;
        params.keyswitching_method = 0; // Method I (fastest for our use case)

        params
    }

    /// Validate parameters
    pub fn validate(&self) -> Result<()> {
        // Poly degree must be power of 2
        if !self.poly_modulus_degree.is_power_of_two() {
            return Err(HEonGpuError::InvalidParameter(
                "poly_modulus_degree must be a power of 2".to_string()
            ));
        }

        if self.poly_modulus_degree < 4096 || self.poly_modulus_degree > 32768 {
            return Err(HEonGpuError::InvalidParameter(
                "poly_modulus_degree must be between 4096 and 32768".to_string()
            ));
        }

        if self.coeff_modulus_bits.is_empty() || self.coeff_modulus_bits.len() > 16 {
            return Err(HEonGpuError::InvalidParameter(
                "coeff_modulus_bits must have 1-16 elements".to_string()
            ));
        }

        if ![128, 192, 256].contains(&self.security_level) {
            return Err(HEonGpuError::InvalidParameter(
                "security_level must be 128, 192, or 256".to_string()
            ));
        }

        Ok(())
    }
}

/// BFV encryption context
///
/// Holds the encryption parameters and manages GPU resources.
/// This is thread-safe and can be shared across threads.
pub struct BfvContext {
    handle: ContextHandle,
    params: BfvParams,
    /// GPU device this context is bound to (-1 = default device)
    device_id: i32,
}

// SAFETY: BfvContext handle is thread-safe on the C++ side
unsafe impl Send for BfvContext {}
unsafe impl Sync for BfvContext {}

impl BfvContext {
    /// Create a new BFV context with the given parameters on the default device
    pub fn new(params: BfvParams) -> Result<Self> {
        params.validate()?;

        let ffi_params = params.to_ffi();
        let handle = unsafe { ffi::heongpu_context_create(&ffi_params) };

        if handle.is_null() {
            return Err(HEonGpuError::InvalidContext);
        }

        Ok(Self { handle, params, device_id: 0 })
    }

    /// Create a new BFV context on a specific GPU device
    ///
    /// This binds the context to the specified device. All operations
    /// using this context will execute on that device.
    pub fn on_device(params: BfvParams, device_id: i32) -> Result<Self> {
        params.validate()?;

        let ffi_params = params.to_ffi();
        let handle = unsafe { ffi::heongpu_context_create_on_device(&ffi_params, device_id) };

        if handle.is_null() {
            return Err(HEonGpuError::InvalidContext);
        }

        Ok(Self { handle, params, device_id })
    }

    /// Create a context with default parameters
    pub fn with_defaults() -> Result<Self> {
        Self::new(BfvParams::default())
    }

    /// Create a context with default parameters on a specific device
    pub fn with_defaults_on_device(device_id: i32) -> Result<Self> {
        Self::on_device(BfvParams::default(), device_id)
    }

    /// Create a context optimized for 64-bit integer operations
    pub fn for_uint64() -> Result<Self> {
        Self::new(BfvParams::for_uint64())
    }

    /// Get the raw context handle
    pub(crate) fn handle(&self) -> ContextHandle {
        self.handle
    }

    /// Get the encryption parameters
    pub fn params(&self) -> &BfvParams {
        &self.params
    }

    /// Get the polynomial modulus degree
    pub fn poly_modulus_degree(&self) -> usize {
        self.params.poly_modulus_degree
    }

    /// Get the plaintext modulus
    pub fn plain_modulus(&self) -> u64 {
        self.params.plain_modulus
    }

    /// Get the number of slots for SIMD operations
    /// For BFV, this is poly_modulus_degree / 2
    pub fn slot_count(&self) -> usize {
        self.params.poly_modulus_degree / 2
    }

    /// Get the device ID this context is bound to
    pub fn device_id(&self) -> i32 {
        self.device_id
    }

    /// Get the actual multiplicative depth of the coefficient modulus chain.
    /// Returns the number of Q primes, or -1 if unknown (auto-generated defaults).
    pub fn chain_depth(&self) -> i32 {
        unsafe { ffi::heongpu_context_get_chain_depth(self.handle) }
    }

    /// Get the actual NTT coefficient modulus prime values from this context.
    ///
    /// Returns `(q_primes, p_primes)` where Q primes are used for computation
    /// and P primes are used for key switching.
    ///
    /// These are the exact primes HEonGPU generated for the requested bit sizes.
    /// Comparing these with primes from other BFV libraries (e.g. `fhe` crate)
    /// is essential for cross-library ciphertext bridging.
    pub fn get_moduli(&self) -> Result<(Vec<u64>, Vec<u64>)> {
        let mut q_count: i32 = 16;
        let mut p_count: i32 = 16;
        let mut q_primes = vec![0u64; 16];
        let mut p_primes = vec![0u64; 16];

        let ret = unsafe {
            ffi::heongpu_context_get_moduli(
                self.handle,
                q_primes.as_mut_ptr(),
                &mut q_count,
                p_primes.as_mut_ptr(),
                &mut p_count,
            )
        };

        if ret != 0 {
            return Err(HEonGpuError::from_code(ret));
        }

        q_primes.truncate(q_count as usize);
        p_primes.truncate(p_count as usize);

        Ok((q_primes, p_primes))
    }

    /// Activate this context's device for subsequent operations
    ///
    /// Call this before performing operations to ensure the correct GPU is active.
    pub fn activate_device(&self) -> Result<()> {
        let ret = unsafe { ffi::heongpu_context_activate_device(self.handle) };
        if ret == 0 {
            Ok(())
        } else {
            Err(HEonGpuError::from_code(ret))
        }
    }
}

impl Drop for BfvContext {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { ffi::heongpu_context_destroy(self.handle) };
        }
    }
}

/// Shared BFV context for multi-threaded use
pub type SharedContext = Arc<BfvContext>;

/// Create a shared context
pub fn create_shared_context(params: BfvParams) -> Result<SharedContext> {
    Ok(Arc::new(BfvContext::new(params)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_params_default() {
        let params = BfvParams::default();
        assert_eq!(params.poly_modulus_degree, 8192);
        assert_eq!(params.security_level, 128);
    }

    #[test]
    fn test_params_validation() {
        // Valid params
        let params = BfvParams::default();
        assert!(params.validate().is_ok());

        // Invalid poly degree
        let mut invalid = BfvParams::default();
        invalid.poly_modulus_degree = 1000; // Not power of 2
        assert!(invalid.validate().is_err());

        // Invalid security level
        let mut invalid = BfvParams::default();
        invalid.security_level = 100;
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn test_context_creation() {
        // This will fail if HEonGPU is not available, which is fine
        let result = BfvContext::with_defaults();
        // Just ensure it doesn't panic
        let _ = result;
    }
}

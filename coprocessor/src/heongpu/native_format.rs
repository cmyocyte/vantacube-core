//! TPS Tier 2.1: Native HEonGPU Client Format
//!
//! Provides utilities for extracting NTT roots and ingesting ciphertexts
//! that are already in HEonGPU's native NTT domain. This eliminates the
//! ~1ms bridge conversion from fhe-crate format to HEonGPU format.
//!
//! # Architecture
//!
//! ```text
//! Current path (1ms/order):
//!   fhe-crate ciphertext → parse proto → coefficient extraction → cudaMemcpy → GPU NTT → ADD
//!
//! Native path (50µs/order):
//!   native ciphertext → cudaMemcpy → ADD (already in NTT domain)
//! ```

use std::sync::Arc;
use super::context::BfvContext;
use super::ciphertext::EncryptedInt;
use super::ffi;
use super::{Result, HEonGpuError};

/// NTT root tables extracted from a HEonGPU context.
///
/// These can be serialized and sent to clients so they can encrypt
/// directly in HEonGPU's NTT domain.
#[derive(Clone, Debug)]
pub struct NttRootTables {
    /// Forward NTT roots: N entries per modulus, Q moduli total
    pub forward_roots: Vec<u64>,
    /// Inverse NTT roots: N entries per modulus, Q moduli total
    pub inverse_roots: Vec<u64>,
    /// Polynomial degree (N)
    pub poly_degree: usize,
    /// Number of RNS moduli (Q)
    pub num_moduli: usize,
    /// RNS modulus values
    pub moduli: Vec<u64>,
    /// Plaintext modulus
    pub plain_modulus: u64,
}

impl NttRootTables {
    /// Extract NTT root tables from a HEonGPU BFV context.
    ///
    /// Returns the forward and inverse NTT roots needed by the native
    /// client encryption module (bfv-wasm-native).
    pub fn from_context(ctx: &BfvContext) -> Result<Self> {
        let poly_degree = ctx.poly_modulus_degree();
        let num_moduli = ctx.params().coeff_modulus_bits.len();
        let plain_modulus = ctx.plain_modulus();

        // Query NTT root count
        let mut root_count = 0u64;
        let ret = unsafe {
            ffi::heongpu_context_get_ntt_roots(
                ctx.handle(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut root_count as *mut u64 as *mut std::os::raw::c_ulong,
            )
        };

        if ret != 0 {
            return Err(HEonGpuError::OperationFailed(
                format!("Failed to query NTT root count: code {}", ret)
            ));
        }

        let total_roots = poly_degree * num_moduli;
        let mut forward_roots = vec![0u64; total_roots];
        let mut inverse_roots = vec![0u64; total_roots];
        let mut actual_count = total_roots as u64;

        let ret = unsafe {
            ffi::heongpu_context_get_ntt_roots(
                ctx.handle(),
                forward_roots.as_mut_ptr(),
                inverse_roots.as_mut_ptr(),
                &mut actual_count as *mut u64 as *mut std::os::raw::c_ulong,
            )
        };

        if ret != 0 {
            return Err(HEonGpuError::OperationFailed(
                format!("Failed to extract NTT roots: code {}", ret)
            ));
        }

        // Get moduli values
        let mut q_primes = vec![0u64; num_moduli];
        let mut q_count = num_moduli as i32;
        let mut p_count = 0i32;
        unsafe {
            ffi::heongpu_context_get_moduli(
                ctx.handle(),
                q_primes.as_mut_ptr(),
                &mut q_count,
                std::ptr::null_mut(),
                &mut p_count,
            );
        }

        Ok(NttRootTables {
            forward_roots,
            inverse_roots,
            poly_degree,
            num_moduli,
            moduli: q_primes,
            plain_modulus,
        })
    }

    /// Serialize to JSON for embedding in WASM client module.
    pub fn to_json(&self) -> String {
        serde_json::json!({
            "poly_degree": self.poly_degree,
            "num_moduli": self.num_moduli,
            "moduli": self.moduli,
            "plain_modulus": self.plain_modulus,
            "forward_roots": self.forward_roots,
            "inverse_roots": self.inverse_roots,
        }).to_string()
    }
}

/// Ingest a ciphertext that's already in HEonGPU's native NTT domain.
///
/// This is ~20x faster than the bridge path because it skips:
/// - Protobuf parsing
/// - Coefficient extraction
/// - GPU-side forward NTT
///
/// The data layout must be modulus-major:
///   `[q0[0..N], q1[0..N], ..., qQ[0..N]]` for each polynomial (c0, c1).
pub fn ingest_native_ciphertext(
    ctx: &Arc<BfvContext>,
    c0_ntt_data: &[u64],
    c1_ntt_data: &[u64],
) -> Result<EncryptedInt> {
    let poly_degree = ctx.poly_modulus_degree();
    let num_moduli = ctx.params().coeff_modulus_bits.len();
    let expected_len = poly_degree * num_moduli;

    if c0_ntt_data.len() != expected_len || c1_ntt_data.len() != expected_len {
        return Err(HEonGpuError::InvalidParameter(format!(
            "Native ciphertext data length mismatch: expected {}, got c0={}, c1={}",
            expected_len, c0_ntt_data.len(), c1_ntt_data.len()
        )));
    }

    let handle = unsafe {
        ffi::heongpu_ciphertext_from_ntt_native(
            ctx.handle(),
            c0_ntt_data.as_ptr(),
            c1_ntt_data.as_ptr(),
            poly_degree as std::os::raw::c_ulong,
            num_moduli as std::os::raw::c_ulong,
        )
    };

    if handle.is_null() {
        return Err(HEonGpuError::OperationFailed(
            "Failed to create ciphertext from native NTT data".to_string()
        ));
    }

    EncryptedInt::from_handle(handle, ctx.clone(), poly_degree / 2)
}

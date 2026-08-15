//! Low-level C FFI bindings for HEonGPU
//!
//! This module provides the raw FFI bindings to the HEonGPU C++ library.
//! Users should prefer the safe wrappers in other modules.
//!
//! # Safety
//!
//! All functions in this module are unsafe. The safe wrappers handle:
//! - Null pointer checks
//! - Error code translation
//! - Memory management
//! - Thread safety

use std::ffi::c_void;
use std::os::raw::{c_char, c_int, c_ulong};

// Opaque handles
pub type ContextHandle = *mut c_void;
pub type KeyHandle = *mut c_void;
pub type CiphertextHandle = *mut c_void;
pub type StreamHandle = *mut c_void;

/// BFV encryption parameters
#[repr(C)]
#[derive(Debug, Clone)]
pub struct BfvParameters {
    /// Polynomial modulus degree (must be power of 2: 4096, 8192, 16384, 32768)
    pub poly_modulus_degree: c_ulong,

    /// Plaintext modulus (affects noise budget and range)
    pub plain_modulus: c_ulong,

    /// Number of coefficient modulus primes
    pub coeff_modulus_count: c_int,

    /// Bit sizes of coefficient modulus primes (e.g., [60, 40, 40, 60])
    pub coeff_modulus_bits: [c_int; 16],

    /// Security level (128, 192, 256)
    pub security_level: c_int,

    /// Key switching method (0 = Method I, 1 = Method II, 2 = Method III)
    pub keyswitching_method: c_int,
}

impl Default for BfvParameters {
    fn default() -> Self {
        Self {
            poly_modulus_degree: 8192,
            plain_modulus: 786433,
            coeff_modulus_count: 4,
            coeff_modulus_bits: [60, 40, 40, 60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            security_level: 128,
            keyswitching_method: 0,
        }
    }
}

/// Stream configuration for multi-stream parallelism
#[repr(C)]
#[derive(Debug, Clone)]
pub struct StreamConfig {
    /// Number of CUDA streams to create
    pub num_streams: c_int,

    /// Whether to use a memory pool for allocations
    pub use_memory_pool: c_int,

    /// Memory pool size in bytes (0 = auto)
    pub pool_size_bytes: c_ulong,
}

impl Default for StreamConfig {
    fn default() -> Self {
        Self {
            num_streams: 8,
            use_memory_pool: 1,
            pool_size_bytes: 0,
        }
    }
}

// Link to the HEonGPU wrapper library
#[cfg(feature = "heongpu")]
#[link(name = "heongpu_bfv_wrapper", kind = "dylib")]
extern "C" {
    // =========================================================================
    // Global Initialization
    // =========================================================================

    /// Initialize HEonGPU globally
    /// Returns 0 on success, negative error code on failure
    pub fn heongpu_global_init() -> c_int;

    /// Cleanup HEonGPU globally
    pub fn heongpu_global_cleanup();

    /// Get number of available GPUs
    pub fn heongpu_get_gpu_count() -> c_int;

    /// Get CUDA device name
    pub fn heongpu_get_gpu_name(device_idx: c_int, buffer: *mut c_char, buffer_size: c_ulong) -> c_int;

    // =========================================================================
    // Context Management
    // =========================================================================

    /// Create a new BFV context with the given parameters
    pub fn heongpu_context_create(params: *const BfvParameters) -> ContextHandle;

    /// Destroy a BFV context
    pub fn heongpu_context_destroy(ctx: ContextHandle);

    /// Get polynomial modulus degree from context
    pub fn heongpu_context_get_poly_degree(ctx: ContextHandle) -> c_ulong;

    /// Get plaintext modulus from context
    pub fn heongpu_context_get_plain_modulus(ctx: ContextHandle) -> c_ulong;

    /// Get the actual coefficient modulus chain depth (number of Q primes).
    /// Returns -1 if the context is invalid or depth is unknown (auto-generated).
    pub fn heongpu_context_get_chain_depth(ctx: ContextHandle) -> c_int;

    // =========================================================================
    // Key Generation
    // =========================================================================

    /// Generate a secret key
    pub fn heongpu_keygen_secret(ctx: ContextHandle) -> KeyHandle;

    /// Generate a public key from a secret key
    pub fn heongpu_keygen_public(ctx: ContextHandle, secret_key: KeyHandle) -> KeyHandle;

    /// Generate a relinearization key from a secret key
    pub fn heongpu_keygen_relin(ctx: ContextHandle, secret_key: KeyHandle) -> KeyHandle;

    /// Generate Galois keys for rotations
    pub fn heongpu_keygen_galois(ctx: ContextHandle, secret_key: KeyHandle) -> KeyHandle;

    /// Free a key handle
    pub fn heongpu_key_destroy(key: KeyHandle);

    /// Serialize a key to bytes
    pub fn heongpu_key_serialize(
        key: KeyHandle,
        buffer: *mut u8,
        buffer_size: c_ulong,
        actual_size: *mut c_ulong,
    ) -> c_int;

    /// Deserialize a key from bytes
    pub fn heongpu_key_deserialize(
        ctx: ContextHandle,
        key_type: c_int, // 0=secret, 1=public, 2=relin, 3=galois
        data: *const u8,
        data_size: c_ulong,
    ) -> KeyHandle;

    // =========================================================================
    // Encryption / Decryption
    // =========================================================================

    /// Encrypt a vector of integers
    pub fn heongpu_encrypt(
        ctx: ContextHandle,
        public_key: KeyHandle,
        plaintext: *const u64,
        plaintext_count: c_ulong,
    ) -> CiphertextHandle;

    /// Encrypt a vector using secret key (for testing)
    pub fn heongpu_encrypt_symmetric(
        ctx: ContextHandle,
        secret_key: KeyHandle,
        plaintext: *const u64,
        plaintext_count: c_ulong,
    ) -> CiphertextHandle;

    /// Decrypt a ciphertext
    pub fn heongpu_decrypt(
        ctx: ContextHandle,
        secret_key: KeyHandle,
        ciphertext: CiphertextHandle,
        plaintext: *mut u64,
        plaintext_count: c_ulong,
    ) -> c_int;

    /// Free a ciphertext handle
    pub fn heongpu_ciphertext_destroy(ct: CiphertextHandle);

    /// Serialize a ciphertext
    pub fn heongpu_ciphertext_serialize(
        ct: CiphertextHandle,
        buffer: *mut u8,
        buffer_size: c_ulong,
        actual_size: *mut c_ulong,
    ) -> c_int;

    /// Deserialize a ciphertext
    pub fn heongpu_ciphertext_deserialize(
        ctx: ContextHandle,
        data: *const u8,
        data_size: c_ulong,
    ) -> CiphertextHandle;

    /// Copy a ciphertext (deep copy on GPU)
    pub fn heongpu_ciphertext_copy(
        ctx: ContextHandle,
        src: CiphertextHandle,
    ) -> CiphertextHandle;

    // =========================================================================
    // Arithmetic Operations (Single)
    // =========================================================================

    /// Add two ciphertexts
    pub fn heongpu_add(
        ctx: ContextHandle,
        a: CiphertextHandle,
        b: CiphertextHandle,
        stream: StreamHandle,
    ) -> CiphertextHandle;

    /// Subtract two ciphertexts (a - b)
    pub fn heongpu_sub(
        ctx: ContextHandle,
        a: CiphertextHandle,
        b: CiphertextHandle,
        stream: StreamHandle,
    ) -> CiphertextHandle;

    /// Multiply two ciphertexts
    pub fn heongpu_mul(
        ctx: ContextHandle,
        a: CiphertextHandle,
        b: CiphertextHandle,
        relin_key: KeyHandle,
        stream: StreamHandle,
    ) -> CiphertextHandle;

    /// Negate a ciphertext
    pub fn heongpu_negate(
        ctx: ContextHandle,
        a: CiphertextHandle,
        stream: StreamHandle,
    ) -> CiphertextHandle;

    /// Add plaintext to ciphertext
    pub fn heongpu_add_plain(
        ctx: ContextHandle,
        a: CiphertextHandle,
        plain: *const u64,
        plain_count: c_ulong,
        stream: StreamHandle,
    ) -> CiphertextHandle;

    /// Multiply ciphertext by plaintext
    pub fn heongpu_mul_plain(
        ctx: ContextHandle,
        a: CiphertextHandle,
        plain: *const u64,
        plain_count: c_ulong,
        stream: StreamHandle,
    ) -> CiphertextHandle;

    // =========================================================================
    // Batched Operations (Multi-Stream Parallel)
    // =========================================================================

    /// Batch addition: results[i] = a[i] + b[i]
    /// All operations execute in parallel across streams
    pub fn heongpu_add_batch(
        ctx: ContextHandle,
        a: *const CiphertextHandle,
        b: *const CiphertextHandle,
        results: *mut CiphertextHandle,
        count: c_ulong,
        streams: *const StreamHandle,
        num_streams: c_int,
    ) -> c_int;

    /// Batch subtraction: results[i] = a[i] - b[i]
    pub fn heongpu_sub_batch(
        ctx: ContextHandle,
        a: *const CiphertextHandle,
        b: *const CiphertextHandle,
        results: *mut CiphertextHandle,
        count: c_ulong,
        streams: *const StreamHandle,
        num_streams: c_int,
    ) -> c_int;

    /// Batch multiplication: results[i] = a[i] * b[i]
    pub fn heongpu_mul_batch(
        ctx: ContextHandle,
        a: *const CiphertextHandle,
        b: *const CiphertextHandle,
        results: *mut CiphertextHandle,
        count: c_ulong,
        relin_key: KeyHandle,
        streams: *const StreamHandle,
        num_streams: c_int,
    ) -> c_int;

    // =========================================================================
    // Rotation Operations
    // =========================================================================

    /// Rotate ciphertext slots left by `steps`
    pub fn heongpu_rotate_left(
        ctx: ContextHandle,
        a: CiphertextHandle,
        steps: c_int,
        galois_key: KeyHandle,
        stream: StreamHandle,
    ) -> CiphertextHandle;

    /// Rotate ciphertext slots right by `steps`
    pub fn heongpu_rotate_right(
        ctx: ContextHandle,
        a: CiphertextHandle,
        steps: c_int,
        galois_key: KeyHandle,
        stream: StreamHandle,
    ) -> CiphertextHandle;

    // =========================================================================
    // Comparison Operations (Native)
    // =========================================================================

    /// Compare two ciphertexts: result = 1 if a >= b, 0 otherwise
    /// Uses optimized polynomial or bit decomposition based on value range
    ///
    /// # Arguments
    /// * `ctx` - BFV context
    /// * `a` - First operand
    /// * `b` - Second operand
    /// * `relin_key` - Relinearization key for internal multiplications
    /// * `method` - 0 = auto, 1 = polynomial (fast), 2 = bit decomposition (exact)
    /// * `stream` - CUDA stream for async execution
    ///
    /// # Returns
    /// Handle to result ciphertext (encrypts 1 or 0)
    pub fn heongpu_compare_ge(
        ctx: ContextHandle,
        a: CiphertextHandle,
        b: CiphertextHandle,
        relin_key: KeyHandle,
        method: c_int,
        stream: StreamHandle,
    ) -> CiphertextHandle;

    /// Batch comparison: results[i] = 1 if a[i] >= b[i], 0 otherwise
    pub fn heongpu_compare_ge_batch(
        ctx: ContextHandle,
        a: *const CiphertextHandle,
        b: *const CiphertextHandle,
        results: *mut CiphertextHandle,
        count: c_ulong,
        relin_key: KeyHandle,
        method: c_int,
        streams: *const StreamHandle,
        num_streams: c_int,
    ) -> c_int;

    /// Compute minimum: result = min(a, b)
    /// Uses comparison followed by conditional select
    pub fn heongpu_min(
        ctx: ContextHandle,
        a: CiphertextHandle,
        b: CiphertextHandle,
        relin_key: KeyHandle,
        stream: StreamHandle,
    ) -> CiphertextHandle;

    /// Compute maximum: result = max(a, b)
    pub fn heongpu_max(
        ctx: ContextHandle,
        a: CiphertextHandle,
        b: CiphertextHandle,
        relin_key: KeyHandle,
        stream: StreamHandle,
    ) -> CiphertextHandle;

    /// Conditional select: result = condition ? a : b
    /// Condition should encrypt 0 or 1
    pub fn heongpu_select(
        ctx: ContextHandle,
        condition: CiphertextHandle,
        a: CiphertextHandle,
        b: CiphertextHandle,
        relin_key: KeyHandle,
        stream: StreamHandle,
    ) -> CiphertextHandle;

    // =========================================================================
    // Stream Management
    // =========================================================================

    /// Create a CUDA stream
    pub fn heongpu_stream_create() -> StreamHandle;

    /// Destroy a CUDA stream
    pub fn heongpu_stream_destroy(stream: StreamHandle);

    /// Synchronize a CUDA stream (wait for all operations to complete)
    pub fn heongpu_stream_sync(stream: StreamHandle) -> c_int;

    /// Synchronize all streams
    pub fn heongpu_sync_all() -> c_int;

    // =========================================================================
    // Memory Management
    // =========================================================================

    /// Get GPU memory usage (used, total)
    pub fn heongpu_get_memory_usage(
        device_idx: c_int,
        used_bytes: *mut c_ulong,
        total_bytes: *mut c_ulong,
    ) -> c_int;

    /// Force garbage collection of unused GPU memory
    pub fn heongpu_gc() -> c_int;

    // =========================================================================
    // Multi-GPU Support
    // =========================================================================

    /// Set the active CUDA device for subsequent operations
    /// Returns 0 on success, negative error code on failure
    pub fn heongpu_set_device(device_idx: c_int) -> c_int;

    /// Get the current active CUDA device
    /// Returns device index on success, -1 on failure
    pub fn heongpu_get_device() -> c_int;

    /// Create a BFV context on a specific GPU device
    /// The context will be bound to the specified device for all operations
    pub fn heongpu_context_create_on_device(
        params: *const BfvParameters,
        device_idx: c_int,
    ) -> ContextHandle;

    /// Get the device ID associated with a context
    /// Returns device index or -1 if invalid
    pub fn heongpu_context_get_device(ctx: ContextHandle) -> c_int;

    /// Ensure operations use the context's device
    /// Call this before any operation on a context to ensure correct device
    pub fn heongpu_context_activate_device(ctx: ContextHandle) -> c_int;

    /// Copy a ciphertext from one device to another
    /// Returns handle to new ciphertext on destination device, or nullptr on failure
    pub fn heongpu_ciphertext_copy_to_device(
        src_ctx: ContextHandle,
        src_ct: CiphertextHandle,
        dst_ctx: ContextHandle,
    ) -> CiphertextHandle;

    /// Synchronize a specific device
    pub fn heongpu_sync_device(device_idx: c_int) -> c_int;

    // =========================================================================
    // Batched Ciphertext Upload
    // =========================================================================

    /// Upload multiple ciphertexts to GPU in a single batched operation.
    ///
    /// Reuses a single temp key pair across all CTs, coalesces host data
    /// into one large H2D transfer, then slices into individual CT buffers.
    /// ~6x faster than individual `heongpu_ciphertext_from_coeff_polys` calls.
    ///
    /// # Arguments
    /// * `ctx` - BFV context handle
    /// * `c0_batch` - Contiguous c0 data: [ct0_c0, ct1_c0, ..., ctN_c0]
    /// * `c1_batch` - Contiguous c1 data: [ct0_c1, ct1_c1, ..., ctN_c1]
    /// * `num_cts` - Number of ciphertexts in the batch
    /// * `poly_degree` - Polynomial degree (N)
    /// * `num_moduli` - Number of RNS moduli (|Q|)
    /// * `in_ntt_form` - 0 = coefficient form, 1 = NTT form
    /// * `slot_count` - Number of SIMD slots (N/2 for BFV)
    /// * `out_handles` - Pre-allocated array of num_cts CiphertextHandle slots
    ///
    /// # Returns
    /// 0 on success, negative on error
    pub fn heongpu_ciphertext_batch_upload(
        ctx: ContextHandle,
        c0_batch: *const u64,
        c1_batch: *const u64,
        num_cts: c_ulong,
        poly_degree: c_ulong,
        num_moduli: c_ulong,
        in_ntt_form: c_int,
        slot_count: c_ulong,
        out_handles: *mut CiphertextHandle,
    ) -> c_int;

    // =========================================================================
    // Moduli Extraction (for cross-library prime verification)
    // =========================================================================

    /// Get the actual NTT coefficient modulus prime values from the context.
    ///
    /// After context generation, HEonGPU selects specific NTT-friendly primes
    /// for the requested bit sizes. This extracts those exact values for
    /// comparison with other BFV libraries (e.g. fhe crate).
    ///
    /// q_count and p_count are in/out: pass buffer capacity, receive actual count.
    /// Pass null for q_primes/p_primes to query counts only.
    pub fn heongpu_context_get_moduli(
        ctx: ContextHandle,
        q_primes: *mut u64,
        q_count: *mut c_int,
        p_primes: *mut u64,
        p_count: *mut c_int,
    ) -> c_int;

    // =========================================================================
    // Ciphertext Bridge (Cross-Library)
    // =========================================================================

    /// Create a HEonGPU ciphertext from raw polynomial coefficient arrays.
    ///
    /// Used by the ciphertext bridge to convert fhe crate ciphertexts to HEonGPU
    /// format without decryption. The coefficient data is in RNS form with one
    /// contiguous array per polynomial:
    ///   `[q0[0..N], q1[0..N], ..., qQ[0..N]]`
    ///
    /// If `in_ntt_form` is 0, the C++ side applies forward NTT after GPU upload.
    /// If `in_ntt_form` is 1, the data is already in NTT form (direct load).
    ///
    /// # Arguments
    /// * `ctx` - BFV context handle
    /// * `c0_coeffs` - c0 polynomial coefficients (N * num_moduli u64 values)
    /// * `c1_coeffs` - c1 polynomial coefficients (N * num_moduli u64 values)
    /// * `poly_degree` - Polynomial degree (N)
    /// * `num_moduli` - Number of RNS moduli (|Q|)
    /// * `in_ntt_form` - 0 = coefficient form (needs NTT), 1 = NTT form
    /// * `slot_count` - Number of SIMD slots (N/2 for BFV)
    pub fn heongpu_ciphertext_from_coeff_polys(
        ctx: ContextHandle,
        c0_coeffs: *const u64,
        c1_coeffs: *const u64,
        poly_degree: c_ulong,
        num_moduli: c_ulong,
        in_ntt_form: c_int,
        slot_count: c_ulong,
    ) -> CiphertextHandle;

    // =========================================================================
    // Cross-Library Key Import
    // =========================================================================

    /// Create a HEonGPU secret key from a raw ternary polynomial.
    ///
    /// Used for cross-library key compatibility: generate key in fhe crate,
    /// export the ternary polynomial {-1, 0, 1}, import into HEonGPU so both
    /// libraries share the same secret key. The returned KeyHandle can be
    /// used with `heongpu_keygen_public()`, `heongpu_keygen_relin()`, etc.
    ///
    /// # Arguments
    /// * `ctx` - BFV context handle
    /// * `sk_poly` - Secret key polynomial coefficients (i32, length = N)
    /// * `poly_degree` - Length of sk_poly (must equal context's N)
    pub fn heongpu_secret_key_from_poly(
        ctx: ContextHandle,
        sk_poly: *const i32,
        poly_degree: c_ulong,
    ) -> KeyHandle;

    // =========================================================================
    // Diagnostic: GPU Ciphertext Data Download
    // =========================================================================

    /// Download raw GPU ciphertext data to host memory for diagnostic comparison.
    ///
    /// Copies the raw u64 coefficient data from GPU to the provided host buffers.
    /// Layout: modulus-major [q0[0..N], q1[0..N], ..., qQ[0..N]] per polynomial.
    ///
    /// # Arguments
    /// * `ct` - Ciphertext handle
    /// * `out_c0` - Host buffer for c0 data (must be N * Q u64 values)
    /// * `out_c1` - Host buffer for c1 data (must be N * Q u64 values)
    /// * `out_n` - Output: polynomial degree N
    /// * `out_q` - Output: number of moduli Q
    /// * `out_in_ntt` - Output: whether data is in NTT domain (0 or 1)
    pub fn heongpu_ciphertext_download_data(
        ct: CiphertextHandle,
        out_c0: *mut u64,
        out_c1: *mut u64,
        out_n: *mut c_ulong,
        out_q: *mut c_ulong,
        out_in_ntt: *mut c_int,
    ) -> c_int;

    // =========================================================================
    // TPS Tier 2.1: NTT Root Extraction
    // =========================================================================

    /// Extract NTT forward and inverse root tables from a HEonGPU context.
    ///
    /// These are needed by the native client encryption module (bfv-wasm-native)
    /// to produce ciphertexts directly in HEonGPU's NTT domain without going
    /// through the fhe crate bridge. Each table has N entries per modulus.
    ///
    /// # Arguments
    /// * `ctx` - BFV context handle
    /// * `forward_roots` - Output buffer for forward NTT roots (N * Q u64 values, or null to query size)
    /// * `inverse_roots` - Output buffer for inverse NTT roots (N * Q u64 values, or null to query size)
    /// * `root_count` - In/out: buffer capacity / actual count of roots per modulus
    ///
    /// # Returns
    /// 0 on success, negative on error
    pub fn heongpu_context_get_ntt_roots(
        ctx: ContextHandle,
        forward_roots: *mut u64,
        inverse_roots: *mut u64,
        root_count: *mut c_ulong,
    ) -> c_int;

    /// Create a ciphertext directly from raw NTT-domain data (native format).
    ///
    /// Used by Tier 2.1: the WASM client encrypts directly in HEonGPU's NTT domain,
    /// so no NTT conversion is needed — just `cudaMemcpy` + set metadata.
    /// This is ~20x faster than the bridge path (50µs vs 1ms).
    ///
    /// # Arguments
    /// * `ctx` - BFV context handle
    /// * `c0_ntt` - c0 polynomial in NTT domain (N * Q u64 values)
    /// * `c1_ntt` - c1 polynomial in NTT domain (N * Q u64 values)
    /// * `poly_degree` - Polynomial degree (N)
    /// * `num_moduli` - Number of RNS moduli (|Q|)
    ///
    /// # Returns
    /// Ciphertext handle (or null on error)
    pub fn heongpu_ciphertext_from_ntt_native(
        ctx: ContextHandle,
        c0_ntt: *const u64,
        c1_ntt: *const u64,
        poly_degree: c_ulong,
        num_moduli: c_ulong,
    ) -> CiphertextHandle;

    // =========================================================================
    // TPS Tier 2.2: Fused NTT Kernels
    // =========================================================================

    /// Fused NTT multiply: forward NTT + pointwise multiply + inverse NTT in a
    /// single kernel launch. Reduces kernel dispatch overhead by ~30%.
    ///
    /// # Arguments
    /// * `ctx` - BFV context handle
    /// * `ct_a` - First ciphertext operand
    /// * `ct_b` - Second ciphertext operand
    /// * `relin_key` - Relinearization key
    /// * `stream` - CUDA stream handle (or null for default)
    ///
    /// # Returns
    /// Result ciphertext handle (or null on error)
    pub fn heongpu_fused_ntt_mul(
        ctx: ContextHandle,
        ct_a: CiphertextHandle,
        ct_b: CiphertextHandle,
        relin_key: KeyHandle,
        stream: StreamHandle,
    ) -> CiphertextHandle;

    /// Fused NTT add: forward NTT + pointwise add + inverse NTT in a single
    /// kernel launch. For ciphertexts not in NTT domain.
    ///
    /// Note: If both ciphertexts are already in NTT domain (common case),
    /// the standard `heongpu_add` is already optimal. This is for the
    /// cross-domain case.
    ///
    /// # Returns
    /// Result ciphertext handle (or null on error)
    pub fn heongpu_fused_ntt_add(
        ctx: ContextHandle,
        ct_a: CiphertextHandle,
        ct_b: CiphertextHandle,
        stream: StreamHandle,
    ) -> CiphertextHandle;
}

// Stub implementations when HEonGPU is not available
#[cfg(not(feature = "heongpu"))]
pub mod stubs {
    use super::*;

    pub unsafe fn heongpu_global_init() -> c_int { -7 } // NotInitialized
    pub unsafe fn heongpu_global_cleanup() {}
    pub unsafe fn heongpu_get_gpu_count() -> c_int { 0 }
    pub unsafe fn heongpu_get_gpu_name(_: c_int, _: *mut c_char, _: c_ulong) -> c_int { -7 }

    pub unsafe fn heongpu_context_create(_: *const BfvParameters) -> ContextHandle { std::ptr::null_mut() }
    pub unsafe fn heongpu_context_destroy(_: ContextHandle) {}
    pub unsafe fn heongpu_context_get_poly_degree(_: ContextHandle) -> c_ulong { 0 }
    pub unsafe fn heongpu_context_get_plain_modulus(_: ContextHandle) -> c_ulong { 0 }
    pub unsafe fn heongpu_context_get_chain_depth(_: ContextHandle) -> c_int { -1 }

    pub unsafe fn heongpu_keygen_secret(_: ContextHandle) -> KeyHandle { std::ptr::null_mut() }
    pub unsafe fn heongpu_keygen_public(_: ContextHandle, _: KeyHandle) -> KeyHandle { std::ptr::null_mut() }
    pub unsafe fn heongpu_keygen_relin(_: ContextHandle, _: KeyHandle) -> KeyHandle { std::ptr::null_mut() }
    pub unsafe fn heongpu_keygen_galois(_: ContextHandle, _: KeyHandle) -> KeyHandle { std::ptr::null_mut() }
    pub unsafe fn heongpu_key_destroy(_: KeyHandle) {}
    pub unsafe fn heongpu_key_serialize(_: KeyHandle, _: *mut u8, _: c_ulong, _: *mut c_ulong) -> c_int { -7 }
    pub unsafe fn heongpu_key_deserialize(_: ContextHandle, _: c_int, _: *const u8, _: c_ulong) -> KeyHandle { std::ptr::null_mut() }

    pub unsafe fn heongpu_encrypt(_: ContextHandle, _: KeyHandle, _: *const u64, _: c_ulong) -> CiphertextHandle { std::ptr::null_mut() }
    pub unsafe fn heongpu_encrypt_symmetric(_: ContextHandle, _: KeyHandle, _: *const u64, _: c_ulong) -> CiphertextHandle { std::ptr::null_mut() }
    pub unsafe fn heongpu_decrypt(_: ContextHandle, _: KeyHandle, _: CiphertextHandle, _: *mut u64, _: c_ulong) -> c_int { -7 }
    pub unsafe fn heongpu_ciphertext_destroy(_: CiphertextHandle) {}
    pub unsafe fn heongpu_ciphertext_serialize(_: CiphertextHandle, _: *mut u8, _: c_ulong, _: *mut c_ulong) -> c_int { -7 }
    pub unsafe fn heongpu_ciphertext_deserialize(_: ContextHandle, _: *const u8, _: c_ulong) -> CiphertextHandle { std::ptr::null_mut() }

    pub unsafe fn heongpu_add(_: ContextHandle, _: CiphertextHandle, _: CiphertextHandle, _: StreamHandle) -> CiphertextHandle { std::ptr::null_mut() }
    pub unsafe fn heongpu_sub(_: ContextHandle, _: CiphertextHandle, _: CiphertextHandle, _: StreamHandle) -> CiphertextHandle { std::ptr::null_mut() }
    pub unsafe fn heongpu_mul(_: ContextHandle, _: CiphertextHandle, _: CiphertextHandle, _: KeyHandle, _: StreamHandle) -> CiphertextHandle { std::ptr::null_mut() }
    pub unsafe fn heongpu_negate(_: ContextHandle, _: CiphertextHandle, _: StreamHandle) -> CiphertextHandle { std::ptr::null_mut() }
    pub unsafe fn heongpu_add_plain(_: ContextHandle, _: CiphertextHandle, _: *const u64, _: c_ulong, _: StreamHandle) -> CiphertextHandle { std::ptr::null_mut() }
    pub unsafe fn heongpu_mul_plain(_: ContextHandle, _: CiphertextHandle, _: *const u64, _: c_ulong, _: StreamHandle) -> CiphertextHandle { std::ptr::null_mut() }

    pub unsafe fn heongpu_add_batch(_: ContextHandle, _: *const CiphertextHandle, _: *const CiphertextHandle, _: *mut CiphertextHandle, _: c_ulong, _: *const StreamHandle, _: c_int) -> c_int { -7 }
    pub unsafe fn heongpu_sub_batch(_: ContextHandle, _: *const CiphertextHandle, _: *const CiphertextHandle, _: *mut CiphertextHandle, _: c_ulong, _: *const StreamHandle, _: c_int) -> c_int { -7 }
    pub unsafe fn heongpu_mul_batch(_: ContextHandle, _: *const CiphertextHandle, _: *const CiphertextHandle, _: *mut CiphertextHandle, _: c_ulong, _: KeyHandle, _: *const StreamHandle, _: c_int) -> c_int { -7 }

    pub unsafe fn heongpu_rotate_left(_: ContextHandle, _: CiphertextHandle, _: c_int, _: KeyHandle, _: StreamHandle) -> CiphertextHandle { std::ptr::null_mut() }
    pub unsafe fn heongpu_rotate_right(_: ContextHandle, _: CiphertextHandle, _: c_int, _: KeyHandle, _: StreamHandle) -> CiphertextHandle { std::ptr::null_mut() }

    pub unsafe fn heongpu_compare_ge(_: ContextHandle, _: CiphertextHandle, _: CiphertextHandle, _: KeyHandle, _: c_int, _: StreamHandle) -> CiphertextHandle { std::ptr::null_mut() }
    pub unsafe fn heongpu_compare_ge_batch(_: ContextHandle, _: *const CiphertextHandle, _: *const CiphertextHandle, _: *mut CiphertextHandle, _: c_ulong, _: KeyHandle, _: c_int, _: *const StreamHandle, _: c_int) -> c_int { -7 }
    pub unsafe fn heongpu_min(_: ContextHandle, _: CiphertextHandle, _: CiphertextHandle, _: KeyHandle, _: StreamHandle) -> CiphertextHandle { std::ptr::null_mut() }
    pub unsafe fn heongpu_max(_: ContextHandle, _: CiphertextHandle, _: CiphertextHandle, _: KeyHandle, _: StreamHandle) -> CiphertextHandle { std::ptr::null_mut() }
    pub unsafe fn heongpu_select(_: ContextHandle, _: CiphertextHandle, _: CiphertextHandle, _: CiphertextHandle, _: KeyHandle, _: StreamHandle) -> CiphertextHandle { std::ptr::null_mut() }

    pub unsafe fn heongpu_stream_create() -> StreamHandle { std::ptr::null_mut() }
    pub unsafe fn heongpu_stream_destroy(_: StreamHandle) {}
    pub unsafe fn heongpu_stream_sync(_: StreamHandle) -> c_int { -7 }
    pub unsafe fn heongpu_sync_all() -> c_int { -7 }

    pub unsafe fn heongpu_get_memory_usage(_: c_int, _: *mut c_ulong, _: *mut c_ulong) -> c_int { -7 }
    pub unsafe fn heongpu_gc() -> c_int { -7 }

    // Multi-GPU stubs
    pub unsafe fn heongpu_set_device(_: c_int) -> c_int { -7 }
    pub unsafe fn heongpu_get_device() -> c_int { -1 }
    pub unsafe fn heongpu_context_create_on_device(_: *const BfvParameters, _: c_int) -> ContextHandle { std::ptr::null_mut() }
    pub unsafe fn heongpu_context_get_device(_: ContextHandle) -> c_int { -1 }
    pub unsafe fn heongpu_context_activate_device(_: ContextHandle) -> c_int { -7 }
    pub unsafe fn heongpu_ciphertext_copy_to_device(_: ContextHandle, _: CiphertextHandle, _: ContextHandle) -> CiphertextHandle { std::ptr::null_mut() }
    pub unsafe fn heongpu_sync_device(_: c_int) -> c_int { -7 }

    // Batch upload stub
    pub unsafe fn heongpu_ciphertext_batch_upload(
        _: ContextHandle, _: *const u64, _: *const u64,
        _: c_ulong, _: c_ulong, _: c_ulong, _: c_int, _: c_ulong,
        _: *mut CiphertextHandle,
    ) -> c_int { -7 }

    // Moduli extraction stub
    pub unsafe fn heongpu_context_get_moduli(_: ContextHandle, _: *mut u64, q_count: *mut c_int, _: *mut u64, p_count: *mut c_int) -> c_int {
        if !q_count.is_null() { *q_count = 0; }
        if !p_count.is_null() { *p_count = 0; }
        -7
    }
    pub unsafe fn heongpu_ciphertext_from_coeff_polys(_: ContextHandle, _: *const u64, _: *const u64, _: c_ulong, _: c_ulong, _: c_int, _: c_ulong) -> CiphertextHandle {
        std::ptr::null_mut()
    }
    pub unsafe fn heongpu_secret_key_from_poly(_: ContextHandle, _: *const i32, _: c_ulong) -> KeyHandle {
        std::ptr::null_mut()
    }
    pub unsafe fn heongpu_ciphertext_download_data(_: CiphertextHandle, _: *mut u64, _: *mut u64, _: *mut c_ulong, _: *mut c_ulong, _: *mut c_int) -> c_int {
        -7
    }
    // Tier 2.1: NTT root extraction stubs
    pub unsafe fn heongpu_context_get_ntt_roots(_: ContextHandle, _: *mut u64, _: *mut u64, root_count: *mut c_ulong) -> c_int {
        if !root_count.is_null() { *root_count = 0; }
        -7
    }
    pub unsafe fn heongpu_ciphertext_from_ntt_native(_: ContextHandle, _: *const u64, _: *const u64, _: c_ulong, _: c_ulong) -> CiphertextHandle {
        std::ptr::null_mut()
    }
    // Tier 2.2: Fused NTT kernel stubs
    pub unsafe fn heongpu_fused_ntt_mul(_: ContextHandle, _: CiphertextHandle, _: CiphertextHandle, _: KeyHandle, _: StreamHandle) -> CiphertextHandle {
        std::ptr::null_mut()
    }
    pub unsafe fn heongpu_fused_ntt_add(_: ContextHandle, _: CiphertextHandle, _: CiphertextHandle, _: StreamHandle) -> CiphertextHandle {
        std::ptr::null_mut()
    }
}

#[cfg(not(feature = "heongpu"))]
pub use stubs::*;

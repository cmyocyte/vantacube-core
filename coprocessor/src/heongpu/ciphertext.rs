//! Encrypted Integer Types
//!
//! This module provides wrapper types for BFV encrypted integers:
//! - `EncryptedInt`: Encrypted 64-bit integer for arithmetic operations
//! - `EncryptedBool`: Encrypted boolean for comparison results

use std::sync::Arc;
use super::ffi::{self, CiphertextHandle, StreamHandle};
use super::context::BfvContext;
use super::keys::{SecretKey, PublicKey};
use super::{Result, HEonGpuError};

/// Encrypted 64-bit integer using BFV scheme
///
/// Supports homomorphic addition, subtraction, and multiplication.
/// BFV scheme operates on polynomial rings, so each ciphertext can
/// hold multiple "slots" of encrypted values.
///
/// # Example
/// ```ignore
/// let a = EncryptedInt::encrypt(&public_key, &[100u64]);
/// let b = EncryptedInt::encrypt(&public_key, &[50u64]);
/// let sum = operator.add(&a, &b)?;
/// let result = sum.decrypt(&secret_key)?;
/// assert_eq!(result[0], 150);
/// ```
pub struct EncryptedInt {
    handle: CiphertextHandle,
    ctx: Arc<BfvContext>,
    slot_count: usize,
}

// Safe to send between threads - GPU operations are thread-safe
unsafe impl Send for EncryptedInt {}
unsafe impl Sync for EncryptedInt {}

impl EncryptedInt {
    /// Create from a raw handle (internal use)
    pub(crate) fn from_handle(handle: CiphertextHandle, ctx: Arc<BfvContext>, slot_count: usize) -> Result<Self> {
        if handle.is_null() {
            return Err(HEonGpuError::InvalidCiphertext);
        }
        Ok(Self { handle, ctx, slot_count })
    }

    /// Get the raw handle
    pub(crate) fn handle(&self) -> CiphertextHandle {
        self.handle
    }

    /// Get the associated context
    pub fn context(&self) -> &Arc<BfvContext> {
        &self.ctx
    }

    /// Get the number of slots in this ciphertext
    pub fn slot_count(&self) -> usize {
        self.slot_count
    }

    /// Return a copy with an updated slot count (for operations that change effective width).
    pub(crate) fn with_slot_count(mut self, count: usize) -> Self {
        self.slot_count = count;
        self
    }

    /// Encrypt a vector of integers using a public key
    ///
    /// The number of values must not exceed the polynomial modulus degree.
    pub fn encrypt(public_key: &PublicKey, values: &[u64]) -> Result<Self> {
        let ctx = public_key.context().clone();
        let max_slots = ctx.params().poly_modulus_degree / 2;

        if values.is_empty() {
            return Err(HEonGpuError::InvalidParameter("Cannot encrypt empty vector".to_string()));
        }

        if values.len() > max_slots {
            return Err(HEonGpuError::InvalidParameter(
                format!("Value count {} exceeds max slots {}", values.len(), max_slots)
            ));
        }

        let handle = unsafe {
            ffi::heongpu_encrypt(
                ctx.handle(),
                public_key.handle(),
                values.as_ptr(),
                values.len() as u64,
            )
        };

        if handle.is_null() {
            return Err(HEonGpuError::InvalidCiphertext);
        }

        Ok(Self {
            handle,
            ctx,
            slot_count: values.len(),
        })
    }

    /// Encrypt a vector of integers using a secret key (symmetric encryption)
    ///
    /// Faster than public key encryption, useful for testing or when
    /// the secret key is available.
    pub fn encrypt_symmetric(secret_key: &SecretKey, values: &[u64]) -> Result<Self> {
        let ctx = secret_key.context().clone();
        let max_slots = ctx.params().poly_modulus_degree / 2;

        if values.is_empty() {
            return Err(HEonGpuError::InvalidParameter("Cannot encrypt empty vector".to_string()));
        }

        if values.len() > max_slots {
            return Err(HEonGpuError::InvalidParameter(
                format!("Value count {} exceeds max slots {}", values.len(), max_slots)
            ));
        }

        let handle = unsafe {
            ffi::heongpu_encrypt_symmetric(
                ctx.handle(),
                secret_key.handle(),
                values.as_ptr(),
                values.len() as u64,
            )
        };

        if handle.is_null() {
            return Err(HEonGpuError::InvalidCiphertext);
        }

        Ok(Self {
            handle,
            ctx,
            slot_count: values.len(),
        })
    }

    /// Encrypt a single integer
    pub fn encrypt_single(public_key: &PublicKey, value: u64) -> Result<Self> {
        Self::encrypt(public_key, &[value])
    }

    /// Encrypt a single integer using symmetric encryption
    pub fn encrypt_single_symmetric(secret_key: &SecretKey, value: u64) -> Result<Self> {
        Self::encrypt_symmetric(secret_key, &[value])
    }

    /// Decrypt the ciphertext using a secret key
    ///
    /// Returns a vector of decrypted values.
    pub fn decrypt(&self, secret_key: &SecretKey) -> Result<Vec<u64>> {
        let mut result = vec![0u64; self.slot_count];

        let ret = unsafe {
            ffi::heongpu_decrypt(
                self.ctx.handle(),
                secret_key.handle(),
                self.handle,
                result.as_mut_ptr(),
                self.slot_count as u64,
            )
        };

        if ret != 0 {
            return Err(HEonGpuError::from_code(ret));
        }

        Ok(result)
    }

    /// Decrypt a single value (convenience method)
    pub fn decrypt_single(&self, secret_key: &SecretKey) -> Result<u64> {
        let result = self.decrypt(secret_key)?;
        Ok(result[0])
    }

    /// Download raw GPU ciphertext data to host memory (diagnostic).
    ///

    /// Create an EncryptedInt by uploading raw coefficient data to GPU.
    /// Used for diagnostic testing: download native data, re-upload, decrypt.
    pub fn from_raw_gpu_data(
        c0: &[u64], c1: &[u64], n: usize, q: usize, in_ntt: bool,
        ctx: Arc<BfvContext>,
    ) -> Result<Self> {
        let slot_count = n / 2;
        let handle = unsafe {
            ffi::heongpu_ciphertext_from_coeff_polys(
                ctx.handle(),
                c0.as_ptr(),
                c1.as_ptr(),
                n as u64,
                q as u64,
                if in_ntt { 1 } else { 0 },
                slot_count as u64,
            )
        };
        if handle.is_null() {
            return Err(HEonGpuError::SerializationError("from_raw_gpu_data: null handle".into()));
        }
        Self::from_handle(handle, ctx, slot_count)
    }

    /// Returns `(c0_data, c1_data, N, Q, in_ntt_domain)`.
    /// Each data vector has N*Q u64 values in modulus-major layout.
    pub fn download_gpu_data(&self) -> Result<(Vec<u64>, Vec<u64>, usize, usize, bool)> {
        let mut n: u64 = 0;
        let mut q: u64 = 0;
        let mut in_ntt: i32 = 0;

        // First call to get sizes
        let ret = unsafe {
            ffi::heongpu_ciphertext_download_data(
                self.handle,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut n,
                &mut q,
                &mut in_ntt,
            )
        };
        if ret != 0 {
            return Err(HEonGpuError::from_code(ret));
        }

        let poly_size = (n as usize) * (q as usize);
        let mut c0 = vec![0u64; poly_size];
        let mut c1 = vec![0u64; poly_size];

        let ret = unsafe {
            ffi::heongpu_ciphertext_download_data(
                self.handle,
                c0.as_mut_ptr(),
                c1.as_mut_ptr(),
                &mut n,
                &mut q,
                &mut in_ntt,
            )
        };
        if ret != 0 {
            return Err(HEonGpuError::from_code(ret));
        }

        Ok((c0, c1, n as usize, q as usize, in_ntt != 0))
    }

    /// Serialize the ciphertext to bytes for network transport
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        // First call to get size
        let mut size: u64 = 0;
        let ret = unsafe {
            ffi::heongpu_ciphertext_serialize(self.handle, std::ptr::null_mut(), 0, &mut size)
        };

        // -6 = buffer too small is expected on size query
        if ret != 0 && ret != -6 {
            return Err(HEonGpuError::from_code(ret));
        }

        // C15 fix: Validate FFI size query returned a non-zero, reasonable size
        if size == 0 {
            return Err(HEonGpuError::InvalidParameter(
                "FFI size query returned 0 bytes for ciphertext serialization".to_string()
            ));
        }

        // Allocate buffer and serialize
        let mut buffer = vec![0u8; size as usize];
        let mut actual_size: u64 = 0;

        let ret = unsafe {
            ffi::heongpu_ciphertext_serialize(
                self.handle,
                buffer.as_mut_ptr(),
                size,
                &mut actual_size,
            )
        };

        if ret != 0 {
            return Err(HEonGpuError::from_code(ret));
        }

        buffer.truncate(actual_size as usize);
        Ok(buffer)
    }

    /// Deserialize a ciphertext from bytes
    pub fn from_bytes(ctx: Arc<BfvContext>, data: &[u8], slot_count: usize) -> Result<Self> {
        let handle = unsafe {
            ffi::heongpu_ciphertext_deserialize(
                ctx.handle(),
                data.as_ptr(),
                data.len() as u64,
            )
        };

        if handle.is_null() {
            return Err(HEonGpuError::InvalidCiphertext);
        }

        Ok(Self { handle, ctx, slot_count })
    }

    /// Clone this ciphertext (creates a new GPU allocation)
    pub fn deep_clone(&self) -> Result<Self> {
        // Use native GPU copy for efficiency
        let handle = unsafe {
            ffi::heongpu_ciphertext_copy(self.ctx.handle(), self.handle)
        };

        if handle.is_null() {
            return Err(HEonGpuError::InvalidCiphertext);
        }

        Ok(Self {
            handle,
            ctx: self.ctx.clone(),
            slot_count: self.slot_count,
        })
    }
}

impl Drop for EncryptedInt {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { ffi::heongpu_ciphertext_destroy(self.handle) };
        }
    }
}

// NOTE (C9 fix): Clone impl removed. EncryptedInt holds a GPU-allocated handle
// that requires FFI allocation to copy. The previous Clone impl silently created
// null-handle ciphertexts on failure, which could cause segfaults on use.
// Use `deep_clone()` which returns Result and surfaces GPU allocation failures.
//
// If you need Clone semantics in a collection, use Arc<EncryptedInt> or call
// deep_clone() explicitly at the call site.

/// Encrypted boolean for comparison results
///
/// In BFV, booleans are represented as integers (0 or 1).
/// This wrapper provides type safety and convenient methods.
pub struct EncryptedBool {
    inner: EncryptedInt,
}

unsafe impl Send for EncryptedBool {}
unsafe impl Sync for EncryptedBool {}

impl EncryptedBool {
    /// Create from an encrypted integer
    ///
    /// This allows converting an encrypted integer (0 or 1) into a boolean type.
    /// The caller is responsible for ensuring the encrypted value is actually 0 or 1.
    pub fn from_encrypted_int(inner: EncryptedInt) -> Self {
        Self { inner }
    }

    /// Create from a raw handle
    pub(crate) fn from_handle(handle: CiphertextHandle, ctx: Arc<BfvContext>) -> Result<Self> {
        let inner = EncryptedInt::from_handle(handle, ctx, 1)?;
        Ok(Self { inner })
    }

    /// Get the underlying encrypted integer
    pub fn as_int(&self) -> &EncryptedInt {
        &self.inner
    }

    /// Get the raw handle
    pub(crate) fn handle(&self) -> CiphertextHandle {
        self.inner.handle()
    }

    /// Get the associated context
    pub fn context(&self) -> &Arc<BfvContext> {
        self.inner.context()
    }

    /// Encrypt a boolean value
    pub fn encrypt(public_key: &PublicKey, value: bool) -> Result<Self> {
        let int_value = if value { 1u64 } else { 0u64 };
        let inner = EncryptedInt::encrypt_single(public_key, int_value)?;
        Ok(Self { inner })
    }

    /// Encrypt using symmetric encryption
    pub fn encrypt_symmetric(secret_key: &SecretKey, value: bool) -> Result<Self> {
        let int_value = if value { 1u64 } else { 0u64 };
        let inner = EncryptedInt::encrypt_single_symmetric(secret_key, int_value)?;
        Ok(Self { inner })
    }

    /// Decrypt to a boolean using threshold interpretation
    ///
    /// For comparison results (a >= b), the encrypted value is the difference d = a - b (mod p):
    /// - If a >= b: d is in [0, p/2) → interpreted as true
    /// - If a < b: d is in [p/2, p) → interpreted as false
    ///
    /// This threshold interpretation is used because BFV comparison operations
    /// return the raw difference, not a 0/1 boolean value.
    pub fn decrypt(&self, secret_key: &SecretKey) -> Result<bool> {
        let value = self.inner.decrypt_single(secret_key)?;
        let plain_modulus = self.inner.context().params().plain_modulus;
        let half_modulus = plain_modulus / 2;
        // Threshold interpretation: value < half_modulus means true
        Ok(value < half_modulus)
    }

    /// Decrypt to a boolean using strict 0/1 interpretation
    ///
    /// Use this when the encrypted value is known to be exactly 0 or 1,
    /// not a threshold-based comparison result.
    pub fn decrypt_strict(&self, secret_key: &SecretKey) -> Result<bool> {
        let value = self.inner.decrypt_single(secret_key)?;
        Ok(value != 0)
    }

    /// Serialize to bytes
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.inner.to_bytes()
    }

    /// Deserialize from bytes
    pub fn from_bytes(ctx: Arc<BfvContext>, data: &[u8]) -> Result<Self> {
        let inner = EncryptedInt::from_bytes(ctx, data, 1)?;
        Ok(Self { inner })
    }

    /// Clone this encrypted boolean
    pub fn deep_clone(&self) -> Result<Self> {
        let inner = self.inner.deep_clone()?;
        Ok(Self { inner })
    }
}

// NOTE (C9 fix): Clone impl removed for EncryptedBool too, since it wraps
// EncryptedInt which no longer implements Clone. Use deep_clone() instead.

/// CUDA stream for parallel operations
pub struct CudaStream {
    handle: StreamHandle,
}

unsafe impl Send for CudaStream {}
unsafe impl Sync for CudaStream {}

impl CudaStream {
    /// Create a new CUDA stream
    pub fn new() -> Result<Self> {
        let handle = unsafe { ffi::heongpu_stream_create() };
        if handle.is_null() {
            return Err(HEonGpuError::CudaError("Failed to create stream".to_string()));
        }
        Ok(Self { handle })
    }

    /// Get the raw handle
    pub(crate) fn handle(&self) -> StreamHandle {
        self.handle
    }

    /// Synchronize this stream (wait for all operations to complete)
    pub fn synchronize(&self) -> Result<()> {
        let ret = unsafe { ffi::heongpu_stream_sync(self.handle) };
        if ret != 0 {
            return Err(HEonGpuError::from_code(ret));
        }
        Ok(())
    }
}

impl Default for CudaStream {
    fn default() -> Self {
        Self::new().expect("Failed to create CUDA stream")
    }
}

impl Drop for CudaStream {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { ffi::heongpu_stream_destroy(self.handle) };
        }
    }
}

/// Pool of CUDA streams for parallel operations
pub struct StreamPool {
    streams: Vec<CudaStream>,
}

impl StreamPool {
    /// Create a pool with the specified number of streams
    pub fn new(count: usize) -> Result<Self> {
        let mut streams = Vec::with_capacity(count);
        for _ in 0..count {
            streams.push(CudaStream::new()?);
        }
        Ok(Self { streams })
    }

    /// Get a stream by index (round-robin)
    ///
    /// # Panics
    /// Panics if the stream pool is empty. Use `is_empty()` to check first,
    /// or use `try_get()` for a non-panicking alternative.
    pub fn get(&self, index: usize) -> &CudaStream {
        assert!(!self.streams.is_empty(), "StreamPool::get() called on empty pool");
        &self.streams[index % self.streams.len()]
    }

    /// Get a stream by index (round-robin), returning None if pool is empty (H19 fix)
    pub fn try_get(&self, index: usize) -> Option<&CudaStream> {
        if self.streams.is_empty() {
            return None;
        }
        Some(&self.streams[index % self.streams.len()])
    }

    /// Get all stream handles for batch operations
    pub(crate) fn handles(&self) -> Vec<StreamHandle> {
        self.streams.iter().map(|s| s.handle()).collect()
    }

    /// Number of streams in the pool
    pub fn len(&self) -> usize {
        self.streams.len()
    }

    /// Check if pool is empty
    pub fn is_empty(&self) -> bool {
        self.streams.is_empty()
    }

    /// Synchronize all streams in the pool
    pub fn synchronize_all(&self) -> Result<()> {
        for stream in &self.streams {
            stream.synchronize()?;
        }
        Ok(())
    }
}

impl Default for StreamPool {
    fn default() -> Self {
        Self::new(8).expect("Failed to create stream pool")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypted_int_size() {
        // Ensure types have expected sizes
        assert!(std::mem::size_of::<EncryptedInt>() > 0);
        assert!(std::mem::size_of::<EncryptedBool>() > 0);
    }

    #[test]
    fn test_cuda_stream_pool() {
        // This will fail without HEonGPU, but tests the API
        let result = StreamPool::new(4);
        // May succeed or fail depending on HEonGPU availability
        if let Ok(pool) = result {
            assert_eq!(pool.len(), 4);
        }
    }
}

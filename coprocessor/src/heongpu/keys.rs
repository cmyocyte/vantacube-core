//! Key Generation and Management
//!
//! This module provides key generation for BFV encryption:
//! - SecretKey: For encryption/decryption
//! - PublicKey: For encryption only
//! - RelinKey: For relinearization after multiplication
//! - GaloisKey: For rotation operations

use std::sync::Arc;
use super::ffi::{self, KeyHandle};
use super::context::BfvContext;
use super::{Result, HEonGpuError};

/// Key type identifier for serialization
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    Secret = 0,
    Public = 1,
    Relin = 2,
    Galois = 3,
}

/// BFV Secret Key
///
/// Used for both encryption and decryption.
/// Should be kept secure and never transmitted.
pub struct SecretKey {
    handle: KeyHandle,
    ctx: Arc<BfvContext>,
}

unsafe impl Send for SecretKey {}
unsafe impl Sync for SecretKey {}

impl SecretKey {
    /// Generate a new random secret key
    pub fn generate(ctx: Arc<BfvContext>) -> Result<Self> {
        let handle = unsafe { ffi::heongpu_keygen_secret(ctx.handle()) };

        if handle.is_null() {
            return Err(HEonGpuError::InvalidKey);
        }

        Ok(Self { handle, ctx })
    }

    /// Get the raw key handle
    pub(crate) fn handle(&self) -> KeyHandle {
        self.handle
    }

    /// Get the associated context
    pub fn context(&self) -> &Arc<BfvContext> {
        &self.ctx
    }

    /// Serialize the key to bytes
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        serialize_key(self.handle, KeyType::Secret)
    }

    /// Deserialize a key from bytes
    pub fn from_bytes(ctx: Arc<BfvContext>, data: &[u8]) -> Result<Self> {
        let handle = unsafe {
            ffi::heongpu_key_deserialize(
                ctx.handle(),
                KeyType::Secret as i32,
                data.as_ptr(),
                data.len() as u64,
            )
        };

        if handle.is_null() {
            return Err(HEonGpuError::InvalidKey);
        }

        Ok(Self { handle, ctx })
    }

    /// Create a secret key from a raw ternary polynomial ({-1, 0, 1}).
    ///
    /// Used for cross-library key compatibility: the fhe crate generates
    /// a secret key, exports its polynomial, and we import it into HEonGPU
    /// so both libraries share the same key.
    pub fn from_poly(ctx: Arc<BfvContext>, coeffs: &[i64]) -> Result<Self> {
        // Convert i64 coefficients to i32 (ternary values fit in i32)
        let i32_coeffs: Vec<i32> = coeffs.iter().map(|&c| c as i32).collect();

        let handle = unsafe {
            ffi::heongpu_secret_key_from_poly(
                ctx.handle(),
                i32_coeffs.as_ptr(),
                i32_coeffs.len() as u64,
            )
        };

        if handle.is_null() {
            return Err(HEonGpuError::InvalidKey);
        }

        Ok(Self { handle, ctx })
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { ffi::heongpu_key_destroy(self.handle) };
        }
    }
}

/// BFV Public Key
///
/// Used for encryption only. Safe to distribute.
pub struct PublicKey {
    handle: KeyHandle,
    ctx: Arc<BfvContext>,
}

unsafe impl Send for PublicKey {}
unsafe impl Sync for PublicKey {}

impl PublicKey {
    /// Generate a public key from a secret key
    pub fn from_secret(secret_key: &SecretKey) -> Result<Self> {
        let handle = unsafe {
            ffi::heongpu_keygen_public(secret_key.ctx.handle(), secret_key.handle)
        };

        if handle.is_null() {
            return Err(HEonGpuError::InvalidKey);
        }

        Ok(Self {
            handle,
            ctx: secret_key.ctx.clone(),
        })
    }

    /// Get the raw key handle
    pub(crate) fn handle(&self) -> KeyHandle {
        self.handle
    }

    /// Get the associated context
    pub fn context(&self) -> &Arc<BfvContext> {
        &self.ctx
    }

    /// Serialize the key to bytes
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        serialize_key(self.handle, KeyType::Public)
    }

    /// Deserialize a key from bytes
    pub fn from_bytes(ctx: Arc<BfvContext>, data: &[u8]) -> Result<Self> {
        let handle = unsafe {
            ffi::heongpu_key_deserialize(
                ctx.handle(),
                KeyType::Public as i32,
                data.as_ptr(),
                data.len() as u64,
            )
        };

        if handle.is_null() {
            return Err(HEonGpuError::InvalidKey);
        }

        Ok(Self { handle, ctx })
    }
}

impl Drop for PublicKey {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { ffi::heongpu_key_destroy(self.handle) };
        }
    }
}

/// BFV Relinearization Key
///
/// Required after multiplication to reduce ciphertext size.
pub struct RelinKey {
    handle: KeyHandle,
    ctx: Arc<BfvContext>,
}

unsafe impl Send for RelinKey {}
unsafe impl Sync for RelinKey {}

impl RelinKey {
    /// Generate a relinearization key from a secret key
    pub fn from_secret(secret_key: &SecretKey) -> Result<Self> {
        let handle = unsafe {
            ffi::heongpu_keygen_relin(secret_key.ctx.handle(), secret_key.handle)
        };

        if handle.is_null() {
            return Err(HEonGpuError::InvalidKey);
        }

        Ok(Self {
            handle,
            ctx: secret_key.ctx.clone(),
        })
    }

    /// Get the raw key handle
    pub(crate) fn handle(&self) -> KeyHandle {
        self.handle
    }

    /// Serialize the key to bytes
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        serialize_key(self.handle, KeyType::Relin)
    }

    /// Deserialize a key from bytes
    pub fn from_bytes(ctx: Arc<BfvContext>, data: &[u8]) -> Result<Self> {
        let handle = unsafe {
            ffi::heongpu_key_deserialize(
                ctx.handle(),
                KeyType::Relin as i32,
                data.as_ptr(),
                data.len() as u64,
            )
        };

        if handle.is_null() {
            return Err(HEonGpuError::InvalidKey);
        }

        Ok(Self { handle, ctx })
    }
}

impl Drop for RelinKey {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { ffi::heongpu_key_destroy(self.handle) };
        }
    }
}

/// BFV Galois Key
///
/// Required for rotation operations on ciphertext slots.
pub struct GaloisKey {
    handle: KeyHandle,
    ctx: Arc<BfvContext>,
}

unsafe impl Send for GaloisKey {}
unsafe impl Sync for GaloisKey {}

impl GaloisKey {
    /// Generate Galois keys from a secret key
    pub fn from_secret(secret_key: &SecretKey) -> Result<Self> {
        let handle = unsafe {
            ffi::heongpu_keygen_galois(secret_key.ctx.handle(), secret_key.handle)
        };

        if handle.is_null() {
            return Err(HEonGpuError::InvalidKey);
        }

        Ok(Self {
            handle,
            ctx: secret_key.ctx.clone(),
        })
    }

    /// Get the raw key handle
    pub(crate) fn handle(&self) -> KeyHandle {
        self.handle
    }

    /// Serialize the key to bytes
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        serialize_key(self.handle, KeyType::Galois)
    }

    /// Deserialize a key from bytes
    pub fn from_bytes(ctx: Arc<BfvContext>, data: &[u8]) -> Result<Self> {
        let handle = unsafe {
            ffi::heongpu_key_deserialize(
                ctx.handle(),
                KeyType::Galois as i32,
                data.as_ptr(),
                data.len() as u64,
            )
        };

        if handle.is_null() {
            return Err(HEonGpuError::InvalidKey);
        }

        Ok(Self { handle, ctx })
    }
}

impl Drop for GaloisKey {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { ffi::heongpu_key_destroy(self.handle) };
        }
    }
}

/// Complete key pair for encryption operations
pub struct KeyPair {
    pub secret_key: SecretKey,
    pub public_key: PublicKey,
    pub relin_key: RelinKey,
    pub galois_key: GaloisKey,
}

impl KeyPair {
    /// Generate a complete key set
    pub fn generate(ctx: Arc<BfvContext>) -> Result<Self> {
        let secret_key = SecretKey::generate(ctx)?;
        let public_key = PublicKey::from_secret(&secret_key)?;
        let relin_key = RelinKey::from_secret(&secret_key)?;
        let galois_key = GaloisKey::from_secret(&secret_key)?;

        Ok(Self {
            secret_key,
            public_key,
            relin_key,
            galois_key,
        })
    }

    /// Generate a complete key set from an imported secret key polynomial.
    ///
    /// Used for cross-library key compatibility: the fhe crate generates
    /// the secret key, exports its ternary polynomial, and we create the
    /// full HEonGPU key set from it. This ensures both libraries use the
    /// same key, enabling ciphertext bridging without decryption.
    pub fn from_secret_poly(ctx: Arc<BfvContext>, coeffs: &[i64]) -> Result<Self> {
        let secret_key = SecretKey::from_poly(ctx, coeffs)?;
        let public_key = PublicKey::from_secret(&secret_key)?;
        let relin_key = RelinKey::from_secret(&secret_key)?;
        let galois_key = GaloisKey::from_secret(&secret_key)?;

        Ok(Self {
            secret_key,
            public_key,
            relin_key,
            galois_key,
        })
    }
}

/// Helper to serialize a key
fn serialize_key(handle: KeyHandle, _key_type: KeyType) -> Result<Vec<u8>> {
    if handle.is_null() {
        return Err(HEonGpuError::InvalidKey);
    }

    // First call to get size
    let mut size: u64 = 0;
    let ret = unsafe {
        ffi::heongpu_key_serialize(handle, std::ptr::null_mut(), 0, &mut size)
    };

    if ret != 0 && ret != -6 {
        // -6 = buffer too small, expected on size query
        return Err(HEonGpuError::from_code(ret));
    }

    // Allocate buffer and serialize
    let mut buffer = vec![0u8; size as usize];
    let mut actual_size: u64 = 0;

    let ret = unsafe {
        ffi::heongpu_key_serialize(
            handle,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_type_values() {
        assert_eq!(KeyType::Secret as i32, 0);
        assert_eq!(KeyType::Public as i32, 1);
        assert_eq!(KeyType::Relin as i32, 2);
        assert_eq!(KeyType::Galois as i32, 3);
    }
}

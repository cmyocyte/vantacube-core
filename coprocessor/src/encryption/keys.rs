//! FHE Key Management
//!
//! Manages FHE public, private, and evaluation keys using tfhe-rs.
//! Supports key rotation, serialization, and epoch tracking.

use anyhow::{anyhow, Result};
use tfhe::{
    generate_keys, set_server_key, ClientKey, CompactPublicKey, ConfigBuilder, ServerKey,
};
use std::sync::Arc;
use tracing::{info, warn};

/// Configuration for FHE key generation
#[derive(Clone, Debug)]
pub struct KeyConfig {
    /// Use multi-threaded execution
    pub multi_threaded: bool,
}

impl Default for KeyConfig {
    fn default() -> Self {
        Self {
            multi_threaded: true,
        }
    }
}

/// Key manager for FHE operations
///
/// Manages the lifecycle of FHE keys including generation, serialization,
/// and setting the global server key for computations.
pub struct KeyManager {
    /// Current epoch for key rotation
    epoch: u64,
    /// Client key for encryption and decryption
    client_key: Option<Arc<ClientKey>>,
    /// Server key for homomorphic operations
    server_key: Option<Arc<ServerKey>>,
    /// Compact public key for client-side encryption
    compact_public_key: Option<Arc<CompactPublicKey>>,
    /// Configuration (reserved for future use)
    #[allow(dead_code)]
    config: KeyConfig,
}

impl KeyManager {
    /// Create a new key manager with default configuration
    pub fn new() -> Result<Self> {
        Self::with_config(KeyConfig::default())
    }

    /// Create a new key manager with custom configuration
    pub fn with_config(config: KeyConfig) -> Result<Self> {
        Ok(Self {
            epoch: 0,
            client_key: None,
            server_key: None,
            compact_public_key: None,
            config,
        })
    }

    /// Generate new FHE keys
    ///
    /// This is a computationally expensive operation that generates:
    /// - Client key (for encryption and decryption)
    /// - Server key (for homomorphic operations)
    /// - Compact public key (for client-side encryption)
    pub fn generate_keys(&mut self) -> Result<()> {
        info!("Generating FHE keys (this may take a while)...");

        // Build configuration for key generation
        let config = ConfigBuilder::default().build();

        // Generate client and server keys
        let (client_key, server_key) = generate_keys(config);

        // Generate compact public key from client key (for browser encryption)
        info!("Generating compact public key...");
        let compact_public_key = CompactPublicKey::new(&client_key);

        // Store keys
        self.client_key = Some(Arc::new(client_key));
        self.server_key = Some(Arc::new(server_key));
        self.compact_public_key = Some(Arc::new(compact_public_key));
        self.epoch += 1;

        info!("FHE keys generated successfully (epoch {})", self.epoch);
        Ok(())
    }

    /// Set the server key as the global key for FHE operations
    ///
    /// This must be called before any homomorphic operations can be performed.
    /// The server key is stored in thread-local storage.
    pub fn set_server_key_global(&self) -> Result<()> {
        let sk = self.server_key.as_ref()
            .ok_or_else(|| anyhow!("No server key available"))?;

        // Clone the inner ServerKey for set_server_key
        set_server_key((**sk).clone());

        info!("Server key set globally for FHE operations");
        Ok(())
    }

    /// Get the current epoch
    pub fn current_epoch(&self) -> u64 {
        self.epoch
    }

    /// Get the client key (for encryption and decryption)
    ///
    /// In a production threshold system, this key would be split
    /// across multiple parties using DKG.
    pub fn get_client_key(&self) -> Result<Arc<ClientKey>> {
        self.client_key.clone()
            .ok_or_else(|| anyhow!("No client key available"))
    }

    /// Get the server key (for homomorphic operations)
    pub fn get_server_key(&self) -> Result<Arc<ServerKey>> {
        self.server_key.clone()
            .ok_or_else(|| anyhow!("No server key available"))
    }

    /// Serialize the client key to bytes
    ///
    /// Used to share the key with clients for encryption.
    /// WARNING: In production, only the server should hold the full client key.
    pub fn serialize_client_key(&self) -> Result<Vec<u8>> {
        let ck = self.client_key.as_ref()
            .ok_or_else(|| anyhow!("No client key available"))?;

        bincode::serialize(&**ck)
            .map_err(|e| anyhow!("Failed to serialize client key: {}", e))
    }

    /// Serialize the compact public key to bytes
    ///
    /// This is the key that should be shared with browser clients for encryption.
    /// It allows encryption but not decryption.
    pub fn serialize_compact_public_key(&self) -> Result<Vec<u8>> {
        let cpk = self.compact_public_key.as_ref()
            .ok_or_else(|| anyhow!("No compact public key available"))?;

        bincode::serialize(&**cpk)
            .map_err(|e| anyhow!("Failed to serialize compact public key: {}", e))
    }

    /// Serialize the server key to bytes
    ///
    /// Used to distribute the server key to coprocessor nodes.
    /// WARNING: Server keys are large (~100MB+ depending on parameters).
    pub fn serialize_server_key(&self) -> Result<Vec<u8>> {
        let sk = self.server_key.as_ref()
            .ok_or_else(|| anyhow!("No server key available"))?;

        warn!("Serializing server key - this may produce a large output");

        bincode::serialize(&**sk)
            .map_err(|e| anyhow!("Failed to serialize server key: {}", e))
    }

    /// Load a client key from serialized bytes
    pub fn load_client_key(&mut self, bytes: &[u8]) -> Result<()> {
        let ck: ClientKey = bincode::deserialize(bytes)
            .map_err(|e| anyhow!("Failed to deserialize client key: {}", e))?;

        self.client_key = Some(Arc::new(ck));
        info!("Client key loaded successfully");
        Ok(())
    }

    /// Load a server key from serialized bytes and set it globally
    pub fn load_server_key(&mut self, bytes: &[u8]) -> Result<()> {
        let sk: ServerKey = bincode::deserialize(bytes)
            .map_err(|e| anyhow!("Failed to deserialize server key: {}", e))?;

        // Set as global server key
        set_server_key(sk.clone());

        self.server_key = Some(Arc::new(sk));
        info!("Server key loaded and set globally");
        Ok(())
    }

    /// Check if keys have been generated or loaded
    pub fn has_keys(&self) -> bool {
        self.client_key.is_some() && self.server_key.is_some()
    }
}

impl Default for KeyManager {
    fn default() -> Self {
        Self::new().expect("Failed to create default KeyManager")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tfhe::prelude::*;

    #[test]
    fn test_key_generation() {
        let mut km = KeyManager::new().unwrap();
        assert_eq!(km.current_epoch(), 0);
        assert!(!km.has_keys());

        km.generate_keys().unwrap();

        assert_eq!(km.current_epoch(), 1);
        assert!(km.has_keys());
        assert!(km.get_server_key().is_ok());
        assert!(km.get_client_key().is_ok());
    }

    #[test]
    fn test_encryption_decryption_roundtrip() {
        let mut km = KeyManager::new().unwrap();
        km.generate_keys().unwrap();
        km.set_server_key_global().unwrap();

        let client_key = km.get_client_key().unwrap();

        // Encrypt a value
        let value: u64 = 42;
        let encrypted = tfhe::FheUint64::encrypt(value, &*client_key);

        // Decrypt it
        let decrypted: u64 = encrypted.decrypt(&*client_key);

        assert_eq!(value, decrypted);
    }

    #[test]
    fn test_homomorphic_addition() {
        let mut km = KeyManager::new().unwrap();
        km.generate_keys().unwrap();
        km.set_server_key_global().unwrap();

        let client_key = km.get_client_key().unwrap();

        // Encrypt two values
        let a: u64 = 10;
        let b: u64 = 20;
        let enc_a = tfhe::FheUint64::encrypt(a, &*client_key);
        let enc_b = tfhe::FheUint64::encrypt(b, &*client_key);

        // Add them homomorphically
        let enc_sum = &enc_a + &enc_b;

        // Decrypt result
        let sum: u64 = enc_sum.decrypt(&*client_key);

        assert_eq!(sum, 30);
    }
}

//! Groth16 Key Setup
//!
//! Functions for generating and managing proving/verification keys.
//! These keys are generated during a trusted setup ceremony and used
//! for proof generation and verification.

use anyhow::Result;
use std::path::Path;

use fhe_dex_crypto::groth16::{
    FheMatchCircuit,
    ProvingKey, VerificationKey,
    Setup,
};

/// Default directory for storing keys
pub const DEFAULT_KEYS_DIR: &str = "keys";

/// Proving key filename
pub const PROVING_KEY_FILE: &str = "fhe_match.pk";

/// Verification key filename
pub const VERIFICATION_KEY_FILE: &str = "fhe_match.vk";

/// Key generator for FHE Match circuit
pub struct KeyGenerator;

impl KeyGenerator {
    /// Generate proving and verification keys with a deterministic seed
    ///
    /// This is suitable for development and testing.
    /// For production, use a proper MPC ceremony.
    pub fn generate_with_seed(seed: [u8; 32]) -> Result<(ProvingKey, VerificationKey)> {
        let empty_circuit = FheMatchCircuit::empty();
        let (pk, vk) = Setup::setup_with_seed(empty_circuit, seed)
            .map_err(|e| anyhow::anyhow!("Key generation failed: {:?}", e))?;
        Ok((pk, vk))
    }

    /// Generate proving and verification keys with random seed
    ///
    /// Uses a fixed test seed - NOT cryptographically secure.
    /// For production, use a proper MPC ceremony.
    pub fn generate() -> Result<(ProvingKey, VerificationKey)> {
        let empty_circuit = FheMatchCircuit::empty();
        let (pk, vk) = Setup::setup_with_rng(empty_circuit, &mut rand::rngs::OsRng)
            .map_err(|e| anyhow::anyhow!("Key generation failed: {:?}", e))?;
        Ok((pk, vk))
    }

    /// Generate and save keys to files
    pub fn generate_and_save(keys_dir: &Path, seed: Option<[u8; 32]>) -> Result<KeyPaths> {
        // Generate keys
        let (pk, vk) = match seed {
            Some(s) => Self::generate_with_seed(s)?,
            None => Self::generate()?,
        };

        // Create directory if needed
        std::fs::create_dir_all(keys_dir)?;

        // Save keys
        let pk_path = keys_dir.join(PROVING_KEY_FILE);
        let vk_path = keys_dir.join(VERIFICATION_KEY_FILE);

        std::fs::write(&pk_path, pk.to_bytes())?;
        std::fs::write(&vk_path, vk.to_bytes())?;

        Ok(KeyPaths {
            proving_key: pk_path.to_string_lossy().to_string(),
            verification_key: vk_path.to_string_lossy().to_string(),
        })
    }

    /// Load proving key from file
    pub fn load_proving_key(path: &Path) -> Result<ProvingKey> {
        let bytes = std::fs::read(path)?;
        ProvingKey::from_bytes(&bytes)
            .map_err(|e| anyhow::anyhow!("Failed to load proving key: {:?}", e))
    }

    /// Load verification key from file
    pub fn load_verification_key(path: &Path) -> Result<VerificationKey> {
        let bytes = std::fs::read(path)?;
        VerificationKey::from_bytes(&bytes)
            .map_err(|e| anyhow::anyhow!("Failed to load verification key: {:?}", e))
    }

    /// Check if keys exist in a directory
    pub fn keys_exist(keys_dir: &Path) -> bool {
        let pk_path = keys_dir.join(PROVING_KEY_FILE);
        let vk_path = keys_dir.join(VERIFICATION_KEY_FILE);
        pk_path.exists() && vk_path.exists()
    }
}

/// Paths to key files
#[derive(Debug, Clone)]
pub struct KeyPaths {
    pub proving_key: String,
    pub verification_key: String,
}

/// Development key seed — ONLY available in tests (C4 fix).
///
/// This constant is gated behind `#[cfg(test)]` to prevent accidental
/// use in production binaries. For production, GROTH16_SEED env var is required.
#[cfg(test)]
pub const DEV_SEED: [u8; 32] = [
    0x46, 0x48, 0x45, 0x2d, 0x44, 0x45, 0x58, 0x2d, // "FHE-DEX-"
    0x44, 0x45, 0x56, 0x2d, 0x53, 0x45, 0x45, 0x44, // "DEV-SEED"
    0x2d, 0x56, 0x31, 0x2e, 0x30, 0x2e, 0x30, 0x00, // "-V1.0.0\0"
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Get the proof seed from the GROTH16_SEED environment variable.
///
/// This is ALWAYS required (C4 fix — no silent fallback to dev seed).
/// The env var must be a 64-character hex string (32 bytes).
///
/// For testing, use `DEV_SEED` directly (gated behind `#[cfg(test)]`).
pub fn get_proof_seed() -> Result<[u8; 32]> {
    let seed_hex = std::env::var("GROTH16_SEED").map_err(|_| {
        anyhow::anyhow!(
            "GROTH16_SEED environment variable is required. \
            Set it to a 64-character hex string from your MPC ceremony."
        )
    })?;

    let bytes = hex::decode(&seed_hex)
        .map_err(|e| anyhow::anyhow!("GROTH16_SEED must be valid hex: {}", e))?;

    if bytes.len() != 32 {
        return Err(anyhow::anyhow!(
            "GROTH16_SEED must be exactly 64 hex characters (32 bytes), got {} bytes",
            bytes.len()
        ));
    }

    let mut seed = [0u8; 32];
    seed.copy_from_slice(&bytes);
    Ok(seed)
}

/// Generate development keys with the dev seed.
///
/// Only available in tests (C4 fix — prevents accidental use in production binary).
#[cfg(test)]
pub fn generate_dev_keys() -> Result<(ProvingKey, VerificationKey)> {
    KeyGenerator::generate_with_seed(DEV_SEED)
}

/// Generate production keys using the GROTH16_SEED environment variable
///
/// This function:
/// 1. Reads GROTH16_SEED from environment (required in production)
/// 2. Falls back to DEV_SEED in development with a warning
/// 3. Generates deterministic keys from the seed
pub fn generate_production_keys() -> Result<(ProvingKey, VerificationKey)> {
    let seed = get_proof_seed()?;
    KeyGenerator::generate_with_seed(seed)
}

/// Generate and save development keys (test only — C4 fix).
#[cfg(test)]
pub fn generate_and_save_dev_keys(keys_dir: &Path) -> Result<KeyPaths> {
    KeyGenerator::generate_and_save(keys_dir, Some(DEV_SEED))
}

/// Generate and save production keys
pub fn generate_and_save_production_keys(keys_dir: &Path) -> Result<KeyPaths> {
    let seed = get_proof_seed()?;
    KeyGenerator::generate_and_save(keys_dir, Some(seed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_key_generation() {
        let (pk, vk) = KeyGenerator::generate().expect("Key generation failed");

        // Serialize and check sizes
        let pk_bytes = pk.to_bytes();
        let vk_bytes = vk.to_bytes();

        // Keys should have non-trivial size
        assert!(pk_bytes.len() > 1000, "Proving key too small");
        assert!(vk_bytes.len() > 100, "Verification key too small");

        println!("Proving key size: {} bytes", pk_bytes.len());
        println!("Verification key size: {} bytes", vk_bytes.len());
    }

    #[test]
    fn test_key_determinism() {
        let seed = [42u8; 32];

        let (pk1, vk1) = KeyGenerator::generate_with_seed(seed).unwrap();
        let (pk2, vk2) = KeyGenerator::generate_with_seed(seed).unwrap();

        assert_eq!(pk1.to_bytes(), pk2.to_bytes(), "Proving keys should be deterministic");
        assert_eq!(vk1.to_bytes(), vk2.to_bytes(), "Verification keys should be deterministic");
    }

    #[test]
    fn test_key_save_and_load() {
        let dir = tempdir().expect("Failed to create temp dir");

        // Generate and save
        let paths = KeyGenerator::generate_and_save(dir.path(), Some(DEV_SEED))
            .expect("Failed to save keys");

        // Check files exist
        assert!(KeyGenerator::keys_exist(dir.path()));

        // Load and verify
        let pk = KeyGenerator::load_proving_key(Path::new(&paths.proving_key))
            .expect("Failed to load proving key");
        let vk = KeyGenerator::load_verification_key(Path::new(&paths.verification_key))
            .expect("Failed to load verification key");

        // Verify loaded keys match original
        let (original_pk, original_vk) = KeyGenerator::generate_with_seed(DEV_SEED).unwrap();
        assert_eq!(pk.to_bytes(), original_pk.to_bytes());
        assert_eq!(vk.to_bytes(), original_vk.to_bytes());
    }

    #[test]
    fn test_dev_keys() {
        let (pk, vk) = generate_dev_keys().expect("Dev key generation failed");

        let pk_bytes = pk.to_bytes();
        let vk_bytes = vk.to_bytes();

        println!("Dev proving key size: {} bytes", pk_bytes.len());
        println!("Dev verification key size: {} bytes", vk_bytes.len());

        // VK should have expected number of public inputs
        // FheMatchCircuit has: 64 bytes for commitments + 2 for amount/price = 66 inputs
        // (each byte is a separate public input in the circuit)
        let num_inputs = vk.num_public_inputs();
        println!("Number of public inputs: {}", num_inputs);
        assert!(num_inputs > 0, "Should have at least one public input");
    }
}

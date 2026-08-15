//! Fuzz target: Commitment and nullifier derivation
//!
//! Tests that commitment generation and nullifier derivation from
//! arbitrary inputs don't panic and produce valid 32-byte outputs.
//!
//! Run: cargo +nightly fuzz run fuzz_commitment

#![no_main]
use libfuzzer_sys::fuzz_target;
use sha2::{Sha256, Digest};

/// Derive a commitment hash from order data (mirrors server logic)
fn derive_commitment(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Derive a nullifier from commitment + secret (mirrors on-chain logic)
fn derive_nullifier(commitment: &[u8; 32], secret: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"nullifier");
    hasher.update(commitment);
    hasher.update(secret);
    hasher.finalize().into()
}

/// Derive a PDA-style seed from data
fn derive_pda_seeds(prefix: &[u8], data: &[u8; 32]) -> Vec<u8> {
    let mut seeds = Vec::with_capacity(prefix.len() + 32);
    seeds.extend_from_slice(prefix);
    seeds.extend_from_slice(data);
    seeds
}

fuzz_target!(|data: &[u8]| {
    // Test commitment derivation with arbitrary data
    let commitment = derive_commitment(data);
    assert_eq!(commitment.len(), 32);

    // Test that different data produces different commitments (collision resistance)
    if data.len() >= 2 {
        let mut modified = data.to_vec();
        modified[0] ^= 0xff;
        let commitment2 = derive_commitment(&modified);
        // Not guaranteed to be different for all inputs, but should be for most
        if data.len() > 10 {
            assert_ne!(commitment, commitment2, "SHA-256 collision on short flip");
        }
    }

    // Test nullifier derivation
    if data.len() >= 64 {
        let mut commitment_input = [0u8; 32];
        let mut secret = [0u8; 32];
        commitment_input.copy_from_slice(&data[..32]);
        secret.copy_from_slice(&data[32..64]);

        let nullifier = derive_nullifier(&commitment_input, &secret);
        assert_eq!(nullifier.len(), 32);

        // Different secrets should produce different nullifiers
        let mut secret2 = secret;
        secret2[0] ^= 0xff;
        let nullifier2 = derive_nullifier(&commitment_input, &secret2);
        assert_ne!(nullifier, nullifier2, "nullifier collision on secret flip");

        // Same inputs should produce same nullifier (deterministic)
        let nullifier3 = derive_nullifier(&commitment_input, &secret);
        assert_eq!(nullifier, nullifier3, "nullifier must be deterministic");
    }

    // Test PDA seed derivation
    let pda_seeds = derive_pda_seeds(b"commitment", &commitment);
    assert_eq!(pda_seeds.len(), 10 + 32); // "commitment" + 32-byte hash

    let pda_seeds2 = derive_pda_seeds(b"nullifier", &commitment);
    assert_ne!(pda_seeds, pda_seeds2, "different prefixes should produce different seeds");
});

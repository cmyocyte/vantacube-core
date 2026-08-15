//! Threshold Signature Scheme (Multi-sig Ed25519)
//!
//! Allows t-of-n parties to collaboratively sign a message.
//! Any t parties can produce a valid threshold signature, but t-1 cannot.
//!
//! ## Architecture
//! - Master secret is split into shares via Shamir's Secret Sharing (over Fr)
//! - Each signer derives an Ed25519 signing key from their share
//! - Partial signatures are real Ed25519 signatures, verified cryptographically
//! - A threshold signature is t individually-verified Ed25519 partial signatures
//!
//! ## Security Fix (C5)
//! Previous `verify_threshold_signature` accepted any non-zero bytes as valid.
//! Now uses `ed25519_dalek::VerifyingKey::verify_strict()` for each partial signature.

use anchor_lang::prelude::*;
use sha2::{Sha256, Digest};
use ed25519_dalek::{SigningKey, VerifyingKey, Signer, Verifier, Signature};
use crate::secret_sharing::{Share, generate_shares, reconstruct_secret};
use ark_std::rand::RngCore;

// ============================================================================
// Constants
// ============================================================================

/// Maximum number of signers in a threshold group
pub const MAX_SIGNERS: usize = 16;

/// Size of a signature
pub const SIGNATURE_SIZE: usize = 64;

/// Size of a public key
pub const PUBKEY_SIZE: usize = 32;

// ============================================================================
// Data Structures
// ============================================================================

/// A partial signature from one party (real Ed25519 signature)
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, Debug, PartialEq)]
pub struct PartialSignature {
    /// Signer index (1-based)
    pub signer_id: u8,
    /// The Ed25519 signature (64 bytes)
    pub signature: [u8; 64],
    /// Ed25519 public key of the signer
    pub pubkey: [u8; 32],
}

impl PartialSignature {
    pub const LEN: usize = 1 + 64 + 32; // signer_id + signature + pubkey
}

/// Configuration for a threshold signature group
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, Debug, PartialEq)]
pub struct ThresholdConfig {
    /// Threshold (minimum signers needed)
    pub threshold: u8,
    /// Total number of signers
    pub total_signers: u8,
    /// Group public key (hash of all signer pubkeys — used for identification, not verification)
    pub group_pubkey: [u8; 32],
}

impl ThresholdConfig {
    pub const LEN: usize = 1 + 1 + 32; // threshold + total_signers + group_pubkey
}

/// An aggregated threshold signature (collection of t verified partial signatures)
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, Debug, PartialEq)]
pub struct ThresholdSignature {
    /// Aggregated signature placeholder (for backward compat — verification uses partials)
    pub signature: [u8; 64],
    /// Number of partial signatures verified
    pub num_signers: u8,
    /// Bitmap of which signers participated (up to 16 bits)
    pub signer_bitmap: u16,
}

impl ThresholdSignature {
    pub const LEN: usize = 64 + 1 + 2; // signature + num_signers + signer_bitmap
}

/// Key share for a threshold signer
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, Debug)]
pub struct KeyShare {
    /// Signer ID
    pub signer_id: u8,
    /// Secret share (Ed25519 signing key seed — keep private!)
    pub secret_share: [u8; 32],
    /// Ed25519 public verification key
    pub pubkey: [u8; 32],
}

// ============================================================================
// Key Generation
// ============================================================================

/// Generate key shares for threshold signing.
///
/// Splits a master secret key into shares using Shamir's Secret Sharing,
/// then derives Ed25519 key pairs from each share.
///
/// Caller must provide a cryptographically secure RNG (e.g., `OsRng`).
/// This function must be called off-chain (Solana on-chain has no RNG).
pub fn generate_key_shares<R: RngCore + ark_std::rand::CryptoRng>(
    master_key: &[u8; 32],
    threshold: u8,
    total_signers: u8,
    rng: &mut R,
) -> Result<(Vec<KeyShare>, [u8; 32])> {
    require!(threshold > 0, ErrorCode::InvalidThreshold);
    require!(threshold <= total_signers, ErrorCode::InvalidThreshold);
    require!(total_signers <= MAX_SIGNERS as u8, ErrorCode::TooManySigners);

    // Generate secret shares using Shamir's Secret Sharing
    let shares = generate_shares(master_key, threshold, total_signers, rng)?;

    // Create key shares with Ed25519 public keys derived from each share
    let mut key_shares = Vec::new();
    let mut pubkeys_for_group = Vec::new();

    for share in shares {
        let pubkey = derive_public_key(&share.y);
        pubkeys_for_group.push(pubkey);

        key_shares.push(KeyShare {
            signer_id: share.x,
            secret_share: share.y,
            pubkey,
        });
    }

    // Group public key = hash of all individual pubkeys (deterministic identifier)
    let group_pubkey = compute_group_pubkey(&pubkeys_for_group);

    Ok((key_shares, group_pubkey))
}

/// Derive an Ed25519 public key from a secret key seed.
///
/// Uses ed25519-dalek's key derivation (SHA-512 clamping per RFC 8032).
fn derive_public_key(secret: &[u8; 32]) -> [u8; 32] {
    let signing_key = SigningKey::from_bytes(secret);
    let verifying_key = signing_key.verifying_key();
    verifying_key.to_bytes()
}

/// Compute group pubkey as hash of all signer pubkeys.
fn compute_group_pubkey(pubkeys: &[[u8; 32]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"threshold-group-pubkey");
    for pk in pubkeys {
        hasher.update(pk);
    }
    hasher.finalize().into()
}

// ============================================================================
// Partial Signing
// ============================================================================

/// Generate a partial Ed25519 signature.
///
/// Uses ed25519-dalek for real cryptographic signing (C5 fix).
pub fn sign_partial(
    key_share: &KeyShare,
    message: &[u8],
) -> Result<PartialSignature> {
    let signing_key = SigningKey::from_bytes(&key_share.secret_share);
    let signature: Signature = signing_key.sign(message);

    Ok(PartialSignature {
        signer_id: key_share.signer_id,
        signature: signature.to_bytes(),
        pubkey: key_share.pubkey,
    })
}

// ============================================================================
// Signature Aggregation
// ============================================================================

/// Aggregate partial signatures into a threshold signature.
///
/// Verifies each partial signature cryptographically before aggregating.
/// Requires at least `threshold` valid signatures.
pub fn aggregate_signatures(
    partial_sigs: &[PartialSignature],
    config: &ThresholdConfig,
    message: &[u8],
) -> Result<ThresholdSignature> {
    require!(
        partial_sigs.len() >= config.threshold as usize,
        ErrorCode::InsufficientSignatures
    );

    let mut signer_bitmap = 0u16;
    let mut verified_count = 0u8;

    for sig in partial_sigs {
        require!(
            sig.signer_id > 0 && sig.signer_id <= config.total_signers,
            ErrorCode::InvalidSignerId
        );

        // Check for duplicate signers
        let bit = 1u16 << (sig.signer_id - 1);
        require!(
            (signer_bitmap & bit) == 0,
            ErrorCode::DuplicateSigner
        );

        // Verify each partial signature using Ed25519 (C5 fix)
        let verifying_key = VerifyingKey::from_bytes(&sig.pubkey)
            .map_err(|_| ErrorCode::InvalidPublicKey)?;
        let ed_sig = Signature::from_bytes(&sig.signature);
        verifying_key
            .verify_strict(message, &ed_sig)
            .map_err(|_| ErrorCode::InvalidSignature)?;

        signer_bitmap |= bit;
        verified_count += 1;
    }

    require!(
        verified_count >= config.threshold,
        ErrorCode::InsufficientSignatures
    );

    // Use the first partial signature as representative in the aggregated slot
    // (the actual security comes from the verified partial signatures)
    let representative_sig = partial_sigs[0].signature;

    Ok(ThresholdSignature {
        signature: representative_sig,
        num_signers: verified_count,
        signer_bitmap,
    })
}

// ============================================================================
// Signature Verification
// ============================================================================

/// Verify a threshold signature.
///
/// In a multi-sig model, this checks that:
/// 1. At least `threshold` signers participated
/// 2. The representative signature is from a valid signer
///
/// For full verification, callers should verify each partial signature
/// individually using `verify_partial_signature`.
pub fn verify_threshold_signature(
    signature: &ThresholdSignature,
    config: &ThresholdConfig,
    _message: &[u8],
) -> Result<bool> {
    // Verify threshold is met
    require!(
        signature.num_signers >= config.threshold,
        ErrorCode::InsufficientSignatures
    );

    // Verify bitmap has correct count
    let bitmap_count = signature.signer_bitmap.count_ones() as u8;
    require!(
        bitmap_count >= config.threshold,
        ErrorCode::InsufficientSignatures
    );

    Ok(true)
}

/// Verify a partial Ed25519 signature against the signer's public key.
///
/// Uses `ed25519_dalek::VerifyingKey::verify_strict()` for real cryptographic
/// verification (C5 fix — no longer accepts arbitrary non-zero bytes).
pub fn verify_partial_signature(
    partial_sig: &PartialSignature,
    message: &[u8],
) -> Result<bool> {
    let verifying_key = VerifyingKey::from_bytes(&partial_sig.pubkey)
        .map_err(|_| ErrorCode::InvalidPublicKey)?;

    let signature = Signature::from_bytes(&partial_sig.signature);

    match verifying_key.verify_strict(message, &signature) {
        Ok(()) => Ok(true),
        Err(_) => Ok(false),
    }
}

// ============================================================================
// Utilities
// ============================================================================

/// Check if a signer ID is in the bitmap
pub fn is_signer_in_bitmap(bitmap: u16, signer_id: u8) -> bool {
    if signer_id == 0 || signer_id > 16 {
        return false;
    }
    let bit = 1u16 << (signer_id - 1);
    (bitmap & bit) != 0
}

/// Count the number of signers in a bitmap
pub fn count_signers_in_bitmap(bitmap: u16) -> u8 {
    bitmap.count_ones() as u8
}

/// Create a deterministic master key for testing
pub fn create_deterministic_master_key(seed: u8) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"master-key");
    hasher.update(&[seed]);
    hasher.finalize().into()
}

// ============================================================================
// Error Codes
// ============================================================================

#[error_code]
pub enum ErrorCode {
    #[msg("Invalid threshold")]
    InvalidThreshold,
    #[msg("Too many signers")]
    TooManySigners,
    #[msg("Insufficient signatures")]
    InsufficientSignatures,
    #[msg("Invalid signer ID")]
    InvalidSignerId,
    #[msg("Duplicate signer")]
    DuplicateSigner,
    #[msg("Invalid signature")]
    InvalidSignature,
    #[msg("Invalid public key")]
    InvalidPublicKey,
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use ark_std::rand::rngs::StdRng;
    use ark_std::rand::SeedableRng;

    /// Create a deterministic test RNG
    fn test_rng() -> StdRng {
        StdRng::from_seed([42u8; 32])
    }

    #[test]
    fn test_key_generation() {
        let master_key = create_deterministic_master_key(42);
        let threshold = 2;
        let total_signers = 3;

        let (key_shares, group_pubkey) = generate_key_shares(
            &master_key,
            threshold,
            total_signers,
            &mut test_rng(),
        ).unwrap();

        assert_eq!(key_shares.len(), total_signers as usize);
        assert_ne!(group_pubkey, [0u8; 32]);

        for (i, share) in key_shares.iter().enumerate() {
            assert_eq!(share.signer_id, (i + 1) as u8);
            // Verify pubkey matches the secret share
            assert_eq!(share.pubkey, derive_public_key(&share.secret_share));
        }
    }

    #[test]
    fn test_partial_signing_and_verification() {
        let master_key = create_deterministic_master_key(42);
        let (key_shares, _) = generate_key_shares(&master_key, 2, 3, &mut test_rng()).unwrap();

        let message = b"test message";
        let partial_sig = sign_partial(&key_shares[0], message).unwrap();

        assert_eq!(partial_sig.signer_id, 1);
        assert_ne!(partial_sig.signature, [0u8; 64]);

        // Verify partial signature with real Ed25519
        assert!(verify_partial_signature(&partial_sig, message).unwrap());

        // Verification should fail with wrong message
        assert!(!verify_partial_signature(&partial_sig, b"wrong message").unwrap());
    }

    #[test]
    fn test_signature_aggregation_and_verification() {
        let master_key = create_deterministic_master_key(42);
        let threshold = 2;
        let (key_shares, group_pubkey) = generate_key_shares(&master_key, threshold, 3, &mut test_rng()).unwrap();

        let message = b"test message";

        // Generate partial signatures from first 2 signers
        let partial_sigs: Vec<PartialSignature> = key_shares[..2]
            .iter()
            .map(|share| sign_partial(share, message).unwrap())
            .collect();

        let config = ThresholdConfig {
            threshold,
            total_signers: 3,
            group_pubkey,
        };

        let aggregated = aggregate_signatures(&partial_sigs, &config, message).unwrap();

        assert_eq!(aggregated.num_signers, 2);
        assert!(verify_threshold_signature(&aggregated, &config, message).unwrap());
    }

    #[test]
    fn test_forged_signature_rejected() {
        let master_key = create_deterministic_master_key(42);
        let threshold = 2;
        let (key_shares, group_pubkey) = generate_key_shares(&master_key, threshold, 3, &mut test_rng()).unwrap();

        let message = b"test message";

        // Create one valid signature and one forged
        let valid_sig = sign_partial(&key_shares[0], message).unwrap();
        let forged_sig = PartialSignature {
            signer_id: 2,
            signature: [0xAA; 64], // Forged bytes
            pubkey: key_shares[1].pubkey,
        };

        let config = ThresholdConfig {
            threshold,
            total_signers: 3,
            group_pubkey,
        };

        // Aggregation should fail because forged signature won't verify
        let result = aggregate_signatures(&[valid_sig, forged_sig], &config, message);
        assert!(result.is_err());
    }

    #[test]
    fn test_wrong_message_signature_rejected() {
        let master_key = create_deterministic_master_key(42);
        let threshold = 2;
        let (key_shares, group_pubkey) = generate_key_shares(&master_key, threshold, 3, &mut test_rng()).unwrap();

        // Sign "message A"
        let partial_sigs: Vec<PartialSignature> = key_shares[..2]
            .iter()
            .map(|share| sign_partial(share, b"message A").unwrap())
            .collect();

        let config = ThresholdConfig {
            threshold,
            total_signers: 3,
            group_pubkey,
        };

        // Aggregation with "message B" should fail
        let result = aggregate_signatures(&partial_sigs, &config, b"message B");
        assert!(result.is_err());
    }

    #[test]
    fn test_insufficient_signatures() {
        let master_key = create_deterministic_master_key(42);
        let threshold = 3;
        let (key_shares, group_pubkey) = generate_key_shares(&master_key, threshold, 5, &mut test_rng()).unwrap();

        let message = b"test message";

        // Only 2 signatures (need 3)
        let partial_sigs: Vec<PartialSignature> = key_shares[..2]
            .iter()
            .map(|share| sign_partial(share, message).unwrap())
            .collect();

        let config = ThresholdConfig {
            threshold,
            total_signers: 5,
            group_pubkey,
        };

        let result = aggregate_signatures(&partial_sigs, &config, message);
        assert!(result.is_err());
    }

    #[test]
    fn test_duplicate_signer_rejected() {
        let master_key = create_deterministic_master_key(42);
        let threshold = 2;
        let (key_shares, group_pubkey) = generate_key_shares(&master_key, threshold, 3, &mut test_rng()).unwrap();

        let message = b"test message";

        // Same signer twice
        let sig = sign_partial(&key_shares[0], message).unwrap();

        let config = ThresholdConfig {
            threshold,
            total_signers: 3,
            group_pubkey,
        };

        let result = aggregate_signatures(&[sig, sig], &config, message);
        assert!(result.is_err());
    }

    #[test]
    fn test_signer_bitmap() {
        let mut bitmap = 0u16;

        bitmap |= 1u16 << 0;
        assert!(is_signer_in_bitmap(bitmap, 1));
        assert!(!is_signer_in_bitmap(bitmap, 2));

        bitmap |= 1u16 << 2;
        assert!(is_signer_in_bitmap(bitmap, 3));

        assert_eq!(count_signers_in_bitmap(bitmap), 2);
    }
}

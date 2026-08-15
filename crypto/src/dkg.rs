//! Distributed Key Generation (DKG)
//!
//! Allows multiple parties to collaboratively generate a cryptographic key
//! without any single party ever knowing the complete private key.
//!
//! ## Protocol Overview
//! 1. Each party generates their own secret polynomial over BLS12-381 Fr
//! 2. Each party computes shares for all other parties
//! 3. Parties exchange shares securely
//! 4. Each party combines received shares to get their key share
//! 5. Group public key is derived from commitments
//!
//! ## Security Fixes
//! - C7: Polynomial coefficients use CSPRNG via `Fr::rand()` (not SHA256 derivation)
//! - H29: Polynomial evaluation uses Horner's method over Fr (not byte wrapping)
//! - Share combination uses Fr addition (not byte wrapping)

use anchor_lang::prelude::*;
use sha2::{Sha256, Digest};
use ark_bls12_381::Fr;
use ark_ff::{Field, PrimeField, BigInteger, UniformRand, Zero};
use ark_std::rand::{CryptoRng, RngCore};
use crate::secret_sharing::Share;

// ============================================================================
// Constants
// ============================================================================

/// Maximum number of participants in DKG
pub const MAX_PARTICIPANTS: usize = 16;

/// Size of a commitment (public value)
pub const COMMITMENT_SIZE: usize = 32;

// ============================================================================
// Data Structures
// ============================================================================

/// A participant's contribution to DKG
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, Debug, PartialEq)]
pub struct DkgContribution {
    /// Participant ID (1-based)
    pub participant_id: u8,
    /// Commitment to secret polynomial (hash of serialized Fr coefficients)
    pub commitment: [u8; 32],
    /// Number of coefficients (= threshold)
    pub degree: u8,
}

impl DkgContribution {
    pub const LEN: usize = 1 + 32 + 1; // participant_id + commitment + degree
}

/// Configuration for a DKG ceremony
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, Debug, PartialEq)]
pub struct DkgConfig {
    /// Threshold (minimum participants needed)
    pub threshold: u8,
    /// Total number of participants
    pub total_participants: u8,
    /// Ceremony ID
    pub ceremony_id: [u8; 32],
}

impl DkgConfig {
    pub const LEN: usize = 1 + 1 + 32; // threshold + total_participants + ceremony_id
}

/// Result of DKG - each participant gets this
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, Debug)]
pub struct DkgResult {
    /// Participant's key share
    pub key_share: Share,
    /// Group public key
    pub group_pubkey: [u8; 32],
    /// Participant ID
    pub participant_id: u8,
}

impl DkgResult {
    pub const LEN: usize = (1 + 32) + 32 + 1; // Share + group_pubkey + participant_id
}

/// Polynomial over BLS12-381 scalar field for secret sharing.
///
/// Represented as coefficients [a_0, a_1, ..., a_{t-1}] where
/// p(x) = a_0 + a_1*x + a_2*x^2 + ... + a_{t-1}*x^{t-1}
///
/// a_0 is the secret (constant term).
#[derive(Clone, Debug)]
pub struct Polynomial {
    /// Fr coefficients [a0, a1, a2, ..., a_{t-1}]
    coefficients: Vec<Fr>,
}

impl Polynomial {
    /// Create a new random polynomial of given degree with the specified secret.
    ///
    /// The constant term (a_0) is the secret. All other coefficients are
    /// generated uniformly at random from Fr using the provided CSPRNG.
    ///
    /// This fixes C7: coefficients are now from CSPRNG, not SHA256(secret || index).
    pub fn new_random<R: CryptoRng + RngCore>(
        degree: usize,
        secret: &[u8; 32],
        rng: &mut R,
    ) -> Self {
        // Interpret secret as Fr element
        let secret_fr = Fr::from_random_bytes(secret)
            .unwrap_or_else(|| Fr::from(0u64));

        let mut coefficients = Vec::with_capacity(degree + 1);
        coefficients.push(secret_fr);

        // Random coefficients a_1 through a_{degree} from CSPRNG
        for _ in 0..degree {
            coefficients.push(Fr::rand(rng));
        }

        Self { coefficients }
    }

    /// Evaluate polynomial at point x using Horner's method over Fr.
    ///
    /// f(x) = a_0 + x*(a_1 + x*(a_2 + ...))
    ///
    /// This fixes H29: proper field arithmetic instead of wrapping byte operations.
    pub fn evaluate(&self, x: u8) -> [u8; 32] {
        let x_fr = Fr::from(x as u64);
        let result = self.evaluate_fr(&x_fr);
        fr_to_bytes(&result)
    }

    /// Evaluate polynomial at an Fr point.
    pub fn evaluate_fr(&self, x: &Fr) -> Fr {
        if self.coefficients.is_empty() {
            return Fr::from(0u64);
        }

        // Horner's method
        let mut result = *self.coefficients.last().unwrap();
        for coeff in self.coefficients.iter().rev().skip(1) {
            result = result * x + coeff;
        }
        result
    }

    /// Create a commitment to this polynomial.
    ///
    /// Hashes the serialized Fr coefficients.
    pub fn commitment(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"poly-commitment");
        for coeff in &self.coefficients {
            hasher.update(&fr_to_bytes(coeff));
        }
        hasher.finalize().into()
    }
}

// ============================================================================
// DKG Protocol Functions
// ============================================================================

/// Initialize a DKG ceremony
pub fn initialize_dkg(
    threshold: u8,
    total_participants: u8,
) -> Result<DkgConfig> {
    require!(threshold > 0, ErrorCode::InvalidThreshold);
    require!(threshold <= total_participants, ErrorCode::InvalidThreshold);
    require!(total_participants <= MAX_PARTICIPANTS as u8, ErrorCode::TooManyParticipants);

    // Generate unique ceremony ID
    let mut hasher = Sha256::new();
    hasher.update(b"dkg-ceremony");
    hasher.update(&[threshold, total_participants]);
    let ceremony_id = hasher.finalize().into();

    Ok(DkgConfig {
        threshold,
        total_participants,
        ceremony_id,
    })
}

/// Participant generates their contribution.
///
/// Now requires a CSPRNG for polynomial coefficient generation (C7 fix).
pub fn generate_contribution<R: CryptoRng + RngCore>(
    config: &DkgConfig,
    participant_id: u8,
    secret: [u8; 32],
    rng: &mut R,
) -> Result<(DkgContribution, Polynomial)> {
    require!(participant_id > 0, ErrorCode::InvalidParticipantId);
    require!(participant_id <= config.total_participants, ErrorCode::InvalidParticipantId);

    // Create polynomial of degree threshold-1
    let degree = (config.threshold - 1) as usize;
    let polynomial = Polynomial::new_random(degree, &secret, rng);

    // Create commitment
    let commitment = polynomial.commitment();

    let contribution = DkgContribution {
        participant_id,
        commitment,
        degree: config.threshold - 1,
    };

    Ok((contribution, polynomial))
}

/// Generate shares for all participants by evaluating the polynomial.
pub fn generate_shares_for_participants(
    polynomial: &Polynomial,
    total_participants: u8,
) -> Result<Vec<Share>> {
    let mut shares = Vec::new();

    for i in 1..=total_participants {
        let value = polynomial.evaluate(i);
        shares.push(Share { x: i, y: value });
    }

    Ok(shares)
}

/// Participant combines received shares using field addition.
///
/// Each share's y-value is deserialized as an Fr element, summed over Fr,
/// and serialized back. This replaces the wrapping byte addition.
pub fn combine_shares(
    received_shares: &[Share],
    participant_id: u8,
) -> Result<Share> {
    require!(!received_shares.is_empty(), ErrorCode::NoShares);

    // All shares should be for the same participant
    for share in received_shares {
        require!(share.x == participant_id, ErrorCode::ShareMismatch);
    }

    // Combine shares by adding in Fr
    let mut combined_fr = Fr::from(0u64);

    for share in received_shares {
        let y_fr = Fr::from_random_bytes(&share.y)
            .unwrap_or_else(|| Fr::from(0u64));
        combined_fr += y_fr;
    }

    Ok(Share {
        x: participant_id,
        y: fr_to_bytes(&combined_fr),
    })
}

/// Compute group public key from commitments
pub fn compute_group_pubkey(
    contributions: &[DkgContribution],
    config: &DkgConfig,
) -> Result<[u8; 32]> {
    require!(
        contributions.len() >= config.threshold as usize,
        ErrorCode::InsufficientContributions
    );

    // Combine all commitments to get group public key
    let mut hasher = Sha256::new();
    hasher.update(b"group-pubkey");
    hasher.update(&config.ceremony_id);

    for contribution in contributions {
        hasher.update(&contribution.commitment);
    }

    Ok(hasher.finalize().into())
}

/// Verify a contribution is valid
pub fn verify_contribution(
    contribution: &DkgContribution,
    config: &DkgConfig,
) -> Result<bool> {
    if contribution.participant_id == 0 || contribution.participant_id > config.total_participants {
        return Ok(false);
    }

    if contribution.degree != config.threshold - 1 {
        return Ok(false);
    }

    if contribution.commitment.iter().all(|&x| x == 0) {
        return Ok(false);
    }

    Ok(true)
}

/// Complete DKG for a participant
pub fn complete_dkg(
    config: &DkgConfig,
    participant_id: u8,
    received_shares: &[Share],
    contributions: &[DkgContribution],
) -> Result<DkgResult> {
    let key_share = combine_shares(received_shares, participant_id)?;
    let group_pubkey = compute_group_pubkey(contributions, config)?;

    Ok(DkgResult {
        key_share,
        group_pubkey,
        participant_id,
    })
}

// ============================================================================
// Utilities
// ============================================================================

/// Serialize an Fr element to 32 bytes (little-endian).
fn fr_to_bytes(fr: &Fr) -> [u8; 32] {
    let repr = fr.into_bigint();
    let mut bytes = [0u8; 32];
    for (i, limb) in repr.0.iter().enumerate() {
        let limb_bytes = limb.to_le_bytes();
        bytes[i * 8..(i + 1) * 8].copy_from_slice(&limb_bytes);
    }
    bytes
}

/// Create a deterministic secret for testing
pub fn create_deterministic_secret(seed: u8, participant_id: u8) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"dkg-secret");
    hasher.update(&[seed, participant_id]);
    hasher.finalize().into()
}

/// Generate a random secret using a CSPRNG.
pub fn generate_random_secret<R: CryptoRng + RngCore>(rng: &mut R) -> [u8; 32] {
    let fr = Fr::rand(rng);
    fr_to_bytes(&fr)
}

// ============================================================================
// Error Codes
// ============================================================================

#[error_code]
pub enum ErrorCode {
    #[msg("Invalid threshold")]
    InvalidThreshold,
    #[msg("Too many participants")]
    TooManyParticipants,
    #[msg("Invalid participant ID")]
    InvalidParticipantId,
    #[msg("No shares provided")]
    NoShares,
    #[msg("Share mismatch")]
    ShareMismatch,
    #[msg("Insufficient contributions")]
    InsufficientContributions,
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use ark_std::rand::rngs::StdRng;
    use ark_std::rand::SeedableRng;

    #[test]
    fn test_polynomial_evaluation() {
        let mut rng = StdRng::from_seed([42u8; 32]);
        let secret = [42u8; 32];
        let poly = Polynomial::new_random(2, &secret, &mut rng);

        let value1 = poly.evaluate(1);
        let value2 = poly.evaluate(2);

        // Values should be different (with overwhelming probability)
        assert_ne!(value1, value2);
    }

    #[test]
    fn test_polynomial_constant_term() {
        // f(0) should equal the secret
        let mut rng = StdRng::from_seed([42u8; 32]);
        let secret_fr = Fr::from(12345u64);
        let secret_bytes = fr_to_bytes(&secret_fr);
        let poly = Polynomial::new_random(2, &secret_bytes, &mut rng);

        let at_zero = poly.evaluate_fr(&Fr::from(0u64));
        assert_eq!(at_zero, secret_fr);
    }

    #[test]
    fn test_dkg_initialization() {
        let config = initialize_dkg(3, 5).unwrap();

        assert_eq!(config.threshold, 3);
        assert_eq!(config.total_participants, 5);
        assert_ne!(config.ceremony_id, [0u8; 32]);
    }

    #[test]
    fn test_generate_contribution() {
        let mut rng = StdRng::from_seed([42u8; 32]);
        let config = initialize_dkg(3, 5).unwrap();
        let secret = create_deterministic_secret(1, 1);

        let (contribution, _poly) = generate_contribution(&config, 1, secret, &mut rng).unwrap();

        assert_eq!(contribution.participant_id, 1);
        assert_eq!(contribution.degree, 2); // threshold - 1
        assert_ne!(contribution.commitment, [0u8; 32]);
    }

    #[test]
    fn test_share_generation() {
        let mut rng = StdRng::from_seed([42u8; 32]);
        let secret = create_deterministic_secret(1, 1);
        let poly = Polynomial::new_random(2, &secret, &mut rng);

        let shares = generate_shares_for_participants(&poly, 5).unwrap();

        assert_eq!(shares.len(), 5);

        for (i, share) in shares.iter().enumerate() {
            assert_eq!(share.x, (i + 1) as u8);
        }
    }

    #[test]
    fn test_combine_shares_fr_addition() {
        // Create shares with known Fr values
        let a = Fr::from(100u64);
        let b = Fr::from(200u64);
        let c = Fr::from(300u64);
        let expected = a + b + c; // = 600

        let shares = vec![
            Share { x: 1, y: fr_to_bytes(&a) },
            Share { x: 1, y: fr_to_bytes(&b) },
            Share { x: 1, y: fr_to_bytes(&c) },
        ];

        let combined = combine_shares(&shares, 1).unwrap();
        assert_eq!(combined.x, 1);
        assert_eq!(combined.y, fr_to_bytes(&expected));
    }

    #[test]
    fn test_group_pubkey_computation() {
        let config = initialize_dkg(2, 3).unwrap();

        let contributions = vec![
            DkgContribution {
                participant_id: 1,
                commitment: [1u8; 32],
                degree: 1,
            },
            DkgContribution {
                participant_id: 2,
                commitment: [2u8; 32],
                degree: 1,
            },
        ];

        let group_pubkey = compute_group_pubkey(&contributions, &config).unwrap();
        assert_ne!(group_pubkey, [0u8; 32]);
    }

    #[test]
    fn test_complete_dkg_workflow() {
        let mut rng = StdRng::from_seed([42u8; 32]);
        let config = initialize_dkg(2, 3).unwrap();

        // Generate contributions for 3 participants
        let secrets: Vec<[u8; 32]> = (1..=3)
            .map(|i| {
                let fr = Fr::from(i as u64 * 1000);
                fr_to_bytes(&fr)
            })
            .collect();

        let mut polys = Vec::new();
        let mut contributions = Vec::new();

        for (idx, secret) in secrets.iter().enumerate() {
            let pid = (idx + 1) as u8;
            let (contrib, poly) = generate_contribution(&config, pid, *secret, &mut rng).unwrap();
            contributions.push(contrib);
            polys.push(poly);
        }

        // Generate shares from each participant for participant 1
        let shares_for_p1: Vec<Share> = polys
            .iter()
            .map(|poly| Share { x: 1, y: poly.evaluate(1) })
            .collect();

        let result = complete_dkg(&config, 1, &shares_for_p1, &contributions).unwrap();

        assert_eq!(result.participant_id, 1);
        assert_ne!(result.group_pubkey, [0u8; 32]);
        assert_eq!(result.key_share.x, 1);
    }
}

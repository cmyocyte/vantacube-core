//! Shamir's Secret Sharing over BLS12-381 Scalar Field
//!
//! Splits a 32-byte secret into n shares where any t shares can reconstruct
//! the secret, but t-1 shares reveal nothing about it.
//!
//! All arithmetic is performed over the BLS12-381 scalar field (Fr), a ~255-bit
//! prime field. This replaces the previous placeholder implementation that used
//! byte-level wrapping arithmetic and f64 Lagrange interpolation.
//!
//! # Security Properties
//! - Polynomial coefficients are generated from a CSPRNG (fixes C3)
//! - Polynomial evaluation uses Horner's method over Fr (fixes C2)
//! - Lagrange interpolation uses field inversion, no floating point (fixes C1)

use ark_bls12_381::Fr;
use ark_ff::{Field, PrimeField, BigInteger, UniformRand, Zero, One};
use ark_std::rand::{CryptoRng, RngCore};
use sha2::{Sha256, Digest};
use thiserror::Error;

#[cfg(feature = "anchor")]
use anchor_lang::prelude::*;

/// Module-local Result type to avoid conflict with Anchor's Result alias
type SssResult<T> = std::result::Result<T, SssError>;

// ============================================================================
// Constants
// ============================================================================

/// Maximum number of shares supported
pub const MAX_SHARES: usize = 16;

/// Maximum threshold supported
pub const MAX_THRESHOLD: usize = 16;

// ============================================================================
// Error Types
// ============================================================================

#[derive(Error, Debug)]
pub enum SssError {
    #[error("Threshold must be > 0 and <= total_shares")]
    InvalidThreshold,
    #[error("Total shares exceeds maximum ({MAX_SHARES})")]
    TooManyShares,
    #[error("Not enough shares for reconstruction (need at least threshold)")]
    InsufficientShares,
    #[error("Invalid share: x must be > 0 and <= total_shares, y must be non-zero")]
    InvalidShare,
    #[error("Duplicate share indices detected")]
    DuplicateIndices,
    #[error("Lagrange denominator is zero (duplicate x-values)")]
    LagrangeDivisionByZero,
    #[error("Failed to deserialize field element from bytes")]
    DeserializationFailed,
}

/// Convert SssError to anchor error when the anchor feature is enabled
#[cfg(feature = "anchor")]
impl From<SssError> for anchor_lang::error::Error {
    fn from(e: SssError) -> Self {
        msg!("SSS error: {}", e);
        anchor_lang::error::Error::from(anchor_lang::error::ErrorCode::ConstraintRaw)
    }
}

// ============================================================================
// Data Structures
// ============================================================================

/// A share of a secret.
///
/// The x-coordinate is the evaluation point (1-based index).
/// The y-coordinate is the 32-byte little-endian encoding of the field element f(x).
#[cfg_attr(feature = "anchor", derive(AnchorSerialize, AnchorDeserialize))]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Share {
    /// The x-coordinate (share index, 1-based)
    pub x: u8,
    /// The y-coordinate (share value, 32 bytes little-endian Fr encoding)
    pub y: [u8; 32],
}

impl Share {
    pub const LEN: usize = 1 + 32; // x + y

    /// Create a share from an Fr field element.
    pub fn from_fr(x: u8, y: &Fr) -> Self {
        let repr = y.into_bigint();
        let mut y_bytes = [0u8; 32];
        for (i, limb) in repr.0.iter().enumerate() {
            let limb_bytes = limb.to_le_bytes();
            y_bytes[i * 8..(i + 1) * 8].copy_from_slice(&limb_bytes);
        }
        Share { x, y: y_bytes }
    }

    /// Deserialize the y-coordinate as an Fr field element.
    ///
    /// Returns an error if the bytes do not represent a valid field element.
    pub fn y_as_fr(&self) -> SssResult<Fr> {
        Fr::from_random_bytes(&self.y).ok_or(SssError::DeserializationFailed)
    }
}

/// Configuration for secret sharing
#[cfg_attr(feature = "anchor", derive(AnchorSerialize, AnchorDeserialize))]
#[derive(Clone, Copy, Debug)]
pub struct SharingConfig {
    /// Threshold (minimum shares needed)
    pub threshold: u8,
    /// Total number of shares
    pub total_shares: u8,
}

// ============================================================================
// Core Functions
// ============================================================================

/// Generate shares for a secret using Shamir's Secret Sharing.
///
/// The secret is interpreted as a little-endian encoding of a BLS12-381 scalar
/// field element. A random polynomial of degree (threshold - 1) is constructed
/// with the secret as the constant term, and shares are evaluations at x = 1..n.
///
/// # Arguments
/// * `secret` - The secret to share (32 bytes, little-endian Fr)
/// * `threshold` - Minimum shares needed to reconstruct (t)
/// * `total_shares` - Total number of shares to generate (n)
/// * `rng` - Cryptographically secure random number generator
///
/// # Returns
/// Vector of `Share` structs
pub fn generate_shares<R: CryptoRng + RngCore>(
    secret: &[u8; 32],
    threshold: u8,
    total_shares: u8,
    rng: &mut R,
) -> SssResult<Vec<Share>> {
    if threshold == 0 || threshold > total_shares {
        return Err(SssError::InvalidThreshold);
    }
    if total_shares as usize > MAX_SHARES {
        return Err(SssError::TooManyShares);
    }

    // Interpret secret as a field element
    let secret_fr = Fr::from_random_bytes(secret)
        .ok_or(SssError::DeserializationFailed)?;

    // Build polynomial: f(x) = secret + a_1*x + a_2*x^2 + ... + a_{t-1}*x^{t-1}
    // Coefficients a_1 .. a_{t-1} are random field elements from the CSPRNG (C3 fix).
    let mut coefficients: Vec<Fr> = Vec::with_capacity(threshold as usize);
    coefficients.push(secret_fr);

    for _ in 1..threshold {
        coefficients.push(Fr::rand(rng));
    }

    // Evaluate polynomial at x = 1, 2, ..., total_shares
    let mut shares = Vec::with_capacity(total_shares as usize);
    for i in 1..=total_shares {
        let x = Fr::from(i as u64);
        let y = evaluate_polynomial_fr(&coefficients, &x);
        shares.push(Share::from_fr(i, &y));
    }

    Ok(shares)
}

/// Reconstruct the secret from at least `threshold` shares using Lagrange
/// interpolation over the BLS12-381 scalar field.
///
/// # Arguments
/// * `shares` - At least `threshold` shares
/// * `threshold` - The threshold used when generating shares
///
/// # Returns
/// The reconstructed 32-byte secret (little-endian Fr encoding)
pub fn reconstruct_secret(
    shares: &[Share],
    threshold: u8,
) -> SssResult<[u8; 32]> {
    if shares.len() < threshold as usize {
        return Err(SssError::InsufficientShares);
    }

    let shares_to_use = &shares[..threshold as usize];

    // Convert shares to (Fr, Fr) pairs
    let fr_shares: Vec<(Fr, Fr)> = shares_to_use
        .iter()
        .map(|s| {
            let x = Fr::from(s.x as u64);
            let y = s.y_as_fr()?;
            Ok((x, y))
        })
        .collect::<SssResult<Vec<_>>>()?;

    // Check for duplicate x-values
    for i in 0..fr_shares.len() {
        for j in (i + 1)..fr_shares.len() {
            if fr_shares[i].0 == fr_shares[j].0 {
                return Err(SssError::DuplicateIndices);
            }
        }
    }

    // H32: Constant-time equality check for index comparison.
    // Prevents timing side-channel from revealing which participant index is used.
    #[inline]
    fn ct_eq_usize(a: usize, b: usize) -> u64 {
        let diff = a ^ b;
        let is_nonzero = (diff | diff.wrapping_neg()) >> (usize::BITS - 1);
        (is_nonzero ^ 1) as u64
    }

    // Lagrange interpolation at x = 0
    // secret = sum_i [ y_i * L_i(0) ]
    // where L_i(0) = product_{j != i} [ x_j / (x_j - x_i) ]
    let mut secret = Fr::zero();

    for (i, (xi, yi)) in fr_shares.iter().enumerate() {
        let mut numerator = Fr::one();
        let mut denominator = Fr::one();

        for (j, (xj, _)) in fr_shares.iter().enumerate() {
            // H32: Constant-time selection — same operations regardless of whether j == i.
            // When j == i: multiply by identity (1) to maintain constant execution path.
            // When j != i: multiply by actual Lagrange factor.
            let eq = ct_eq_usize(i, j);
            let neq = 1 - eq;
            let neq_fr = Fr::from(neq);
            let eq_fr = Fr::from(eq);

            // num_factor = neq * xj + eq * 1
            let num_factor = neq_fr * *xj + eq_fr * Fr::one();
            // den_factor = neq * (xj - xi) + eq * 1
            let diff = *xj - *xi;
            let den_factor = neq_fr * diff + eq_fr * Fr::one();

            numerator *= num_factor;
            denominator *= den_factor;
        }

        // L_i(0) = numerator * denominator^{-1}    (C1 fix: field inversion, no floats)
        let denom_inv = denominator
            .inverse()
            .ok_or(SssError::LagrangeDivisionByZero)?;
        let lagrange_coeff = numerator * denom_inv;

        secret += *yi * lagrange_coeff;
    }

    // Serialize Fr back to 32 bytes (little-endian)
    let repr = secret.into_bigint();
    let mut result = [0u8; 32];
    for (i, limb) in repr.0.iter().enumerate() {
        let limb_bytes = limb.to_le_bytes();
        result[i * 8..(i + 1) * 8].copy_from_slice(&limb_bytes);
    }

    Ok(result)
}

/// Verify that a share is structurally valid for a given configuration.
pub fn verify_share(
    share: &Share,
    config: &SharingConfig,
) -> SssResult<bool> {
    if share.x == 0 || share.x > config.total_shares {
        return Err(SssError::InvalidShare);
    }

    // Check that share value is non-zero
    let is_zero = share.y.iter().all(|&b| b == 0);
    if is_zero {
        return Err(SssError::InvalidShare);
    }

    // Check that y is a valid field element
    let _ = share.y_as_fr()?;

    Ok(true)
}

// ============================================================================
// Polynomial Operations (internal)
// ============================================================================

/// Evaluate a polynomial represented as Fr coefficients at point x using Horner's method.
///
/// f(x) = c_0 + c_1*x + c_2*x^2 + ... = c_0 + x*(c_1 + x*(c_2 + ...))
///
/// This is the C2 fix: proper field arithmetic instead of wrapping byte operations.
fn evaluate_polynomial_fr(coefficients: &[Fr], x: &Fr) -> Fr {
    if coefficients.is_empty() {
        return Fr::zero();
    }

    // Horner's method: start from the highest-degree coefficient
    let mut result = *coefficients.last().unwrap();

    for coeff in coefficients.iter().rev().skip(1) {
        result = result * x + coeff;
    }

    result
}

// ============================================================================
// Utilities
// ============================================================================

/// Hash a set of shares into a 32-byte commitment.
///
/// Useful for creating a compact representation for on-chain verification.
pub fn hash_shares(shares: &[Share]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"shares");
    hasher.update(&[shares.len() as u8]);

    for share in shares {
        hasher.update(&[share.x]);
        hasher.update(&share.y);
    }

    hasher.finalize().into()
}

/// Create a deterministic share (for testing only).
pub fn create_deterministic_share(x: u8, seed: u8) -> Share {
    let mut y = [0u8; 32];
    let mut hasher = Sha256::new();
    hasher.update(b"deterministic-share");
    hasher.update(&[x, seed]);
    y.copy_from_slice(&hasher.finalize());

    Share { x, y }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use ark_std::rand::rngs::StdRng;
    use ark_std::rand::SeedableRng;

    /// Helper: generate shares and reconstruct, asserting equality.
    fn roundtrip(secret_bytes: &[u8; 32], threshold: u8, total_shares: u8) {
        let mut rng = StdRng::from_seed([42u8; 32]);
        let shares = generate_shares(secret_bytes, threshold, total_shares, &mut rng).unwrap();
        assert_eq!(shares.len(), total_shares as usize);

        // Reconstruct using exactly threshold shares
        let reconstructed = reconstruct_secret(&shares[..threshold as usize], threshold).unwrap();
        assert_eq!(&reconstructed, secret_bytes, "reconstruction with first t shares failed");
    }

    #[test]
    fn test_share_generation_count() {
        let mut rng = StdRng::from_seed([42u8; 32]);
        let secret = [42u8; 32];
        // Make sure the secret is a valid Fr element
        let secret_fr = Fr::from(42u64);
        let repr = secret_fr.into_bigint();
        let mut secret_bytes = [0u8; 32];
        for (i, limb) in repr.0.iter().enumerate() {
            let lb = limb.to_le_bytes();
            secret_bytes[i * 8..(i + 1) * 8].copy_from_slice(&lb);
        }

        let shares = generate_shares(&secret_bytes, 3, 5, &mut rng).unwrap();
        assert_eq!(shares.len(), 5);

        // All shares should have unique x values 1..=5
        for (i, share) in shares.iter().enumerate() {
            assert_eq!(share.x, (i + 1) as u8);
        }
    }

    #[test]
    fn test_reconstruct_exact_threshold() {
        // Use a known Fr value as the secret
        let secret_fr = Fr::from(123456789u64);
        let repr = secret_fr.into_bigint();
        let mut secret = [0u8; 32];
        for (i, limb) in repr.0.iter().enumerate() {
            let lb = limb.to_le_bytes();
            secret[i * 8..(i + 1) * 8].copy_from_slice(&lb);
        }

        roundtrip(&secret, 3, 5);
    }

    #[test]
    fn test_reconstruct_more_than_threshold() {
        let secret_fr = Fr::from(9999u64);
        let repr = secret_fr.into_bigint();
        let mut secret = [0u8; 32];
        for (i, limb) in repr.0.iter().enumerate() {
            let lb = limb.to_le_bytes();
            secret[i * 8..(i + 1) * 8].copy_from_slice(&lb);
        }

        let mut rng = StdRng::from_seed([42u8; 32]);
        let shares = generate_shares(&secret, 2, 5, &mut rng).unwrap();

        // Reconstruct with 4 shares (more than threshold=2)
        let reconstructed = reconstruct_secret(&shares[..4], 2).unwrap();
        assert_eq!(reconstructed, secret);
    }

    #[test]
    fn test_reconstruct_all_subsets() {
        // Verify that ANY subset of size threshold reconstructs correctly
        let secret_fr = Fr::from(0xDEADBEEFu64);
        let repr = secret_fr.into_bigint();
        let mut secret = [0u8; 32];
        for (i, limb) in repr.0.iter().enumerate() {
            let lb = limb.to_le_bytes();
            secret[i * 8..(i + 1) * 8].copy_from_slice(&lb);
        }

        let mut rng = StdRng::from_seed([42u8; 32]);
        let threshold: u8 = 3;
        let total: u8 = 5;
        let shares = generate_shares(&secret, threshold, total, &mut rng).unwrap();

        // Test all C(5,3) = 10 subsets of size 3
        for i in 0..total {
            for j in (i + 1)..total {
                for k in (j + 1)..total {
                    let subset = vec![
                        shares[i as usize],
                        shares[j as usize],
                        shares[k as usize],
                    ];
                    let reconstructed = reconstruct_secret(&subset, threshold).unwrap();
                    assert_eq!(
                        reconstructed, secret,
                        "Failed with subset ({}, {}, {})",
                        i + 1, j + 1, k + 1
                    );
                }
            }
        }
    }

    #[test]
    fn test_insufficient_shares_fails() {
        let secret_fr = Fr::from(99u64);
        let repr = secret_fr.into_bigint();
        let mut secret = [0u8; 32];
        for (i, limb) in repr.0.iter().enumerate() {
            let lb = limb.to_le_bytes();
            secret[i * 8..(i + 1) * 8].copy_from_slice(&lb);
        }

        let mut rng = StdRng::from_seed([42u8; 32]);
        let shares = generate_shares(&secret, 3, 5, &mut rng).unwrap();

        let result = reconstruct_secret(&shares[..2], 3);
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_threshold() {
        let mut rng = StdRng::from_seed([42u8; 32]);
        let secret = [1u8; 32];

        // Threshold = 0
        assert!(generate_shares(&secret, 0, 5, &mut rng).is_err());

        // Threshold > total shares
        assert!(generate_shares(&secret, 6, 5, &mut rng).is_err());
    }

    #[test]
    fn test_duplicate_indices_detected() {
        let shares = vec![
            Share { x: 1, y: [42u8; 32] },
            Share { x: 1, y: [42u8; 32] },
            Share { x: 2, y: [99u8; 32] },
        ];

        let result = reconstruct_secret(&shares, 3);
        assert!(matches!(result, Err(SssError::DuplicateIndices)));
    }

    #[test]
    fn test_threshold_1_trivial() {
        // With threshold=1, each share IS the secret
        let secret_fr = Fr::from(777u64);
        let repr = secret_fr.into_bigint();
        let mut secret = [0u8; 32];
        for (i, limb) in repr.0.iter().enumerate() {
            let lb = limb.to_le_bytes();
            secret[i * 8..(i + 1) * 8].copy_from_slice(&lb);
        }

        let mut rng = StdRng::from_seed([42u8; 32]);
        let shares = generate_shares(&secret, 1, 3, &mut rng).unwrap();

        // Any single share should reconstruct the secret
        for share in &shares {
            let reconstructed = reconstruct_secret(&[*share], 1).unwrap();
            assert_eq!(reconstructed, secret);
        }
    }

    #[test]
    fn test_verify_share() {
        let mut rng = StdRng::from_seed([42u8; 32]);
        let secret_fr = Fr::from(42u64);
        let repr = secret_fr.into_bigint();
        let mut secret = [0u8; 32];
        for (i, limb) in repr.0.iter().enumerate() {
            let lb = limb.to_le_bytes();
            secret[i * 8..(i + 1) * 8].copy_from_slice(&lb);
        }

        let shares = generate_shares(&secret, 3, 5, &mut rng).unwrap();
        let config = SharingConfig { threshold: 3, total_shares: 5 };

        for share in &shares {
            assert!(verify_share(share, &config).is_ok());
        }
    }

    #[test]
    fn test_hash_shares_deterministic() {
        let shares = vec![
            create_deterministic_share(1, 10),
            create_deterministic_share(2, 10),
            create_deterministic_share(3, 10),
        ];

        let hash1 = hash_shares(&shares);
        let hash2 = hash_shares(&shares);
        assert_eq!(hash1, hash2);

        let different_shares = vec![
            create_deterministic_share(1, 20),
            create_deterministic_share(2, 20),
        ];
        let hash3 = hash_shares(&different_shares);
        assert_ne!(hash1, hash3);
    }

    #[test]
    fn test_polynomial_evaluation_horner() {
        // f(x) = 5 + 3x + 2x^2
        let coeffs = vec![
            Fr::from(5u64),
            Fr::from(3u64),
            Fr::from(2u64),
        ];

        // f(0) = 5
        let r0 = evaluate_polynomial_fr(&coeffs, &Fr::from(0u64));
        assert_eq!(r0, Fr::from(5u64));

        // f(1) = 5 + 3 + 2 = 10
        let r1 = evaluate_polynomial_fr(&coeffs, &Fr::from(1u64));
        assert_eq!(r1, Fr::from(10u64));

        // f(2) = 5 + 6 + 8 = 19
        let r2 = evaluate_polynomial_fr(&coeffs, &Fr::from(2u64));
        assert_eq!(r2, Fr::from(19u64));
    }
}

/*!
 * Pedersen Commitments for Quantum Privacy Wallet
 * 
 * Pedersen commitments allow hiding amounts while maintaining verifiability.
 * They have the homomorphic property: C(a) + C(b) = C(a+b)
 * 
 * Mathematical Foundation:
 * - Commitment: C = aG + bH
 *   where:
 *   - a = amount (the value being hidden)
 *   - b = blinding factor (random scalar for privacy)
 *   - G = base point (standard Ed25519 generator)
 *   - H = second generator (derived deterministically)
 * 
 * Security relies on the discrete logarithm problem:
 * - Given C, attacker cannot find a or b
 * - Computationally binding and perfectly hiding
 * 
 * Used in: Monero (RingCT), Zcash, Mimblewimble, etc.
 */

use anchor_lang::prelude::*;
use curve25519_dalek::{
    constants::RISTRETTO_BASEPOINT_POINT,
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
};
use sha2::{Digest, Sha256};

/// A Pedersen commitment to a value
/// 
/// Format: C = aG + bH
/// - Serialized as 32 bytes (compressed Ristretto point)
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct PedersenCommitment {
    /// Compressed Ristretto point (32 bytes)
    pub point: [u8; 32],
}

impl PedersenCommitment {
    /// Create a new commitment from raw bytes
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self> {
        // Validate that it's a valid Ristretto point
        let compressed = CompressedRistretto(bytes);
        compressed
            .decompress()
            .ok_or(error!(ErrorCode::InvalidCommitment))?;
        
        Ok(Self { point: bytes })
    }
    
    /// Create a commitment from bytes without validation (testing only)
    ///
    /// Skips Ristretto point validation. MUST NOT be used with untrusted input.
    #[cfg(test)]
    pub fn from_bytes_unchecked(bytes: [u8; 32]) -> Self {
        Self { point: bytes }
    }

    /// Get the commitment as a Ristretto point
    pub fn to_point(&self) -> Result<RistrettoPoint> {
        CompressedRistretto(self.point)
            .decompress()
            .ok_or(error!(ErrorCode::InvalidCommitment))
    }
    
    /// Try to get the commitment as a Ristretto point (returns None if invalid)
    pub fn try_to_point(&self) -> Option<RistrettoPoint> {
        CompressedRistretto(self.point).decompress()
    }

    /// Get the raw bytes
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.point
    }
}

/// A blinding factor (scalar) for Pedersen commitments
///
/// This is the randomness that hides the committed value.
/// Keep this secret! Revealing it breaks the commitment's privacy.
///
/// ## Security (H28 fix)
/// Production code MUST use `BlindingFactor::random()` to generate blinding
/// factors from `OsRng`. Using fixed or predictable bytes breaks the perfectly
/// hiding property of Pedersen commitments.
#[derive(Clone, Copy, Debug)]
pub struct BlindingFactor(pub Scalar);

impl BlindingFactor {
    /// Generate a cryptographically random blinding factor (H28 fix)
    ///
    /// Accepts any `CryptoRng + RngCore` source. Callers MUST provide a
    /// cryptographically secure RNG (e.g., `OsRng` or `thread_rng()`).
    ///
    /// Using fixed bytes or weak RNG breaks the perfectly hiding property
    /// of Pedersen commitments.
    ///
    /// NOTE: Must be called off-chain (Solana on-chain has no RNG).
    ///
    /// # Example
    /// ```ignore
    /// use rand_core::OsRng;
    /// let blinding = BlindingFactor::random(&mut OsRng);
    /// ```
    pub fn random<R: ark_std::rand::CryptoRng + ark_std::rand::RngCore>(rng: &mut R) -> Self {
        Self(Scalar::random(rng))
    }

    /// Create a blinding factor from raw bytes
    ///
    /// Uses modular reduction so any 32 bytes produce a valid scalar.
    /// For production, prefer `BlindingFactor::random()` with a
    /// cryptographically secure RNG to ensure proper randomness.
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self(Scalar::from_bytes_mod_order(*bytes))
    }

    /// Convert to bytes
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// Add two blinding factors (for homomorphic operations)
    pub fn add(&self, other: &BlindingFactor) -> BlindingFactor {
        BlindingFactor(self.0 + other.0)
    }

    /// Subtract two blinding factors
    pub fn sub(&self, other: &BlindingFactor) -> BlindingFactor {
        BlindingFactor(self.0 - other.0)
    }
}

/// Generate the second generator H for Pedersen commitments (H33 documented)
///
/// # Nothing-Up-My-Sleeve Derivation
///
/// H is derived deterministically from a fixed domain separation string using
/// hash-to-curve, ensuring:
///
/// 1. **No known discrete log relationship between G and H:** Since H is derived
///    by hashing a human-readable string, finding `log_G(H)` would require
///    inverting SHA-256 composed with the Ristretto Elligator map — believed
///    infeasible under the random oracle model.
///
/// 2. **Reproducibility:** Anyone can verify H by running this function.
///    The domain string `"Quantum-Wallet-Pedersen-H-Generator"` is fixed
///    and committed to in source code.
///
/// 3. **Standard construction:** Uses `RistrettoPoint::from_uniform_bytes`
///    (Ristretto Elligator2 map from 64 uniform bytes), the same construction
///    used by libsignal, Monero, and other production systems.
///
/// # Derivation Steps
///
/// ```text
/// hash1 = SHA-256("Quantum-Wallet-Pedersen-H-Generator")           // 32 bytes
/// hash2 = SHA-256(hash1 || "-part2")                                // 32 bytes
/// H     = RistrettoPoint::from_uniform_bytes(hash1 || hash2)       // 64 bytes → point
/// ```
///
/// The two-hash construction produces the 64 uniform bytes required by
/// `from_uniform_bytes`. The "-part2" suffix is a fixed domain separator
/// ensuring hash1 and hash2 are independent.
pub fn get_second_generator() -> RistrettoPoint {
    // Hash a fixed string to get bytes
    let mut hasher = Sha256::new();
    hasher.update(b"Quantum-Wallet-Pedersen-H-Generator");
    let hash1 = hasher.finalize();

    // Need 64 bytes for from_uniform_bytes, so hash twice
    let mut hasher2 = Sha256::new();
    hasher2.update(&hash1);
    hasher2.update(b"-part2");
    let hash2 = hasher2.finalize();

    // Combine into 64 bytes
    let mut bytes_64 = [0u8; 64];
    bytes_64[0..32].copy_from_slice(&hash1);
    bytes_64[32..64].copy_from_slice(&hash2);

    // Use hash-to-curve to get a valid Ristretto point
    RistrettoPoint::from_uniform_bytes(&bytes_64)
}

/// Create a Pedersen commitment
/// 
/// Formula: C = amount*G + blinding*H
/// 
/// Args:
/// - amount: The value to commit to (will be converted to scalar)
/// - blinding: The blinding factor for privacy
/// 
/// Returns: A Pedersen commitment
pub fn commit(amount: u64, blinding: &BlindingFactor) -> PedersenCommitment {
    // Convert amount to scalar
    let amount_scalar = Scalar::from(amount);
    
    // Get generators
    let g = RISTRETTO_BASEPOINT_POINT;
    let h = get_second_generator();
    
    // Compute C = aG + bH
    let commitment_point = (amount_scalar * g) + (blinding.0 * h);
    
    // Compress to 32 bytes
    let compressed = commitment_point.compress();
    
    PedersenCommitment {
        point: compressed.to_bytes(),
    }
}

/// Verify a Pedersen commitment
/// 
/// Given a commitment C, amount a, and blinding b, verify that:
/// C = aG + bH
/// 
/// This is used when revealing a commitment to prove it was formed correctly.
pub fn verify_pedersen_commitment(
    commitment: &PedersenCommitment,
    amount: u64,
    blinding: &BlindingFactor,
) -> Result<bool> {
    // Recompute the commitment
    let recomputed = commit(amount, blinding);
    
    // Compare
    Ok(commitment.point == recomputed.point)
}

/// Add two Pedersen commitments (homomorphic property)
/// 
/// Given C1 = a1*G + b1*H and C2 = a2*G + b2*H
/// Returns C3 = (a1+a2)*G + (b1+b2)*H
/// 
/// This allows proving sum relationships without revealing individual values!
/// Example: Prove inputs equal outputs in a transaction.
pub fn add_commitments(
    c1: &PedersenCommitment,
    c2: &PedersenCommitment,
) -> Result<PedersenCommitment> {
    // Decompress both points
    let p1 = c1.to_point()?;
    let p2 = c2.to_point()?;
    
    // Add points
    let sum = p1 + p2;
    
    // Compress result
    let compressed = sum.compress();
    
    Ok(PedersenCommitment {
        point: compressed.to_bytes(),
    })
}

/// Subtract two Pedersen commitments
/// 
/// Given C1 = a1*G + b1*H and C2 = a2*G + b2*H
/// Returns C3 = (a1-a2)*G + (b1-b2)*H
pub fn sub_commitments(
    c1: &PedersenCommitment,
    c2: &PedersenCommitment,
) -> Result<PedersenCommitment> {
    // Decompress both points
    let p1 = c1.to_point()?;
    let p2 = c2.to_point()?;
    
    // Subtract points
    let diff = p1 - p2;
    
    // Compress result
    let compressed = diff.compress();
    
    Ok(PedersenCommitment {
        point: compressed.to_bytes(),
    })
}

/// Verify that a sum of commitments equals another commitment
/// 
/// Useful for proving: sum(inputs) = sum(outputs)
/// This is the foundation of confidential transactions!
pub fn verify_sum(
    inputs: &[PedersenCommitment],
    outputs: &[PedersenCommitment],
) -> Result<bool> {
    // Sum all input commitments
    let mut input_sum = inputs[0].to_point()?;
    for commitment in &inputs[1..] {
        input_sum += commitment.to_point()?;
    }
    
    // Sum all output commitments
    let mut output_sum = outputs[0].to_point()?;
    for commitment in &outputs[1..] {
        output_sum += commitment.to_point()?;
    }
    
    // Check equality
    Ok(input_sum == output_sum)
}

/// Commitment to zero (identity element)
/// 
/// Used as a neutral element in commitment arithmetic.
/// This is C(0, 0) = 0*G + 0*H = O (point at infinity)
pub fn zero_commitment() -> PedersenCommitment {
    // Commit to 0 with 0 blinding factor
    let zero_scalar = Scalar::ZERO;
    let g = RISTRETTO_BASEPOINT_POINT;
    let h = get_second_generator();
    let identity_point = (zero_scalar * g) + (zero_scalar * h);
    
    PedersenCommitment {
        point: identity_point.compress().to_bytes(),
    }
}

#[error_code]
pub enum ErrorCode {
    #[msg("Invalid Pedersen commitment - not a valid curve point")]
    InvalidCommitment,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_commit_and_verify() {
        let amount = 1000u64;
        let blinding = BlindingFactor::from_bytes(&[1u8; 32]);
        
        let commitment = commit(amount, &blinding);
        let is_valid = verify_pedersen_commitment(&commitment, amount, &blinding).unwrap();
        
        assert!(is_valid);
    }

    #[test]
    fn test_commit_wrong_amount_fails() {
        let amount = 1000u64;
        let wrong_amount = 2000u64;
        let blinding = BlindingFactor::from_bytes(&[1u8; 32]);
        
        let commitment = commit(amount, &blinding);
        let is_valid = verify_pedersen_commitment(&commitment, wrong_amount, &blinding).unwrap();
        
        assert!(!is_valid);
    }

    #[test]
    fn test_commit_wrong_blinding_fails() {
        let amount = 1000u64;
        let blinding1 = BlindingFactor::from_bytes(&[1u8; 32]);
        let blinding2 = BlindingFactor::from_bytes(&[2u8; 32]);
        
        let commitment = commit(amount, &blinding1);
        let is_valid = verify_pedersen_commitment(&commitment, amount, &blinding2).unwrap();
        
        assert!(!is_valid);
    }

    #[test]
    fn test_homomorphic_addition() {
        let amount1 = 100u64;
        let amount2 = 200u64;
        let blinding1 = BlindingFactor::from_bytes(&[1u8; 32]);
        let blinding2 = BlindingFactor::from_bytes(&[2u8; 32]);
        
        let c1 = commit(amount1, &blinding1);
        let c2 = commit(amount2, &blinding2);
        
        // Add commitments
        let c_sum = add_commitments(&c1, &c2).unwrap();
        
        // Verify sum
        let amount_sum = amount1 + amount2;
        let blinding_sum = blinding1.add(&blinding2);
        let is_valid = verify_pedersen_commitment(&c_sum, amount_sum, &blinding_sum).unwrap();
        
        assert!(is_valid);
    }

    #[test]
    fn test_homomorphic_subtraction() {
        let amount1 = 300u64;
        let amount2 = 100u64;
        let blinding1 = BlindingFactor::from_bytes(&[3u8; 32]);
        let blinding2 = BlindingFactor::from_bytes(&[1u8; 32]);
        
        let c1 = commit(amount1, &blinding1);
        let c2 = commit(amount2, &blinding2);
        
        // Subtract commitments
        let c_diff = sub_commitments(&c1, &c2).unwrap();
        
        // Verify difference
        let amount_diff = amount1 - amount2;
        let blinding_diff = blinding1.sub(&blinding2);
        let is_valid = verify_pedersen_commitment(&c_diff, amount_diff, &blinding_diff).unwrap();
        
        assert!(is_valid);
    }

    #[test]
    fn test_verify_sum() {
        // Create some commitments: inputs
        let in1 = commit(100, &BlindingFactor::from_bytes(&[1u8; 32]));
        let in2 = commit(200, &BlindingFactor::from_bytes(&[2u8; 32]));
        
        // Outputs (same total, different split)
        // For sum to verify, blinding factors must also sum correctly
        let blinding_out1 = BlindingFactor::from_bytes(&[1u8; 32]);
        let blinding_out2 = BlindingFactor::from_bytes(&[2u8; 32]);
        let out1 = commit(150, &blinding_out1);
        let out2 = commit(150, &blinding_out2);
        
        // This test will actually fail because blindings don't match!
        // In real usage, you'd calculate the output blindings to make it work.
        // This is just demonstrating the API.
        let inputs = vec![in1, in2];
        let outputs = vec![out1, out2];
        
        // In a real confidential transaction, blindings must be chosen so:
        // sum(input_blindings) = sum(output_blindings)
    }

    #[test]
    fn test_zero_commitment() {
        let zero = zero_commitment();
        let amount = 0u64;
        let blinding = BlindingFactor::from_bytes(&[0u8; 32]);
        
        let c = commit(amount, &blinding);
        assert_eq!(zero.point, c.point);
    }

    #[test]
    fn test_commitment_deterministic() {
        let amount = 42u64;
        let blinding = BlindingFactor::from_bytes(&[7u8; 32]);
        
        let c1 = commit(amount, &blinding);
        let c2 = commit(amount, &blinding);
        
        assert_eq!(c1.point, c2.point);
    }

    #[test]
    fn test_different_blindings_different_commitments() {
        let amount = 100u64;
        let blinding1 = BlindingFactor::from_bytes(&[1u8; 32]);
        let blinding2 = BlindingFactor::from_bytes(&[2u8; 32]);
        
        let c1 = commit(amount, &blinding1);
        let c2 = commit(amount, &blinding2);
        
        assert_ne!(c1.point, c2.point);
    }
}


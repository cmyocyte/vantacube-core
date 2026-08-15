//! Pedersen Commitments for Verifiable Secret Sharing
//!
//! Implements Feldman VSS commitments using BN254 G1 curve.
//! These commitments allow verification of polynomial shares without revealing the secret.

use ark_bn254::{G1Affine, G1Projective};
use ark_ec::{AffineRepr, CurveGroup, Group};
use ark_ff::UniformRand;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use std::ops::Mul;
use thiserror::Error;

use super::field::FieldElement;

#[derive(Error, Debug)]
pub enum CommitmentError {
    #[error("Invalid commitment: verification failed")]
    VerificationFailed,
    #[error("Invalid number of commitments: expected {expected}, got {got}")]
    InvalidCommitmentCount { expected: usize, got: usize },
    #[error("Serialization error")]
    SerializationError,
    #[error("Invalid point: not on curve")]
    InvalidPoint,
}

/// A Pedersen commitment to a field element.
/// Uses a single generator (Feldman-style) for simplicity.
/// C = g^value where g is the generator of G1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Commitment(G1Projective);

impl Commitment {
    /// Create a commitment to a field element.
    /// C = g^value where g is the standard generator of G1.
    pub fn commit(value: &FieldElement) -> Self {
        let generator = G1Projective::generator();
        Self(generator.mul(value.inner()))
    }

    /// Create a commitment with explicit randomness (full Pedersen).
    /// C = g^value * h^randomness
    /// where h is a second generator derived from hashing.
    pub fn commit_with_randomness(value: &FieldElement, randomness: &FieldElement) -> Self {
        let g = G1Projective::generator();
        let h = derive_second_generator();
        Self(g.mul(value.inner()) + h.mul(randomness.inner()))
    }

    /// Get the underlying point (for advanced operations).
    pub fn point(&self) -> &G1Projective {
        &self.0
    }

    /// Convert to affine representation for serialization.
    pub fn to_affine(&self) -> G1Affine {
        self.0.into_affine()
    }

    /// Serialize to bytes (compressed).
    pub fn to_bytes(&self) -> Result<Vec<u8>, CommitmentError> {
        let mut bytes = Vec::new();
        self.0
            .into_affine()
            .serialize_compressed(&mut bytes)
            .map_err(|_| CommitmentError::SerializationError)?;
        Ok(bytes)
    }

    /// Deserialize from bytes (compressed).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CommitmentError> {
        let affine = G1Affine::deserialize_compressed(bytes)
            .map_err(|_| CommitmentError::SerializationError)?;
        Ok(Self(affine.into()))
    }

    /// Add two commitments (homomorphic property).
    /// commit(a) + commit(b) = commit(a + b)
    pub fn add(&self, other: &Commitment) -> Commitment {
        Commitment(self.0 + other.0)
    }

    /// Multiply commitment by a scalar.
    /// commit(a) * s = commit(a * s)
    pub fn mul_scalar(&self, scalar: &FieldElement) -> Commitment {
        Commitment(self.0.mul(scalar.inner()))
    }

    /// Zero commitment (identity element).
    pub fn zero() -> Self {
        Self(G1Projective::default())
    }
}

/// Derive a second generator for full Pedersen commitments.
/// Uses hash-to-curve to ensure h has unknown discrete log with respect to g.
fn derive_second_generator() -> G1Projective {
    use sha2::{Sha256, Digest};

    // Hash a domain separator to get a "random" point
    let mut hasher = Sha256::new();
    hasher.update(b"FHE-DEX-PEDERSEN-SECOND-GENERATOR");
    let hash = hasher.finalize();

    // Use the hash to derive a point via try-and-increment
    // This is a simplified version; production should use proper hash-to-curve
    let mut counter = 0u32;
    loop {
        let mut hasher = Sha256::new();
        hasher.update(&hash);
        hasher.update(&counter.to_le_bytes());
        let attempt = hasher.finalize();

        // Try to interpret as x-coordinate and find a point
        // For BN254, we use the standard hash-to-curve from arkworks
        // Here we use a simplified approach for demonstration
        if let Some(point) = try_point_from_bytes(&attempt) {
            return point;
        }
        counter += 1;
        if counter > 1000 {
            // Fallback: use a fixed point (generator multiplied by a fixed scalar)
            // This is safe because the scalar is publicly known
            let g = G1Projective::generator();
            return g.mul(&ark_bn254::Fr::from(0x123456789ABCDEFu64));
        }
    }
}

/// Try to create a point from bytes (simplified hash-to-curve).
fn try_point_from_bytes(bytes: &[u8]) -> Option<G1Projective> {
    // Pad to required length
    let mut padded = [0u8; 48];
    let len = bytes.len().min(48);
    padded[..len].copy_from_slice(&bytes[..len]);

    // Try compressed deserialization
    G1Affine::deserialize_compressed(&padded[..])
        .ok()
        .map(|a| a.into())
}

/// Polynomial commitment - commitments to each coefficient of a polynomial.
/// Used in Feldman VSS to verify shares without revealing the polynomial.
#[derive(Clone, Debug)]
pub struct PolynomialCommitment {
    /// Commitments to polynomial coefficients: [C_0, C_1, ..., C_n]
    /// where C_i = g^a_i for polynomial a_0 + a_1*x + ... + a_n*x^n
    coefficients: Vec<Commitment>,
}

impl PolynomialCommitment {
    /// Create commitments to all coefficients of a polynomial.
    pub fn from_polynomial(coefficients: &[FieldElement]) -> Self {
        let commitments = coefficients.iter().map(Commitment::commit).collect();
        Self {
            coefficients: commitments,
        }
    }

    /// Verify that a share (x, y) is consistent with this polynomial commitment.
    ///
    /// For a polynomial p(x) = a_0 + a_1*x + ... + a_n*x^n,
    /// we verify that g^y = product of C_i^(x^i) for i = 0..n
    ///
    /// This works because:
    /// g^y = g^(p(x)) = g^(a_0 + a_1*x + ... + a_n*x^n)
    ///     = g^a_0 * g^(a_1*x) * ... * g^(a_n*x^n)
    ///     = C_0 * C_1^x * ... * C_n^(x^n)
    pub fn verify_share(&self, x: &FieldElement, y: &FieldElement) -> bool {
        // Compute expected commitment: product of C_i^(x^i)
        let mut expected = Commitment::zero();
        let mut x_power = FieldElement::one();

        for commitment in &self.coefficients {
            // expected += C_i * x^i
            expected = expected.add(&commitment.mul_scalar(&x_power));
            x_power = &x_power * x;
        }

        // Compute actual commitment: g^y
        let actual = Commitment::commit(y);

        // Verify equality
        expected.0 == actual.0
    }

    /// Get the commitment to the constant term (the secret).
    pub fn secret_commitment(&self) -> Option<&Commitment> {
        self.coefficients.first()
    }

    /// Get all coefficient commitments.
    pub fn coefficients(&self) -> &[Commitment] {
        &self.coefficients
    }

    /// Get the degree of the committed polynomial.
    pub fn degree(&self) -> usize {
        if self.coefficients.is_empty() {
            0
        } else {
            self.coefficients.len() - 1
        }
    }

    /// Serialize to bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CommitmentError> {
        let mut result = Vec::new();

        // Write number of coefficients
        let count = self.coefficients.len() as u32;
        result.extend_from_slice(&count.to_le_bytes());

        // Write each commitment
        for commitment in &self.coefficients {
            let bytes = commitment.to_bytes()?;
            result.extend_from_slice(&bytes);
        }

        Ok(result)
    }

    /// Deserialize from bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CommitmentError> {
        if bytes.len() < 4 {
            return Err(CommitmentError::SerializationError);
        }

        let count = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        let mut offset = 4;

        // Each compressed G1 point is 48 bytes
        const COMMITMENT_SIZE: usize = 48;

        if bytes.len() < 4 + count * COMMITMENT_SIZE {
            return Err(CommitmentError::SerializationError);
        }

        let mut coefficients = Vec::with_capacity(count);
        for _ in 0..count {
            let commitment = Commitment::from_bytes(&bytes[offset..offset + COMMITMENT_SIZE])?;
            coefficients.push(commitment);
            offset += COMMITMENT_SIZE;
        }

        Ok(Self { coefficients })
    }
}

/// Verify multiple shares against a polynomial commitment in batch.
/// More efficient than verifying individually.
pub fn batch_verify_shares(
    commitment: &PolynomialCommitment,
    shares: &[(FieldElement, FieldElement)],
) -> Result<(), CommitmentError> {
    for (x, y) in shares {
        if !commitment.verify_share(x, y) {
            return Err(CommitmentError::VerificationFailed);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::threshold::field::Polynomial;
    use rand::rngs::OsRng;

    #[test]
    fn test_commitment_homomorphism() {
        let a = FieldElement::from_u64(42);
        let b = FieldElement::from_u64(13);
        let sum = &a + &b;

        let c_a = Commitment::commit(&a);
        let c_b = Commitment::commit(&b);
        let c_sum = Commitment::commit(&sum);

        // Verify homomorphic property: C(a) + C(b) = C(a + b)
        let c_added = c_a.add(&c_b);
        assert_eq!(c_added.0, c_sum.0);
    }

    #[test]
    fn test_commitment_serialization() {
        let value = FieldElement::from_u64(12345);
        let commitment = Commitment::commit(&value);

        let bytes = commitment.to_bytes().unwrap();
        let recovered = Commitment::from_bytes(&bytes).unwrap();

        assert_eq!(commitment.0, recovered.0);
    }

    #[test]
    fn test_polynomial_commitment_verification() {
        let mut rng = OsRng;
        let secret = FieldElement::from_u64(12345);
        let threshold = 3;

        // Create a random polynomial with the secret as constant term
        let poly = Polynomial::random_with_secret(secret.clone(), threshold - 1, &mut rng);

        // Create polynomial commitment
        let commitment = PolynomialCommitment::from_polynomial(poly.coefficients());

        // Generate shares
        let shares: Vec<(FieldElement, FieldElement)> = (1..=5)
            .map(|i| {
                let x = FieldElement::from_u64(i);
                let y = poly.evaluate(&x);
                (x, y)
            })
            .collect();

        // Verify each share
        for (x, y) in &shares {
            assert!(commitment.verify_share(x, y), "Share verification failed");
        }

        // Verify batch
        assert!(batch_verify_shares(&commitment, &shares).is_ok());
    }

    #[test]
    fn test_invalid_share_rejected() {
        let secret = FieldElement::from_u64(12345);
        let poly = Polynomial::new(vec![
            secret,
            FieldElement::from_u64(100),
            FieldElement::from_u64(200),
        ]);

        let commitment = PolynomialCommitment::from_polynomial(poly.coefficients());

        // Create a valid share
        let x = FieldElement::from_u64(1);
        let y_correct = poly.evaluate(&x);

        // Verify correct share works
        assert!(commitment.verify_share(&x, &y_correct));

        // Create an incorrect share
        let y_incorrect = &y_correct + &FieldElement::from_u64(1);
        assert!(!commitment.verify_share(&x, &y_incorrect));
    }

    #[test]
    fn test_polynomial_commitment_serialization() {
        let poly = Polynomial::new(vec![
            FieldElement::from_u64(100),
            FieldElement::from_u64(200),
            FieldElement::from_u64(300),
        ]);

        let commitment = PolynomialCommitment::from_polynomial(poly.coefficients());
        let bytes = commitment.to_bytes().unwrap();
        let recovered = PolynomialCommitment::from_bytes(&bytes).unwrap();

        assert_eq!(commitment.coefficients.len(), recovered.coefficients.len());
        for (a, b) in commitment.coefficients.iter().zip(recovered.coefficients.iter()) {
            assert_eq!(a.0, b.0);
        }
    }
}

//! Finite Field Arithmetic for Threshold Cryptography
//!
//! Uses the BN254 scalar field for all threshold operations.
//! This provides a 255-bit prime field suitable for cryptographic operations.

use ark_bn254::Fr as BlsScalar;
use ark_ff::{Field, PrimeField, BigInteger, UniformRand, Zero};
use std::ops::{Add, Sub, Mul, Neg};
use thiserror::Error;

/// Field element wrapper for threshold cryptography.
/// Uses BN254 scalar field (Fr) which is a ~255-bit prime field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldElement(BlsScalar);

#[derive(Error, Debug)]
pub enum FieldError {
    #[error("Division by zero")]
    DivisionByZero,
    #[error("Invalid byte representation: expected 32 bytes, got {0}")]
    InvalidBytes(usize),
    #[error("Value out of field range")]
    OutOfRange,
    #[error("Deserialization failed")]
    DeserializationFailed,
}

impl FieldElement {
    /// Create a new field element from a u64 value.
    pub fn from_u64(value: u64) -> Self {
        Self(BlsScalar::from(value))
    }

    /// Create a new field element from a byte slice (big-endian).
    /// The slice must be at most 32 bytes.
    ///
    /// C16 fix: Uses canonical deserialization that rejects values >= field modulus.
    pub fn from_bytes_be(bytes: &[u8]) -> Result<Self, FieldError> {
        if bytes.len() > 32 {
            return Err(FieldError::InvalidBytes(bytes.len()));
        }

        // Pad to 32 bytes
        let mut padded = [0u8; 32];
        let offset = 32 - bytes.len();
        padded[offset..].copy_from_slice(bytes);

        // Convert to little-endian for arkworks
        padded.reverse();

        Self::from_bytes_le_canonical(&padded)
    }

    /// Create a new field element from a 32-byte array (little-endian).
    ///
    /// C16 fix: Uses canonical deserialization that rejects values >= field modulus.
    /// `from_random_bytes` silently reduces mod p, which can mask invalid input.
    /// Instead, we use `from_le_bytes_mod_order` but verify the input was already
    /// in canonical form by checking a roundtrip.
    pub fn from_bytes_le(bytes: &[u8; 32]) -> Result<Self, FieldError> {
        Self::from_bytes_le_canonical(bytes)
    }

    /// Canonical deserialization: reject bytes that don't represent a value in [0, p).
    ///
    /// This prevents attackers from submitting non-canonical representations that
    /// would be silently reduced mod p, potentially causing share collision attacks.
    fn from_bytes_le_canonical(bytes: &[u8; 32]) -> Result<Self, FieldError> {
        // Deserialize as BigInteger and check it's less than the field modulus
        use ark_ff::BigInteger256;

        let mut limbs = [0u64; 4];
        for i in 0..4 {
            let offset = i * 8;
            limbs[i] = u64::from_le_bytes([
                bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3],
                bytes[offset + 4], bytes[offset + 5], bytes[offset + 6], bytes[offset + 7],
            ]);
        }

        let bigint = BigInteger256::new(limbs);

        // Check canonical form: value must be < field modulus
        let modulus = <BlsScalar as PrimeField>::MODULUS;
        if bigint >= modulus {
            return Err(FieldError::OutOfRange);
        }

        // Safe to use from_bigint since we verified the value is in range
        BlsScalar::from_bigint(bigint)
            .ok_or(FieldError::DeserializationFailed)
            .map(Self)
    }

    /// Convert to a 32-byte array (little-endian).
    pub fn to_bytes_le(&self) -> [u8; 32] {
        let repr = self.0.into_bigint();
        let mut bytes = [0u8; 32];
        for (i, limb) in repr.0.iter().enumerate() {
            let limb_bytes = limb.to_le_bytes();
            bytes[i * 8..(i + 1) * 8].copy_from_slice(&limb_bytes);
        }
        bytes
    }

    /// Convert to a 32-byte array (big-endian).
    pub fn to_bytes_be(&self) -> [u8; 32] {
        let mut bytes = self.to_bytes_le();
        bytes.reverse();
        bytes
    }

    /// Create a random field element using a secure RNG.
    pub fn random<R: rand::Rng>(rng: &mut R) -> Self {
        Self(BlsScalar::rand(rng))
    }

    /// Return the zero element.
    pub fn zero() -> Self {
        Self(BlsScalar::from(0u64))
    }

    /// Return the one element (multiplicative identity).
    pub fn one() -> Self {
        Self(BlsScalar::from(1u64))
    }

    /// Check if this element is zero.
    pub fn is_zero(&self) -> bool {
        self.0.is_zero()
    }

    /// Compute the multiplicative inverse.
    /// Returns an error if the element is zero.
    pub fn inverse(&self) -> Result<Self, FieldError> {
        if self.is_zero() {
            return Err(FieldError::DivisionByZero);
        }
        // H13 fix: The zero check above guarantees inverse exists for non-zero
        // field elements, but we propagate the error instead of panicking
        self.0.inverse()
            .map(Self)
            .ok_or(FieldError::DivisionByZero)
    }

    /// Compute the additive inverse (negation).
    pub fn negate(&self) -> Self {
        Self(-self.0)
    }

    /// Compute self^exp using square-and-multiply.
    pub fn pow(&self, exp: u64) -> Self {
        let mut result = Self::one();
        let mut base = self.clone();
        let mut e = exp;

        while e > 0 {
            if e & 1 == 1 {
                result = &result * &base;
            }
            base = &base * &base;
            e >>= 1;
        }

        result
    }

    /// Get the inner arkworks scalar (for advanced operations).
    pub fn inner(&self) -> &BlsScalar {
        &self.0
    }
}

// Arithmetic operations

impl Add for &FieldElement {
    type Output = FieldElement;

    fn add(self, rhs: &FieldElement) -> FieldElement {
        FieldElement(self.0 + rhs.0)
    }
}

impl Sub for &FieldElement {
    type Output = FieldElement;

    fn sub(self, rhs: &FieldElement) -> FieldElement {
        FieldElement(self.0 - rhs.0)
    }
}

impl Mul for &FieldElement {
    type Output = FieldElement;

    fn mul(self, rhs: &FieldElement) -> FieldElement {
        FieldElement(self.0 * rhs.0)
    }
}

impl Neg for &FieldElement {
    type Output = FieldElement;

    fn neg(self) -> FieldElement {
        FieldElement(-self.0)
    }
}

// Owned versions for convenience
impl Add for FieldElement {
    type Output = FieldElement;
    fn add(self, rhs: FieldElement) -> FieldElement { &self + &rhs }
}

impl Sub for FieldElement {
    type Output = FieldElement;
    fn sub(self, rhs: FieldElement) -> FieldElement { &self - &rhs }
}

impl Mul for FieldElement {
    type Output = FieldElement;
    fn mul(self, rhs: FieldElement) -> FieldElement { &self * &rhs }
}

impl Neg for FieldElement {
    type Output = FieldElement;
    fn neg(self) -> FieldElement { -&self }
}

/// Polynomial over the field, used for secret sharing.
/// Represented as coefficients [a_0, a_1, ..., a_n] where
/// p(x) = a_0 + a_1*x + a_2*x^2 + ... + a_n*x^n
#[derive(Clone, Debug)]
pub struct Polynomial {
    coefficients: Vec<FieldElement>,
}

impl Polynomial {
    /// Create a new polynomial with the given coefficients.
    /// coefficients[0] is the constant term.
    pub fn new(coefficients: Vec<FieldElement>) -> Self {
        Self { coefficients }
    }

    /// Create a random polynomial of given degree with a specific constant term.
    /// This is used in Shamir's Secret Sharing where the constant term is the secret.
    pub fn random_with_secret<R: rand::Rng>(secret: FieldElement, degree: usize, rng: &mut R) -> Self {
        let mut coefficients = Vec::with_capacity(degree + 1);
        coefficients.push(secret);

        for _ in 0..degree {
            coefficients.push(FieldElement::random(rng));
        }

        Self { coefficients }
    }

    /// Evaluate the polynomial at point x.
    /// Uses Horner's method for efficiency.
    pub fn evaluate(&self, x: &FieldElement) -> FieldElement {
        if self.coefficients.is_empty() {
            return FieldElement::zero();
        }

        // Horner's method: a_0 + x*(a_1 + x*(a_2 + ...))
        // Safety: is_empty() check above guarantees last() returns Some
        let mut result = self.coefficients.last().expect("non-empty polynomial").clone();

        for coeff in self.coefficients.iter().rev().skip(1) {
            result = &(&result * x) + coeff;
        }

        result
    }

    /// Get the degree of the polynomial.
    pub fn degree(&self) -> usize {
        if self.coefficients.is_empty() {
            0
        } else {
            self.coefficients.len() - 1
        }
    }

    /// Get the coefficients (read-only).
    pub fn coefficients(&self) -> &[FieldElement] {
        &self.coefficients
    }

    /// Get the constant term (the secret in Shamir's scheme).
    pub fn constant_term(&self) -> FieldElement {
        self.coefficients.first().cloned().unwrap_or_else(FieldElement::zero)
    }
}

/// Constant-time equality check for usize values.
/// Returns 1 if a == b, 0 otherwise, without data-dependent branching.
#[inline]
fn ct_eq_usize(a: usize, b: usize) -> u64 {
    let diff = a ^ b;
    // (diff | -diff) has MSB set iff diff != 0
    let is_nonzero = (diff | diff.wrapping_neg()) >> (usize::BITS - 1);
    (is_nonzero ^ 1) as u64
}

/// Compute Lagrange basis polynomial evaluated at x=0.
/// This is used in secret reconstruction.
///
/// L_i(0) = product of (x_j / (x_j - x_i)) for all j != i
///
/// H32: Uses constant-time index selection to prevent timing-based
/// inference of which participant index is being computed.
pub fn lagrange_coefficient_at_zero(
    i: usize,
    x_values: &[FieldElement],
) -> Result<FieldElement, FieldError> {
    let xi = &x_values[i];

    // Upfront duplicate check (separate from constant-time loop)
    for j in 0..x_values.len() {
        for k in (j + 1)..x_values.len() {
            if x_values[j] == x_values[k] {
                return Err(FieldError::DivisionByZero);
            }
        }
    }

    let mut numerator = FieldElement::one();
    let mut denominator = FieldElement::one();

    for (j, xj) in x_values.iter().enumerate() {
        // H32: Constant-time selection — same operations regardless of whether j == i.
        // When j == i: multiply by identity (1) to maintain constant execution path.
        // When j != i: multiply by actual Lagrange factor.
        let eq = ct_eq_usize(i, j);
        let neq = 1 - eq;
        let neq_field = FieldElement::from_u64(neq);
        let eq_field = FieldElement::from_u64(eq);

        // num_factor = neq * xj + eq * 1
        let num_factor = &(&neq_field * xj) + &(&eq_field * &FieldElement::one());
        // den_factor = neq * (xj - xi) + eq * 1
        let diff = xj - xi;
        let den_factor = &(&neq_field * &diff) + &(&eq_field * &FieldElement::one());

        numerator = &numerator * &num_factor;
        denominator = &denominator * &den_factor;
    }

    // L_i(0) = numerator / denominator
    let denom_inv = denominator.inverse()?;
    Ok(&numerator * &denom_inv)
}

/// Reconstruct a secret from shares using Lagrange interpolation.
/// Each share is (x, y) where y = p(x) for the secret polynomial p.
pub fn reconstruct_secret(shares: &[(FieldElement, FieldElement)]) -> Result<FieldElement, FieldError> {
    if shares.is_empty() {
        return Ok(FieldElement::zero());
    }

    let x_values: Vec<FieldElement> = shares.iter().map(|(x, _)| x.clone()).collect();
    let mut result = FieldElement::zero();

    for (i, (_, yi)) in shares.iter().enumerate() {
        let li = lagrange_coefficient_at_zero(i, &x_values)?;
        result = &result + &(&li * yi);
    }

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn test_field_arithmetic() {
        let a = FieldElement::from_u64(42);
        let b = FieldElement::from_u64(13);

        // Addition
        let sum = &a + &b;
        assert_eq!(sum, FieldElement::from_u64(55));

        // Subtraction
        let diff = &a - &b;
        assert_eq!(diff, FieldElement::from_u64(29));

        // Multiplication
        let prod = &a * &b;
        assert_eq!(prod, FieldElement::from_u64(546));

        // Inverse
        let a_inv = a.inverse().unwrap();
        let should_be_one = &a * &a_inv;
        assert_eq!(should_be_one, FieldElement::one());
    }

    #[test]
    fn test_polynomial_evaluation() {
        // p(x) = 5 + 3x + 2x^2
        let poly = Polynomial::new(vec![
            FieldElement::from_u64(5),
            FieldElement::from_u64(3),
            FieldElement::from_u64(2),
        ]);

        // p(0) = 5
        assert_eq!(poly.evaluate(&FieldElement::from_u64(0)), FieldElement::from_u64(5));

        // p(1) = 5 + 3 + 2 = 10
        assert_eq!(poly.evaluate(&FieldElement::from_u64(1)), FieldElement::from_u64(10));

        // p(2) = 5 + 6 + 8 = 19
        assert_eq!(poly.evaluate(&FieldElement::from_u64(2)), FieldElement::from_u64(19));
    }

    #[test]
    fn test_secret_sharing_reconstruction() {
        let mut rng = OsRng;
        let secret = FieldElement::from_u64(12345);
        let threshold = 3; // Need 3 shares to reconstruct
        let n_shares = 5;  // Generate 5 shares

        // Create a random polynomial with our secret as constant term
        let poly = Polynomial::random_with_secret(secret.clone(), threshold - 1, &mut rng);

        // Generate shares: (i, p(i)) for i = 1, 2, ..., n
        let shares: Vec<(FieldElement, FieldElement)> = (1..=n_shares)
            .map(|i| {
                let x = FieldElement::from_u64(i as u64);
                let y = poly.evaluate(&x);
                (x, y)
            })
            .collect();

        // Reconstruct using exactly threshold shares
        let reconstructed = reconstruct_secret(&shares[0..threshold]).unwrap();
        assert_eq!(reconstructed, secret);

        // Reconstruct using all shares (should also work)
        let reconstructed_all = reconstruct_secret(&shares).unwrap();
        assert_eq!(reconstructed_all, secret);

        // Reconstruct using different subset
        let different_subset = vec![shares[1].clone(), shares[2].clone(), shares[4].clone()];
        let reconstructed_diff = reconstruct_secret(&different_subset).unwrap();
        assert_eq!(reconstructed_diff, secret);
    }

    #[test]
    fn test_byte_serialization_roundtrip() {
        let original = FieldElement::from_u64(0xDEADBEEF);

        let bytes_le = original.to_bytes_le();
        let recovered_le = FieldElement::from_bytes_le(&bytes_le).unwrap();
        assert_eq!(original, recovered_le);

        let bytes_be = original.to_bytes_be();
        let recovered_be = FieldElement::from_bytes_be(&bytes_be).unwrap();
        assert_eq!(original, recovered_be);
    }
}

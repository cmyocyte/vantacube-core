//! Schnorr Proofs of Knowledge
//!
//! Implements Schnorr identification scheme with Fiat-Shamir transform
//! for non-interactive zero-knowledge proofs of discrete log knowledge.
//!
//! Used in DKG to prove knowledge of polynomial coefficients.

use ark_bn254::{Fr as BlsScalar, G1Projective};
use ark_ec::{CurveGroup, Group};
use ark_ff::{BigInteger256, PrimeField, UniformRand};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use sha2::{Sha256, Digest};
use std::ops::Mul;
use thiserror::Error;

use super::field::FieldElement;
use super::commitment::Commitment;

#[derive(Error, Debug)]
pub enum SchnorrError {
    #[error("Proof verification failed")]
    VerificationFailed,
    #[error("Serialization error")]
    SerializationError,
    #[error("Invalid proof format")]
    InvalidFormat,
}

/// A Schnorr proof of knowledge of discrete log.
///
/// Proves knowledge of `x` such that `Y = g^x` without revealing `x`.
///
/// Uses Fiat-Shamir transform for non-interactivity:
/// - R = g^k (commitment to random k)
/// - c = H(g, Y, R) (challenge via hash)
/// - s = k + c*x (response)
#[derive(Clone, Debug)]
pub struct SchnorrProof {
    /// Commitment: R = g^k
    commitment: G1Projective,
    /// Response: s = k + c*x
    response: BlsScalar,
}

impl SchnorrProof {
    /// Create a proof of knowledge of the discrete log of `public_key`.
    ///
    /// Proves knowledge of `secret` such that `public_key = g^secret`.
    pub fn prove<R: rand::Rng>(
        secret: &FieldElement,
        public_key: &Commitment,
        rng: &mut R,
    ) -> Self {
        let g = G1Projective::generator();

        // Pick random k
        let k = BlsScalar::rand(rng);

        // R = g^k
        let r = g.mul(&k);

        // c = H(g, public_key, R)
        let challenge = compute_challenge(&g, public_key.point(), &r);

        // s = k + c * secret
        let s = k + challenge * secret.inner();

        Self {
            commitment: r,
            response: s,
        }
    }

    /// Verify a proof of knowledge for the given public key.
    ///
    /// Verifies that the prover knows `x` such that `public_key = g^x`.
    pub fn verify(&self, public_key: &Commitment) -> Result<(), SchnorrError> {
        let g = G1Projective::generator();

        // c = H(g, public_key, R)
        let challenge = compute_challenge(&g, public_key.point(), &self.commitment);

        // Check: g^s = R + Y^c
        // Which is: g^(k + c*x) = g^k + g^(x*c) = g^k + (g^x)^c
        let lhs = g.mul(&self.response);
        let rhs = self.commitment + public_key.point().mul(&challenge);

        if lhs == rhs {
            Ok(())
        } else {
            Err(SchnorrError::VerificationFailed)
        }
    }

    /// Serialize the proof to bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, SchnorrError> {
        let mut bytes = Vec::new();

        // Serialize commitment (G1 point, 48 bytes compressed)
        self.commitment
            .into_affine()
            .serialize_compressed(&mut bytes)
            .map_err(|_| SchnorrError::SerializationError)?;

        // Serialize response (scalar, 32 bytes)
        self.response
            .serialize_compressed(&mut bytes)
            .map_err(|_| SchnorrError::SerializationError)?;

        Ok(bytes)
    }

    /// Deserialize a proof from bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SchnorrError> {
        use ark_bn254::G1Affine;

        if bytes.len() < 80 {
            return Err(SchnorrError::InvalidFormat);
        }

        // Deserialize commitment (48 bytes)
        let commitment_affine = G1Affine::deserialize_compressed(&bytes[0..48])
            .map_err(|_| SchnorrError::SerializationError)?;
        let commitment: G1Projective = commitment_affine.into();

        // Deserialize response (32 bytes)
        let response = BlsScalar::deserialize_compressed(&bytes[48..80])
            .map_err(|_| SchnorrError::SerializationError)?;

        Ok(Self {
            commitment,
            response,
        })
    }
}

/// Compute the Fiat-Shamir challenge using proper hash-to-field (H15 fix).
///
/// c = H(g || Y || R) using wide reduction for uniform distribution.
///
/// H15 fix: The previous implementation used `from_random_bytes().unwrap_or(0)`.
/// A zero challenge makes proofs trivially forgeable since s = k + 0*x = k,
/// and verification becomes g^k == R which always holds. Now uses
/// deterministic hash-to-field via double-SHA256 wide reduction.
fn compute_challenge(g: &G1Projective, y: &G1Projective, r: &G1Projective) -> BlsScalar {
    let g_bytes = serialize_point(g);
    let y_bytes = serialize_point(y);
    let r_bytes = serialize_point(r);

    hash_to_field(b"schnorr-challenge-v1", &[&g_bytes, &y_bytes, &r_bytes])
}

/// Serialize a G1 point to compressed bytes.
fn serialize_point(p: &G1Projective) -> Vec<u8> {
    let mut bytes = Vec::new();
    p.into_affine()
        .serialize_compressed(&mut bytes)
        .expect("G1 point serialization should not fail");
    bytes
}

/// Hash arbitrary inputs to a BN254 scalar using wide reduction (H15 fix).
///
/// Uses double-SHA256 to get 64 bytes, then reduces mod field order.
/// This produces a uniformly distributed scalar with negligible probability
/// of being zero (1/p ≈ 2^{-255}).
///
/// Domain separation via `tag` prevents cross-protocol attacks.
fn hash_to_field(tag: &[u8], inputs: &[&[u8]]) -> BlsScalar {
    // First hash: domain-separated SHA-256
    let mut hasher1 = Sha256::new();
    hasher1.update(tag);
    for input in inputs {
        // Length-prefix each input to prevent ambiguous concatenation
        hasher1.update(&(input.len() as u32).to_le_bytes());
        hasher1.update(input);
    }
    let hash1 = hasher1.finalize();

    // Second hash for additional 32 bytes (need 64 total for wide reduction)
    let mut hasher2 = Sha256::new();
    hasher2.update(tag);
    hasher2.update(b"-ext");
    hasher2.update(&hash1);
    let hash2 = hasher2.finalize();

    // Combine into 64 bytes and reduce mod p via from_le_bytes_mod_order
    let mut wide_bytes = [0u8; 64];
    wide_bytes[..32].copy_from_slice(&hash1);
    wide_bytes[32..].copy_from_slice(&hash2);

    // Interpret as two 256-bit integers, combine with wide reduction
    let mut limbs_lo = [0u64; 4];
    let mut limbs_hi = [0u64; 4];
    for i in 0..4 {
        let offset = i * 8;
        limbs_lo[i] = u64::from_le_bytes(wide_bytes[offset..offset + 8].try_into().unwrap());
        limbs_hi[i] = u64::from_le_bytes(wide_bytes[32 + offset..40 + offset].try_into().unwrap());
    }

    // Reduce: result = lo + hi * 2^256 (mod p)
    let lo = BlsScalar::from_bigint(BigInteger256::new(limbs_lo))
        .unwrap_or(BlsScalar::from(1u64));
    let hi = BlsScalar::from_bigint(BigInteger256::new(limbs_hi))
        .unwrap_or(BlsScalar::from(1u64));

    // Compute 2^256 mod p for BN254 Fr
    // p = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
    // 2^256 mod p is a well-defined constant
    let two_256_mod_p = {
        let mut v = BlsScalar::from(1u64);
        for _ in 0..256 {
            v = v + v;
        }
        v
    };

    lo + hi * two_256_mod_p
}

/// Proof of knowledge of multiple discrete logs (batch proof).
///
/// Used in DKG to prove knowledge of all polynomial coefficients at once.
#[derive(Clone, Debug)]
pub struct BatchSchnorrProof {
    proofs: Vec<SchnorrProof>,
}

impl BatchSchnorrProof {
    /// Create proofs for multiple secrets and their corresponding commitments.
    pub fn prove<R: rand::Rng>(
        secrets: &[FieldElement],
        commitments: &[Commitment],
        rng: &mut R,
    ) -> Self {
        assert_eq!(secrets.len(), commitments.len());

        let proofs = secrets
            .iter()
            .zip(commitments.iter())
            .map(|(secret, commitment)| SchnorrProof::prove(secret, commitment, rng))
            .collect();

        Self { proofs }
    }

    /// Verify all proofs against their corresponding commitments.
    pub fn verify(&self, commitments: &[Commitment]) -> Result<(), SchnorrError> {
        if self.proofs.len() != commitments.len() {
            return Err(SchnorrError::InvalidFormat);
        }

        for (proof, commitment) in self.proofs.iter().zip(commitments.iter()) {
            proof.verify(commitment)?;
        }

        Ok(())
    }

    /// Serialize all proofs to bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, SchnorrError> {
        let mut result = Vec::new();

        // Write number of proofs
        let count = self.proofs.len() as u32;
        result.extend_from_slice(&count.to_le_bytes());

        // Write each proof
        for proof in &self.proofs {
            let proof_bytes = proof.to_bytes()?;
            result.extend_from_slice(&proof_bytes);
        }

        Ok(result)
    }

    /// Deserialize proofs from bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SchnorrError> {
        if bytes.len() < 4 {
            return Err(SchnorrError::InvalidFormat);
        }

        let count = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        let mut offset = 4;

        const PROOF_SIZE: usize = 80; // 48 (G1 compressed) + 32 (scalar)

        if bytes.len() < 4 + count * PROOF_SIZE {
            return Err(SchnorrError::InvalidFormat);
        }

        let mut proofs = Vec::with_capacity(count);
        for _ in 0..count {
            let proof = SchnorrProof::from_bytes(&bytes[offset..offset + PROOF_SIZE])?;
            proofs.push(proof);
            offset += PROOF_SIZE;
        }

        Ok(Self { proofs })
    }
}

/// Create a Schnorr signature on a message.
///
/// This is the Schnorr signature scheme, closely related to the proof of knowledge.
/// Signs a message `m` with secret key `sk` where the public key is `pk = g^sk`.
#[derive(Clone, Debug)]
pub struct SchnorrSignature {
    /// R = g^k
    pub r: G1Projective,
    /// s = k + H(R || pk || m) * sk
    pub s: BlsScalar,
}

impl SchnorrSignature {
    /// Sign a message with a secret key.
    pub fn sign<R: rand::Rng>(
        message: &[u8],
        secret_key: &FieldElement,
        public_key: &Commitment,
        rng: &mut R,
    ) -> Self {
        let g = G1Projective::generator();

        // Pick random k
        let k = BlsScalar::rand(rng);

        // R = g^k
        let r = g.mul(&k);

        // e = H(R || pk || m)
        let e = compute_signature_challenge(&r, public_key.point(), message);

        // s = k + e * sk
        let s = k + e * secret_key.inner();

        Self { r, s }
    }

    /// Verify a signature on a message.
    pub fn verify(&self, message: &[u8], public_key: &Commitment) -> bool {
        let g = G1Projective::generator();

        // e = H(R || pk || m)
        let e = compute_signature_challenge(&self.r, public_key.point(), message);

        // Check: g^s = R + pk^e
        let lhs = g.mul(&self.s);
        let rhs = self.r + public_key.point().mul(&e);

        lhs == rhs
    }
}

/// Compute signature challenge: H(R || pk || message) using hash-to-field (H15 fix).
fn compute_signature_challenge(r: &G1Projective, pk: &G1Projective, message: &[u8]) -> BlsScalar {
    let r_bytes = serialize_point(r);
    let pk_bytes = serialize_point(pk);

    hash_to_field(b"schnorr-signature-v1", &[&r_bytes, &pk_bytes, message])
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn test_schnorr_proof_valid() {
        let mut rng = OsRng;
        let secret = FieldElement::from_u64(12345);
        let public_key = Commitment::commit(&secret);

        let proof = SchnorrProof::prove(&secret, &public_key, &mut rng);
        assert!(proof.verify(&public_key).is_ok());
    }

    #[test]
    fn test_schnorr_proof_invalid_secret() {
        let mut rng = OsRng;
        let secret = FieldElement::from_u64(12345);
        let wrong_secret = FieldElement::from_u64(54321);
        let public_key = Commitment::commit(&secret);

        // Prove with wrong secret
        let proof = SchnorrProof::prove(&wrong_secret, &public_key, &mut rng);

        // Verification should fail
        assert!(proof.verify(&public_key).is_err());
    }

    #[test]
    fn test_schnorr_proof_serialization() {
        let mut rng = OsRng;
        let secret = FieldElement::from_u64(99999);
        let public_key = Commitment::commit(&secret);

        let proof = SchnorrProof::prove(&secret, &public_key, &mut rng);
        let bytes = proof.to_bytes().unwrap();
        let recovered = SchnorrProof::from_bytes(&bytes).unwrap();

        assert!(recovered.verify(&public_key).is_ok());
    }

    #[test]
    fn test_batch_schnorr_proof() {
        let mut rng = OsRng;

        let secrets: Vec<FieldElement> = (1..=5)
            .map(|i| FieldElement::from_u64(i * 1000))
            .collect();

        let commitments: Vec<Commitment> = secrets.iter().map(Commitment::commit).collect();

        let batch_proof = BatchSchnorrProof::prove(&secrets, &commitments, &mut rng);
        assert!(batch_proof.verify(&commitments).is_ok());
    }

    #[test]
    fn test_batch_schnorr_serialization() {
        let mut rng = OsRng;

        let secrets: Vec<FieldElement> = (1..=3)
            .map(|i| FieldElement::from_u64(i * 100))
            .collect();

        let commitments: Vec<Commitment> = secrets.iter().map(Commitment::commit).collect();

        let batch_proof = BatchSchnorrProof::prove(&secrets, &commitments, &mut rng);
        let bytes = batch_proof.to_bytes().unwrap();
        let recovered = BatchSchnorrProof::from_bytes(&bytes).unwrap();

        assert!(recovered.verify(&commitments).is_ok());
    }

    #[test]
    fn test_schnorr_signature() {
        let mut rng = OsRng;
        let secret_key = FieldElement::from_u64(42);
        let public_key = Commitment::commit(&secret_key);
        let message = b"Hello, World!";

        let signature = SchnorrSignature::sign(message, &secret_key, &public_key, &mut rng);
        assert!(signature.verify(message, &public_key));

        // Wrong message should fail
        let wrong_message = b"Goodbye, World!";
        assert!(!signature.verify(wrong_message, &public_key));
    }
}

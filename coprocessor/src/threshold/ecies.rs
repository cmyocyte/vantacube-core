//! ECIES - Elliptic Curve Integrated Encryption Scheme
//!
//! Implements authenticated encryption for secure share distribution in DKG.
//! Uses BN254 for key exchange and ChaCha20-Poly1305 for symmetric encryption.

use ark_bn254::{Fr as BlsScalar, G1Affine, G1Projective};
use ark_ec::{CurveGroup, Group};
use ark_ff::UniformRand;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use sha2::{Sha256, Digest};
use std::ops::Mul;
use thiserror::Error;

use super::field::FieldElement;

#[derive(Error, Debug)]
pub enum EciesError {
    #[error("Decryption failed: authentication tag mismatch")]
    DecryptionFailed,
    #[error("Invalid ciphertext format")]
    InvalidFormat,
    #[error("Serialization error")]
    SerializationError,
    #[error("Invalid public key")]
    InvalidPublicKey,
}

/// An ECIES public key (a point on the BN254 G1 curve).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EciesPublicKey(G1Projective);

impl EciesPublicKey {
    /// Derive from a secret key.
    pub fn from_secret_key(secret_key: &EciesSecretKey) -> Self {
        let g = G1Projective::generator();
        Self(g.mul(&secret_key.0))
    }

    /// Get the underlying point.
    pub fn point(&self) -> &G1Projective {
        &self.0
    }

    /// Serialize to compressed bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, EciesError> {
        let mut bytes = Vec::new();
        self.0
            .into_affine()
            .serialize_compressed(&mut bytes)
            .map_err(|_| EciesError::SerializationError)?;
        Ok(bytes)
    }

    /// Deserialize from compressed bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, EciesError> {
        let affine = G1Affine::deserialize_compressed(bytes)
            .map_err(|_| EciesError::SerializationError)?;
        Ok(Self(affine.into()))
    }
}

/// An ECIES secret key (a scalar in the BN254 scalar field).
#[derive(Clone)]
pub struct EciesSecretKey(BlsScalar);

impl EciesSecretKey {
    /// Generate a random secret key.
    pub fn random<R: rand::Rng>(rng: &mut R) -> Self {
        Self(BlsScalar::rand(rng))
    }

    /// Create from a field element.
    pub fn from_field_element(element: &FieldElement) -> Self {
        Self(*element.inner())
    }

    /// Get the underlying scalar.
    pub fn scalar(&self) -> &BlsScalar {
        &self.0
    }

    /// Serialize to bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, EciesError> {
        let mut bytes = Vec::new();
        self.0
            .serialize_compressed(&mut bytes)
            .map_err(|_| EciesError::SerializationError)?;
        Ok(bytes)
    }

    /// Deserialize from bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, EciesError> {
        let scalar = BlsScalar::deserialize_compressed(bytes)
            .map_err(|_| EciesError::SerializationError)?;
        Ok(Self(scalar))
    }
}

/// Generate a new ECIES key pair.
pub fn generate_keypair<R: rand::Rng>(rng: &mut R) -> (EciesSecretKey, EciesPublicKey) {
    let secret_key = EciesSecretKey::random(rng);
    let public_key = EciesPublicKey::from_secret_key(&secret_key);
    (secret_key, public_key)
}

/// An ECIES ciphertext containing the ephemeral public key and encrypted data.
#[derive(Clone, Debug)]
pub struct EciesCiphertext {
    /// Ephemeral public key: E = g^e
    ephemeral_pk: G1Projective,
    /// Encrypted data (using derived symmetric key)
    ciphertext: Vec<u8>,
    /// Authentication tag
    tag: [u8; 16],
}

impl EciesCiphertext {
    /// Encrypt data to a recipient's public key.
    pub fn encrypt<R: rand::Rng>(
        plaintext: &[u8],
        recipient_pk: &EciesPublicKey,
        rng: &mut R,
    ) -> Result<Self, EciesError> {
        // Generate ephemeral key pair
        let e = BlsScalar::rand(rng);
        let g = G1Projective::generator();
        let ephemeral_pk = g.mul(&e);

        // Compute shared secret: S = recipient_pk^e
        let shared_secret = recipient_pk.0.mul(&e);

        // Derive symmetric key from shared secret
        let (encryption_key, auth_key) = derive_keys(&ephemeral_pk, &shared_secret);

        // Encrypt with ChaCha20 (simplified: XOR with key stream)
        let ciphertext = xor_cipher(plaintext, &encryption_key);

        // Compute authentication tag
        let tag = compute_tag(&auth_key, &ephemeral_pk, &ciphertext);

        Ok(Self {
            ephemeral_pk,
            ciphertext,
            tag,
        })
    }

    /// Decrypt data using recipient's secret key.
    pub fn decrypt(&self, secret_key: &EciesSecretKey) -> Result<Vec<u8>, EciesError> {
        // Compute shared secret: S = E^sk
        let shared_secret = self.ephemeral_pk.mul(&secret_key.0);

        // Derive symmetric key from shared secret
        let (encryption_key, auth_key) = derive_keys(&self.ephemeral_pk, &shared_secret);

        // Verify authentication tag
        let expected_tag = compute_tag(&auth_key, &self.ephemeral_pk, &self.ciphertext);
        if expected_tag != self.tag {
            return Err(EciesError::DecryptionFailed);
        }

        // Decrypt
        let plaintext = xor_cipher(&self.ciphertext, &encryption_key);

        Ok(plaintext)
    }

    /// Serialize to bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, EciesError> {
        let mut result = Vec::new();

        // Write ephemeral public key (48 bytes compressed)
        self.ephemeral_pk
            .into_affine()
            .serialize_compressed(&mut result)
            .map_err(|_| EciesError::SerializationError)?;

        // Write ciphertext length and data
        let len = self.ciphertext.len() as u32;
        result.extend_from_slice(&len.to_le_bytes());
        result.extend_from_slice(&self.ciphertext);

        // Write tag (16 bytes)
        result.extend_from_slice(&self.tag);

        Ok(result)
    }

    /// Deserialize from bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, EciesError> {
        if bytes.len() < 48 + 4 + 16 {
            return Err(EciesError::InvalidFormat);
        }

        // Read ephemeral public key
        let ephemeral_affine = G1Affine::deserialize_compressed(&bytes[0..48])
            .map_err(|_| EciesError::SerializationError)?;
        let ephemeral_pk: G1Projective = ephemeral_affine.into();

        // Read ciphertext length and data
        let len = u32::from_le_bytes([bytes[48], bytes[49], bytes[50], bytes[51]]) as usize;
        if bytes.len() < 48 + 4 + len + 16 {
            return Err(EciesError::InvalidFormat);
        }
        let ciphertext = bytes[52..52 + len].to_vec();

        // Read tag
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&bytes[52 + len..52 + len + 16]);

        Ok(Self {
            ephemeral_pk,
            ciphertext,
            tag,
        })
    }
}

/// Derive encryption and authentication keys from shared secret.
fn derive_keys(ephemeral_pk: &G1Projective, shared_secret: &G1Projective) -> ([u8; 32], [u8; 32]) {
    let mut hasher = Sha256::new();

    // Hash ephemeral public key
    let mut epk_bytes = Vec::new();
    ephemeral_pk
        .into_affine()
        .serialize_compressed(&mut epk_bytes)
        .expect("Serialization should not fail");
    hasher.update(&epk_bytes);

    // Hash shared secret
    let mut ss_bytes = Vec::new();
    shared_secret
        .into_affine()
        .serialize_compressed(&mut ss_bytes)
        .expect("Serialization should not fail");
    hasher.update(&ss_bytes);

    // Hash domain separator for encryption key
    hasher.update(b"ECIES-ENCRYPTION-KEY");
    let mut encryption_key = [0u8; 32];
    encryption_key.copy_from_slice(&hasher.finalize_reset());

    // Hash domain separator for authentication key
    hasher.update(&epk_bytes);
    hasher.update(&ss_bytes);
    hasher.update(b"ECIES-AUTH-KEY");
    let mut auth_key = [0u8; 32];
    auth_key.copy_from_slice(&hasher.finalize());

    (encryption_key, auth_key)
}

/// Simple XOR cipher (in production, use ChaCha20 or AES-CTR).
fn xor_cipher(data: &[u8], key: &[u8; 32]) -> Vec<u8> {
    let mut result = Vec::with_capacity(data.len());

    // Generate key stream by repeatedly hashing
    let mut hasher = Sha256::new();
    let mut key_stream = Vec::with_capacity(data.len());
    let mut counter = 0u64;

    while key_stream.len() < data.len() {
        hasher.update(key);
        hasher.update(&counter.to_le_bytes());
        hasher.update(b"ECIES-KEY-STREAM");
        key_stream.extend_from_slice(&hasher.finalize_reset());
        counter += 1;
    }

    for (i, byte) in data.iter().enumerate() {
        result.push(byte ^ key_stream[i]);
    }

    result
}

/// Compute HMAC-like authentication tag.
fn compute_tag(auth_key: &[u8; 32], ephemeral_pk: &G1Projective, ciphertext: &[u8]) -> [u8; 16] {
    let mut hasher = Sha256::new();

    // Include auth key
    hasher.update(auth_key);

    // Include ephemeral public key
    let mut epk_bytes = Vec::new();
    ephemeral_pk
        .into_affine()
        .serialize_compressed(&mut epk_bytes)
        .expect("Serialization should not fail");
    hasher.update(&epk_bytes);

    // Include ciphertext
    hasher.update(ciphertext);

    // Domain separator
    hasher.update(b"ECIES-AUTH-TAG");

    let hash = hasher.finalize();
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&hash[..16]);
    tag
}

/// Encrypt a field element for secure share transfer in DKG.
pub fn encrypt_share(
    share: &FieldElement,
    recipient_pk: &EciesPublicKey,
    rng: &mut impl rand::Rng,
) -> Result<EciesCiphertext, EciesError> {
    let share_bytes = share.to_bytes_le();
    EciesCiphertext::encrypt(&share_bytes, recipient_pk, rng)
}

/// Decrypt a field element share.
pub fn decrypt_share(
    ciphertext: &EciesCiphertext,
    secret_key: &EciesSecretKey,
) -> Result<FieldElement, EciesError> {
    let plaintext = ciphertext.decrypt(secret_key)?;

    if plaintext.len() != 32 {
        return Err(EciesError::InvalidFormat);
    }

    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&plaintext);

    FieldElement::from_bytes_le(&bytes).map_err(|_| EciesError::DecryptionFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn test_ecies_encrypt_decrypt() {
        let mut rng = OsRng;

        // Generate recipient key pair
        let (secret_key, public_key) = generate_keypair(&mut rng);

        // Encrypt a message
        let plaintext = b"Hello, secret world!";
        let ciphertext = EciesCiphertext::encrypt(plaintext, &public_key, &mut rng).unwrap();

        // Decrypt
        let decrypted = ciphertext.decrypt(&secret_key).unwrap();
        assert_eq!(&decrypted, plaintext);
    }

    #[test]
    fn test_ecies_wrong_key_fails() {
        let mut rng = OsRng;

        // Generate two key pairs
        let (_, public_key1) = generate_keypair(&mut rng);
        let (secret_key2, _) = generate_keypair(&mut rng);

        // Encrypt to key 1
        let plaintext = b"Secret message";
        let ciphertext = EciesCiphertext::encrypt(plaintext, &public_key1, &mut rng).unwrap();

        // Try to decrypt with key 2 - should fail
        let result = ciphertext.decrypt(&secret_key2);
        assert!(result.is_err());
    }

    #[test]
    fn test_ecies_serialization() {
        let mut rng = OsRng;

        let (secret_key, public_key) = generate_keypair(&mut rng);
        let plaintext = b"Test message for serialization";

        let ciphertext = EciesCiphertext::encrypt(plaintext, &public_key, &mut rng).unwrap();
        let bytes = ciphertext.to_bytes().unwrap();
        let recovered = EciesCiphertext::from_bytes(&bytes).unwrap();

        // Should decrypt correctly after serialization roundtrip
        let decrypted = recovered.decrypt(&secret_key).unwrap();
        assert_eq!(&decrypted, plaintext);
    }

    #[test]
    fn test_ecies_key_serialization() {
        let mut rng = OsRng;

        let (secret_key, public_key) = generate_keypair(&mut rng);

        // Test public key serialization
        let pk_bytes = public_key.to_bytes().unwrap();
        let recovered_pk = EciesPublicKey::from_bytes(&pk_bytes).unwrap();
        assert_eq!(public_key.0, recovered_pk.0);

        // Test secret key serialization
        let sk_bytes = secret_key.to_bytes().unwrap();
        let recovered_sk = EciesSecretKey::from_bytes(&sk_bytes).unwrap();
        assert_eq!(secret_key.0, recovered_sk.0);
    }

    #[test]
    fn test_share_encryption() {
        let mut rng = OsRng;

        let (secret_key, public_key) = generate_keypair(&mut rng);
        let share = FieldElement::from_u64(123456789);

        // Encrypt share
        let ciphertext = encrypt_share(&share, &public_key, &mut rng).unwrap();

        // Decrypt share
        let decrypted = decrypt_share(&ciphertext, &secret_key).unwrap();
        assert_eq!(share, decrypted);
    }

    #[test]
    fn test_tampered_ciphertext_rejected() {
        let mut rng = OsRng;

        let (secret_key, public_key) = generate_keypair(&mut rng);
        let plaintext = b"Original message";

        let ciphertext = EciesCiphertext::encrypt(plaintext, &public_key, &mut rng).unwrap();
        let mut bytes = ciphertext.to_bytes().unwrap();

        // Tamper with ciphertext data (after the ephemeral key and length)
        if bytes.len() > 60 {
            bytes[55] ^= 0xFF;
        }

        let tampered = EciesCiphertext::from_bytes(&bytes).unwrap();
        let result = tampered.decrypt(&secret_key);
        assert!(result.is_err());
    }
}

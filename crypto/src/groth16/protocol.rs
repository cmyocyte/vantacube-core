// Groth16 Protocol Implementation
// Real BN254 pairing-based zkSNARK using arkworks
//
// This module provides:
// - Groth16 proof structure (128 bytes)
// - Verification key structure
// - Proving key structure
// - Setup ceremony (for key generation)
// - Prover (for generating proofs)
// - Verifier (for verifying proofs with pairing checks)
//
// BN254 is EVM-compatible via precompiles at 0x06/0x07/0x08 (EIP-196/197).

use ark_bn254::{Bn254, Fr, G1Affine, G2Affine};
use ark_ec::AffineRepr;
use ark_ff::{PrimeField, Zero};
use ark_groth16::{
    Groth16 as ArkGroth16,
    PreparedVerifyingKey,
    Proof as ArkProof,
    ProvingKey as ArkProvingKey,
    VerifyingKey as ArkVerifyingKey,
};
use ark_relations::r1cs::ConstraintSynthesizer;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_snark::SNARK;
use ark_std::rand::{rngs::StdRng, SeedableRng};

// Use explicit std Result to avoid conflict with anchor's Result type alias
type StdResult<T, E> = std::result::Result<T, E>;

#[cfg(feature = "anchor")]
use anchor_lang::prelude::*;

/// Size of a compressed G1 point in BN254
pub const G1_SIZE: usize = 32;

/// Size of a compressed G2 point in BN254
pub const G2_SIZE: usize = 64;

/// Groth16 Proof
/// Consists of three elliptic curve points: A (G1), B (G2), C (G1)
/// Total size: 32 + 64 + 32 = 128 bytes compressed (BN254)
#[derive(Clone, Debug)]
pub struct Groth16Proof {
    /// π_A - Proof element A (G1 point)
    pub a: G1Affine,

    /// π_B - Proof element B (G2 point)
    pub b: G2Affine,

    /// π_C - Proof element C (G1 point)
    pub c: G1Affine,
}

impl Groth16Proof {
    /// Size of a Groth16 proof in bytes (compressed)
    pub const SIZE: usize = G1_SIZE + G2_SIZE + G1_SIZE; // 128 bytes (BN254)

    /// Create a zero proof (identity elements)
    pub fn zero() -> Self {
        Self {
            a: G1Affine::identity(),
            b: G2Affine::identity(),
            c: G1Affine::identity(),
        }
    }

    /// Serialize to compressed bytes (128 bytes for BN254)
    pub fn to_bytes(&self) -> [u8; 128] {
        let mut bytes = [0u8; 128];

        self.a.serialize_compressed(&mut bytes[0..G1_SIZE]).expect("G1 serialization failed");
        self.b.serialize_compressed(&mut bytes[G1_SIZE..G1_SIZE + G2_SIZE]).expect("G2 serialization failed");
        self.c.serialize_compressed(&mut bytes[G1_SIZE + G2_SIZE..Self::SIZE]).expect("G1 serialization failed");

        bytes
    }

    /// Deserialize from compressed bytes (128 bytes for BN254)
    pub fn from_bytes(bytes: &[u8; 128]) -> StdResult<Self, ProofError> {
        let a = G1Affine::deserialize_compressed(&bytes[0..G1_SIZE])
            .map_err(|_| ProofError::InvalidG1Point)?;
        let b = G2Affine::deserialize_compressed(&bytes[G1_SIZE..G1_SIZE + G2_SIZE])
            .map_err(|_| ProofError::InvalidG2Point)?;
        let c = G1Affine::deserialize_compressed(&bytes[G1_SIZE + G2_SIZE..Self::SIZE])
            .map_err(|_| ProofError::InvalidG1Point)?;

        Ok(Self { a, b, c })
    }

    /// Convert to arkworks proof type
    pub fn to_ark_proof(&self) -> ArkProof<Bn254> {
        ArkProof {
            a: self.a.into(),
            b: self.b.into(),
            c: self.c.into(),
        }
    }

    /// Convert from arkworks proof type
    pub fn from_ark_proof(proof: &ArkProof<Bn254>) -> Self {
        Self {
            a: proof.a.into(),
            b: proof.b.into(),
            c: proof.c.into(),
        }
    }

    /// Check if proof is the identity (invalid)
    pub fn is_zero(&self) -> bool {
        self.a.is_zero() && self.b.is_zero() && self.c.is_zero()
    }
}

// Anchor serialization
#[cfg(feature = "anchor")]
impl anchor_lang::AnchorSerialize for Groth16Proof {
    fn serialize<W: std::io::Write>(&self, writer: &mut W) -> std::io::Result<()> {
        let bytes = self.to_bytes();
        writer.write_all(&bytes)
    }
}

#[cfg(feature = "anchor")]
impl anchor_lang::AnchorDeserialize for Groth16Proof {
    fn deserialize(buf: &mut &[u8]) -> std::io::Result<Self> {
        if buf.len() < Self::SIZE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Buffer too small for Groth16Proof",
            ));
        }
        let mut bytes = [0u8; 128];
        bytes.copy_from_slice(&buf[..Self::SIZE]);
        *buf = &buf[Self::SIZE..];

        Self::from_bytes(&bytes).map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{:?}", e))
        })
    }

    fn deserialize_reader<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
        let mut bytes = [0u8; 128];
        reader.read_exact(&mut bytes)?;

        Self::from_bytes(&bytes).map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{:?}", e))
        })
    }
}

/// Verification Key for Groth16
/// Used to verify proofs (can be made public)
#[derive(Clone, Debug)]
pub struct VerificationKey {
    /// The prepared verification key (preprocessed for faster verification)
    inner: PreparedVerifyingKey<Bn254>,
    /// Original verification key (for serialization)
    raw: ArkVerifyingKey<Bn254>,
}

impl VerificationKey {
    /// Create from arkworks verification key
    pub fn from_ark_vk(vk: ArkVerifyingKey<Bn254>) -> StdResult<Self, ProofError> {
        let inner = ArkGroth16::<Bn254>::process_vk(&vk)
            .map_err(|_| ProofError::InvalidVerificationKey)?;
        Ok(Self { inner, raw: vk })
    }

    /// Serialize to bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        self.raw.serialize_compressed(&mut bytes).expect("VK serialization failed");
        bytes
    }

    /// Deserialize from bytes with validation (C8, H27 fix)
    ///
    /// Validates:
    /// - Bytes deserialize to a valid arkworks VerifyingKey
    /// - gamma_abc_g1 is non-empty (at least 1 element for the constant term)
    /// - Key points are not identity (degenerate key detection)
    /// - process_vk succeeds (pairing precomputation)
    pub fn from_bytes(bytes: &[u8]) -> StdResult<Self, ProofError> {
        let raw = ArkVerifyingKey::<Bn254>::deserialize_compressed(bytes)
            .map_err(|_| ProofError::InvalidVerificationKey)?;

        // Validate gamma_abc_g1 is non-empty (must have at least the constant term)
        if raw.gamma_abc_g1.is_empty() {
            return Err(ProofError::InvalidVerificationKey);
        }

        // Validate key points are not identity (degenerate key)
        if raw.alpha_g1.is_zero() || raw.beta_g2.is_zero()
            || raw.gamma_g2.is_zero() || raw.delta_g2.is_zero()
        {
            return Err(ProofError::InvalidVerificationKey);
        }

        Self::from_ark_vk(raw)
    }

    /// Deserialize from bytes and validate against expected public input count
    ///
    /// Use this when the expected number of public inputs is known at the call site.
    pub fn from_bytes_with_input_count(
        bytes: &[u8],
        expected_public_inputs: usize,
    ) -> StdResult<Self, ProofError> {
        let vk = Self::from_bytes(bytes)?;
        if vk.num_public_inputs() != expected_public_inputs {
            return Err(ProofError::PublicInputMismatch);
        }
        Ok(vk)
    }

    /// Estimated size for a verification key with n public inputs
    pub fn estimated_size(n_public: usize) -> usize {
        // alpha_g1: G1_SIZE, beta_g2: G2_SIZE, gamma_g2: G2_SIZE, delta_g2: G2_SIZE
        // gamma_abc_g1: (n_public + 1) * G1_SIZE
        G1_SIZE + G2_SIZE + G2_SIZE + G2_SIZE + 4 + ((n_public + 1) * G1_SIZE)
    }

    /// Get the number of public inputs this key expects
    pub fn num_public_inputs(&self) -> usize {
        self.raw.gamma_abc_g1.len() - 1
    }
}

/// Proving Key for Groth16
/// Used to generate proofs (should be kept secret or distributed)
#[derive(Clone)]
pub struct ProvingKey {
    inner: ArkProvingKey<Bn254>,
}

impl ProvingKey {
    /// Create from arkworks proving key
    pub fn from_ark_pk(pk: ArkProvingKey<Bn254>) -> Self {
        Self { inner: pk }
    }

    /// Get the inner arkworks proving key
    pub fn inner(&self) -> &ArkProvingKey<Bn254> {
        &self.inner
    }

    /// Serialize to bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        self.inner.serialize_compressed(&mut bytes).expect("PK serialization failed");
        bytes
    }

    /// Deserialize from bytes
    pub fn from_bytes(bytes: &[u8]) -> StdResult<Self, ProofError> {
        let inner = ArkProvingKey::<Bn254>::deserialize_compressed(bytes)
            .map_err(|_| ProofError::InvalidProvingKey)?;
        Ok(Self { inner })
    }

    /// Get the verification key from this proving key
    pub fn verification_key(&self) -> VerificationKey {
        VerificationKey::from_ark_vk(self.inner.vk.clone())
            .expect("VK extraction failed")
    }
}

/// Trusted Setup
/// Generates proving and verification keys for a circuit
pub struct Setup;

impl Setup {
    /// Perform trusted setup for a circuit using a seed
    ///
    /// WARNING: In production, use MPC (Multi-Party Computation) ceremony
    /// This deterministic setup is for testing/development only
    pub fn setup_with_seed<C: ConstraintSynthesizer<Fr>>(
        circuit: C,
        seed: [u8; 32],
    ) -> StdResult<(ProvingKey, VerificationKey), ProofError> {
        let mut rng = StdRng::from_seed(seed);
        Self::setup_with_rng(circuit, &mut rng)
    }

    /// Perform trusted setup for a circuit using a random number generator
    pub fn setup_with_rng<C: ConstraintSynthesizer<Fr>, R: ark_std::rand::RngCore + ark_std::rand::CryptoRng>(
        circuit: C,
        rng: &mut R,
    ) -> StdResult<(ProvingKey, VerificationKey), ProofError> {
        let (pk, vk) = ArkGroth16::<Bn254>::circuit_specific_setup(circuit, rng)
            .map_err(|_| ProofError::SetupFailed)?;

        let proving_key = ProvingKey::from_ark_pk(pk);
        let verification_key = VerificationKey::from_ark_vk(vk)?;

        Ok((proving_key, verification_key))
    }

    // NOTE: random_setup() was removed because OsRng is not available in
    // the Solana BPF/SBF environment. Use setup_with_rng() and provide
    // your own CryptoRng source (e.g., OsRng from the caller's environment).

    /// Generate deterministic setup for testing only.
    ///
    /// Uses a fixed seed for reproducible tests. MUST NOT be used in production.
    #[cfg(test)]
    pub fn test_setup<C: ConstraintSynthesizer<Fr>>(
        circuit: C,
    ) -> StdResult<(ProvingKey, VerificationKey), ProofError> {
        let test_seed: [u8; 32] = [
            0x59, 0x62, 0xbe, 0x5d, 0x76, 0x3d, 0x31, 0x8d,
            0x17, 0xdb, 0x37, 0x32, 0x54, 0x06, 0xbc, 0xe5,
            0x5b, 0xb6, 0x25, 0x5d, 0xc0, 0x88, 0x80, 0x61,
            0x14, 0x4c, 0xab, 0x12, 0x03, 0x03, 0xcd, 0x86,
        ];
        let mut rng = StdRng::from_seed(test_seed);
        Self::setup_with_rng(circuit, &mut rng)
    }
}

/// Prover
/// Generates Groth16 proofs for a circuit
pub struct Prover;

impl Prover {
    /// Generate a proof for a circuit with a specific seed
    pub fn prove_with_seed<C: ConstraintSynthesizer<Fr>>(
        circuit: C,
        proving_key: &ProvingKey,
        seed: [u8; 32],
    ) -> StdResult<Groth16Proof, ProofError> {
        let mut rng = StdRng::from_seed(seed);
        Self::prove_with_rng(circuit, proving_key, &mut rng)
    }

    /// Generate a proof for a circuit with a random number generator
    pub fn prove_with_rng<C: ConstraintSynthesizer<Fr>, R: ark_std::rand::RngCore + ark_std::rand::CryptoRng>(
        circuit: C,
        proving_key: &ProvingKey,
        rng: &mut R,
    ) -> StdResult<Groth16Proof, ProofError> {
        let ark_proof = ArkGroth16::<Bn254>::prove(&proving_key.inner, circuit, rng)
            .map_err(|_| ProofError::ProvingFailed)?;

        Ok(Groth16Proof::from_ark_proof(&ark_proof))
    }

    // NOTE: prove() convenience method was removed because OsRng is not
    // available in the Solana BPF/SBF environment. Use prove_with_rng()
    // and provide your own CryptoRng source (C4 fix: caller must ensure
    // cryptographically secure randomness for proof blinding factors).
}

/// Verifier
/// Verifies Groth16 proofs
pub struct Verifier;

impl Verifier {
    /// Verify a Groth16 proof against public inputs
    ///
    /// # Arguments
    /// * `proof` - The Groth16 proof to verify
    /// * `vk` - The verification key
    /// * `public_inputs` - The public inputs as field elements
    ///
    /// # Returns
    /// `Ok(true)` if the proof is valid, `Ok(false)` if invalid, `Err` on error
    pub fn verify(
        proof: &Groth16Proof,
        vk: &VerificationKey,
        public_inputs: &[Fr],
    ) -> StdResult<bool, ProofError> {
        // Check proof is not identity
        if proof.is_zero() {
            return Err(ProofError::InvalidProof);
        }

        // Check public inputs count matches verification key
        if public_inputs.len() != vk.num_public_inputs() {
            return Err(ProofError::PublicInputMismatch);
        }

        let ark_proof = proof.to_ark_proof();

        let result = ArkGroth16::<Bn254>::verify_with_processed_vk(
            &vk.inner,
            public_inputs,
            &ark_proof,
        ).map_err(|_| ProofError::VerificationFailed)?;

        Ok(result)
    }

    /// Verify a proof from raw bytes
    pub fn verify_from_bytes(
        proof_bytes: &[u8; 128],
        vk_bytes: &[u8],
        public_input_bytes: &[[u8; 32]],
    ) -> StdResult<bool, ProofError> {
        let proof = Groth16Proof::from_bytes(proof_bytes)?;
        let vk = VerificationKey::from_bytes(vk_bytes)?;

        let public_inputs: Vec<Fr> = public_input_bytes
            .iter()
            .map(|bytes| Fr::from_le_bytes_mod_order(bytes))
            .collect();

        Self::verify(&proof, &vk, &public_inputs)
    }
}

/// Error types for Groth16 operations
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofError {
    InvalidProof,
    InvalidG1Point,
    InvalidG2Point,
    InvalidVerificationKey,
    InvalidProvingKey,
    SetupFailed,
    ProvingFailed,
    VerificationFailed,
    PublicInputMismatch,
    SerializationError,
}

impl std::fmt::Display for ProofError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProofError::InvalidProof => write!(f, "Invalid proof"),
            ProofError::InvalidG1Point => write!(f, "Invalid G1 point"),
            ProofError::InvalidG2Point => write!(f, "Invalid G2 point"),
            ProofError::InvalidVerificationKey => write!(f, "Invalid verification key"),
            ProofError::InvalidProvingKey => write!(f, "Invalid proving key"),
            ProofError::SetupFailed => write!(f, "Setup failed"),
            ProofError::ProvingFailed => write!(f, "Proving failed"),
            ProofError::VerificationFailed => write!(f, "Verification failed"),
            ProofError::PublicInputMismatch => write!(f, "Public input count mismatch"),
            ProofError::SerializationError => write!(f, "Serialization error"),
        }
    }
}

impl std::error::Error for ProofError {}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
    use ark_r1cs_std::prelude::*;
    use ark_r1cs_std::fields::fp::FpVar;

    /// Simple test circuit: prove knowledge of x such that x * x = public_input
    #[derive(Clone)]
    struct SquareCircuit {
        /// Private witness: x
        x: Option<Fr>,
        /// Public input: x^2
        x_squared: Option<Fr>,
    }

    impl ConstraintSynthesizer<Fr> for SquareCircuit {
        fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> std::result::Result<(), SynthesisError> {
            // Allocate private witness x
            let x = FpVar::<Fr>::new_witness(cs.clone(), || {
                self.x.ok_or(SynthesisError::AssignmentMissing)
            })?;

            // Allocate public input x^2
            let x_squared = FpVar::<Fr>::new_input(cs.clone(), || {
                self.x_squared.ok_or(SynthesisError::AssignmentMissing)
            })?;

            // Constraint: x * x = x_squared
            let computed = &x * &x;
            computed.enforce_equal(&x_squared)?;

            Ok(())
        }
    }

    #[test]
    fn test_proof_size() {
        assert_eq!(Groth16Proof::SIZE, 128);
    }

    #[test]
    fn test_proof_serialization_roundtrip() {
        // Create a dummy proof (zero proof)
        let proof = Groth16Proof::zero();
        let bytes = proof.to_bytes();

        // Deserialize
        let recovered = Groth16Proof::from_bytes(&bytes).unwrap();

        assert_eq!(proof.a, recovered.a);
        assert_eq!(proof.b, recovered.b);
        assert_eq!(proof.c, recovered.c);
    }

    #[test]
    fn test_setup_and_verify() {
        // Setup phase
        let empty_circuit = SquareCircuit {
            x: None,
            x_squared: None,
        };

        let seed = [0u8; 32];
        let (pk, vk) = Setup::setup_with_seed(empty_circuit, seed).unwrap();

        // Prove phase: x = 3, x^2 = 9
        let x = Fr::from(3u64);
        let x_squared = Fr::from(9u64);

        let circuit = SquareCircuit {
            x: Some(x),
            x_squared: Some(x_squared),
        };

        let proof = Prover::prove_with_seed(circuit, &pk, seed).unwrap();

        // Verify phase
        let public_inputs = vec![x_squared];
        let is_valid = Verifier::verify(&proof, &vk, &public_inputs).unwrap();

        assert!(is_valid, "Valid proof should verify");
    }

    #[test]
    fn test_invalid_proof_fails() {
        // Setup
        let empty_circuit = SquareCircuit {
            x: None,
            x_squared: None,
        };

        let seed = [0u8; 32];
        let (pk, vk) = Setup::setup_with_seed(empty_circuit, seed).unwrap();

        // Prove: x = 3, x^2 = 9
        let circuit = SquareCircuit {
            x: Some(Fr::from(3u64)),
            x_squared: Some(Fr::from(9u64)),
        };

        let proof = Prover::prove_with_seed(circuit, &pk, seed).unwrap();

        // Try to verify with WRONG public input (10 instead of 9)
        let wrong_inputs = vec![Fr::from(10u64)];
        let is_valid = Verifier::verify(&proof, &vk, &wrong_inputs).unwrap();

        assert!(!is_valid, "Proof with wrong public input should fail");
    }

    #[test]
    fn test_vk_serialization() {
        let empty_circuit = SquareCircuit {
            x: None,
            x_squared: None,
        };

        let seed = [0u8; 32];
        let (_pk, vk) = Setup::setup_with_seed(empty_circuit, seed).unwrap();

        // Serialize
        let vk_bytes = vk.to_bytes();

        // Deserialize
        let vk_recovered = VerificationKey::from_bytes(&vk_bytes).unwrap();

        assert_eq!(vk.num_public_inputs(), vk_recovered.num_public_inputs());
    }

    #[test]
    fn test_pk_serialization() {
        let empty_circuit = SquareCircuit {
            x: None,
            x_squared: None,
        };

        let seed = [0u8; 32];
        let (pk, _vk) = Setup::setup_with_seed(empty_circuit, seed).unwrap();

        // Serialize
        let pk_bytes = pk.to_bytes();

        // Deserialize
        let pk_recovered = ProvingKey::from_bytes(&pk_bytes).unwrap();

        // Verify we can still use the recovered key
        let circuit = SquareCircuit {
            x: Some(Fr::from(5u64)),
            x_squared: Some(Fr::from(25u64)),
        };

        let proof = Prover::prove_with_seed(circuit, &pk_recovered, seed).unwrap();
        assert!(!proof.is_zero());
    }
}

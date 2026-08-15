// BFV add_plain Circuit
//
// Groth16 circuit proving correct execution of BFV `add_plain` operation.
// This is the atomic building block for verifiable FHE (ZK-FHE): if we can
// prove add_plain, we can compose proofs of the entire clearing pipeline.
//
// What this proves:
// Given committed input ciphertext c0 and output ciphertext c0':
//   c0'[0] ≡ c0[0] + delta * m (mod q)   — slot 0 updated
//   c0'[i] = c0[i]                        — all other slots unchanged
//
// Where:
//   q = ciphertext modulus
//   p = plaintext modulus (786,433 in production)
//   delta = floor(q / p) = BFV encoding scale factor
//   m = plaintext scalar being added
//
// PUBLIC INPUTS (3 field elements):
//   1. commitment_in  — MiMC hash of input c0 coefficients
//   2. commitment_out — MiMC hash of output c0 coefficients
//   3. plaintext      — the scalar value m
//
// WITNESS (private):
//   - c0_in[0..N]  — input ciphertext c0 polynomial coefficients
//   - c0_out[0..N] — output ciphertext c0 polynomial coefficients
//   - overflow      — boolean: whether (c0[0] + delta*m) >= q
//
// Constraint count (approximate):
//   2 × MiMC(N elements) + 1 modular add + (N-1) equalities + 1 boolean
//   N=64:  ~46,658 constraints → proves in ~1-2 seconds
//   N=128: ~93,314 constraints → proves in ~3-5 seconds
//   N=256: ~186,626 constraints → proves in ~8-15 seconds
//
// NOTE: This prototype works in coefficient form. The GPU stores ciphertexts
// in NTT form, so production would either (a) prove an INTT step, or
// (b) commit to NTT-form coefficients and prove add_plain in NTT domain
// (which is still per-coefficient addition). Path (b) avoids the O(N log N)
// NTT circuit cost entirely.

use ark_bn254::Fr;
use ark_ff::PrimeField;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use ark_r1cs_std::prelude::*;
use ark_r1cs_std::fields::fp::FpVar;

use super::gadgets::{mimc_round_constants, mimc_sponge_var, mimc_sponge_native, Gadgets};

/// BFV add_plain circuit.
///
/// Proves that output ciphertext c0' was correctly computed from input c0
/// by adding an encoded plaintext scalar m:
///   c0'[0] = (c0[0] + delta * m) mod q
///   c0'[i] = c0[i]  for i > 0
#[derive(Clone)]
pub struct BfvAddPlainCircuit {
    /// Polynomial degree (number of coefficients)
    pub n: usize,
    /// Ciphertext modulus q
    pub modulus: u64,
    /// BFV encoding scale: floor(q / p)
    pub delta: u64,

    // Public inputs
    pub commitment_in: Option<Fr>,
    pub commitment_out: Option<Fr>,
    pub plaintext_public: Option<u64>,

    // Private witness
    pub c0_in: Option<Vec<u64>>,
    pub c0_out: Option<Vec<u64>>,
    pub overflow: Option<bool>,
}

impl BfvAddPlainCircuit {
    /// Create an empty circuit for setup (key generation).
    /// Parameters (n, modulus, delta) must be fixed at setup time since they
    /// determine the constraint structure.
    pub fn empty(n: usize, modulus: u64, delta: u64) -> Self {
        Self {
            n,
            modulus,
            delta,
            commitment_in: None,
            commitment_out: None,
            plaintext_public: None,
            c0_in: None,
            c0_out: None,
            overflow: None,
        }
    }

    /// Create a circuit with full witness for proving.
    ///
    /// Automatically computes the overflow witness from the inputs.
    /// Panics if c0_in/c0_out lengths don't match n.
    pub fn new(
        n: usize,
        modulus: u64,
        delta: u64,
        c0_in: Vec<u64>,
        c0_out: Vec<u64>,
        plaintext: u64,
        commitment_in: Fr,
        commitment_out: Fr,
    ) -> Self {
        assert_eq!(c0_in.len(), n, "c0_in length must equal n");
        assert_eq!(c0_out.len(), n, "c0_out length must equal n");

        // Compute overflow: does (c0_in[0] + delta * plaintext) >= modulus?
        // Use u128 to avoid overflow in intermediate computation
        let encoded_slot0 = (delta as u128) * (plaintext as u128);
        let sum = (c0_in[0] as u128) + encoded_slot0;
        let overflow = sum >= (modulus as u128);

        Self {
            n,
            modulus,
            delta,
            commitment_in: Some(commitment_in),
            commitment_out: Some(commitment_out),
            plaintext_public: Some(plaintext),
            c0_in: Some(c0_in),
            c0_out: Some(c0_out),
            overflow: Some(overflow),
        }
    }
}

/// Compute MiMC commitment over a vector of u64 coefficients (native, off-chain).
///
/// Each coefficient is mapped to an Fr field element before hashing.
/// This function MUST match the in-circuit computation for proofs to verify.
pub fn coefficient_commitment(coeffs: &[u64]) -> Fr {
    let rc = mimc_round_constants();
    let inputs: Vec<Fr> = coeffs.iter().map(|&c| Fr::from(c)).collect();
    mimc_sponge_native(&inputs, &rc)
}

/// Compute Merkle root commitment over a vector of u64 coefficients (native, off-chain).
///
/// Builds a binary MiMC Merkle tree and returns only the root.
/// This MUST match the in-circuit Merkle path verification for proofs to verify.
pub fn merkle_coefficient_commitment(coeffs: &[u64]) -> Fr {
    let (root, _) = Gadgets::build_coefficient_merkle_tree(coeffs);
    root
}

// ============================================================================
// BfvAddPlainMerkleCircuit — O(log N) Merkle commitment variant
// ============================================================================
//
// Instead of hashing ALL N coefficients through a sponge (O(N) = ~12M constraints
// at N=16384), this circuit commits via a Merkle tree and verifies only ONE leaf
// update. Since add_plain only modifies coefficient 0, we prove:
//
//   1. Old leaf c0_in[0] opens to merkle_root_in via siblings
//   2. New leaf c0_out[0] opens to merkle_root_out via SAME siblings
//   3. c0_out[0] = (c0_in[0] + delta * plaintext) mod q
//
// Constraint count: 2 × depth × 728 + ~5 ≈ 20K at N=16384 (depth=14)
// This is a 587x improvement over the sponge approach.

/// BFV add_plain circuit with Merkle tree commitments.
///
/// Proves correct execution of BFV `add_plain` using O(log N) constraints
/// by verifying a single Merkle leaf update instead of hashing all N coefficients.
#[derive(Clone)]
pub struct BfvAddPlainMerkleCircuit {
    /// Polynomial degree (determines Merkle tree depth = log2(n))
    pub n: usize,
    /// Ciphertext modulus q
    pub modulus: u64,
    /// BFV encoding scale: floor(q / p)
    pub delta: u64,

    // Public inputs
    pub merkle_root_in: Option<Fr>,
    pub merkle_root_out: Option<Fr>,
    pub plaintext_public: Option<u64>,

    // Private witness
    pub c0_in_0: Option<u64>,       // input coefficient at slot 0
    pub c0_out_0: Option<u64>,      // output coefficient at slot 0
    pub siblings: Option<Vec<Fr>>,  // Merkle path siblings (length = log2(n))
    pub overflow: Option<bool>,     // whether slot-0 addition wraps mod q
}

impl BfvAddPlainMerkleCircuit {
    /// Create an empty circuit for setup (key generation).
    pub fn empty(n: usize, modulus: u64, delta: u64) -> Self {
        assert!(n >= 2 && n.is_power_of_two(), "N must be power of 2 and >= 2");
        Self {
            n,
            modulus,
            delta,
            merkle_root_in: None,
            merkle_root_out: None,
            plaintext_public: None,
            c0_in_0: None,
            c0_out_0: None,
            siblings: None,
            overflow: None,
        }
    }

    /// Create a circuit with full witness for proving.
    ///
    /// Automatically computes overflow, Merkle roots, and path siblings.
    pub fn new(
        n: usize,
        modulus: u64,
        delta: u64,
        c0_in: &[u64],
        c0_out: &[u64],
        plaintext: u64,
    ) -> Self {
        assert_eq!(c0_in.len(), n);
        assert_eq!(c0_out.len(), n);
        assert!(n >= 2 && n.is_power_of_two());

        // Compute overflow witness
        let encoded_slot0 = (delta as u128) * (plaintext as u128);
        let sum = (c0_in[0] as u128) + encoded_slot0;
        let overflow = sum >= (modulus as u128);

        // Build Merkle trees and extract paths
        let (root_in, tree_in) = Gadgets::build_coefficient_merkle_tree(c0_in);
        let (root_out, _tree_out) = Gadgets::build_coefficient_merkle_tree(c0_out);
        let siblings = Gadgets::merkle_path_siblings(&tree_in, 0, n);

        Self {
            n,
            modulus,
            delta,
            merkle_root_in: Some(root_in),
            merkle_root_out: Some(root_out),
            plaintext_public: Some(plaintext),
            c0_in_0: Some(c0_in[0]),
            c0_out_0: Some(c0_out[0]),
            siblings: Some(siblings),
            overflow: Some(overflow),
        }
    }
}

impl ConstraintSynthesizer<Fr> for BfvAddPlainMerkleCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let depth = self.n.trailing_zeros() as usize;
        let q = Fr::from(self.modulus);
        let delta_fr = Fr::from(self.delta);

        // === Allocate public inputs (3 field elements) ===

        let merkle_root_in_var = FpVar::<Fr>::new_input(cs.clone(), || {
            Ok(self.merkle_root_in.unwrap_or(Fr::from(0u64)))
        })?;

        let merkle_root_out_var = FpVar::<Fr>::new_input(cs.clone(), || {
            Ok(self.merkle_root_out.unwrap_or(Fr::from(0u64)))
        })?;

        let plaintext_var = FpVar::<Fr>::new_input(cs.clone(), || {
            Ok(Fr::from(self.plaintext_public.unwrap_or(0)))
        })?;

        // === Allocate private witness ===

        let c0_in_0_var = FpVar::<Fr>::new_witness(cs.clone(), || {
            Ok(Fr::from(self.c0_in_0.unwrap_or(0)))
        })?;

        let c0_out_0_var = FpVar::<Fr>::new_witness(cs.clone(), || {
            Ok(Fr::from(self.c0_out_0.unwrap_or(0)))
        })?;

        let default_siblings = vec![Fr::from(0u64); depth];
        let sibling_vals = self.siblings.as_ref().unwrap_or(&default_siblings);
        let sibling_vars: Vec<FpVar<Fr>> = (0..depth)
            .map(|i| {
                FpVar::<Fr>::new_witness(cs.clone(), || {
                    Ok(sibling_vals[i])
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        let overflow_var = Boolean::<Fr>::new_witness(cs.clone(), || {
            Ok(self.overflow.unwrap_or(false))
        })?;

        // === MiMC round constants ===

        let rc_native = mimc_round_constants();
        let rc_vars: Vec<FpVar<Fr>> = rc_native.iter()
            .map(|c| FpVar::constant(*c))
            .collect();

        // === Constraint 1: Verify c0_in[0] opens to merkle_root_in ===
        //
        // Leaf index = 0, so at every level current is the LEFT child.
        // parent = MiMC_sponge(current, sibling)

        let mut current_in = c0_in_0_var.clone();
        for k in 0..depth {
            current_in = mimc_sponge_var(&[current_in, sibling_vars[k].clone()], &rc_vars)?;
        }
        current_in.enforce_equal(&merkle_root_in_var)?;

        // === Constraint 2: Verify c0_out[0] opens to merkle_root_out ===
        //
        // Uses the SAME siblings — since add_plain only modifies leaf 0,
        // all other subtrees are unchanged, so siblings are identical.

        let mut current_out = c0_out_0_var.clone();
        for k in 0..depth {
            current_out = mimc_sponge_var(&[current_out, sibling_vars[k].clone()], &rc_vars)?;
        }
        current_out.enforce_equal(&merkle_root_out_var)?;

        // === Constraint 3: Slot 0 modular addition ===
        //
        // c0_out[0] + overflow * q = c0_in[0] + delta * plaintext
        // (same as sponge circuit)

        let delta_m = &FpVar::constant(delta_fr) * &plaintext_var;
        let overflow_fp = FpVar::<Fr>::from(overflow_var);
        let lhs = &c0_out_0_var + &overflow_fp * FpVar::constant(q);
        let rhs = &c0_in_0_var + &delta_m;
        lhs.enforce_equal(&rhs)?;

        Ok(())
    }
}

impl ConstraintSynthesizer<Fr> for BfvAddPlainCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let n = self.n;
        let q = Fr::from(self.modulus);
        let delta_fr = Fr::from(self.delta);

        // === Allocate public inputs (3 field elements) ===
        // Order: commitment_in, commitment_out, plaintext

        let commitment_in_var = FpVar::<Fr>::new_input(cs.clone(), || {
            Ok(self.commitment_in.unwrap_or(Fr::from(0u64)))
        })?;

        let commitment_out_var = FpVar::<Fr>::new_input(cs.clone(), || {
            Ok(self.commitment_out.unwrap_or(Fr::from(0u64)))
        })?;

        let plaintext_var = FpVar::<Fr>::new_input(cs.clone(), || {
            Ok(Fr::from(self.plaintext_public.unwrap_or(0)))
        })?;

        // === Allocate private witness: c0_in coefficients ===

        let c0_in_default = vec![0u64; n];
        let c0_in_vals = self.c0_in.as_ref().unwrap_or(&c0_in_default);
        let c0_in_vars: Vec<FpVar<Fr>> = (0..n)
            .map(|i| {
                FpVar::<Fr>::new_witness(cs.clone(), || {
                    Ok(Fr::from(c0_in_vals[i]))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        // === Allocate private witness: c0_out coefficients ===

        let c0_out_default = vec![0u64; n];
        let c0_out_vals = self.c0_out.as_ref().unwrap_or(&c0_out_default);
        let c0_out_vars: Vec<FpVar<Fr>> = (0..n)
            .map(|i| {
                FpVar::<Fr>::new_witness(cs.clone(), || {
                    Ok(Fr::from(c0_out_vals[i]))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        // === Allocate overflow witness (boolean) ===
        // This is 0 or 1, indicating whether the slot-0 addition wraps mod q.

        let overflow_var = Boolean::<Fr>::new_witness(cs.clone(), || {
            Ok(self.overflow.unwrap_or(false))
        })?;

        // === MiMC round constants (allocated as circuit constants) ===

        let rc_native = mimc_round_constants();
        let rc_vars: Vec<FpVar<Fr>> = rc_native.iter()
            .map(|c| FpVar::constant(*c))
            .collect();

        // === Constraint 1: commitment_in == MiMC(c0_in[0], ..., c0_in[N-1]) ===

        let computed_commitment_in = mimc_sponge_var(&c0_in_vars, &rc_vars)?;
        commitment_in_var.enforce_equal(&computed_commitment_in)?;

        // === Constraint 2: commitment_out == MiMC(c0_out[0], ..., c0_out[N-1]) ===

        let computed_commitment_out = mimc_sponge_var(&c0_out_vars, &rc_vars)?;
        commitment_out_var.enforce_equal(&computed_commitment_out)?;

        // === Constraint 3: Slot 0 modular addition ===
        //
        // BFV add_plain(c, m): c0'[0] = (c0[0] + delta * m) mod q
        //
        // In Fr arithmetic (field >> q), this becomes:
        //   c0_out[0] + overflow * q = c0_in[0] + delta * m
        //
        // Where overflow ∈ {0, 1} captures modular reduction.
        // Since c0_in[0] < q and delta * m < q (for m < p), the sum < 2q,
        // so a single overflow bit suffices.

        let delta_m = &FpVar::constant(delta_fr) * &plaintext_var;
        let overflow_fp = FpVar::<Fr>::from(overflow_var);
        let lhs = &c0_out_vars[0] + &overflow_fp * FpVar::constant(q);
        let rhs = &c0_in_vars[0] + &delta_m;
        lhs.enforce_equal(&rhs)?;

        // === Constraint 4: Slots 1..N-1 unchanged ===
        //
        // Scalar encoding only modifies coefficient 0.
        // All other coefficients must be identical.

        for i in 1..n {
            c0_out_vars[i].enforce_equal(&c0_in_vars[i])?;
        }

        // NOTE: Production circuit would add range checks here:
        //   - Each c0_in[i] ∈ [0, q)  — 60-bit decomposition per coefficient
        //   - Each c0_out[i] ∈ [0, q)
        //   - plaintext ∈ [0, p)
        // Cost: ~2N × log2(q) boolean constraints (~7,680 for N=64, q=60-bit)
        // Omitted in prototype to focus on the core add_plain relationship.

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_relations::r1cs::ConstraintSystem;
    use crate::groth16::protocol::{Setup, Prover, Verifier, Groth16Proof, VerificationKey};
    use std::time::Instant;

    // Toy BFV parameters for testing
    // q = 65537 (Fermat prime F5). Small enough for readable tests.
    // p = 17 (small plaintext modulus)
    // delta = floor(65537 / 17) = 3855
    const TEST_Q: u64 = 65537;
    const TEST_P: u64 = 17;
    const TEST_DELTA: u64 = TEST_Q / TEST_P; // 3855
    const TEST_N: usize = 64;

    /// Simulate BFV add_plain in coefficient form.
    /// Adds delta * plaintext to coefficient 0, mod q.
    fn simulate_add_plain(c0_in: &[u64], plaintext: u64, q: u64, delta: u64) -> Vec<u64> {
        let mut c0_out = c0_in.to_vec();
        let sum = c0_in[0] as u128 + (delta as u128 * plaintext as u128);
        c0_out[0] = (sum % q as u128) as u64;
        c0_out
    }

    /// Create deterministic pseudo-random coefficients in [0, q).
    fn deterministic_coefficients(n: usize, q: u64, seed: u64) -> Vec<u64> {
        let mut coeffs = Vec::with_capacity(n);
        let mut state = seed;
        for _ in 0..n {
            // Simple LCG: state = (state * 6364136223846793005 + 1442695040888963407) mod 2^64
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            coeffs.push(state % q);
        }
        coeffs
    }

    // ======================================================================
    // Circuit Satisfaction Tests (fast, no Groth16 proving)
    // ======================================================================

    #[test]
    fn test_empty_circuit_constraints() {
        let circuit = BfvAddPlainCircuit::empty(TEST_N, TEST_Q, TEST_DELTA);
        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();

        let num = cs.num_constraints();
        println!("BfvAddPlain circuit (N={}) constraints: {}", TEST_N, num);
        assert!(num > 100, "Should have significant constraints from MiMC");
    }

    #[test]
    fn test_valid_add_plain() {
        let c0_in = deterministic_coefficients(TEST_N, TEST_Q, 42);
        let plaintext = 7u64;
        let c0_out = simulate_add_plain(&c0_in, plaintext, TEST_Q, TEST_DELTA);

        let commitment_in = coefficient_commitment(&c0_in);
        let commitment_out = coefficient_commitment(&c0_out);

        let circuit = BfvAddPlainCircuit::new(
            TEST_N, TEST_Q, TEST_DELTA,
            c0_in, c0_out, plaintext,
            commitment_in, commitment_out,
        );

        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();

        println!("Valid add_plain: {} constraints", cs.num_constraints());
        assert!(cs.is_satisfied().unwrap(), "Valid add_plain should satisfy constraints");
    }

    #[test]
    fn test_wrong_output_rejected() {
        let c0_in = deterministic_coefficients(TEST_N, TEST_Q, 42);
        let plaintext = 5u64;
        let mut c0_out = simulate_add_plain(&c0_in, plaintext, TEST_Q, TEST_DELTA);

        // Corrupt slot 0
        c0_out[0] = (c0_out[0] + 1) % TEST_Q;

        let commitment_in = coefficient_commitment(&c0_in);
        let commitment_out = coefficient_commitment(&c0_out);

        let circuit = BfvAddPlainCircuit::new(
            TEST_N, TEST_Q, TEST_DELTA,
            c0_in, c0_out, plaintext,
            commitment_in, commitment_out,
        );

        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();

        assert!(!cs.is_satisfied().unwrap(), "Corrupted output should fail");
    }

    #[test]
    fn test_wrong_commitment_rejected() {
        let c0_in = deterministic_coefficients(TEST_N, TEST_Q, 42);
        let plaintext = 3u64;
        let c0_out = simulate_add_plain(&c0_in, plaintext, TEST_Q, TEST_DELTA);

        let wrong_commitment = Fr::from(999999u64);
        let commitment_out = coefficient_commitment(&c0_out);

        let circuit = BfvAddPlainCircuit::new(
            TEST_N, TEST_Q, TEST_DELTA,
            c0_in, c0_out, plaintext,
            wrong_commitment, commitment_out,
        );

        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();

        assert!(!cs.is_satisfied().unwrap(), "Wrong input commitment should fail");
    }

    #[test]
    fn test_add_zero() {
        let c0_in = deterministic_coefficients(TEST_N, TEST_Q, 42);
        let plaintext = 0u64;
        let c0_out = simulate_add_plain(&c0_in, plaintext, TEST_Q, TEST_DELTA);

        // Adding zero should not change any coefficient
        assert_eq!(c0_in, c0_out, "add_plain(0) should be identity");

        let commitment_in = coefficient_commitment(&c0_in);
        let commitment_out = coefficient_commitment(&c0_out);

        let circuit = BfvAddPlainCircuit::new(
            TEST_N, TEST_Q, TEST_DELTA,
            c0_in, c0_out, plaintext,
            commitment_in, commitment_out,
        );

        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();

        assert!(cs.is_satisfied().unwrap(), "Adding zero should satisfy");
    }

    #[test]
    fn test_overflow_wrapping() {
        // Force overflow: c0_in[0] near q, large plaintext
        let mut c0_in = vec![0u64; TEST_N];
        c0_in[0] = TEST_Q - 1; // 65536
        let plaintext = TEST_P - 1; // 16

        // delta * plaintext = 3855 * 16 = 61680
        // sum = 65536 + 61680 = 127216, q = 65537
        // overflow = true, c0_out[0] = 127216 - 65537 = 61679
        let c0_out = simulate_add_plain(&c0_in, plaintext, TEST_Q, TEST_DELTA);

        // Verify overflow actually occurred
        let sum = c0_in[0] as u128 + (TEST_DELTA as u128 * plaintext as u128);
        assert!(sum >= TEST_Q as u128, "This test requires overflow");

        let commitment_in = coefficient_commitment(&c0_in);
        let commitment_out = coefficient_commitment(&c0_out);

        let circuit = BfvAddPlainCircuit::new(
            TEST_N, TEST_Q, TEST_DELTA,
            c0_in, c0_out, plaintext,
            commitment_in, commitment_out,
        );

        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();

        assert!(cs.is_satisfied().unwrap(), "Overflow wrapping should satisfy");
    }

    #[test]
    fn test_tampered_middle_coefficient_rejected() {
        let c0_in = deterministic_coefficients(TEST_N, TEST_Q, 42);
        let plaintext = 7u64;
        let mut c0_out = simulate_add_plain(&c0_in, plaintext, TEST_Q, TEST_DELTA);

        // Tamper with a middle coefficient (should be unchanged from c0_in)
        c0_out[32] = (c0_out[32] + 1) % TEST_Q;

        let commitment_in = coefficient_commitment(&c0_in);
        let commitment_out = coefficient_commitment(&c0_out);

        let circuit = BfvAddPlainCircuit::new(
            TEST_N, TEST_Q, TEST_DELTA,
            c0_in, c0_out, plaintext,
            commitment_in, commitment_out,
        );

        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();

        assert!(!cs.is_satisfied().unwrap(), "Tampered middle coefficient should fail");
    }

    // ======================================================================
    // Constraint Count Benchmarks
    // ======================================================================

    #[test]
    fn test_constraint_scaling() {
        println!("\n--- BfvAddPlain Constraint Scaling ---");
        for n in [64, 128, 256, 512] {
            let circuit = BfvAddPlainCircuit::empty(n, TEST_Q, TEST_DELTA);
            let cs = ConstraintSystem::<Fr>::new_ref();
            circuit.generate_constraints(cs.clone()).unwrap();
            println!("  N={:>4}: {:>8} constraints", n, cs.num_constraints());
        }
        println!("  (MiMC dominates: ~728 constraints per absorbed element)");
    }

    // ======================================================================
    // Full Groth16 Prove + Verify Tests
    // ======================================================================

    #[test]
    fn test_groth16_prove_and_verify() {
        println!("\n--- BfvAddPlain Groth16 Full Cycle (N={}) ---", TEST_N);

        // Setup
        let t0 = Instant::now();
        let empty = BfvAddPlainCircuit::empty(TEST_N, TEST_Q, TEST_DELTA);
        let (pk, vk) = Setup::test_setup(empty).expect("Setup failed");
        println!("  Setup:  {:?}", t0.elapsed());

        // Create valid instance
        let c0_in = deterministic_coefficients(TEST_N, TEST_Q, 42);
        let plaintext = 7u64;
        let c0_out = simulate_add_plain(&c0_in, plaintext, TEST_Q, TEST_DELTA);
        let commitment_in = coefficient_commitment(&c0_in);
        let commitment_out = coefficient_commitment(&c0_out);

        let circuit = BfvAddPlainCircuit::new(
            TEST_N, TEST_Q, TEST_DELTA,
            c0_in, c0_out, plaintext,
            commitment_in, commitment_out,
        );

        // Prove
        let t1 = Instant::now();
        let proof = Prover::prove_with_seed(circuit, &pk, [42u8; 32])
            .expect("Proving failed");
        println!("  Prove:  {:?}", t1.elapsed());

        // Verify
        let t2 = Instant::now();
        let public_inputs = vec![commitment_in, commitment_out, Fr::from(plaintext)];
        let valid = Verifier::verify(&proof, &vk, &public_inputs)
            .expect("Verification failed");
        println!("  Verify: {:?}", t2.elapsed());
        println!("  Proof size: {} bytes", Groth16Proof::SIZE);

        assert!(valid, "Valid proof should verify");
    }

    #[test]
    fn test_groth16_wrong_public_input_rejected() {
        let empty = BfvAddPlainCircuit::empty(TEST_N, TEST_Q, TEST_DELTA);
        let (pk, vk) = Setup::test_setup(empty).expect("Setup failed");

        let c0_in = deterministic_coefficients(TEST_N, TEST_Q, 42);
        let plaintext = 7u64;
        let c0_out = simulate_add_plain(&c0_in, plaintext, TEST_Q, TEST_DELTA);
        let commitment_in = coefficient_commitment(&c0_in);
        let commitment_out = coefficient_commitment(&c0_out);

        let circuit = BfvAddPlainCircuit::new(
            TEST_N, TEST_Q, TEST_DELTA,
            c0_in, c0_out, plaintext,
            commitment_in, commitment_out,
        );

        let proof = Prover::prove_with_seed(circuit, &pk, [42u8; 32])
            .expect("Proving failed");

        // Try verifying with wrong plaintext (claimed m=999 instead of m=7)
        let wrong_inputs = vec![commitment_in, commitment_out, Fr::from(999u64)];
        let valid = Verifier::verify(&proof, &vk, &wrong_inputs)
            .expect("Verification call failed");

        assert!(!valid, "Wrong plaintext public input should fail verification");
    }

    #[test]
    fn test_groth16_serialization_roundtrip() {
        let empty = BfvAddPlainCircuit::empty(TEST_N, TEST_Q, TEST_DELTA);
        let (pk, vk) = Setup::test_setup(empty).expect("Setup failed");

        let c0_in = deterministic_coefficients(TEST_N, TEST_Q, 42);
        let plaintext = 11u64;
        let c0_out = simulate_add_plain(&c0_in, plaintext, TEST_Q, TEST_DELTA);
        let commitment_in = coefficient_commitment(&c0_in);
        let commitment_out = coefficient_commitment(&c0_out);

        let circuit = BfvAddPlainCircuit::new(
            TEST_N, TEST_Q, TEST_DELTA,
            c0_in, c0_out, plaintext,
            commitment_in, commitment_out,
        );

        let proof = Prover::prove_with_seed(circuit, &pk, [42u8; 32])
            .expect("Proving failed");

        // Serialize/deserialize proof
        let proof_bytes = proof.to_bytes();
        let recovered_proof = Groth16Proof::from_bytes(&proof_bytes)
            .expect("Proof deserialization failed");

        // Serialize/deserialize VK
        let vk_bytes = vk.to_bytes();
        let recovered_vk = VerificationKey::from_bytes(&vk_bytes)
            .expect("VK deserialization failed");

        // Verify with recovered proof + recovered VK
        let public_inputs = vec![commitment_in, commitment_out, Fr::from(plaintext)];
        let valid = Verifier::verify(&recovered_proof, &recovered_vk, &public_inputs)
            .expect("Verification failed");

        assert!(valid, "Recovered proof should verify with recovered VK");
    }

    #[test]
    fn test_groth16_proving_time_scaling() {
        println!("\n--- BfvAddPlain Proving Time Scaling ---");

        for n in [64, 128, 256] {
            let empty = BfvAddPlainCircuit::empty(n, TEST_Q, TEST_DELTA);
            let (pk, vk) = Setup::test_setup(empty).expect("Setup failed");

            let c0_in = deterministic_coefficients(n, TEST_Q, 42);
            let plaintext = 7u64;
            let c0_out = simulate_add_plain(&c0_in, plaintext, TEST_Q, TEST_DELTA);
            let commitment_in = coefficient_commitment(&c0_in);
            let commitment_out = coefficient_commitment(&c0_out);

            let circuit = BfvAddPlainCircuit::new(
                n, TEST_Q, TEST_DELTA,
                c0_in, c0_out, plaintext,
                commitment_in, commitment_out,
            );

            let start = Instant::now();
            let proof = Prover::prove_with_seed(circuit, &pk, [42u8; 32])
                .expect("Proving failed");
            let prove_time = start.elapsed();

            let public_inputs = vec![commitment_in, commitment_out, Fr::from(plaintext)];
            let valid = Verifier::verify(&proof, &vk, &public_inputs)
                .expect("Verification failed");
            assert!(valid);

            println!("  N={:>4}: prove={:?}", n, prove_time);
        }

        // N=1024 extrapolation note
        println!("  N=1024: ~745K constraints (run manually if needed)");
        println!("  N=16384 (production): ~12M constraints, estimated 30-120s");
    }

    // ======================================================================
    // Merkle Circuit Tests
    // ======================================================================

    #[test]
    fn test_merkle_valid_add_plain() {
        let c0_in = deterministic_coefficients(TEST_N, TEST_Q, 42);
        let plaintext = 7u64;
        let c0_out = simulate_add_plain(&c0_in, plaintext, TEST_Q, TEST_DELTA);

        let circuit = BfvAddPlainMerkleCircuit::new(
            TEST_N, TEST_Q, TEST_DELTA,
            &c0_in, &c0_out, plaintext,
        );

        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();

        println!("Merkle valid add_plain (N={}): {} constraints", TEST_N, cs.num_constraints());
        assert!(cs.is_satisfied().unwrap(), "Valid Merkle add_plain should satisfy");
    }

    #[test]
    fn test_merkle_wrong_output_rejected() {
        let c0_in = deterministic_coefficients(TEST_N, TEST_Q, 42);
        let plaintext = 5u64;
        let mut c0_out = simulate_add_plain(&c0_in, plaintext, TEST_Q, TEST_DELTA);

        // Corrupt slot 0 — recompute Merkle root with wrong value
        c0_out[0] = (c0_out[0] + 1) % TEST_Q;

        // Build circuit: the Merkle root of c0_out will be "correct" for the corrupted
        // c0_out, but the modular addition constraint will fail because the relationship
        // c0_out[0] = c0_in[0] + delta*m mod q no longer holds.
        let circuit = BfvAddPlainMerkleCircuit::new(
            TEST_N, TEST_Q, TEST_DELTA,
            &c0_in, &c0_out, plaintext,
        );

        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();

        assert!(!cs.is_satisfied().unwrap(), "Corrupted output should fail modular add constraint");
    }

    #[test]
    fn test_merkle_wrong_sibling_rejected() {
        let c0_in = deterministic_coefficients(TEST_N, TEST_Q, 42);
        let plaintext = 7u64;
        let c0_out = simulate_add_plain(&c0_in, plaintext, TEST_Q, TEST_DELTA);

        // Build valid circuit then tamper with a sibling
        let mut circuit = BfvAddPlainMerkleCircuit::new(
            TEST_N, TEST_Q, TEST_DELTA,
            &c0_in, &c0_out, plaintext,
        );

        // Corrupt first sibling — should break the input Merkle path
        if let Some(ref mut siblings) = circuit.siblings {
            siblings[0] = Fr::from(999999u64);
        }

        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();

        assert!(!cs.is_satisfied().unwrap(), "Tampered sibling should fail Merkle verification");
    }

    #[test]
    fn test_merkle_overflow_wrapping() {
        let mut c0_in = vec![0u64; TEST_N];
        c0_in[0] = TEST_Q - 1; // 65536
        let plaintext = TEST_P - 1; // 16

        let c0_out = simulate_add_plain(&c0_in, plaintext, TEST_Q, TEST_DELTA);

        // Verify overflow occurred
        let sum = c0_in[0] as u128 + (TEST_DELTA as u128 * plaintext as u128);
        assert!(sum >= TEST_Q as u128, "This test requires overflow");

        let circuit = BfvAddPlainMerkleCircuit::new(
            TEST_N, TEST_Q, TEST_DELTA,
            &c0_in, &c0_out, plaintext,
        );

        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();

        assert!(cs.is_satisfied().unwrap(), "Overflow wrapping should satisfy");
    }

    #[test]
    fn test_merkle_add_zero() {
        let c0_in = deterministic_coefficients(TEST_N, TEST_Q, 42);
        let plaintext = 0u64;
        let c0_out = simulate_add_plain(&c0_in, plaintext, TEST_Q, TEST_DELTA);
        assert_eq!(c0_in, c0_out);

        let circuit = BfvAddPlainMerkleCircuit::new(
            TEST_N, TEST_Q, TEST_DELTA,
            &c0_in, &c0_out, plaintext,
        );

        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();

        assert!(cs.is_satisfied().unwrap(), "Adding zero should satisfy (Merkle)");
    }

    #[test]
    fn test_merkle_groth16_prove_and_verify() {
        println!("\n--- BfvAddPlainMerkle Groth16 Full Cycle (N={}) ---", TEST_N);

        let t0 = Instant::now();
        let empty = BfvAddPlainMerkleCircuit::empty(TEST_N, TEST_Q, TEST_DELTA);
        let (pk, vk) = Setup::test_setup(empty).expect("Setup failed");
        println!("  Setup:  {:?}", t0.elapsed());

        let c0_in = deterministic_coefficients(TEST_N, TEST_Q, 42);
        let plaintext = 7u64;
        let c0_out = simulate_add_plain(&c0_in, plaintext, TEST_Q, TEST_DELTA);

        let circuit = BfvAddPlainMerkleCircuit::new(
            TEST_N, TEST_Q, TEST_DELTA,
            &c0_in, &c0_out, plaintext,
        );

        let merkle_root_in = circuit.merkle_root_in.unwrap();
        let merkle_root_out = circuit.merkle_root_out.unwrap();

        let t1 = Instant::now();
        let proof = Prover::prove_with_seed(circuit, &pk, [42u8; 32])
            .expect("Proving failed");
        println!("  Prove:  {:?}", t1.elapsed());

        let t2 = Instant::now();
        let public_inputs = vec![merkle_root_in, merkle_root_out, Fr::from(plaintext)];
        let valid = Verifier::verify(&proof, &vk, &public_inputs)
            .expect("Verification failed");
        println!("  Verify: {:?}", t2.elapsed());
        println!("  Proof size: {} bytes", Groth16Proof::SIZE);

        assert!(valid, "Valid Merkle proof should verify");
    }

    #[test]
    fn test_merkle_wrong_public_input_rejected() {
        let empty = BfvAddPlainMerkleCircuit::empty(TEST_N, TEST_Q, TEST_DELTA);
        let (pk, vk) = Setup::test_setup(empty).expect("Setup failed");

        let c0_in = deterministic_coefficients(TEST_N, TEST_Q, 42);
        let plaintext = 7u64;
        let c0_out = simulate_add_plain(&c0_in, plaintext, TEST_Q, TEST_DELTA);

        let circuit = BfvAddPlainMerkleCircuit::new(
            TEST_N, TEST_Q, TEST_DELTA,
            &c0_in, &c0_out, plaintext,
        );

        let merkle_root_in = circuit.merkle_root_in.unwrap();
        let merkle_root_out = circuit.merkle_root_out.unwrap();

        let proof = Prover::prove_with_seed(circuit, &pk, [42u8; 32])
            .expect("Proving failed");

        // Wrong plaintext
        let wrong_inputs = vec![merkle_root_in, merkle_root_out, Fr::from(999u64)];
        let valid = Verifier::verify(&proof, &vk, &wrong_inputs)
            .expect("Verification call failed");

        assert!(!valid, "Wrong plaintext should fail Merkle proof verification");
    }

    #[test]
    fn test_merkle_serialization_roundtrip() {
        let empty = BfvAddPlainMerkleCircuit::empty(TEST_N, TEST_Q, TEST_DELTA);
        let (pk, vk) = Setup::test_setup(empty).expect("Setup failed");

        let c0_in = deterministic_coefficients(TEST_N, TEST_Q, 42);
        let plaintext = 11u64;
        let c0_out = simulate_add_plain(&c0_in, plaintext, TEST_Q, TEST_DELTA);

        let circuit = BfvAddPlainMerkleCircuit::new(
            TEST_N, TEST_Q, TEST_DELTA,
            &c0_in, &c0_out, plaintext,
        );

        let merkle_root_in = circuit.merkle_root_in.unwrap();
        let merkle_root_out = circuit.merkle_root_out.unwrap();

        let proof = Prover::prove_with_seed(circuit, &pk, [42u8; 32])
            .expect("Proving failed");

        // Roundtrip proof
        let proof_bytes = proof.to_bytes();
        let recovered_proof = Groth16Proof::from_bytes(&proof_bytes)
            .expect("Proof deserialization failed");

        // Roundtrip VK
        let vk_bytes = vk.to_bytes();
        let recovered_vk = VerificationKey::from_bytes(&vk_bytes)
            .expect("VK deserialization failed");

        let public_inputs = vec![merkle_root_in, merkle_root_out, Fr::from(plaintext)];
        let valid = Verifier::verify(&recovered_proof, &recovered_vk, &public_inputs)
            .expect("Verification failed");

        assert!(valid, "Recovered Merkle proof should verify");
    }

    #[test]
    fn test_merkle_constraint_scaling() {
        println!("\n--- BfvAddPlainMerkle Constraint Scaling ---");
        for n in [64, 128, 256, 512, 1024, 16384] {
            let circuit = BfvAddPlainMerkleCircuit::empty(n, TEST_Q, TEST_DELTA);
            let cs = ConstraintSystem::<Fr>::new_ref();
            circuit.generate_constraints(cs.clone()).unwrap();
            let depth = (n as f64).log2() as usize;
            println!("  N={:>5} (depth={:>2}): {:>8} constraints", n, depth, cs.num_constraints());
        }
        println!("  (O(log N): ~728 constraints per Merkle level × 2 paths)");
    }

    #[test]
    fn test_merkle_proving_time_scaling() {
        println!("\n--- BfvAddPlainMerkle Proving Time Scaling ---");

        for n in [64, 256, 1024] {
            let empty = BfvAddPlainMerkleCircuit::empty(n, TEST_Q, TEST_DELTA);
            let (pk, vk) = Setup::test_setup(empty).expect("Setup failed");

            let c0_in = deterministic_coefficients(n, TEST_Q, 42);
            let plaintext = 7u64;
            let c0_out = simulate_add_plain(&c0_in, plaintext, TEST_Q, TEST_DELTA);

            let circuit = BfvAddPlainMerkleCircuit::new(
                n, TEST_Q, TEST_DELTA,
                &c0_in, &c0_out, plaintext,
            );

            let merkle_root_in = circuit.merkle_root_in.unwrap();
            let merkle_root_out = circuit.merkle_root_out.unwrap();

            let start = Instant::now();
            let proof = Prover::prove_with_seed(circuit, &pk, [42u8; 32])
                .expect("Proving failed");
            let prove_time = start.elapsed();

            let public_inputs = vec![merkle_root_in, merkle_root_out, Fr::from(plaintext)];
            let valid = Verifier::verify(&proof, &vk, &public_inputs)
                .expect("Verification failed");
            assert!(valid);

            println!("  N={:>5}: prove={:?}", n, prove_time);
        }

        println!("  N=16384 (production): ~20K constraints — run manually for exact timing");
    }

    #[test]
    fn test_merkle_vs_sponge_comparison() {
        println!("\n--- Sponge vs Merkle Constraint Comparison ---");
        println!("  {:>6} | {:>12} | {:>12} | {:>8}", "N", "Sponge", "Merkle", "Ratio");
        println!("  {:-<6}-+-{:-<12}-+-{:-<12}-+-{:-<8}", "", "", "", "");

        for n in [64, 128, 256, 512, 1024] {
            let sponge = BfvAddPlainCircuit::empty(n, TEST_Q, TEST_DELTA);
            let cs_sponge = ConstraintSystem::<Fr>::new_ref();
            sponge.generate_constraints(cs_sponge.clone()).unwrap();
            let sponge_count = cs_sponge.num_constraints();

            let merkle = BfvAddPlainMerkleCircuit::empty(n, TEST_Q, TEST_DELTA);
            let cs_merkle = ConstraintSystem::<Fr>::new_ref();
            merkle.generate_constraints(cs_merkle.clone()).unwrap();
            let merkle_count = cs_merkle.num_constraints();

            let ratio = sponge_count as f64 / merkle_count as f64;
            println!("  {:>6} | {:>12} | {:>12} | {:>7.1}x", n, sponge_count, merkle_count, ratio);
        }

        // N=16384 — only Merkle (sponge would take too long to even set up)
        let merkle = BfvAddPlainMerkleCircuit::empty(16384, TEST_Q, TEST_DELTA);
        let cs_merkle = ConstraintSystem::<Fr>::new_ref();
        merkle.generate_constraints(cs_merkle.clone()).unwrap();
        let merkle_count = cs_merkle.num_constraints();
        let sponge_est = 16384 * 728 + 65; // ~12M estimated
        let ratio = sponge_est as f64 / merkle_count as f64;
        println!("  {:>6} | {:>12} | {:>12} | {:>7.1}x  (sponge estimated)", 16384, sponge_est, merkle_count, ratio);
    }
}

// BFV Rotation Circuit
//
// Groth16 circuit proving correct execution of BFV `rotate(k)` operation.
// BFV rotation applies a Galois automorphism σ_{5^k} that permutes ALL N
// polynomial coefficients: f(X) → f(X^{5^k mod 2N}) in Z[X]/(X^N + 1).
//
// Since all N coefficients change, this circuit uses O(N) sponge commitments
// (not Merkle trees — the O(log N) trick only works when few coefficients change).
//
// What this proves:
// Given committed input ciphertext c0 and output ciphertext c0':
//   For each coefficient i, with (dest, negated) = automorphism(i):
//     If not negated: c0'[dest] = c0[i]
//     If negated: c0'[dest] = (q - c0[i]) mod q   (i.e., -c0[i] mod q)
//
// PUBLIC INPUTS (3 field elements):
//   1. commitment_in  — MiMC sponge hash of input c0 coefficients
//   2. commitment_out — MiMC sponge hash of output c0 coefficients
//   3. rotation_k     — the rotation amount (bound to circuit structure)
//
// WITNESS (private):
//   - c0_in[0..N]   — input ciphertext c0 polynomial coefficients
//   - c0_out[0..N]  — output ciphertext c0 polynomial coefficients
//   - wraps[i]      — boolean: whether negation of c0_in[i] wraps (i.e., c0_in[i] != 0)
//                      only allocated for negated entries in the permutation
//
// Constraint count (approximate):
//   2 × MiMC(N elements) + N permutation checks + ~N/2 boolean witnesses
//   N=64:   ~93,250 constraints
//   N=128:  ~186,500 constraints
//   N=16384 (production): ~24M constraints (~2-5 min proving, async)
//
// NOTE: Each rotation amount k requires separate proving/verification keys,
// since the permutation is baked into the circuit wiring at setup time.
// For 128-bucket clearing: 7 key pairs (k = 1, 2, 4, 8, 16, 32, 64).

use ark_bn254::Fr;
use ark_ff::PrimeField;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use ark_r1cs_std::prelude::*;
use ark_r1cs_std::fields::fp::FpVar;

use super::gadgets::{mimc_round_constants, mimc_sponge_var};
use super::bfv_add_plain::coefficient_commitment;

// ============================================================================
// Helper Functions
// ============================================================================

/// Compute base^exp mod modulus using repeated squaring.
fn power_mod(base: usize, exp: u64, modulus: usize) -> usize {
    if modulus == 1 {
        return 0;
    }
    let mut result: u64 = 1;
    let mut b = (base as u64) % (modulus as u64);
    let m = modulus as u64;
    let mut e = exp;
    while e > 0 {
        if e & 1 == 1 {
            result = result * b % m;
        }
        e >>= 1;
        b = b * b % m;
    }
    result as usize
}

/// Extended GCD: returns (gcd, x, y) such that a*x + b*y = gcd.
fn extended_gcd(a: i64, b: i64) -> (i64, i64, i64) {
    if a == 0 {
        return (b, 0, 1);
    }
    let (g, x1, y1) = extended_gcd(b % a, a);
    (g, y1 - (b / a) * x1, x1)
}

/// Compute modular inverse of a mod m. Returns None if gcd(a, m) != 1.
fn mod_inverse(a: usize, m: usize) -> Option<usize> {
    let (g, x, _) = extended_gcd(a as i64, m as i64);
    if g != 1 {
        None
    } else {
        Some(((x % m as i64 + m as i64) % m as i64) as usize)
    }
}

/// Convert rotation amount to BN254 Fr field element.
///
/// Handles negative rotations: k < 0 maps to -Fr::from(|k|) in the field.
fn rotation_k_to_fr(k: i32) -> Fr {
    if k >= 0 {
        Fr::from(k as u64)
    } else {
        -Fr::from((-k) as u64)
    }
}

/// Compute the BFV Galois automorphism permutation for rotation by k positions.
///
/// The automorphism σ_{5^k} maps f(X) → f(X^{5^k mod 2N}) in the ring Z[X]/(X^N + 1).
///
/// For each source coefficient index i, returns (dest_index, negated):
///   - dest_index: where coefficient i lands in the output
///   - negated: whether the coefficient is negated (because X^N ≡ -1)
///
/// The permutation is always a bijection on [0, N).
///
/// Generator g=5 is the standard BFV convention. Must verify against HEonGPU on GH200.
pub fn compute_automorphism_permutation(n: usize, rotation_k: i32) -> Vec<(usize, bool)> {
    assert!(n >= 2 && n.is_power_of_two(), "N must be power of 2 and >= 2");
    let two_n = 2 * n;

    // Compute t = 5^k mod 2N (or (5^{-1})^|k| for negative k)
    let t = if rotation_k == 0 {
        1
    } else if rotation_k > 0 {
        power_mod(5, rotation_k as u64, two_n)
    } else {
        let g_inv = mod_inverse(5, two_n)
            .expect("5 must be invertible mod 2N (N is power of 2, 5 is odd)");
        power_mod(g_inv, (-rotation_k) as u64, two_n)
    };

    let mut result = Vec::with_capacity(n);
    for i in 0..n {
        let j = (t * i) % two_n;
        if j < n {
            result.push((j, false));
        } else {
            result.push((j - n, true));
        }
    }
    result
}

/// Simulate BFV rotation at coefficient level (for testing and witness computation).
///
/// Applies the Galois automorphism σ_{5^k} to the coefficient vector c0_in.
/// Each coefficient is permuted and optionally negated mod q.
pub fn simulate_rotate(c0_in: &[u64], rotation_k: i32, q: u64) -> Vec<u64> {
    let n = c0_in.len();
    let perm = compute_automorphism_permutation(n, rotation_k);
    let mut c0_out = vec![0u64; n];
    for i in 0..n {
        let (dest, negated) = perm[i];
        if negated {
            c0_out[dest] = if c0_in[i] == 0 { 0 } else { q - c0_in[i] };
        } else {
            c0_out[dest] = c0_in[i];
        }
    }
    c0_out
}

// ============================================================================
// BfvRotateCircuit
// ============================================================================

/// BFV rotation circuit.
///
/// Proves that output ciphertext c0' was correctly computed from input c0
/// by applying the Galois automorphism σ_{5^k}, which permutes all N
/// coefficients with conditional negation.
///
/// Each rotation amount k requires separate proving/verification keys,
/// since the permutation wiring is baked into the circuit at setup time.
#[derive(Clone)]
pub struct BfvRotateCircuit {
    /// Polynomial degree (number of coefficients)
    pub n: usize,
    /// Ciphertext modulus q
    pub modulus: u64,
    /// Rotation amount (determines permutation wiring — baked into circuit structure)
    pub rotation_k: i32,

    // Public inputs
    pub commitment_in: Option<Fr>,
    pub commitment_out: Option<Fr>,

    // Private witness
    pub c0_in: Option<Vec<u64>>,
    pub c0_out: Option<Vec<u64>>,
    /// Boolean witnesses for negation wrapping.
    /// wrap[i] = true iff perm[i] is negated AND c0_in[i] != 0.
    pub wraps: Option<Vec<bool>>,
}

impl BfvRotateCircuit {
    /// Create an empty circuit for setup (key generation).
    ///
    /// Parameters (n, modulus, rotation_k) must be fixed at setup time since
    /// they determine the constraint structure (n controls sponge size,
    /// rotation_k controls permutation wiring).
    pub fn empty(n: usize, modulus: u64, rotation_k: i32) -> Self {
        assert!(n >= 2 && n.is_power_of_two(), "N must be power of 2 and >= 2");
        Self {
            n,
            modulus,
            rotation_k,
            commitment_in: None,
            commitment_out: None,
            c0_in: None,
            c0_out: None,
            wraps: None,
        }
    }

    /// Create a circuit with full witness for proving.
    ///
    /// Automatically computes MiMC commitments and wrap witnesses from the inputs.
    /// Panics if c0_in/c0_out lengths don't match n.
    pub fn new(
        n: usize,
        modulus: u64,
        rotation_k: i32,
        c0_in: Vec<u64>,
        c0_out: Vec<u64>,
    ) -> Self {
        assert_eq!(c0_in.len(), n, "c0_in length must equal n");
        assert_eq!(c0_out.len(), n, "c0_out length must equal n");
        assert!(n >= 2 && n.is_power_of_two(), "N must be power of 2 and >= 2");

        // Compute MiMC sponge commitments
        let commitment_in = coefficient_commitment(&c0_in);
        let commitment_out = coefficient_commitment(&c0_out);

        // Compute wrap witnesses for negated entries
        let perm = compute_automorphism_permutation(n, rotation_k);
        let wraps: Vec<bool> = (0..n)
            .map(|i| {
                let (_, negated) = perm[i];
                negated && c0_in[i] != 0
            })
            .collect();

        Self {
            n,
            modulus,
            rotation_k,
            commitment_in: Some(commitment_in),
            commitment_out: Some(commitment_out),
            c0_in: Some(c0_in),
            c0_out: Some(c0_out),
            wraps: Some(wraps),
        }
    }
}

impl ConstraintSynthesizer<Fr> for BfvRotateCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let n = self.n;
        let q = Fr::from(self.modulus);
        let perm = compute_automorphism_permutation(n, self.rotation_k);

        // === Allocate public inputs (3 field elements) ===

        let commitment_in_var = FpVar::<Fr>::new_input(cs.clone(), || {
            Ok(self.commitment_in.unwrap_or(Fr::from(0u64)))
        })?;

        let commitment_out_var = FpVar::<Fr>::new_input(cs.clone(), || {
            Ok(self.commitment_out.unwrap_or(Fr::from(0u64)))
        })?;

        let rotation_k_var = FpVar::<Fr>::new_input(cs.clone(), || {
            Ok(rotation_k_to_fr(self.rotation_k))
        })?;

        // === Bind rotation_k public input to circuit constant ===
        // Ensures the public input matches the hardcoded permutation.
        let expected_k = FpVar::constant(rotation_k_to_fr(self.rotation_k));
        rotation_k_var.enforce_equal(&expected_k)?;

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

        // === Allocate wrap boolean witnesses (only for negated entries) ===

        let default_wraps = vec![false; n];
        let wrap_vals = self.wraps.as_ref().unwrap_or(&default_wraps);
        let mut wrap_vars: Vec<Option<Boolean<Fr>>> = vec![None; n];
        for i in 0..n {
            let (_, negated) = perm[i];
            if negated {
                wrap_vars[i] = Some(Boolean::<Fr>::new_witness(cs.clone(), || {
                    Ok(wrap_vals[i])
                })?);
            }
        }

        // === MiMC round constants ===

        let rc_native = mimc_round_constants();
        let rc_vars: Vec<FpVar<Fr>> = rc_native.iter()
            .map(|c| FpVar::constant(*c))
            .collect();

        // === Constraint 1: commitment_in == MiMC_sponge(c0_in) ===

        let computed_commitment_in = mimc_sponge_var(&c0_in_vars, &rc_vars)?;
        commitment_in_var.enforce_equal(&computed_commitment_in)?;

        // === Constraint 2: commitment_out == MiMC_sponge(c0_out) ===

        let computed_commitment_out = mimc_sponge_var(&c0_out_vars, &rc_vars)?;
        commitment_out_var.enforce_equal(&computed_commitment_out)?;

        // === Constraint 3: Permutation check ===
        //
        // For each coefficient i, with (dest, negated) = perm[i]:
        //
        // Non-negated: c0_out[dest] == c0_in[i]
        //   Simple equality — 1 constraint.
        //
        // Negated: c0_out[dest] + c0_in[i] == q * wrap[i]
        //   Where wrap[i] ∈ {0, 1} (boolean-constrained).
        //   - wrap = 0 → both zero (negation of 0 is 0)
        //   - wrap = 1 → c0_out[dest] = q - c0_in[i]

        for i in 0..n {
            let (dest, negated) = perm[i];
            if !negated {
                c0_out_vars[dest].enforce_equal(&c0_in_vars[i])?;
            } else {
                let wrap = wrap_vars[i].as_ref().unwrap();
                let wrap_fp = FpVar::<Fr>::from(wrap.clone());
                let lhs = &c0_out_vars[dest] + &c0_in_vars[i];
                let rhs = &wrap_fp * FpVar::constant(q);
                lhs.enforce_equal(&rhs)?;
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_relations::r1cs::ConstraintSystem;
    use crate::groth16::protocol::{Setup, Prover, Verifier, Groth16Proof};
    use std::time::Instant;
    use std::collections::HashSet;

    // Same toy BFV parameters as bfv_add_plain tests
    const TEST_Q: u64 = 65537;
    const TEST_N: usize = 64;

    /// Create deterministic pseudo-random coefficients in [0, q).
    fn deterministic_coefficients(n: usize, q: u64, seed: u64) -> Vec<u64> {
        let mut coeffs = Vec::with_capacity(n);
        let mut state = seed;
        for _ in 0..n {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            coeffs.push(state % q);
        }
        coeffs
    }

    // ======================================================================
    // Permutation Tests
    // ======================================================================

    #[test]
    fn test_automorphism_permutation_is_bijection() {
        for &k in &[1, 2, 4, 7, -1, -3] {
            let perm = compute_automorphism_permutation(TEST_N, k);
            assert_eq!(perm.len(), TEST_N);

            let dests: HashSet<usize> = perm.iter().map(|&(d, _)| d).collect();
            assert_eq!(dests.len(), TEST_N, "Permutation for k={} is not a bijection", k);

            for &(d, _) in &perm {
                assert!(d < TEST_N, "Destination {} out of range for k={}", d, k);
            }
        }
    }

    #[test]
    fn test_automorphism_permutation_preserves_coeff_0() {
        // Coefficient 0 always maps to position 0 with no negation:
        // t * 0 mod 2N = 0, which is < N, so (0, false).
        for k in -10..=10 {
            let perm = compute_automorphism_permutation(TEST_N, k);
            assert_eq!(perm[0], (0, false),
                "Coefficient 0 should map to (0, false) for k={}", k);
        }
    }

    // ======================================================================
    // Circuit Satisfaction Tests
    // ======================================================================

    #[test]
    fn test_rotate_valid() {
        let c0_in = deterministic_coefficients(TEST_N, TEST_Q, 42);
        let c0_out = simulate_rotate(&c0_in, 1, TEST_Q);

        let circuit = BfvRotateCircuit::new(
            TEST_N, TEST_Q, 1, c0_in, c0_out,
        );

        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();

        println!("Valid rotate(1) (N={}): {} constraints", TEST_N, cs.num_constraints());
        assert!(cs.is_satisfied().unwrap(), "Valid rotation should satisfy constraints");
    }

    #[test]
    fn test_rotate_wrong_output_rejected() {
        let c0_in = deterministic_coefficients(TEST_N, TEST_Q, 42);
        let mut c0_out = simulate_rotate(&c0_in, 1, TEST_Q);

        // Corrupt a coefficient
        c0_out[10] = (c0_out[10] + 1) % TEST_Q;

        let circuit = BfvRotateCircuit::new(
            TEST_N, TEST_Q, 1, c0_in, c0_out,
        );

        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();

        assert!(!cs.is_satisfied().unwrap(), "Corrupted output should fail");
    }

    #[test]
    fn test_rotate_wrong_rotation_amount() {
        // Generate output for k=2, but create circuit with k=1 wiring
        let c0_in = deterministic_coefficients(TEST_N, TEST_Q, 42);
        let c0_out_k2 = simulate_rotate(&c0_in, 2, TEST_Q);

        let commitment_in = coefficient_commitment(&c0_in);
        let commitment_out = coefficient_commitment(&c0_out_k2);

        // Compute wraps for k=1 wiring (even though output is from k=2)
        let perm = compute_automorphism_permutation(TEST_N, 1);
        let wraps: Vec<bool> = (0..TEST_N)
            .map(|i| {
                let (_, negated) = perm[i];
                negated && c0_in[i] != 0
            })
            .collect();

        let circuit = BfvRotateCircuit {
            n: TEST_N,
            modulus: TEST_Q,
            rotation_k: 1, // circuit wiring for k=1
            commitment_in: Some(commitment_in),
            commitment_out: Some(commitment_out),
            c0_in: Some(c0_in),
            c0_out: Some(c0_out_k2), // but output is from k=2
            wraps: Some(wraps),
        };

        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();

        assert!(!cs.is_satisfied().unwrap(), "Wrong rotation amount should fail");
    }

    #[test]
    fn test_rotate_identity() {
        // k=0 should be identity
        let c0_in = deterministic_coefficients(TEST_N, TEST_Q, 42);
        let c0_out = simulate_rotate(&c0_in, 0, TEST_Q);

        assert_eq!(c0_in, c0_out, "rotate(0) should be identity");

        let circuit = BfvRotateCircuit::new(
            TEST_N, TEST_Q, 0, c0_in, c0_out,
        );

        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();

        assert!(cs.is_satisfied().unwrap(), "Identity rotation should satisfy");
    }

    #[test]
    fn test_rotate_inverse() {
        // rotate(k) then rotate(-k) should give back the original
        let c0_in = deterministic_coefficients(TEST_N, TEST_Q, 42);
        for k in [1, 2, 4, 7] {
            let c0_mid = simulate_rotate(&c0_in, k, TEST_Q);
            let c0_back = simulate_rotate(&c0_mid, -k, TEST_Q);
            assert_eq!(c0_in, c0_back,
                "rotate({}) then rotate({}) should be identity", k, -k);
        }
    }

    #[test]
    fn test_rotate_negation_correctness() {
        let perm = compute_automorphism_permutation(TEST_N, 1);

        // Count negated entries
        let negated_count = perm.iter().filter(|&&(_, neg)| neg).count();
        println!("N={}, k=1: {} negated out of {} total", TEST_N, negated_count, TEST_N);
        assert!(negated_count > 0, "k=1 should have some negated entries");
        assert!(negated_count < TEST_N, "k=1 should not negate ALL entries");

        let q = TEST_Q;

        // Case 1: all-zero input → all-zero output (negation of 0 is 0)
        let c0_in = vec![0u64; TEST_N];
        let c0_out = simulate_rotate(&c0_in, 1, q);
        assert!(c0_out.iter().all(|&v| v == 0), "Rotating all-zeros should give all-zeros");

        // Find a negated entry for targeted tests
        let (neg_src, _) = perm.iter().enumerate()
            .find(|&(_, &(_, neg))| neg)
            .unwrap();
        let (neg_dest, _) = perm[neg_src];

        // Case 2: coefficient = 1 → negated to q-1
        let mut c0_in = vec![0u64; TEST_N];
        c0_in[neg_src] = 1;
        let c0_out = simulate_rotate(&c0_in, 1, q);
        assert_eq!(c0_out[neg_dest], q - 1,
            "Negation of 1 should be q-1 = {}", q - 1);

        // Case 3: coefficient = q-1 → negated to 1
        let mut c0_in = vec![0u64; TEST_N];
        c0_in[neg_src] = q - 1;
        let c0_out = simulate_rotate(&c0_in, 1, q);
        assert_eq!(c0_out[neg_dest], 1,
            "Negation of q-1 should be 1");

        // Verify circuit satisfaction with negations
        let c0_in = deterministic_coefficients(TEST_N, TEST_Q, 99);
        let c0_out = simulate_rotate(&c0_in, 1, TEST_Q);
        let circuit = BfvRotateCircuit::new(TEST_N, TEST_Q, 1, c0_in, c0_out);
        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();
        assert!(cs.is_satisfied().unwrap(), "Rotation with negations should satisfy");
    }

    // ======================================================================
    // Constraint Count Benchmark
    // ======================================================================

    #[test]
    fn test_rotate_constraint_scaling() {
        println!("\n--- BfvRotate Constraint Scaling (k=1) ---");
        for n in [64, 128, 256] {
            let circuit = BfvRotateCircuit::empty(n, TEST_Q, 1);
            let cs = ConstraintSystem::<Fr>::new_ref();
            circuit.generate_constraints(cs.clone()).unwrap();
            println!("  N={:>4}: {:>8} constraints", n, cs.num_constraints());
        }
        println!("  (MiMC sponge dominates: ~728 constraints per element × 2N)");
        println!("  N=16384 (production): estimated ~24M constraints");
    }

    // ======================================================================
    // Groth16 Prove + Verify
    // ======================================================================

    #[test]
    fn test_rotate_groth16_prove_and_verify() {
        println!("\n--- BfvRotate Groth16 Full Cycle (N={}, k=1) ---", TEST_N);

        // Setup
        let t0 = Instant::now();
        let empty = BfvRotateCircuit::empty(TEST_N, TEST_Q, 1);
        let (pk, vk) = Setup::test_setup(empty).expect("Setup failed");
        println!("  Setup:  {:?}", t0.elapsed());

        // Create valid instance
        let c0_in = deterministic_coefficients(TEST_N, TEST_Q, 42);
        let c0_out = simulate_rotate(&c0_in, 1, TEST_Q);

        let circuit = BfvRotateCircuit::new(TEST_N, TEST_Q, 1, c0_in, c0_out);
        let commitment_in = circuit.commitment_in.unwrap();
        let commitment_out = circuit.commitment_out.unwrap();

        // Prove
        let t1 = Instant::now();
        let proof = Prover::prove_with_seed(circuit, &pk, [42u8; 32])
            .expect("Proving failed");
        println!("  Prove:  {:?}", t1.elapsed());

        // Verify
        let t2 = Instant::now();
        let public_inputs = vec![
            commitment_in,
            commitment_out,
            rotation_k_to_fr(1),
        ];
        let valid = Verifier::verify(&proof, &vk, &public_inputs)
            .expect("Verification failed");
        println!("  Verify: {:?}", t2.elapsed());
        println!("  Proof size: {} bytes", Groth16Proof::SIZE);

        assert!(valid, "Valid rotation proof should verify");
    }

    #[test]
    fn test_rotate_groth16_wrong_public_input_rejected() {
        let empty = BfvRotateCircuit::empty(TEST_N, TEST_Q, 1);
        let (pk, vk) = Setup::test_setup(empty).expect("Setup failed");

        let c0_in = deterministic_coefficients(TEST_N, TEST_Q, 42);
        let c0_out = simulate_rotate(&c0_in, 1, TEST_Q);

        let circuit = BfvRotateCircuit::new(TEST_N, TEST_Q, 1, c0_in, c0_out);
        let commitment_in = circuit.commitment_in.unwrap();
        let commitment_out = circuit.commitment_out.unwrap();

        let proof = Prover::prove_with_seed(circuit, &pk, [42u8; 32])
            .expect("Proving failed");

        // Wrong commitment_in
        let wrong_inputs = vec![
            Fr::from(999999u64), // wrong
            commitment_out,
            rotation_k_to_fr(1),
        ];
        let valid = Verifier::verify(&proof, &vk, &wrong_inputs)
            .expect("Verification call failed");

        assert!(!valid, "Wrong public input should fail verification");
    }
}

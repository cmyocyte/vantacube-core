// BFV Prefix Sum Circuit
//
// Groth16 circuit proving correct execution of the Hillis-Steele prefix sum,
// which is the core of the FHE clearing pipeline. The prefix sum consists of
// `num_rounds` rounds of rotate(2^r) + add for r = 0, 1, ..., num_rounds-1.
//
// KEY OPTIMIZATION: Instead of proving each rotation separately (7 circuits
// × 2 sponge commitments = 14 sponge hashes), this circuit proves the ENTIRE
// prefix sum with only 2 sponge commitments (input + final output). Intermediate
// states are private witnesses, not committed. This eliminates 12 sponge hashes,
// giving a ~7x constraint reduction compared to 7 separate BfvRotateCircuit proofs.
//
// What this proves:
// Given committed input ciphertext c0 and output ciphertext c0':
//   After applying num_rounds rounds of (rotate(k_r) + add):
//     round_r(c0) = c0 + rotate(c0, rotation_amounts[r])
//   The final result equals c0'.
//
// PUBLIC INPUTS (2 field elements):
//   1. commitment_in  — MiMC sponge hash of input c0 coefficients
//   2. commitment_out — MiMC sponge hash of output c0 coefficients
//
// WITNESS (private):
//   - c0_states[0..num_rounds+1][0..N] — coefficient states at each round
//   - carries[0..num_rounds][0..N]     — modular reduction carry bits
//
// Constraint count (approximate):
//   2 × N × 728 (sponge) + num_rounds × 2N (addition + carry)
//   N=64,  7 rounds: ~94K constraints   (~0.33x of 7 separate rotations)
//   N=128, 7 rounds: ~188K constraints
//   N=16384, 7 rounds: ~24M constraints (~same as 1 rotation, but proves ALL 7)
//
// Use cases:
//   - Prefix sum: rotation_amounts = [1, 2, 4, 8, 16, 32, 64]
//   - Suffix sum: rotation_amounts = [-1, -2, -4, -8, -16, -32, -64]

use ark_bn254::Fr;
use ark_ff::PrimeField;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use ark_r1cs_std::prelude::*;
use ark_r1cs_std::fields::fp::FpVar;

use super::gadgets::{mimc_round_constants, mimc_sponge_var};
use super::bfv_add_plain::coefficient_commitment;
use super::bfv_rotate::{compute_automorphism_permutation, simulate_rotate};

// ============================================================================
// Helper Functions
// ============================================================================

/// Invert a permutation: given perm[src] = (dest, negated), returns
/// inv[dest] = (src, negated) for all positions.
fn invert_permutation(perm: &[(usize, bool)]) -> Vec<(usize, bool)> {
    let n = perm.len();
    let mut inv = vec![(0usize, false); n];
    for (src, &(dest, neg)) in perm.iter().enumerate() {
        inv[dest] = (src, neg);
    }
    inv
}

/// Simulate one round of the prefix sum at coefficient level.
///
/// Computes: c0_next = c0_current + rotate(c0_current, rotation_k)
/// All arithmetic is mod q.
pub fn simulate_prefix_sum_round(c0: &[u64], rotation_k: i32, q: u64) -> Vec<u64> {
    let rotated = simulate_rotate(c0, rotation_k, q);
    let n = c0.len();
    let mut result = vec![0u64; n];
    for i in 0..n {
        result[i] = ((c0[i] as u128 + rotated[i] as u128) % q as u128) as u64;
    }
    result
}

/// Simulate the full prefix sum (all rounds).
///
/// Returns the final c0 state and all intermediate states (including input and output).
/// states[0] = c0_in, states[num_rounds] = c0_out.
pub fn simulate_prefix_sum(
    c0_in: &[u64],
    rotation_amounts: &[i32],
    q: u64,
) -> Vec<Vec<u64>> {
    let mut states = Vec::with_capacity(rotation_amounts.len() + 1);
    states.push(c0_in.to_vec());

    let mut current = c0_in.to_vec();
    for &k in rotation_amounts {
        current = simulate_prefix_sum_round(&current, k, q);
        states.push(current.clone());
    }
    states
}

// ============================================================================
// BfvPrefixSumCircuit
// ============================================================================

/// BFV prefix sum circuit.
///
/// Proves the entire Hillis-Steele prefix sum was computed correctly with only
/// 2 sponge commitments (input + output), eliminating intermediate commitment
/// overhead from individual rotation proofs.
///
/// The circuit structure (permutation wiring per round) is fixed at setup time,
/// so any change to rotation_amounts requires new proving/verification keys.
#[derive(Clone)]
pub struct BfvPrefixSumCircuit {
    /// Polynomial degree (number of coefficients)
    pub n: usize,
    /// Ciphertext modulus q
    pub modulus: u64,
    /// Rotation amounts per round (e.g., [1, 2, 4, 8, 16, 32, 64] for 128 buckets)
    pub rotation_amounts: Vec<i32>,

    // Public inputs
    pub commitment_in: Option<Fr>,
    pub commitment_out: Option<Fr>,

    // Private witness
    /// Coefficient states at each round boundary.
    /// c0_states[0] = input, c0_states[num_rounds] = output.
    /// Length = num_rounds + 1, each inner vec has length N.
    pub c0_states: Option<Vec<Vec<u64>>>,
    /// Carry bits for modular addition per round.
    /// carries[r][j] = whether c0_current[j] + rotated[j] >= q at round r.
    /// Length = num_rounds, each inner vec has length N.
    pub carries: Option<Vec<Vec<bool>>>,
}

impl BfvPrefixSumCircuit {
    /// Create an empty circuit for setup (key generation).
    ///
    /// Parameters (n, modulus, rotation_amounts) must be fixed at setup time.
    pub fn empty(n: usize, modulus: u64, rotation_amounts: Vec<i32>) -> Self {
        assert!(n >= 2 && n.is_power_of_two(), "N must be power of 2 and >= 2");
        assert!(!rotation_amounts.is_empty(), "Must have at least one rotation round");

        Self {
            n,
            modulus,
            rotation_amounts,
            commitment_in: None,
            commitment_out: None,
            c0_states: None,
            carries: None,
        }
    }

    /// Create a circuit with full witness for proving.
    ///
    /// Takes only the input c0 — all intermediate states, carries, and commitments
    /// are computed automatically by simulating the prefix sum.
    pub fn new(
        n: usize,
        modulus: u64,
        rotation_amounts: Vec<i32>,
        c0_in: Vec<u64>,
    ) -> Self {
        assert_eq!(c0_in.len(), n, "c0_in length must equal n");
        assert!(n >= 2 && n.is_power_of_two(), "N must be power of 2 and >= 2");
        assert!(!rotation_amounts.is_empty(), "Must have at least one rotation round");

        // Simulate the full prefix sum to get all intermediate states
        let c0_states = simulate_prefix_sum(&c0_in, &rotation_amounts, modulus);
        let num_rounds = rotation_amounts.len();

        // Compute carry witnesses for each round
        let mut carries = Vec::with_capacity(num_rounds);
        for r in 0..num_rounds {
            let c0_current = &c0_states[r];
            let rotated = simulate_rotate(c0_current, rotation_amounts[r], modulus);
            let perm = compute_automorphism_permutation(n, rotation_amounts[r]);
            let inv_perm = invert_permutation(&perm);

            let mut round_carries = Vec::with_capacity(n);
            for j in 0..n {
                let (src, negated) = inv_perm[j];
                let sum: u128 = if !negated {
                    c0_current[j] as u128 + c0_current[src] as u128
                } else {
                    c0_current[j] as u128 + modulus as u128 - c0_current[src] as u128
                };
                round_carries.push(sum >= modulus as u128);
            }
            carries.push(round_carries);
        }

        // Compute sponge commitments for input and output
        let commitment_in = coefficient_commitment(&c0_states[0]);
        let commitment_out = coefficient_commitment(&c0_states[num_rounds]);

        Self {
            n,
            modulus,
            rotation_amounts,
            commitment_in: Some(commitment_in),
            commitment_out: Some(commitment_out),
            c0_states: Some(c0_states),
            carries: Some(carries),
        }
    }

    /// Create a circuit with explicit input and output for proving.
    ///
    /// Useful when you already have the computed output and want to prove it matches.
    pub fn new_with_output(
        n: usize,
        modulus: u64,
        rotation_amounts: Vec<i32>,
        c0_in: Vec<u64>,
        c0_out: Vec<u64>,
    ) -> Self {
        let circuit = Self::new(n, modulus, rotation_amounts, c0_in);
        // Verify the provided output matches the simulated one
        let num_rounds = circuit.rotation_amounts.len();
        let expected_out = &circuit.c0_states.as_ref().unwrap()[num_rounds];
        assert_eq!(&c0_out, expected_out, "Provided c0_out doesn't match simulated prefix sum");
        circuit
    }
}

impl ConstraintSynthesizer<Fr> for BfvPrefixSumCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let n = self.n;
        let q_const = FpVar::constant(Fr::from(self.modulus));
        let num_rounds = self.rotation_amounts.len();

        // === Allocate public inputs (2 field elements) ===

        let commitment_in_var = FpVar::<Fr>::new_input(cs.clone(), || {
            Ok(self.commitment_in.unwrap_or(Fr::from(0u64)))
        })?;

        let commitment_out_var = FpVar::<Fr>::new_input(cs.clone(), || {
            Ok(self.commitment_out.unwrap_or(Fr::from(0u64)))
        })?;

        // === Allocate private witness: all coefficient states ===

        let default_states = vec![vec![0u64; n]; num_rounds + 1];
        let state_vals = self.c0_states.as_ref().unwrap_or(&default_states);

        let mut state_vars: Vec<Vec<FpVar<Fr>>> = Vec::with_capacity(num_rounds + 1);
        for r in 0..=num_rounds {
            let round_vars: Vec<FpVar<Fr>> = (0..n)
                .map(|j| {
                    FpVar::<Fr>::new_witness(cs.clone(), || {
                        Ok(Fr::from(state_vals[r][j]))
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            state_vars.push(round_vars);
        }

        // === Allocate private witness: carry booleans ===

        let default_carries = vec![vec![false; n]; num_rounds];
        let carry_vals = self.carries.as_ref().unwrap_or(&default_carries);

        let mut carry_vars: Vec<Vec<Boolean<Fr>>> = Vec::with_capacity(num_rounds);
        for r in 0..num_rounds {
            let round_carries: Vec<Boolean<Fr>> = (0..n)
                .map(|j| {
                    Boolean::<Fr>::new_witness(cs.clone(), || {
                        Ok(carry_vals[r][j])
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            carry_vars.push(round_carries);
        }

        // === MiMC round constants ===

        let rc_native = mimc_round_constants();
        let rc_vars: Vec<FpVar<Fr>> = rc_native.iter()
            .map(|c| FpVar::constant(*c))
            .collect();

        // === Constraint 1: commitment_in == MiMC_sponge(c0_states[0]) ===

        let computed_commitment_in = mimc_sponge_var(&state_vars[0], &rc_vars)?;
        commitment_in_var.enforce_equal(&computed_commitment_in)?;

        // === Constraint 2: commitment_out == MiMC_sponge(c0_states[last]) ===

        let computed_commitment_out = mimc_sponge_var(&state_vars[num_rounds], &rc_vars)?;
        commitment_out_var.enforce_equal(&computed_commitment_out)?;

        // === Constraint 3: For each round, enforce rotate + add ===
        //
        // For round r with rotation amount k_r:
        //   perm_r = compute_automorphism_permutation(n, k_r)
        //   inv_perm_r = invert(perm_r)  [inv_perm_r[j] = (src, negated)]
        //
        //   For each position j:
        //     (src, negated) = inv_perm_r[j]
        //     c0_next[j] + carry[j] * q = c0_current[j] + rotated_value
        //
        //   Where rotated_value at position j = c0_current[src] (or q - c0_current[src])
        //   and carry[j] ∈ {0, 1} handles modular reduction.
        //
        //   Non-negated: c0_next[j] + carry*q = c0_current[j] + c0_current[src]
        //   Negated:     c0_next[j] + carry*q = c0_current[j] + q - c0_current[src]
        //
        //   The negated-zero case (src = 0, rotated = 0) works automatically:
        //   sum = c0_current[j] + q - 0 = c0_current[j] + q, carry = 1,
        //   c0_next[j] = c0_current[j]. Correct!

        for r in 0..num_rounds {
            let perm = compute_automorphism_permutation(n, self.rotation_amounts[r]);
            let inv_perm = invert_permutation(&perm);

            for j in 0..n {
                let (src, negated) = inv_perm[j];
                let carry_fp = FpVar::<Fr>::from(carry_vars[r][j].clone());
                let lhs = &state_vars[r + 1][j] + &carry_fp * &q_const;

                if !negated {
                    // c0_next[j] + carry*q = c0_current[j] + c0_current[src]
                    let rhs = &state_vars[r][j] + &state_vars[r][src];
                    lhs.enforce_equal(&rhs)?;
                } else {
                    // c0_next[j] + carry*q = c0_current[j] + q - c0_current[src]
                    let rhs = &state_vars[r][j] + &q_const - &state_vars[r][src];
                    lhs.enforce_equal(&rhs)?;
                }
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

    // Same toy BFV parameters as other bfv circuit tests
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
    // Simulation Tests
    // ======================================================================

    #[test]
    fn test_simulate_prefix_sum_round() {
        let c0 = deterministic_coefficients(TEST_N, TEST_Q, 42);

        // Manually compute: c0_next = c0 + rotate(c0, 1)
        let rotated = simulate_rotate(&c0, 1, TEST_Q);
        let mut expected = vec![0u64; TEST_N];
        for i in 0..TEST_N {
            expected[i] = ((c0[i] as u128 + rotated[i] as u128) % TEST_Q as u128) as u64;
        }

        let result = simulate_prefix_sum_round(&c0, 1, TEST_Q);
        assert_eq!(result, expected, "Prefix sum round simulation should match manual computation");
    }

    #[test]
    fn test_simulate_prefix_sum_multi_round() {
        let c0 = deterministic_coefficients(TEST_N, TEST_Q, 42);
        let rotation_amounts = vec![1, 2, 4];

        let states = simulate_prefix_sum(&c0, &rotation_amounts, TEST_Q);
        assert_eq!(states.len(), 4, "Should have 4 states (input + 3 rounds)");
        assert_eq!(states[0], c0, "First state should be input");

        // Verify each round
        let expected_1 = simulate_prefix_sum_round(&c0, 1, TEST_Q);
        assert_eq!(states[1], expected_1);

        let expected_2 = simulate_prefix_sum_round(&expected_1, 2, TEST_Q);
        assert_eq!(states[2], expected_2);

        let expected_3 = simulate_prefix_sum_round(&expected_2, 4, TEST_Q);
        assert_eq!(states[3], expected_3);
    }

    // ======================================================================
    // Circuit Satisfaction Tests
    // ======================================================================

    #[test]
    fn test_prefix_sum_valid_3_rounds() {
        let c0_in = deterministic_coefficients(TEST_N, TEST_Q, 42);
        let rotation_amounts = vec![1, 2, 4];

        let circuit = BfvPrefixSumCircuit::new(
            TEST_N, TEST_Q, rotation_amounts, c0_in,
        );

        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();

        println!("Prefix sum (3 rounds, N={}): {} constraints", TEST_N, cs.num_constraints());
        assert!(cs.is_satisfied().unwrap(), "Valid prefix sum should satisfy");
    }

    #[test]
    fn test_prefix_sum_valid_7_rounds() {
        let c0_in = deterministic_coefficients(TEST_N, TEST_Q, 42);
        let rotation_amounts = vec![1, 2, 4, 8, 16, 32, 64]; // Full 128-bucket clearing

        let circuit = BfvPrefixSumCircuit::new(
            TEST_N, TEST_Q, rotation_amounts, c0_in,
        );

        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();

        println!("Prefix sum (7 rounds, N={}): {} constraints", TEST_N, cs.num_constraints());
        assert!(cs.is_satisfied().unwrap(), "Valid 7-round prefix sum should satisfy");
    }

    #[test]
    fn test_prefix_sum_wrong_output_rejected() {
        let c0_in = deterministic_coefficients(TEST_N, TEST_Q, 42);
        let rotation_amounts = vec![1, 2, 4];

        let mut circuit = BfvPrefixSumCircuit::new(
            TEST_N, TEST_Q, rotation_amounts, c0_in,
        );

        // Corrupt the final output state
        if let Some(ref mut states) = circuit.c0_states {
            let last = states.len() - 1;
            states[last][0] = (states[last][0] + 1) % TEST_Q;
        }

        // Recompute output commitment with corrupted values
        let corrupted_out = &circuit.c0_states.as_ref().unwrap().last().unwrap();
        circuit.commitment_out = Some(coefficient_commitment(corrupted_out));

        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();

        assert!(!cs.is_satisfied().unwrap(),
            "Corrupted output should fail (intermediate round constraint violated)");
    }

    #[test]
    fn test_prefix_sum_single_round() {
        // A single-round prefix sum should give the same result as rotate + add
        let c0_in = deterministic_coefficients(TEST_N, TEST_Q, 42);
        let rotation_amounts = vec![1];

        let states = simulate_prefix_sum(&c0_in, &rotation_amounts, TEST_Q);
        let expected = simulate_prefix_sum_round(&c0_in, 1, TEST_Q);
        assert_eq!(states[1], expected, "Single round should match direct computation");

        let circuit = BfvPrefixSumCircuit::new(
            TEST_N, TEST_Q, rotation_amounts, c0_in,
        );

        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();

        println!("Prefix sum (1 round, N={}): {} constraints", TEST_N, cs.num_constraints());
        assert!(cs.is_satisfied().unwrap(), "Single round prefix sum should satisfy");
    }

    #[test]
    fn test_prefix_sum_negative_rotations_suffix_sum() {
        // Suffix sum uses negative rotation amounts
        let c0_in = deterministic_coefficients(TEST_N, TEST_Q, 42);
        let rotation_amounts = vec![-1, -2, -4];

        let circuit = BfvPrefixSumCircuit::new(
            TEST_N, TEST_Q, rotation_amounts, c0_in,
        );

        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();

        println!("Suffix sum (3 rounds, N={}): {} constraints", TEST_N, cs.num_constraints());
        assert!(cs.is_satisfied().unwrap(), "Suffix sum (negative rotations) should satisfy");
    }

    #[test]
    fn test_prefix_sum_wrong_commitment_rejected() {
        let c0_in = deterministic_coefficients(TEST_N, TEST_Q, 42);
        let rotation_amounts = vec![1, 2];

        let mut circuit = BfvPrefixSumCircuit::new(
            TEST_N, TEST_Q, rotation_amounts, c0_in,
        );

        // Corrupt input commitment
        circuit.commitment_in = Some(Fr::from(999999u64));

        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();

        assert!(!cs.is_satisfied().unwrap(), "Wrong input commitment should fail");
    }

    #[test]
    fn test_prefix_sum_all_zeros() {
        let c0_in = vec![0u64; TEST_N];
        let rotation_amounts = vec![1, 2, 4];

        let states = simulate_prefix_sum(&c0_in, &rotation_amounts, TEST_Q);
        // Prefix sum of all zeros should stay all zeros
        for state in &states {
            assert!(state.iter().all(|&v| v == 0), "All-zero prefix sum should remain zero");
        }

        let circuit = BfvPrefixSumCircuit::new(
            TEST_N, TEST_Q, rotation_amounts, c0_in,
        );

        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();

        assert!(cs.is_satisfied().unwrap(), "All-zero prefix sum should satisfy");
    }

    // ======================================================================
    // Constraint Scaling
    // ======================================================================

    #[test]
    fn test_prefix_sum_constraint_scaling() {
        println!("\n--- BfvPrefixSum Constraint Scaling (7 rounds) ---");
        let rotation_amounts_7 = vec![1, 2, 4, 8, 16, 32, 64];

        for n in [64, 128, 256] {
            let circuit = BfvPrefixSumCircuit::empty(n, TEST_Q, rotation_amounts_7.clone());
            let cs = ConstraintSystem::<Fr>::new_ref();
            circuit.generate_constraints(cs.clone()).unwrap();
            let prefix_count = cs.num_constraints();

            println!("  N={:>4}: {:>8} constraints (prefix sum, 7 rounds)", n, prefix_count);
        }

        println!();
        println!("  For comparison, 7 separate BfvRotateCircuit proofs:");
        println!("  N=  64: ~326,795 constraints (7 × 46,685)");
        println!("  N= 128: ~653,569 constraints (7 × 93,367)");
        println!("  N=16384: ~168M   constraints (7 × 24M) vs ~24M prefix sum");
    }

    #[test]
    fn test_prefix_sum_vs_separate_rotations() {
        // Compare constraint count: prefix sum vs 7 separate rotations
        let n = TEST_N;
        let rotation_amounts = vec![1, 2, 4, 8, 16, 32, 64];

        // Prefix sum circuit: 1 proof for all 7 rounds
        let prefix_circuit = BfvPrefixSumCircuit::empty(n, TEST_Q, rotation_amounts.clone());
        let cs_prefix = ConstraintSystem::<Fr>::new_ref();
        prefix_circuit.generate_constraints(cs_prefix.clone()).unwrap();
        let prefix_count = cs_prefix.num_constraints();

        // 7 separate rotation circuits
        let mut separate_total = 0;
        for &k in &rotation_amounts {
            let rotate_circuit = super::super::bfv_rotate::BfvRotateCircuit::empty(n, TEST_Q, k);
            let cs_rotate = ConstraintSystem::<Fr>::new_ref();
            rotate_circuit.generate_constraints(cs_rotate.clone()).unwrap();
            separate_total += cs_rotate.num_constraints();
        }

        let ratio = separate_total as f64 / prefix_count as f64;
        println!("\n--- Prefix Sum vs Separate Rotations (N={}) ---", n);
        println!("  Prefix sum (1 proof): {:>8} constraints", prefix_count);
        println!("  Separate   (7 proofs): {:>8} constraints", separate_total);
        println!("  Improvement: {:.1}x", ratio);

        assert!(ratio > 2.0, "Prefix sum should be at least 2x better than separate rotations");
    }

    // ======================================================================
    // Groth16 Prove + Verify
    // ======================================================================

    #[test]
    fn test_prefix_sum_groth16_prove_and_verify() {
        println!("\n--- BfvPrefixSum Groth16 Full Cycle (N={}, 3 rounds) ---", TEST_N);

        let rotation_amounts = vec![1, 2, 4];

        // Setup
        let t0 = Instant::now();
        let empty = BfvPrefixSumCircuit::empty(TEST_N, TEST_Q, rotation_amounts.clone());
        let (pk, vk) = Setup::test_setup(empty).expect("Setup failed");
        println!("  Setup:  {:?}", t0.elapsed());

        // Create valid instance
        let c0_in = deterministic_coefficients(TEST_N, TEST_Q, 42);
        let circuit = BfvPrefixSumCircuit::new(
            TEST_N, TEST_Q, rotation_amounts, c0_in,
        );
        let commitment_in = circuit.commitment_in.unwrap();
        let commitment_out = circuit.commitment_out.unwrap();

        // Prove
        let t1 = Instant::now();
        let proof = Prover::prove_with_seed(circuit, &pk, [42u8; 32])
            .expect("Proving failed");
        println!("  Prove:  {:?}", t1.elapsed());

        // Verify
        let t2 = Instant::now();
        let public_inputs = vec![commitment_in, commitment_out];
        let valid = Verifier::verify(&proof, &vk, &public_inputs)
            .expect("Verification failed");
        println!("  Verify: {:?}", t2.elapsed());
        println!("  Proof size: {} bytes", Groth16Proof::SIZE);

        assert!(valid, "Valid prefix sum proof should verify");
    }

    #[test]
    fn test_prefix_sum_groth16_wrong_input_rejected() {
        let rotation_amounts = vec![1, 2];

        let empty = BfvPrefixSumCircuit::empty(TEST_N, TEST_Q, rotation_amounts.clone());
        let (pk, vk) = Setup::test_setup(empty).expect("Setup failed");

        let c0_in = deterministic_coefficients(TEST_N, TEST_Q, 42);
        let circuit = BfvPrefixSumCircuit::new(
            TEST_N, TEST_Q, rotation_amounts, c0_in,
        );
        let commitment_in = circuit.commitment_in.unwrap();
        let commitment_out = circuit.commitment_out.unwrap();

        let proof = Prover::prove_with_seed(circuit, &pk, [42u8; 32])
            .expect("Proving failed");

        // Wrong commitment_in
        let wrong_inputs = vec![Fr::from(999999u64), commitment_out];
        let valid = Verifier::verify(&proof, &vk, &wrong_inputs)
            .expect("Verification call failed");

        assert!(!valid, "Wrong public input should fail verification");
    }
}

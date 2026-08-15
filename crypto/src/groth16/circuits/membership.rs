// Membership Proof Circuit
// Proves "I'm in the anonymity set" without revealing which member
//
// Migrated from custom r1cs module to arkworks native R1CS.
// Uses MiMC sponge for hashing (matches gadgets.rs and fhe_match.rs).

use ark_bn254::Fr;
use ark_ff::PrimeField;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use ark_r1cs_std::prelude::*;
use ark_r1cs_std::fields::fp::FpVar;

use super::gadgets::{Gadgets, MERKLE_DEPTH, mimc_round_constants};

// ============================================================================
// Membership Proof Circuit
// ============================================================================

/// Membership proof circuit (arkworks native).
///
/// Public Inputs:
/// - merkle_root: Root of the Merkle tree (identifies the anonymity set)
/// - nullifier: Prevents double-spending
///
/// Private Inputs (Witness):
/// - secret: The secret value (known only to prover)
/// - nonce: For nullifier generation
/// - path: Merkle proof path (sibling hashes, length = MERKLE_DEPTH)
/// - indices: Path directions (left/right at each level, MERKLE_DEPTH booleans)
///
/// Proves:
/// 1. leaf = MiMC(secret)
/// 2. Merkle proof from leaf to merkle_root verifies
/// 3. nullifier = MiMC(secret, nonce) matches public nullifier
#[derive(Clone)]
pub struct MembershipCircuit {
    /// The secret value (private)
    pub secret: Option<Fr>,
    /// Nonce for nullifier derivation (private)
    pub nonce: Option<Fr>,
    /// Merkle proof siblings (private)
    pub path: Vec<Option<Fr>>,
    /// Merkle proof path directions (private, true = right child)
    pub indices: Vec<Option<bool>>,
    /// Expected Merkle root (public)
    pub merkle_root: Option<Fr>,
    /// Expected nullifier (public)
    pub nullifier: Option<Fr>,
}

impl MembershipCircuit {
    /// Create a new membership circuit with all witnesses.
    pub fn new(
        secret: Fr,
        nonce: Fr,
        path: Vec<Fr>,
        indices: Vec<bool>,
        merkle_root: Fr,
        nullifier: Fr,
    ) -> Self {
        assert_eq!(path.len(), MERKLE_DEPTH);
        assert_eq!(indices.len(), MERKLE_DEPTH);
        Self {
            secret: Some(secret),
            nonce: Some(nonce),
            path: path.into_iter().map(Some).collect(),
            indices: indices.into_iter().map(Some).collect(),
            merkle_root: Some(merkle_root),
            nullifier: Some(nullifier),
        }
    }

    /// Create an empty circuit for constraint counting / setup.
    pub fn empty() -> Self {
        Self {
            secret: None,
            nonce: None,
            path: vec![None; MERKLE_DEPTH],
            indices: vec![None; MERKLE_DEPTH],
            merkle_root: None,
            nullifier: None,
        }
    }

    /// Estimated constraint count.
    pub fn estimated_constraints() -> usize {
        // Per level: ~364 (MiMC) + 1 (boolean) + 2 (select) ≈ 367
        // Plus leaf hash + nullifier hash
        MERKLE_DEPTH * 367 + 364 * 2
    }
}

impl ConstraintSynthesizer<Fr> for MembershipCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        // Allocate round constants
        let rc = Gadgets::alloc_round_constants(cs.clone())?;

        // === Public Inputs ===
        let merkle_root_var = FpVar::new_input(cs.clone(), || {
            self.merkle_root.ok_or(SynthesisError::AssignmentMissing)
        })?;
        let nullifier_public = FpVar::new_input(cs.clone(), || {
            self.nullifier.ok_or(SynthesisError::AssignmentMissing)
        })?;

        // === Private Inputs ===
        let secret_var = FpVar::new_witness(cs.clone(), || {
            self.secret.ok_or(SynthesisError::AssignmentMissing)
        })?;
        let nonce_var = FpVar::new_witness(cs.clone(), || {
            self.nonce.ok_or(SynthesisError::AssignmentMissing)
        })?;

        let mut path_vars = Vec::with_capacity(MERKLE_DEPTH);
        for p in &self.path {
            path_vars.push(FpVar::new_witness(cs.clone(), || {
                p.ok_or(SynthesisError::AssignmentMissing)
            })?);
        }

        let mut index_vars = Vec::with_capacity(MERKLE_DEPTH);
        for idx in &self.indices {
            index_vars.push(Boolean::new_witness(cs.clone(), || {
                idx.ok_or(SynthesisError::AssignmentMissing)
            })?);
        }

        // === Circuit Logic ===

        // 1. Compute leaf = MiMC(secret)
        let leaf = Gadgets::hash_var(&[secret_var.clone()], &rc)?;

        // 2. Verify Merkle proof
        Gadgets::verify_merkle_proof(&leaf, &path_vars, &index_vars, &merkle_root_var, &rc)?;

        // 3. Compute and verify nullifier = MiMC(secret, nonce)
        let nullifier_computed = Gadgets::compute_nullifier(&secret_var, &nonce_var, &rc)?;
        nullifier_computed.enforce_equal(&nullifier_public)?;

        Ok(())
    }
}

// ============================================================================
// Balance Proof Circuit
// ============================================================================

/// Balance proof circuit (arkworks native).
///
/// Proves "balance >= amount" without revealing balance.
///
/// Public Inputs:
/// - amount: The minimum required balance
/// - commitment: Commitment to the actual balance
///
/// Private Inputs:
/// - balance: The actual balance (hidden)
/// - blinding: Blinding factor for commitment
///
/// Proves:
/// 1. commitment = MiMC(balance, blinding)
/// 2. balance >= amount (via range check on balance - amount)
/// 3. balance is in [0, 2^bits)
#[derive(Clone)]
pub struct BalanceCircuit {
    pub amount: Option<u64>,
    pub commitment: Option<Fr>,
    pub balance: Option<u64>,
    pub blinding: Option<Fr>,
    pub bits: usize,
}

impl BalanceCircuit {
    pub fn new(amount: u64, commitment: Fr, balance: u64, blinding: Fr, bits: usize) -> Self {
        Self {
            amount: Some(amount),
            commitment: Some(commitment),
            balance: Some(balance),
            blinding: Some(blinding),
            bits,
        }
    }

    pub fn empty(bits: usize) -> Self {
        Self {
            amount: None,
            commitment: None,
            balance: None,
            blinding: None,
            bits,
        }
    }
}

impl ConstraintSynthesizer<Fr> for BalanceCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let rc = Gadgets::alloc_round_constants(cs.clone())?;

        // === Public Inputs ===
        let amount_native = self.amount.unwrap_or(0);
        let amount_var = FpVar::new_input(cs.clone(), || {
            Ok(Fr::from(self.amount.ok_or(SynthesisError::AssignmentMissing)?))
        })?;
        let commitment_public = FpVar::new_input(cs.clone(), || {
            self.commitment.ok_or(SynthesisError::AssignmentMissing)
        })?;

        // === Private Inputs ===
        let balance_native = self.balance.unwrap_or(0);
        let balance_var = FpVar::new_witness(cs.clone(), || {
            Ok(Fr::from(self.balance.ok_or(SynthesisError::AssignmentMissing)?))
        })?;
        let blinding_var = FpVar::new_witness(cs.clone(), || {
            self.blinding.ok_or(SynthesisError::AssignmentMissing)
        })?;

        // === Circuit Logic ===

        // 1. Verify commitment = MiMC(balance, blinding)
        let commitment_computed = Gadgets::commit(&balance_var, &blinding_var, &rc)?;
        commitment_computed.enforce_equal(&commitment_public)?;

        // 2. Range check balance in [0, 2^bits)
        Gadgets::range_check(cs.clone(), &balance_var, balance_native, self.bits)?;

        // 3. Prove balance >= amount (difference is non-negative)
        let diff_native = balance_native.checked_sub(amount_native).unwrap_or(0);
        let diff_var = FpVar::new_witness(cs.clone(), || Ok(Fr::from(diff_native)))?;

        // Constrain: diff = balance - amount
        let expected_diff = &balance_var - &amount_var;
        diff_var.enforce_equal(&expected_diff)?;

        // Range check diff (proves it's non-negative)
        Gadgets::range_check(cs.clone(), &diff_var, diff_native, self.bits)?;

        Ok(())
    }
}

// ============================================================================
// Transaction Validity Circuit
// ============================================================================

/// Transaction validity circuit (arkworks native).
///
/// Proves inputs = outputs + fee (conservation of value).
///
/// Public Inputs:
/// - output_commitments[]: Commitments to outputs
/// - fee: Transaction fee
///
/// Private Inputs:
/// - input_values[]: Actual input amounts
/// - output_values[]: Actual output amounts
/// - blindings[]: Blinding factors for output commitments
///
/// Proves:
/// 1. All output commitments are correctly formed
/// 2. All values are non-negative (range checked)
/// 3. sum(inputs) = sum(outputs) + fee
#[derive(Clone)]
pub struct TransactionCircuit {
    pub input_values: Vec<Option<u64>>,
    pub output_values: Vec<Option<u64>>,
    pub output_commitments: Vec<Option<Fr>>,
    pub blindings: Vec<Option<Fr>>,
    pub fee: Option<u64>,
    pub bits: usize,
}

impl TransactionCircuit {
    pub fn new(
        input_values: Vec<u64>,
        output_values: Vec<u64>,
        output_commitments: Vec<Fr>,
        blindings: Vec<Fr>,
        fee: u64,
        bits: usize,
    ) -> Self {
        Self {
            input_values: input_values.into_iter().map(Some).collect(),
            output_values: output_values.into_iter().map(Some).collect(),
            output_commitments: output_commitments.into_iter().map(Some).collect(),
            blindings: blindings.into_iter().map(Some).collect(),
            fee: Some(fee),
            bits,
        }
    }

    pub fn empty(n_inputs: usize, n_outputs: usize, bits: usize) -> Self {
        Self {
            input_values: vec![None; n_inputs],
            output_values: vec![None; n_outputs],
            output_commitments: vec![None; n_outputs],
            blindings: vec![None; n_outputs],
            fee: None,
            bits,
        }
    }
}

impl ConstraintSynthesizer<Fr> for TransactionCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let rc = Gadgets::alloc_round_constants(cs.clone())?;
        let n_inputs = self.input_values.len();
        let n_outputs = self.output_values.len();

        // === Public Inputs ===

        let mut output_commitment_vars = Vec::with_capacity(n_outputs);
        for oc in &self.output_commitments {
            output_commitment_vars.push(FpVar::new_input(cs.clone(), || {
                oc.ok_or(SynthesisError::AssignmentMissing)
            })?);
        }

        let fee_native = self.fee.unwrap_or(0);
        let fee_var = FpVar::new_input(cs.clone(), || {
            Ok(Fr::from(self.fee.ok_or(SynthesisError::AssignmentMissing)?))
        })?;

        // === Private Inputs ===

        let mut input_vars = Vec::with_capacity(n_inputs);
        let mut input_natives = Vec::with_capacity(n_inputs);
        for iv in &self.input_values {
            let native = iv.unwrap_or(0);
            input_natives.push(native);
            input_vars.push(FpVar::new_witness(cs.clone(), || {
                Ok(Fr::from(iv.ok_or(SynthesisError::AssignmentMissing)?))
            })?);
        }

        let mut output_vars = Vec::with_capacity(n_outputs);
        let mut output_natives = Vec::with_capacity(n_outputs);
        for ov in &self.output_values {
            let native = ov.unwrap_or(0);
            output_natives.push(native);
            output_vars.push(FpVar::new_witness(cs.clone(), || {
                Ok(Fr::from(ov.ok_or(SynthesisError::AssignmentMissing)?))
            })?);
        }

        let mut blinding_vars = Vec::with_capacity(n_outputs);
        for b in &self.blindings {
            blinding_vars.push(FpVar::new_witness(cs.clone(), || {
                b.ok_or(SynthesisError::AssignmentMissing)
            })?);
        }

        // === Circuit Logic ===

        // 1. Verify all output commitments
        for i in 0..n_outputs {
            let computed = Gadgets::commit(&output_vars[i], &blinding_vars[i], &rc)?;
            computed.enforce_equal(&output_commitment_vars[i])?;
        }

        // 2. Range check all values
        for i in 0..n_inputs {
            Gadgets::range_check(cs.clone(), &input_vars[i], input_natives[i], self.bits)?;
        }
        for i in 0..n_outputs {
            Gadgets::range_check(cs.clone(), &output_vars[i], output_natives[i], self.bits)?;
        }

        // 3. Conservation: sum(inputs) = sum(outputs) + fee
        let mut sum_inputs = input_vars[0].clone();
        for v in &input_vars[1..] {
            sum_inputs = &sum_inputs + v;
        }

        let mut sum_outputs = output_vars[0].clone();
        for v in &output_vars[1..] {
            sum_outputs = &sum_outputs + v;
        }

        let sum_outputs_plus_fee = &sum_outputs + &fee_var;
        sum_inputs.enforce_equal(&sum_outputs_plus_fee)?;

        Ok(())
    }
}

/// Circuit constraint estimates.
#[derive(Debug, Clone)]
pub struct CircuitStats {
    pub n_public: usize,
    pub n_constraints_estimated: usize,
}

impl CircuitStats {
    pub fn membership() -> Self {
        Self {
            n_public: 2,
            n_constraints_estimated: MembershipCircuit::estimated_constraints(),
        }
    }

    pub fn balance(bits: usize) -> Self {
        Self {
            n_public: 2,
            n_constraints_estimated: bits * 3 + 364 + 50,
        }
    }

    pub fn transaction(n_inputs: usize, n_outputs: usize, bits: usize) -> Self {
        Self {
            n_public: n_outputs + 1,
            n_constraints_estimated: (n_inputs + n_outputs) * bits + n_outputs * 364 + 100,
        }
    }

    /// Groth16 verification is constant time, but with public inputs
    pub fn estimated_verification_cu(&self) -> u64 {
        80_000 + (self.n_public as u64 * 1_000)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::gadgets;
    use ark_relations::r1cs::ConstraintSystem;

    #[test]
    fn test_balance_circuit_satisfied() {
        let balance = 1000u64;
        let amount = 500u64;
        let blinding = Fr::from(42u64);
        let commitment = gadgets::Gadgets::commit_native(&Fr::from(balance), &blinding);

        let circuit = BalanceCircuit::new(amount, commitment, balance, blinding, 32);
        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();
        assert!(cs.is_satisfied().unwrap());
    }

    #[test]
    fn test_transaction_circuit_conservation() {
        let inputs = vec![1000u64, 500u64];
        let outputs = vec![800u64, 650u64];
        let fee = 50u64;
        // sum(inputs) = 1500, sum(outputs) + fee = 800 + 650 + 50 = 1500

        let blindings: Vec<Fr> = (0..outputs.len())
            .map(|i| Fr::from((i + 1) as u64))
            .collect();

        let commitments: Vec<Fr> = outputs
            .iter()
            .zip(blindings.iter())
            .map(|(v, b)| gadgets::Gadgets::commit_native(&Fr::from(*v), b))
            .collect();

        let circuit = TransactionCircuit::new(inputs, outputs, commitments, blindings, fee, 32);
        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();
        assert!(cs.is_satisfied().unwrap());
    }

    #[test]
    fn test_membership_stats() {
        let stats = CircuitStats::membership();
        assert_eq!(stats.n_public, 2);
        assert!(stats.estimated_verification_cu() < 100_000);
    }
}

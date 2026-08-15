// Circuit Gadgets — Reusable Building Blocks for ZK Circuits
//
// Migrated from custom r1cs module to arkworks native R1CS.
// Uses MiMC sponge (SNARK-friendly hash) instead of placeholder hashes.

use ark_bn254::Fr;
use ark_ff::{Field, PrimeField};
use ark_relations::r1cs::{ConstraintSystemRef, SynthesisError};
use ark_r1cs_std::prelude::*;
use ark_r1cs_std::fields::fp::FpVar;
use sha2::{Sha256, Digest};

/// Merkle tree depth for privacy pool
pub const MERKLE_DEPTH: usize = 20; // Supports 2^20 = 1M leaves

/// Number of MiMC rounds for 128-bit security over BN254 Fr.
const MIMC_ROUNDS: usize = 91;

/// Generate MiMC round constants via nothing-up-my-sleeve derivation.
pub fn mimc_round_constants() -> Vec<Fr> {
    let mut constants = Vec::with_capacity(MIMC_ROUNDS);
    for i in 0..MIMC_ROUNDS {
        let mut hasher = Sha256::new();
        hasher.update(b"fhe-dex-mimc-v1-round-");
        hasher.update((i as u32).to_le_bytes());
        let hash = hasher.finalize();
        constants.push(Fr::from_le_bytes_mod_order(&hash));
    }
    constants
}

/// MiMC permutation in-circuit: state <- (state + key + c_i)^7 per round.
fn mimc_encrypt_var(
    x: &FpVar<Fr>,
    key: &FpVar<Fr>,
    round_constants: &[FpVar<Fr>],
) -> Result<FpVar<Fr>, SynthesisError> {
    let mut state = x.clone();
    for c in round_constants {
        let t = &state + key + c;
        let t2 = &t * &t;
        let t4 = &t2 * &t2;
        let t6 = &t4 * &t2;
        let t7 = &t6 * &t;
        state = t7;
    }
    Ok(&state + key)
}

/// MiMC sponge in-circuit: absorb multiple field elements, squeeze one.
pub fn mimc_sponge_var(
    inputs: &[FpVar<Fr>],
    round_constants: &[FpVar<Fr>],
) -> Result<FpVar<Fr>, SynthesisError> {
    let key = FpVar::<Fr>::zero();
    let mut state = FpVar::<Fr>::zero();
    for input in inputs {
        state = &state + input;
        state = mimc_encrypt_var(&state, &key, round_constants)?;
    }
    Ok(state)
}

/// MiMC permutation native (off-chain).
fn mimc_encrypt_native(x: &Fr, key: &Fr, round_constants: &[Fr]) -> Fr {
    let mut state = *x;
    for c in round_constants {
        let t = state + key + c;
        let t2 = t * t;
        let t4 = t2 * t2;
        let t6 = t4 * t2;
        let t7 = t6 * t;
        state = t7;
    }
    state + key
}

/// MiMC sponge native (off-chain).
pub fn mimc_sponge_native(inputs: &[Fr], round_constants: &[Fr]) -> Fr {
    let key = Fr::from(0u64);
    let mut state = Fr::from(0u64);
    for input in inputs {
        state = state + input;
        state = mimc_encrypt_native(&state, &key, round_constants);
    }
    state
}

/// Gadgets — Collection of reusable arkworks circuit components.
pub struct Gadgets;

impl Gadgets {
    /// MiMC hash gadget (SNARK-friendly, ~364 constraints per hash).
    pub fn hash_var(
        inputs: &[FpVar<Fr>],
        round_constants: &[FpVar<Fr>],
    ) -> Result<FpVar<Fr>, SynthesisError> {
        mimc_sponge_var(inputs, round_constants)
    }

    /// MiMC hash native (off-chain companion).
    pub fn hash_native(inputs: &[Fr]) -> Fr {
        let rc = mimc_round_constants();
        mimc_sponge_native(inputs, &rc)
    }

    /// Allocate MiMC round constants as circuit variables.
    pub fn alloc_round_constants(
        cs: ConstraintSystemRef<Fr>,
    ) -> Result<Vec<FpVar<Fr>>, SynthesisError> {
        let constants = mimc_round_constants();
        constants
            .into_iter()
            .map(|c| FpVar::new_constant(cs.clone(), c))
            .collect()
    }

    /// Merkle proof verification gadget.
    ///
    /// Proves that a leaf is part of a Merkle tree with given root.
    /// Uses MiMC sponge for internal hashing (~364 constraints per level).
    ///
    /// Total cost: ~364 * MERKLE_DEPTH + MERKLE_DEPTH boolean constraints.
    pub fn verify_merkle_proof(
        leaf: &FpVar<Fr>,
        path: &[FpVar<Fr>],       // Length = MERKLE_DEPTH
        indices: &[Boolean<Fr>],   // Length = MERKLE_DEPTH (direction at each level)
        expected_root: &FpVar<Fr>,
        round_constants: &[FpVar<Fr>],
    ) -> Result<(), SynthesisError> {
        assert_eq!(path.len(), MERKLE_DEPTH, "path length must equal MERKLE_DEPTH");
        assert_eq!(indices.len(), MERKLE_DEPTH, "indices length must equal MERKLE_DEPTH");

        let mut current = leaf.clone();

        for i in 0..MERKLE_DEPTH {
            let sibling = &path[i];
            let is_right = &indices[i];

            // Conditional select: if is_right, current goes right
            let left = is_right.select(sibling, &current)?;
            let right = is_right.select(&current, sibling)?;

            // Hash pair to get parent
            current = mimc_sponge_var(&[left, right], round_constants)?;
        }

        current.enforce_equal(expected_root)?;
        Ok(())
    }

    /// Range check gadget: enforces value in [0, 2^bits).
    ///
    /// Decomposes value into bits, constrains each to be boolean,
    /// and verifies reconstruction equals the original value.
    ///
    /// Cost: `bits` boolean constraints + 1 equality.
    pub fn range_check(
        cs: ConstraintSystemRef<Fr>,
        value: &FpVar<Fr>,
        native_value: u64,
        bits: usize,
    ) -> Result<Vec<Boolean<Fr>>, SynthesisError> {
        assert!(bits <= 64, "range check supports up to 64 bits");

        let mut bit_vars = Vec::with_capacity(bits);
        let mut reconstructed = FpVar::<Fr>::zero();
        let mut coeff = Fr::from(1u64);

        for i in 0..bits {
            let bit_val = (native_value >> i) & 1 == 1;
            let bit = Boolean::<Fr>::new_witness(cs.clone(), || Ok(bit_val))?;
            let bit_fp = FpVar::<Fr>::from(bit.clone());
            reconstructed = reconstructed + &bit_fp * FpVar::constant(coeff);
            coeff.double_in_place();
            bit_vars.push(bit);
        }

        value.enforce_equal(&reconstructed)?;
        Ok(bit_vars)
    }

    /// Less-than comparison: proves a < b.
    ///
    /// Works by computing diff = b - a - 1 and proving diff is in [0, 2^bits).
    /// If a >= b, then diff would underflow (wrap around in the field), which
    /// cannot be represented in `bits` bits.
    pub fn less_than(
        cs: ConstraintSystemRef<Fr>,
        a: &FpVar<Fr>,
        b: &FpVar<Fr>,
        a_native: u64,
        b_native: u64,
        bits: usize,
    ) -> Result<(), SynthesisError> {
        let diff_native = b_native - a_native - 1;
        let diff_fr = Fr::from(diff_native);
        let diff = FpVar::new_witness(cs.clone(), || Ok(diff_fr))?;

        // Constrain: diff == b - a - 1
        let one = FpVar::constant(Fr::from(1u64));
        let expected = b - a - &one;
        diff.enforce_equal(&expected)?;

        // Prove diff is in valid range
        Self::range_check(cs, &diff, diff_native, bits)?;
        Ok(())
    }

    // ============================================================
    // Merkle Tree Helpers (for ZK-FHE coefficient commitments)
    // ============================================================

    /// Build a binary MiMC Merkle tree from u64 coefficients.
    ///
    /// Returns (root, flat_tree) where flat_tree uses 1-indexed layout:
    ///   - tree[1] = root
    ///   - tree[2], tree[3] = level 1
    ///   - tree[N..2N] = leaves (coefficients mapped to Fr)
    ///
    /// Requires: coeffs.len() is a power of 2 and >= 2.
    pub fn build_coefficient_merkle_tree(coeffs: &[u64]) -> (Fr, Vec<Fr>) {
        let n = coeffs.len();
        assert!(n >= 2 && n.is_power_of_two(), "N must be power of 2 and >= 2");

        let rc = mimc_round_constants();
        let mut tree = vec![Fr::from(0u64); 2 * n]; // 1-indexed: tree[1..2N]

        // Set leaves at positions [N, 2N)
        for i in 0..n {
            tree[n + i] = Fr::from(coeffs[i]);
        }

        // Build internal nodes bottom-up
        for i in (1..n).rev() {
            let left = tree[2 * i];
            let right = tree[2 * i + 1];
            tree[i] = mimc_sponge_native(&[left, right], &rc);
        }

        let root = tree[1];
        (root, tree)
    }

    /// Extract Merkle path siblings for a given leaf index.
    ///
    /// Returns a Vec of sibling Fr values from leaf level to root level.
    /// tree is 1-indexed (from build_coefficient_merkle_tree).
    /// leaf_index is 0-based (into the coefficient array).
    pub fn merkle_path_siblings(tree: &[Fr], leaf_index: usize, n: usize) -> Vec<Fr> {
        assert!(n >= 2 && n.is_power_of_two());
        let depth = n.trailing_zeros() as usize;
        let mut siblings = Vec::with_capacity(depth);

        let mut pos = n + leaf_index; // 1-indexed leaf position
        for _ in 0..depth {
            // Sibling is the other child of the same parent
            let sibling_pos = pos ^ 1;
            siblings.push(tree[sibling_pos]);
            pos /= 2; // move to parent
        }

        siblings
    }

    /// Nullifier gadget: nullifier = MiMC(secret, nonce).
    pub fn compute_nullifier(
        secret: &FpVar<Fr>,
        nonce: &FpVar<Fr>,
        round_constants: &[FpVar<Fr>],
    ) -> Result<FpVar<Fr>, SynthesisError> {
        mimc_sponge_var(&[secret.clone(), nonce.clone()], round_constants)
    }

    /// Nullifier native (off-chain).
    pub fn compute_nullifier_native(secret: &Fr, nonce: &Fr) -> Fr {
        let rc = mimc_round_constants();
        mimc_sponge_native(&[*secret, *nonce], &rc)
    }

    /// Commitment gadget: commitment = MiMC(value, blinding).
    pub fn commit(
        value: &FpVar<Fr>,
        blinding: &FpVar<Fr>,
        round_constants: &[FpVar<Fr>],
    ) -> Result<FpVar<Fr>, SynthesisError> {
        mimc_sponge_var(&[value.clone(), blinding.clone()], round_constants)
    }

    /// Commitment native (off-chain).
    pub fn commit_native(value: &Fr, blinding: &Fr) -> Fr {
        let rc = mimc_round_constants();
        mimc_sponge_native(&[*value, *blinding], &rc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_relations::r1cs::ConstraintSystem;

    #[test]
    fn test_merkle_depth() {
        assert_eq!(MERKLE_DEPTH, 20);
        assert_eq!(1 << MERKLE_DEPTH, 1_048_576);
    }

    #[test]
    fn test_mimc_round_constants_deterministic() {
        let rc1 = mimc_round_constants();
        let rc2 = mimc_round_constants();
        assert_eq!(rc1.len(), MIMC_ROUNDS);
        assert_eq!(rc1, rc2);
    }

    #[test]
    fn test_hash_native_consistency() {
        let a = Fr::from(42u64);
        let b = Fr::from(99u64);
        let h1 = Gadgets::hash_native(&[a, b]);
        let h2 = Gadgets::hash_native(&[a, b]);
        assert_eq!(h1, h2);

        // Different inputs produce different hashes
        let h3 = Gadgets::hash_native(&[b, a]);
        assert_ne!(h1, h3);
    }

    #[test]
    fn test_nullifier_native() {
        let secret = Fr::from(123u64);
        let nonce = Fr::from(456u64);
        let n1 = Gadgets::compute_nullifier_native(&secret, &nonce);
        let n2 = Gadgets::compute_nullifier_native(&secret, &nonce);
        assert_eq!(n1, n2);

        // Different nonce gives different nullifier
        let n3 = Gadgets::compute_nullifier_native(&secret, &Fr::from(789u64));
        assert_ne!(n1, n3);
    }

    #[test]
    fn test_range_check_in_circuit() {
        let cs = ConstraintSystem::<Fr>::new_ref();
        let value = FpVar::new_witness(cs.clone(), || Ok(Fr::from(255u64))).unwrap();
        Gadgets::range_check(cs.clone(), &value, 255, 8).unwrap();
        assert!(cs.is_satisfied().unwrap());
    }

    #[test]
    fn test_less_than_in_circuit() {
        let cs = ConstraintSystem::<Fr>::new_ref();
        let a = FpVar::new_witness(cs.clone(), || Ok(Fr::from(10u64))).unwrap();
        let b = FpVar::new_witness(cs.clone(), || Ok(Fr::from(20u64))).unwrap();
        Gadgets::less_than(cs.clone(), &a, &b, 10, 20, 64).unwrap();
        assert!(cs.is_satisfied().unwrap());
    }

    #[test]
    fn test_commitment_circuit_roundtrip() {
        let cs = ConstraintSystem::<Fr>::new_ref();
        let rc_native = mimc_round_constants();
        let rc: Vec<FpVar<Fr>> = rc_native
            .iter()
            .map(|c| FpVar::new_constant(cs.clone(), *c).unwrap())
            .collect();

        let val = Fr::from(1000u64);
        let blind = Fr::from(42u64);

        let val_var = FpVar::new_witness(cs.clone(), || Ok(val)).unwrap();
        let blind_var = FpVar::new_witness(cs.clone(), || Ok(blind)).unwrap();

        let commitment_var = Gadgets::commit(&val_var, &blind_var, &rc).unwrap();
        let commitment_native = Gadgets::commit_native(&val, &blind);

        let expected = FpVar::new_input(cs.clone(), || Ok(commitment_native)).unwrap();
        commitment_var.enforce_equal(&expected).unwrap();

        assert!(cs.is_satisfied().unwrap());
    }

    #[test]
    fn test_build_coefficient_merkle_tree() {
        let coeffs = vec![10u64, 20, 30, 40];
        let (root, tree) = Gadgets::build_coefficient_merkle_tree(&coeffs);

        // Verify leaves
        assert_eq!(tree[4], Fr::from(10u64));
        assert_eq!(tree[5], Fr::from(20u64));
        assert_eq!(tree[6], Fr::from(30u64));
        assert_eq!(tree[7], Fr::from(40u64));

        // Verify internal nodes
        let rc = mimc_round_constants();
        let expected_left = mimc_sponge_native(&[Fr::from(10u64), Fr::from(20u64)], &rc);
        let expected_right = mimc_sponge_native(&[Fr::from(30u64), Fr::from(40u64)], &rc);
        assert_eq!(tree[2], expected_left);
        assert_eq!(tree[3], expected_right);

        // Verify root
        let expected_root = mimc_sponge_native(&[expected_left, expected_right], &rc);
        assert_eq!(root, expected_root);
        assert_eq!(tree[1], expected_root);
    }

    #[test]
    fn test_merkle_path_siblings() {
        let coeffs = vec![10u64, 20, 30, 40, 50, 60, 70, 80]; // N=8, depth=3
        let (_, tree) = Gadgets::build_coefficient_merkle_tree(&coeffs);

        // Path for leaf 0: siblings at each level
        let path = Gadgets::merkle_path_siblings(&tree, 0, 8);
        assert_eq!(path.len(), 3);
        // Level 0 sibling: tree[9] (leaf 1 = Fr(20))
        assert_eq!(path[0], Fr::from(20u64));
        // Level 1 sibling: tree[5] (right child of tree[2])
        assert_eq!(path[1], tree[5]);
        // Level 2 sibling: tree[3] (right subtree root)
        assert_eq!(path[2], tree[3]);
    }

    #[test]
    fn test_merkle_tree_deterministic() {
        let coeffs = vec![1u64, 2, 3, 4];
        let (root1, _) = Gadgets::build_coefficient_merkle_tree(&coeffs);
        let (root2, _) = Gadgets::build_coefficient_merkle_tree(&coeffs);
        assert_eq!(root1, root2);

        // Different coefficients give different root
        let coeffs2 = vec![1u64, 2, 3, 5];
        let (root3, _) = Gadgets::build_coefficient_merkle_tree(&coeffs2);
        assert_ne!(root1, root3);
    }
}

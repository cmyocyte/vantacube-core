// ZK Circuits Module
// Pre-built circuits for common privacy operations

// Reusable arkworks-native gadgets (MiMC hash, Merkle proof, range check, etc.)
pub mod gadgets;

// Privacy circuits: membership proof, balance proof, transaction validity
pub mod membership;

// FHE matching circuit (Groth16 proof of correct order matching)
pub mod fhe_match;

// BFV add_plain circuit (ZK-FHE: proof of correct homomorphic operation)
pub mod bfv_add_plain;

// BFV rotation circuit (ZK-FHE: proof of correct Galois automorphism)
pub mod bfv_rotate;

// BFV prefix sum circuit (ZK-FHE: proof of full Hillis-Steele prefix sum — 7x fewer constraints)
pub mod bfv_prefix_sum;

pub use fhe_match::*;
pub use gadgets::{Gadgets, MERKLE_DEPTH};
pub use membership::{MembershipCircuit, BalanceCircuit, TransactionCircuit, CircuitStats};
pub use bfv_add_plain::{BfvAddPlainCircuit, coefficient_commitment, BfvAddPlainMerkleCircuit, merkle_coefficient_commitment};
pub use bfv_rotate::{BfvRotateCircuit, compute_automorphism_permutation, simulate_rotate};
pub use bfv_prefix_sum::{BfvPrefixSumCircuit, simulate_prefix_sum, simulate_prefix_sum_round};

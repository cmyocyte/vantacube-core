//! ZK Proofs Module
//!
//! Generates zero-knowledge proofs for correct FHE computation.
//! These proofs verify that matching was done correctly without revealing order details.

pub mod computation;
pub mod setup;

pub use computation::{ComputationProof, ProofGenerator, ProofVerifier, MatchProof, DecryptionSignature};
pub use setup::{
    KeyGenerator, KeyPaths,
    generate_production_keys, generate_and_save_production_keys,
    get_proof_seed,
};

// DEV_SEED and dev key generators are only available in tests (C4 fix)
#[cfg(test)]
pub use setup::{DEV_SEED, generate_dev_keys, generate_and_save_dev_keys};

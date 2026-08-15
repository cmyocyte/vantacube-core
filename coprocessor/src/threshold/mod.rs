//! Threshold Decryption Module
//!
//! Implements distributed key generation and threshold decryption
//! for secure FHE key management.

pub mod bfv_peek;
pub mod commitment;
pub mod dkg;
pub mod decrypt;
pub mod ecies;
pub mod field;
pub mod node;
pub mod schnorr;

pub use bfv_peek::{
    BfvKeyShare, BfvPeekShare, BfvCiphertextForPeek, BfvThresholdDecryptor,
    PeekResult, compute_peek_share, peek_single_node, interpret_crossing_flags,
    generate_bfv_key_shares, combine_bfv_shares,
};
pub use commitment::{Commitment, CommitmentError, PolynomialCommitment, batch_verify_shares};
pub use dkg::{
    DistributedKeyGeneration, DkgRound, KeyShare,
    Round1Message, Round1MessageBytes, Round2Message, Round2MessageBytes,
    ParticipantId,
};
pub use decrypt::ThresholdDecryptor;
pub use ecies::{EciesPublicKey, EciesSecretKey, EciesCiphertext, EciesError, generate_keypair, encrypt_share, decrypt_share};
pub use field::{FieldElement, FieldError, Polynomial, lagrange_coefficient_at_zero, reconstruct_secret};
pub use node::ThresholdNode;
pub use schnorr::{SchnorrProof, SchnorrError, BatchSchnorrProof, SchnorrSignature};

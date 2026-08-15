//! FHE DEX Cryptographic Primitives
//!
//! This crate provides cryptographic building blocks for the FHE DEX:
//! - Groth16 ZK-SNARKs for proof generation and verification
//! - Pedersen commitments for hiding values
//! - Merkle trees for anonymity sets
//! - Nullifiers for double-spend prevention
//! - Distributed Key Generation (DKG) for threshold FHE
//! - Threshold FHE key management

#![allow(dead_code)]
#![allow(unused_imports)]
#![allow(unused_variables)]
#![allow(unused_mut)]

// Core module - always available
pub mod groth16;

// Legacy modules that depend on anchor - only available with anchor feature
#[cfg(feature = "anchor")]
pub mod pedersen;
#[cfg(feature = "anchor")]
pub mod merkle;
#[cfg(feature = "anchor")]
pub mod nullifier;
#[cfg(feature = "anchor")]
pub mod commitment;
#[cfg(feature = "anchor")]
pub mod dkg;
#[cfg(feature = "anchor")]
pub mod threshold_signature;
#[cfg(feature = "anchor")]
pub mod secret_sharing;
#[cfg(feature = "anchor")]
pub mod threshold_fhe;

// Re-export secret sharing primitives when anchor feature is enabled
#[cfg(feature = "anchor")]
pub use secret_sharing::{Share, SssError, generate_shares, reconstruct_secret};

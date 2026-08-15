// Groth16 zkSNARK Implementation for Solana
// Production-grade zero-knowledge proof system

pub mod r1cs;
pub mod protocol;
pub mod circuits;

pub use r1cs::*;
pub use protocol::*;
pub use circuits::*;

// Future modules (to be implemented):
// pub mod pairing;    // BN254 pairing operations (for full production)


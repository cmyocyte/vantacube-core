//! FHE Encryption Module
//!
//! Handles order encryption/decryption and key management for the FHE DEX.

pub mod keys;
pub mod order;
pub mod packing;
pub mod task_key;

pub use keys::{KeyManager, KeyConfig};
pub use order::{
    EncryptedOrder, PlaintextOrder, OrderSide,
    EncryptedMatchResult, DecryptedMatchResult,
};
pub use packing::{PackedEncryptedOrders, OrderPacker, PACK_SIZE};
pub use task_key::{TaskLocalServerKey, KeyManagerExt};

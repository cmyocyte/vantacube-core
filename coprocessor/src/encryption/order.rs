//! Encrypted Order Structures
//!
//! Defines the encrypted order format and encryption/decryption operations
//! using tfhe-rs for fully homomorphic encryption.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Digest};
use tfhe::{ClientKey, CompactCiphertextList, FheBool, FheUint64};
use tfhe::prelude::*;
use tracing::info;

/// Order side (buy or sell)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OrderSide {
    Buy = 0,
    Sell = 1,
}

impl OrderSide {
    /// Convert to boolean for FHE encryption (Buy = true, Sell = false)
    pub fn to_bool(&self) -> bool {
        matches!(self, OrderSide::Buy)
    }

    /// Create from boolean
    pub fn from_bool(is_buy: bool) -> Self {
        if is_buy { OrderSide::Buy } else { OrderSide::Sell }
    }
}

/// Plaintext order (before encryption)
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PlaintextOrder {
    /// Buy or sell
    pub side: OrderSide,
    /// Limit price (in basis points relative to oracle)
    pub price: u64,
    /// Amount to trade
    pub amount: u64,
    /// Minimum acceptable output (slippage protection)
    pub min_output: u64,
    /// Token being sold
    pub input_mint: String,
    /// Token being bought
    pub output_mint: String,
    /// Owner's public key (for settlement)
    pub owner: String,
    /// Order expiration timestamp
    pub expires_at: i64,
}

impl PlaintextOrder {
    /// Create a new plaintext order
    pub fn new(
        side: OrderSide,
        price: u64,
        amount: u64,
        min_output: u64,
        input_mint: String,
        output_mint: String,
        owner: String,
        expires_at: i64,
    ) -> Self {
        Self {
            side,
            price,
            amount,
            min_output,
            input_mint,
            output_mint,
            owner,
            expires_at,
        }
    }

    /// Compute commitment hash for this order
    ///
    /// commitment = SHA256(side || price || amount || min_output || input_mint || output_mint || owner || expires_at)
    pub fn compute_commitment(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();

        hasher.update(&[self.side as u8]);
        hasher.update(&self.price.to_le_bytes());
        hasher.update(&self.amount.to_le_bytes());
        hasher.update(&self.min_output.to_le_bytes());
        hasher.update(self.input_mint.as_bytes());
        hasher.update(self.output_mint.as_bytes());
        hasher.update(self.owner.as_bytes());
        hasher.update(&self.expires_at.to_le_bytes());

        hasher.finalize().into()
    }

    /// Encrypt this order using the client key
    ///
    /// In production, this would be done by a trusted party or
    /// using a different encryption scheme for client-side encryption.
    pub fn encrypt(&self, client_key: &ClientKey) -> Result<EncryptedOrder> {
        // Encrypt sensitive fields
        let encrypted_side = FheBool::encrypt(self.side.to_bool(), client_key);
        let encrypted_price = FheUint64::encrypt(self.price, client_key);
        let encrypted_amount = FheUint64::encrypt(self.amount, client_key);
        let encrypted_min_output = FheUint64::encrypt(self.min_output, client_key);

        Ok(EncryptedOrder {
            encrypted_side,
            encrypted_price,
            encrypted_amount,
            encrypted_min_output,
            // Public metadata (not encrypted)
            input_mint: self.input_mint.clone(),
            output_mint: self.output_mint.clone(),
            owner: self.owner.clone(),
            commitment: self.compute_commitment(),
            expires_at: self.expires_at,
            // Bucket hint computed from plaintext price
            // In production, this would be derived via PBS
            bucket_hint: None,
        })
    }
}

/// Encrypted order with FHE ciphertexts
///
/// Contains encrypted sensitive fields (side, price, amount, min_output)
/// and public metadata for routing and verification.
pub struct EncryptedOrder {
    /// Encrypted side (Buy = true, Sell = false)
    pub encrypted_side: FheBool,
    /// Encrypted limit price
    pub encrypted_price: FheUint64,
    /// Encrypted amount
    pub encrypted_amount: FheUint64,
    /// Encrypted minimum output
    pub encrypted_min_output: FheUint64,

    // Public metadata (not encrypted, used for routing)
    /// Token being sold
    pub input_mint: String,
    /// Token being bought
    pub output_mint: String,
    /// Owner's public key
    pub owner: String,
    /// Commitment hash (for verification)
    pub commitment: [u8; 32],
    /// Expiration timestamp
    pub expires_at: i64,

    // Bucket matching metadata (Phase 1 optimization)
    /// Price bucket hint for parallel clearing algorithm
    /// This allows O(1) bucket assignment without encrypted comparison
    /// In production, would use PBS for fully encrypted bucket selection
    pub bucket_hint: Option<usize>,
}

impl EncryptedOrder {
    /// Decrypt this order using the client key
    ///
    /// WARNING: In production, decryption should only happen via threshold decryption,
    /// not with a single client key.
    pub fn decrypt(&self, client_key: &ClientKey) -> Result<PlaintextOrder> {
        let is_buy: bool = self.encrypted_side.decrypt(client_key);
        let price: u64 = self.encrypted_price.decrypt(client_key);
        let amount: u64 = self.encrypted_amount.decrypt(client_key);
        let min_output: u64 = self.encrypted_min_output.decrypt(client_key);

        Ok(PlaintextOrder {
            side: OrderSide::from_bool(is_buy),
            price,
            amount,
            min_output,
            input_mint: self.input_mint.clone(),
            output_mint: self.output_mint.clone(),
            owner: self.owner.clone(),
            expires_at: self.expires_at,
        })
    }

    /// Check if this order trades the given pair
    pub fn matches_pair(&self, input: &str, output: &str) -> bool {
        self.input_mint == input && self.output_mint == output
    }

    /// Check if this order has expired
    pub fn is_expired(&self, current_time: i64) -> bool {
        current_time >= self.expires_at
    }

    /// Serialize the encrypted order to bytes for transmission
    ///
    /// Format: [side_len:u32][side_bytes][price_len:u32][price_bytes]...
    pub fn serialize(&self) -> Result<Vec<u8>> {
        // Serialize each FHE field using bincode
        let side_bytes = bincode::serialize(&self.encrypted_side)
            .map_err(|e| anyhow!("Failed to serialize side: {}", e))?;
        let price_bytes = bincode::serialize(&self.encrypted_price)
            .map_err(|e| anyhow!("Failed to serialize price: {}", e))?;
        let amount_bytes = bincode::serialize(&self.encrypted_amount)
            .map_err(|e| anyhow!("Failed to serialize amount: {}", e))?;
        let min_output_bytes = bincode::serialize(&self.encrypted_min_output)
            .map_err(|e| anyhow!("Failed to serialize min_output: {}", e))?;

        // Build wire format
        let mut result = Vec::new();

        // FHE fields with length prefixes
        result.extend_from_slice(&(side_bytes.len() as u32).to_le_bytes());
        result.extend_from_slice(&side_bytes);
        result.extend_from_slice(&(price_bytes.len() as u32).to_le_bytes());
        result.extend_from_slice(&price_bytes);
        result.extend_from_slice(&(amount_bytes.len() as u32).to_le_bytes());
        result.extend_from_slice(&amount_bytes);
        result.extend_from_slice(&(min_output_bytes.len() as u32).to_le_bytes());
        result.extend_from_slice(&min_output_bytes);

        // Public metadata
        let metadata = SerializedMetadata {
            input_mint: self.input_mint.clone(),
            output_mint: self.output_mint.clone(),
            owner: self.owner.clone(),
            commitment: self.commitment,
            expires_at: self.expires_at,
        };
        let metadata_bytes = bincode::serialize(&metadata)
            .map_err(|e| anyhow!("Failed to serialize metadata: {}", e))?;
        result.extend_from_slice(&(metadata_bytes.len() as u32).to_le_bytes());
        result.extend_from_slice(&metadata_bytes);

        Ok(result)
    }

    /// Deserialize an encrypted order from bytes
    ///
    /// Accepts a serialized CompactCiphertextList from the browser WASM.
    /// The list contains [side (bool), price (u64), amount (u64), min_output (u64)].
    pub fn deserialize(bytes: &[u8]) -> Result<Self> {
        info!("Deserializing CompactCiphertextList ({} bytes)", bytes.len());

        // Deserialize the CompactCiphertextList from browser
        let compact_list: CompactCiphertextList = bincode::deserialize(bytes)
            .map_err(|e| anyhow!("Failed to deserialize CompactCiphertextList: {}", e))?;

        info!("CompactCiphertextList deserialized, expanding...");

        // Expand the compact list into individual ciphertexts
        // This requires the server key to be set globally
        let expanded = compact_list.expand()
            .map_err(|e| anyhow!("Failed to expand CompactCiphertextList: {}", e))?;

        // Extract individual ciphertexts in order: [side, price, amount, min_output]
        let encrypted_side: FheBool = expanded.get(0)
            .map_err(|e| anyhow!("Failed to get side from expanded list: {}", e))?
            .ok_or_else(|| anyhow!("Side ciphertext not found in expanded list"))?;

        let encrypted_price: FheUint64 = expanded.get(1)
            .map_err(|e| anyhow!("Failed to get price from expanded list: {}", e))?
            .ok_or_else(|| anyhow!("Price ciphertext not found in expanded list"))?;

        let encrypted_amount: FheUint64 = expanded.get(2)
            .map_err(|e| anyhow!("Failed to get amount from expanded list: {}", e))?
            .ok_or_else(|| anyhow!("Amount ciphertext not found in expanded list"))?;

        let encrypted_min_output: FheUint64 = expanded.get(3)
            .map_err(|e| anyhow!("Failed to get min_output from expanded list: {}", e))?
            .ok_or_else(|| anyhow!("Min output ciphertext not found in expanded list"))?;

        info!("Successfully expanded 4 ciphertexts from CompactCiphertextList");

        // Note: Metadata (input_mint, output_mint, owner, etc.) is passed separately
        // via gRPC request, not in the encrypted payload
        Ok(Self {
            encrypted_side,
            encrypted_price,
            encrypted_amount,
            encrypted_min_output,
            input_mint: String::new(),  // Set by caller from gRPC request
            output_mint: String::new(), // Set by caller from gRPC request
            owner: String::new(),       // Set by caller from gRPC request
            commitment: [0u8; 32],      // Set by caller from gRPC request
            expires_at: 0,              // Set by caller from gRPC request
            bucket_hint: None,
        })
    }

    /// Set metadata fields after deserialization
    pub fn set_metadata(&mut self, input_mint: String, output_mint: String, owner: String, commitment: Vec<u8>) {
        self.input_mint = input_mint;
        self.output_mint = output_mint;
        self.owner = owner;
        // Convert Vec<u8> to [u8; 32], padding or truncating as needed
        let mut commitment_arr = [0u8; 32];
        let len = commitment.len().min(32);
        commitment_arr[..len].copy_from_slice(&commitment[..len]);
        self.commitment = commitment_arr;
        // Set far-future expiration (1 year from now in seconds)
        self.expires_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64 + 365 * 24 * 60 * 60)
            .unwrap_or(i64::MAX);
    }
}

/// Helper struct for serializing public metadata
#[derive(Serialize, Deserialize)]
struct SerializedMetadata {
    input_mint: String,
    output_mint: String,
    owner: String,
    commitment: [u8; 32],
    expires_at: i64,
}

/// Result of encrypted matching
pub struct EncryptedMatchResult {
    /// Encrypted match amount (0 if no match)
    pub amount: FheUint64,
    /// Encrypted clearing price
    pub price: FheUint64,
    /// Encrypted boolean indicating if match occurred
    pub matched: FheBool,
}

impl EncryptedMatchResult {
    /// Decrypt the match result
    pub fn decrypt(&self, client_key: &ClientKey) -> DecryptedMatchResult {
        DecryptedMatchResult {
            amount: self.amount.decrypt(client_key),
            price: self.price.decrypt(client_key),
            matched: self.matched.decrypt(client_key),
        }
    }

    /// Serialize the encrypted amount to bytes
    pub fn serialize_amount(&self) -> Result<Vec<u8>> {
        bincode::serialize(&self.amount)
            .map_err(|e| anyhow!("Failed to serialize amount: {}", e))
    }

    /// Serialize the encrypted price to bytes
    pub fn serialize_price(&self) -> Result<Vec<u8>> {
        bincode::serialize(&self.price)
            .map_err(|e| anyhow!("Failed to serialize price: {}", e))
    }
}

/// Decrypted match result
#[derive(Clone, Debug)]
pub struct DecryptedMatchResult {
    /// Match amount (0 if no match)
    pub amount: u64,
    /// Clearing price
    pub price: u64,
    /// Whether a match occurred
    pub matched: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encryption::keys::KeyManager;

    fn setup_keys() -> KeyManager {
        let mut km = KeyManager::new().unwrap();
        km.generate_keys().unwrap();
        km.set_server_key_global().unwrap();
        km
    }

    #[test]
    fn test_order_encryption_roundtrip() {
        let km = setup_keys();
        let client_key = km.get_client_key().unwrap();

        let order = PlaintextOrder::new(
            OrderSide::Buy,
            10000,  // price
            50,     // amount
            45,     // min_output
            "SOL".to_string(),
            "USDC".to_string(),
            "owner123".to_string(),
            1704067200,
        );

        // Encrypt
        let encrypted = order.encrypt(&client_key).unwrap();

        // Verify public fields preserved
        assert_eq!(encrypted.input_mint, "SOL");
        assert_eq!(encrypted.output_mint, "USDC");
        assert_eq!(encrypted.owner, "owner123");

        // Decrypt and verify
        let decrypted = encrypted.decrypt(&client_key).unwrap();
        assert_eq!(decrypted.side, OrderSide::Buy);
        assert_eq!(decrypted.price, 10000);
        assert_eq!(decrypted.amount, 50);
        assert_eq!(decrypted.min_output, 45);
    }

    #[test]
    fn test_commitment_deterministic() {
        let order = PlaintextOrder::new(
            OrderSide::Sell,
            5000,
            100,
            90,
            "USDC".to_string(),
            "SOL".to_string(),
            "owner456".to_string(),
            1704153600,
        );

        let commitment1 = order.compute_commitment();
        let commitment2 = order.compute_commitment();

        assert_eq!(commitment1, commitment2);
    }

    #[test]
    fn test_commitment_changes_with_data() {
        let order1 = PlaintextOrder::new(
            OrderSide::Buy,
            10000,
            50,
            45,
            "SOL".to_string(),
            "USDC".to_string(),
            "owner".to_string(),
            1704067200,
        );

        let order2 = PlaintextOrder::new(
            OrderSide::Buy,
            10001,  // Different price
            50,
            45,
            "SOL".to_string(),
            "USDC".to_string(),
            "owner".to_string(),
            1704067200,
        );

        assert_ne!(order1.compute_commitment(), order2.compute_commitment());
    }
}

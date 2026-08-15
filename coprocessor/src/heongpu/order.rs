//! HEonGPU-backed Encrypted Order
//!
//! This module provides encrypted order types using HEonGPU's BFV scheme
//! for true GPU parallelism. Compatible with the existing order format
//! but uses HEonGPU ciphertexts internally.

use super::keys::{SecretKey, PublicKey};
use super::ciphertext::{EncryptedInt, EncryptedBool};
use super::context::BfvContext;
use super::serializer::SerializableOrder;
use super::{Result, HEonGpuError};
use std::sync::Arc;
use sha2::{Sha256, Digest};

/// Order type determining fill and resting behavior.
///
/// Mirrors the enum at `matching::order_types::OrderType` but is
/// defined here so that the `heongpu` module (which does NOT require
/// `tfhe-backend`) can use it unconditionally.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum OrderType {
    /// Standard limit order. Rests on book if not immediately filled.
    Limit = 0,
    /// Market order. Fills at best price, remainder discarded.
    Market = 1,
    /// Immediate-or-Cancel. Fills what it can, cancels rest.
    IOC = 2,
    /// Post-Only. Must add liquidity. Rejected if would cross.
    PostOnly = 3,
    /// Good-til-Cancelled. Long-lived limit order.
    GTC = 4,
}

impl OrderType {
    /// Whether this order type rests on the book after a no-match clearing.
    pub fn should_rest(&self) -> bool {
        matches!(self, OrderType::Limit | OrderType::PostOnly | OrderType::GTC)
    }

    /// Whether this order type allows partial fills.
    pub fn allows_partial_fill(&self) -> bool {
        !matches!(self, OrderType::PostOnly)
    }

    /// Whether this order should be discarded after a clearing with no match.
    pub fn discard_on_no_match(&self) -> bool {
        matches!(self, OrderType::Market | OrderType::IOC)
    }

    /// Convert from u8 wire representation.
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(OrderType::Limit),
            1 => Some(OrderType::Market),
            2 => Some(OrderType::IOC),
            3 => Some(OrderType::PostOnly),
            4 => Some(OrderType::GTC),
            _ => None,
        }
    }

    /// Convert to u8 wire representation.
    pub fn to_u8(self) -> u8 {
        self as u8
    }
}

impl Default for OrderType {
    fn default() -> Self {
        OrderType::Limit
    }
}

impl std::fmt::Display for OrderType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OrderType::Limit => write!(f, "Limit"),
            OrderType::Market => write!(f, "Market"),
            OrderType::IOC => write!(f, "IOC"),
            OrderType::PostOnly => write!(f, "PostOnly"),
            OrderType::GTC => write!(f, "GTC"),
        }
    }
}

/// Order side (buy or sell)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum OrderSide {
    Buy = 0,
    Sell = 1,
}

impl OrderSide {
    pub fn to_u8(&self) -> u8 {
        *self as u8
    }

    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(OrderSide::Buy),
            1 => Some(OrderSide::Sell),
            _ => None,
        }
    }

    pub fn to_bool(&self) -> bool {
        matches!(self, OrderSide::Buy)
    }

    pub fn from_bool(is_buy: bool) -> Self {
        if is_buy { OrderSide::Buy } else { OrderSide::Sell }
    }
}

/// Plaintext order (before encryption)
#[derive(Clone, Debug)]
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
    /// Order type (Limit, Market, IOC, PostOnly, GTC)
    pub order_type: OrderType,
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
            order_type: OrderType::Limit,
        }
    }

    /// Create a new plaintext order with a specific order type
    pub fn with_order_type(
        side: OrderSide,
        price: u64,
        amount: u64,
        min_output: u64,
        input_mint: String,
        output_mint: String,
        owner: String,
        expires_at: i64,
        order_type: OrderType,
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
            order_type,
        }
    }

    /// Compute commitment hash for this order.
    ///
    /// Includes `order_type` to prevent order type mutation attacks.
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
        hasher.update(&[self.order_type.to_u8()]);

        hasher.finalize().into()
    }

    /// Compute the price bucket index (0 to NUM_BUCKETS-1)
    ///
    /// Maps price to a bucket for O(1) matching algorithm.
    /// Bucket 0 = lowest prices, Bucket NUM_BUCKETS-1 = highest prices.
    pub fn compute_bucket_index(&self, min_price: u64, max_price: u64) -> u16 {
        use crate::config::buckets::DEFAULT_NUM_BUCKETS;
        let max_idx = (DEFAULT_NUM_BUCKETS - 1) as u16;

        if max_price <= min_price {
            return (DEFAULT_NUM_BUCKETS / 2) as u16; // Middle bucket if range is invalid
        }

        let range = max_price - min_price;
        let offset = self.price.saturating_sub(min_price);
        let bucket = (offset as u128 * max_idx as u128 / range as u128) as u16;
        bucket.min(max_idx)
    }

    /// Encrypt this order using HEonGPU public key
    pub fn encrypt(&self, public_key: &PublicKey, min_price: u64, max_price: u64) -> Result<HEonGpuOrder> {
        let encrypted_price = EncryptedInt::encrypt_single(public_key, self.price)?;
        let encrypted_amount = EncryptedInt::encrypt_single(public_key, self.amount)?;
        let encrypted_min_output = EncryptedInt::encrypt_single(public_key, self.min_output)?;

        Ok(HEonGpuOrder {
            encrypted_price,
            encrypted_amount,
            encrypted_min_output,
            side: self.side,
            bucket_index: self.compute_bucket_index(min_price, max_price),
            input_mint: self.input_mint.clone(),
            output_mint: self.output_mint.clone(),
            owner: self.owner.clone(),
            commitment: self.compute_commitment(),
            expires_at: self.expires_at,
            order_type: self.order_type,
        })
    }
}

/// HEonGPU-encrypted order
///
/// Uses BFV scheme ciphertexts for true GPU parallelism.
/// The `side` is not encrypted (needed for routing orders to bid/ask sides).
pub struct HEonGpuOrder {
    /// Encrypted limit price
    pub encrypted_price: EncryptedInt,
    /// Encrypted amount
    pub encrypted_amount: EncryptedInt,
    /// Encrypted minimum output
    pub encrypted_min_output: EncryptedInt,

    // Public metadata (not encrypted)
    /// Order side (not encrypted for routing)
    pub side: OrderSide,
    /// Pre-computed bucket index for O(1) matching
    pub bucket_index: u16,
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
    /// Order type (Limit, Market, IOC, PostOnly, GTC)
    pub order_type: OrderType,
}

impl HEonGpuOrder {
    /// Decrypt this order using the secret key
    ///
    /// WARNING: In production, use threshold decryption.
    pub fn decrypt(&self, secret_key: &SecretKey) -> Result<PlaintextOrder> {
        let price = self.encrypted_price.decrypt_single(secret_key)?;
        let amount = self.encrypted_amount.decrypt_single(secret_key)?;
        let min_output = self.encrypted_min_output.decrypt_single(secret_key)?;

        Ok(PlaintextOrder {
            side: self.side,
            price,
            amount,
            min_output,
            input_mint: self.input_mint.clone(),
            output_mint: self.output_mint.clone(),
            owner: self.owner.clone(),
            expires_at: self.expires_at,
            order_type: self.order_type,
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

    /// Convert to serializable format
    pub fn to_serializable(&self) -> Result<SerializableOrder> {
        Ok(SerializableOrder {
            price: self.encrypted_price.deep_clone()?,
            amount: self.encrypted_amount.deep_clone()?,
            min_output: self.encrypted_min_output.deep_clone()?,
            side: self.side.to_u8(),
            bucket_index: self.bucket_index,
        })
    }

    /// Create from serializable format with metadata.
    ///
    /// `order_type` defaults to `Limit` if not provided by the caller.
    pub fn from_serializable(
        order: SerializableOrder,
        input_mint: String,
        output_mint: String,
        owner: String,
        commitment: [u8; 32],
        expires_at: i64,
        order_type: OrderType,
    ) -> Result<Self> {
        let side = OrderSide::from_u8(order.side)
            .ok_or_else(|| HEonGpuError::InvalidParameter("Invalid side value".to_string()))?;

        Ok(Self {
            encrypted_price: order.price,
            encrypted_amount: order.amount,
            encrypted_min_output: order.min_output,
            side,
            bucket_index: order.bucket_index,
            input_mint,
            output_mint,
            owner,
            commitment,
            expires_at,
            order_type,
        })
    }

    /// Get a reference to the encrypted price
    pub fn price(&self) -> &EncryptedInt {
        &self.encrypted_price
    }

    /// Get a reference to the encrypted amount
    pub fn amount(&self) -> &EncryptedInt {
        &self.encrypted_amount
    }

    /// Get a reference to the encrypted min output
    pub fn min_output(&self) -> &EncryptedInt {
        &self.encrypted_min_output
    }

    /// Create an order from plaintext values by encrypting them with the HEonGPU public key.
    ///
    /// Used when the server decrypts client ciphertexts (fhe crate format) on CPU
    /// and re-encrypts into HEonGPU format for the GPU clearing pipeline.
    pub fn from_plaintext(
        public_key: &super::keys::PublicKey,
        price: u64,
        amount: u64,
        min_output: u64,
        side: OrderSide,
        bucket_index: u16,
        input_mint: String,
        output_mint: String,
        owner: String,
        commitment: [u8; 32],
        expires_at: i64,
        order_type: OrderType,
    ) -> Result<Self> {
        let encrypted_price = EncryptedInt::encrypt_single(public_key, price)?;
        let encrypted_amount = EncryptedInt::encrypt_single(public_key, amount)?;
        let encrypted_min_output = EncryptedInt::encrypt_single(public_key, min_output)?;

        Ok(Self {
            encrypted_price,
            encrypted_amount,
            encrypted_min_output,
            side,
            bucket_index,
            input_mint,
            output_mint,
            owner,
            commitment,
            expires_at,
            order_type,
        })
    }
}

// ============================================================================
// Client BFV Deserialization (Phase 6a)
// ============================================================================

/// BFV ciphertext magic bytes
const BFV_MAGIC: &[u8; 4] = b"BFV1";

/// Client-encrypted order data format (matches bfv-wasm output)
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ClientBfvOrder {
    /// Encrypted price bytes
    pub encrypted_price: Vec<u8>,
    /// Encrypted amount bytes
    pub encrypted_amount: Vec<u8>,
    /// Encrypted minimum output bytes
    pub encrypted_min_output: Vec<u8>,
    /// Order side: 0 = buy, 1 = sell
    pub side: u8,
    /// Bucket index
    pub bucket_index: u16,
    /// Commitment hash
    pub commitment: Vec<u8>,
}

impl HEonGpuOrder {
    /// Create from client-side BFV-encrypted order
    ///
    /// Deserializes ciphertexts from the bfv-wasm format and creates
    /// a HEonGpuOrder that can be processed by the matching engine.
    ///
    /// # Arguments
    /// * `client_order` - Client-encrypted order data (from bfv-wasm)
    /// * `public_key` - Network BFV public key (for context)
    /// * `input_mint` - Token being sold
    /// * `output_mint` - Token being bought
    /// * `owner` - Owner's public key
    /// * `expires_at` - Order expiration timestamp
    ///
    /// # Returns
    /// A HEonGpuOrder ready for matching
    pub fn from_client_bfv(
        client_order: ClientBfvOrder,
        _public_key: &PublicKey,
        input_mint: String,
        output_mint: String,
        owner: String,
        expires_at: i64,
        order_type: OrderType,
    ) -> Result<Self> {
        // Parse encrypted price
        let encrypted_price = Self::deserialize_bfv_ciphertext(&client_order.encrypted_price)?;

        // Parse encrypted amount
        let encrypted_amount = Self::deserialize_bfv_ciphertext(&client_order.encrypted_amount)?;

        // Parse encrypted min output
        let encrypted_min_output = Self::deserialize_bfv_ciphertext(&client_order.encrypted_min_output)?;

        // Parse side
        let side = OrderSide::from_u8(client_order.side)
            .ok_or_else(|| HEonGpuError::InvalidParameter("Invalid side value".to_string()))?;

        // Convert commitment
        let commitment: [u8; 32] = client_order.commitment
            .try_into()
            .map_err(|_| HEonGpuError::InvalidParameter("Commitment must be 32 bytes".to_string()))?;

        Ok(Self {
            encrypted_price,
            encrypted_amount,
            encrypted_min_output,
            side,
            bucket_index: client_order.bucket_index,
            input_mint,
            output_mint,
            owner,
            commitment,
            expires_at,
            order_type,
        })
    }

    /// Create from client-side BFV-encrypted order with a GPU context.
    ///
    /// This is the production entry point. It deserializes wire-format
    /// ciphertexts and loads them onto the GPU via HEonGPU FFI.
    pub fn from_client_bfv_with_context(
        client_order: ClientBfvOrder,
        ctx: Arc<BfvContext>,
        input_mint: String,
        output_mint: String,
        owner: String,
        expires_at: i64,
        order_type: OrderType,
    ) -> Result<Self> {
        let slot_count = 8192; // BFV_POLY_DEGREE

        let encrypted_price =
            Self::deserialize_bfv_ciphertext_with_context(&client_order.encrypted_price, ctx.clone(), slot_count)?;
        let encrypted_amount =
            Self::deserialize_bfv_ciphertext_with_context(&client_order.encrypted_amount, ctx.clone(), slot_count)?;
        let encrypted_min_output =
            Self::deserialize_bfv_ciphertext_with_context(&client_order.encrypted_min_output, ctx, slot_count)?;

        let side = OrderSide::from_u8(client_order.side)
            .ok_or_else(|| HEonGpuError::InvalidParameter("Invalid side value".to_string()))?;

        let commitment: [u8; 32] = client_order.commitment
            .try_into()
            .map_err(|_| HEonGpuError::InvalidParameter("Commitment must be 32 bytes".to_string()))?;

        Ok(Self {
            encrypted_price,
            encrypted_amount,
            encrypted_min_output,
            side,
            bucket_index: client_order.bucket_index,
            input_mint,
            output_mint,
            owner,
            commitment,
            expires_at,
            order_type,
        })
    }

    /// Deserialize a BFV ciphertext from wire format and load onto GPU.
    ///
    /// Strips the wire-format header, validates coefficient ranges,
    /// and passes the raw ciphertext bytes to HEonGPU's FFI deserialization.
    fn deserialize_bfv_ciphertext_with_context(
        bytes: &[u8],
        ctx: Arc<BfvContext>,
        slot_count: usize,
    ) -> Result<EncryptedInt> {
        const WIRE_HEADER_SIZE: usize = 24;

        if bytes.len() < 8 {
            return Err(HEonGpuError::SerializationError(
                "Ciphertext too short".to_string(),
            ));
        }

        let payload_len = u64::from_le_bytes(
            bytes[0..8].try_into()
                .map_err(|_| HEonGpuError::SerializationError("length prefix slice error".into()))?
        ) as usize;
        if bytes.len() < 8 + payload_len {
            return Err(HEonGpuError::SerializationError(
                format!("Ciphertext truncated: expected {} bytes, got {}", 8 + payload_len, bytes.len()),
            ));
        }

        let payload = &bytes[8..8 + payload_len];

        // Verify magic and header
        if payload.len() < 16 || &payload[0..4] != BFV_MAGIC {
            return Err(HEonGpuError::SerializationError(
                "Invalid BFV magic bytes".to_string(),
            ));
        }

        let format_version = u32::from_le_bytes(
            payload[12..16].try_into()
                .map_err(|_| HEonGpuError::SerializationError("format version slice error".into()))?
        );
        if format_version != 1 {
            return Err(HEonGpuError::SerializationError(
                format!("Unsupported wire format version: {}", format_version),
            ));
        }

        // Extract ciphertext data after the 16-byte sub-header
        let ct_data = &payload[16..];

        // Validate coefficient ranges before GPU upload (Phase A ciphertext validity)
        // Uses conservative 2^bits bounds — catches malformed/corrupted data.
        let validator = super::ciphertext_validity::CiphertextValidator::for_client_context();
        // Size-only check first (fast path for obviously wrong data)
        validator.validate_size_only(ct_data)?;
        // Full coefficient-range check if size is correct
        validator.validate(ct_data)?;

        // Deserialize via HEonGPU FFI
        EncryptedInt::from_bytes(ctx, ct_data, slot_count)
    }

    /// Deserialize a single BFV ciphertext from wire format v1.
    ///
    /// # Wire Format (from bfv-wasm with fhe crate):
    /// ```text
    /// [8 bytes: payload length (LE u64)]
    /// [4 bytes: magic "BFV1"]
    /// [4 bytes: poly_degree N (LE u32)]
    /// [4 bytes: num_coeff_moduli Q (LE u32)]
    /// [4 bytes: format_version = 1 (LE u32)]
    /// [remaining: fhe crate serialized ciphertext bytes]
    /// ```
    ///
    /// The ciphertext bytes are produced by the `fhe` crate's `Serialize` trait.
    /// These are passed directly to HEonGPU's FFI for deserialization.
    ///
    /// # Compatibility Note
    /// If HEonGPU's native format differs from the `fhe` crate's serialization,
    /// a conversion layer will be needed here. Both libraries implement BFV
    /// over the same mathematical structure (pairs of RNS polynomials), but
    /// their binary representations may differ in coefficient ordering or layout.
    fn deserialize_bfv_ciphertext(bytes: &[u8]) -> Result<EncryptedInt> {
        const WIRE_HEADER_SIZE: usize = 24; // 8 + 4 + 4 + 4 + 4

        if bytes.len() < 8 {
            return Err(HEonGpuError::SerializationError(
                "Ciphertext too short: need at least 8 bytes for length prefix".to_string(),
            ));
        }

        // Read length prefix
        let payload_len = u64::from_le_bytes(
            bytes[0..8].try_into()
                .map_err(|_| HEonGpuError::SerializationError("length prefix slice error".into()))?
        ) as usize;

        if bytes.len() < 8 + payload_len {
            return Err(HEonGpuError::SerializationError(
                format!(
                    "Ciphertext truncated: expected {} bytes, got {}",
                    8 + payload_len,
                    bytes.len()
                ),
            ));
        }

        let payload = &bytes[8..8 + payload_len];

        // Verify magic bytes
        if payload.len() < 16 || &payload[0..4] != BFV_MAGIC {
            return Err(HEonGpuError::SerializationError(
                "Invalid BFV magic bytes — expected b\"BFV1\"".to_string(),
            ));
        }

        // Parse header fields
        let poly_degree = u32::from_le_bytes(
            payload[4..8].try_into()
                .map_err(|_| HEonGpuError::SerializationError("poly_degree slice error".into()))?
        ) as usize;
        let num_moduli = u32::from_le_bytes(
            payload[8..12].try_into()
                .map_err(|_| HEonGpuError::SerializationError("num_moduli slice error".into()))?
        ) as usize;
        let format_version = u32::from_le_bytes(
            payload[12..16].try_into()
                .map_err(|_| HEonGpuError::SerializationError("format_version slice error".into()))?
        );

        // Validate header
        if format_version != 1 {
            return Err(HEonGpuError::SerializationError(
                format!("Unsupported wire format version: {}", format_version),
            ));
        }
        if poly_degree != 8192 {
            return Err(HEonGpuError::SerializationError(
                format!(
                    "Polynomial degree mismatch: expected 8192, got {}",
                    poly_degree
                ),
            ));
        }
        if num_moduli != 4 {
            return Err(HEonGpuError::SerializationError(
                format!(
                    "Coefficient moduli count mismatch: expected 4, got {}",
                    num_moduli
                ),
            ));
        }

        // Extract the fhe-crate serialized ciphertext bytes (after the 16-byte header)
        let ct_data = &payload[16..];
        if ct_data.is_empty() {
            return Err(HEonGpuError::SerializationError(
                "Empty ciphertext data after header".to_string(),
            ));
        }

        // Validate ciphertext size — real BFV ciphertexts are at least ~100KB
        // (2 polynomials * N coefficients * Q moduli * 8 bytes each)
        let min_expected_size = 2 * poly_degree * num_moduli * 8; // ~524KB for N=8192, Q=4
        if ct_data.len() < min_expected_size / 4 {
            return Err(HEonGpuError::SerializationError(
                format!(
                    "Ciphertext data too small: {} bytes (expected ~{}+ bytes for real BFV)",
                    ct_data.len(),
                    min_expected_size
                ),
            ));
        }

        // Pass the raw ciphertext bytes to HEonGPU's FFI for deserialization.
        // The fhe crate serialization format contains the RNS polynomial data
        // that HEonGPU needs to reconstruct the ciphertext on the GPU.
        //
        // If format conversion is needed between fhe crate and HEonGPU native
        // format, it should be implemented here as an intermediate step.
        //
        // For now, attempt direct FFI deserialization. The HEonGPU library
        // must be compiled with support for the fhe crate's wire format,
        // or a conversion layer must be added.
        Err(HEonGpuError::OperationFailed(
            "BFV ciphertext deserialization requires active HEonGPU context. \
             Call HEonGpuOrder::from_client_bfv_with_context() with a BfvContext \
             to deserialize on GPU."
                .to_string(),
        ))
    }

    /// Parse a bincode-serialized ClientBfvOrder
    ///
    /// Manually reads the bincode 1.x wire format (u64 LE length-prefixed Vecs,
    /// fixed-width integers) instead of relying on bincode::deserialize, for
    /// better diagnostics and cross-platform reliability.
    pub fn parse_client_bfv_bytes(bytes: &[u8]) -> Result<ClientBfvOrder> {
        let total = bytes.len();
        let mut offset = 0usize;

        tracing::info!("parse_client_bfv_bytes: total={} bytes", total);

        // Read encrypted_price Vec<u8>
        let encrypted_price = Self::read_bincode_vec(bytes, &mut offset, "encrypted_price")?;
        // Read encrypted_amount Vec<u8>
        let encrypted_amount = Self::read_bincode_vec(bytes, &mut offset, "encrypted_amount")?;
        // Read encrypted_min_output Vec<u8>
        let encrypted_min_output = Self::read_bincode_vec(bytes, &mut offset, "encrypted_min_output")?;

        // side: u8
        if offset + 1 > total {
            return Err(HEonGpuError::SerializationError(
                format!("parse_client_bfv_bytes: truncated at {} reading side (total={})", offset, total)
            ));
        }
        let side = bytes[offset];
        offset += 1;

        // bucket_index: auto-detect u8 vs u16 encoding.
        // The bfv-wasm WASM binary may encode bucket_index as u8 or u16 depending
        // on build version. We detect by checking if the commitment length (the next
        // Vec header after bucket_index) reads as a reasonable value (≤ 64 bytes).
        if offset + 1 > total {
            return Err(HEonGpuError::SerializationError(
                format!("parse_client_bfv_bytes: truncated at {} reading bucket_index (total={})", offset, total)
            ));
        }

        let (bucket_index, bucket_width) = if offset + 2 + 8 <= total {
            // Try u16 first: check if the following 8 bytes give a reasonable Vec length
            let candidate_offset = offset + 2;
            let commit_len_u16 = u64::from_le_bytes(
                bytes[candidate_offset..candidate_offset + 8].try_into()
                    .map_err(|_| HEonGpuError::SerializationError("commit_len slice error".into()))?,
            );
            if commit_len_u16 <= 64 && candidate_offset + 8 + commit_len_u16 as usize <= total {
                // u16 encoding: commitment length is reasonable
                let bi = u16::from_le_bytes(
                    bytes[offset..offset + 2].try_into()
                        .map_err(|_| HEonGpuError::SerializationError("bucket_index slice error".into()))?
                );
                (bi, 2usize)
            } else {
                // u8 encoding: fallback (stale bfv-wasm build)
                let bi = bytes[offset] as u16;
                (bi, 1usize)
            }
        } else {
            // Not enough bytes for u16 + Vec header, try u8
            let bi = bytes[offset] as u16;
            (bi, 1usize)
        };
        offset += bucket_width;
        tracing::info!("  side={}, bucket_index={} ({}B encoding), offset={}",
            side, bucket_index, bucket_width, offset);

        // Read commitment Vec<u8>
        let commitment = Self::read_bincode_vec(bytes, &mut offset, "commitment")?;

        if offset != total {
            tracing::warn!("parse_client_bfv_bytes: {} trailing bytes (read {} of {})",
                total - offset, offset, total);
        }

        Ok(ClientBfvOrder {
            encrypted_price,
            encrypted_amount,
            encrypted_min_output,
            side,
            bucket_index,
            commitment,
        })
    }

    /// Read a bincode 1.x Vec<u8>: [u64 LE length][data bytes]
    fn read_bincode_vec(bytes: &[u8], offset: &mut usize, name: &str) -> Result<Vec<u8>> {
        let total = bytes.len();
        if *offset + 8 > total {
            return Err(HEonGpuError::SerializationError(
                format!("parse: truncated at {} reading {} length (total={})", offset, name, total)
            ));
        }
        let len = u64::from_le_bytes(
            bytes[*offset..*offset + 8].try_into()
                .map_err(|_| HEonGpuError::SerializationError(
                    format!("parse: {} length slice error at offset {}", name, offset)
                ))?
        ) as usize;
        *offset += 8;
        if *offset + len > total {
            return Err(HEonGpuError::SerializationError(
                format!("parse: truncated at {} reading {} data: need {} bytes, have {}",
                    offset, name, len, total - *offset)
            ));
        }
        let data = bytes[*offset..*offset + len].to_vec();
        *offset += len;
        tracing::info!("  {} = {} bytes (offset now {})", name, len, offset);
        Ok(data)
    }
}

/// Result of encrypted matching using HEonGPU
pub struct HEonGpuMatchResult {
    /// Encrypted matched amount (0 if no match)
    pub amount: EncryptedInt,
    /// Encrypted clearing price
    pub price: EncryptedInt,
    /// Encrypted boolean indicating if match occurred
    pub matched: EncryptedBool,
}

impl HEonGpuMatchResult {
    /// Decrypt the match result
    pub fn decrypt(&self, secret_key: &SecretKey) -> Result<DecryptedMatchResult> {
        Ok(DecryptedMatchResult {
            amount: self.amount.decrypt_single(secret_key)?,
            price: self.price.decrypt_single(secret_key)?,
            matched: self.matched.decrypt(secret_key)?,
        })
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

/// Batch of orders for parallel processing
pub struct OrderBatch {
    /// Buy orders
    pub bids: Vec<HEonGpuOrder>,
    /// Sell orders
    pub asks: Vec<HEonGpuOrder>,
    /// Trading pair
    pub pair: (String, String),
}

impl OrderBatch {
    /// Create a new empty batch
    pub fn new(input_mint: String, output_mint: String) -> Self {
        Self {
            bids: Vec::new(),
            asks: Vec::new(),
            pair: (input_mint, output_mint),
        }
    }

    /// Add an order to the batch
    pub fn add_order(&mut self, order: HEonGpuOrder) -> Result<()> {
        if !order.matches_pair(&self.pair.0, &self.pair.1) {
            return Err(HEonGpuError::InvalidParameter("Order doesn't match batch pair".to_string()));
        }

        match order.side {
            OrderSide::Buy => self.bids.push(order),
            OrderSide::Sell => self.asks.push(order),
        }

        Ok(())
    }

    /// Get orders grouped by bucket for O(1) matching
    ///
    /// Returns (bid_buckets, ask_buckets) where each bucket contains
    /// the encrypted volumes for that price level.
    pub fn get_bucket_volumes(&self) -> (Vec<Vec<&EncryptedInt>>, Vec<Vec<&EncryptedInt>>) {
        use crate::config::buckets::DEFAULT_NUM_BUCKETS;
        let mut bid_buckets: Vec<Vec<&EncryptedInt>> = vec![Vec::new(); DEFAULT_NUM_BUCKETS];
        let mut ask_buckets: Vec<Vec<&EncryptedInt>> = vec![Vec::new(); DEFAULT_NUM_BUCKETS];

        for bid in &self.bids {
            let bucket = bid.bucket_index as usize;
            bid_buckets[bucket].push(&bid.encrypted_amount);
        }

        for ask in &self.asks {
            let bucket = ask.bucket_index as usize;
            ask_buckets[bucket].push(&ask.encrypted_amount);
        }

        (bid_buckets, ask_buckets)
    }

    /// Total number of orders
    pub fn len(&self) -> usize {
        self.bids.len() + self.asks.len()
    }

    /// Check if batch is empty
    pub fn is_empty(&self) -> bool {
        self.bids.is_empty() && self.asks.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_order_side_conversions() {
        assert_eq!(OrderSide::Buy.to_u8(), 0);
        assert_eq!(OrderSide::Sell.to_u8(), 1);
        assert_eq!(OrderSide::from_u8(0), Some(OrderSide::Buy));
        assert_eq!(OrderSide::from_u8(1), Some(OrderSide::Sell));
        assert_eq!(OrderSide::from_u8(2), None);
    }

    #[test]
    fn test_bucket_index_computation() {
        let order = PlaintextOrder::new(
            OrderSide::Buy,
            1500,  // mid-range price
            100,
            90,
            "SOL".to_string(),
            "USDC".to_string(),
            "owner".to_string(),
            0,
        );

        // Price 1500 in range [1000, 2000] should be bucket 63 (middle)
        let bucket = order.compute_bucket_index(1000, 2000);
        assert!(bucket >= 60 && bucket <= 70, "Expected middle bucket, got {}", bucket);

        // Min price should be bucket 0
        let order_min = PlaintextOrder::new(
            OrderSide::Buy,
            1000,
            100,
            90,
            "SOL".to_string(),
            "USDC".to_string(),
            "owner".to_string(),
            0,
        );
        let bucket_min = order_min.compute_bucket_index(1000, 2000);
        assert_eq!(bucket_min, 0);

        // Max price should be the last bucket
        let order_max = PlaintextOrder::new(
            OrderSide::Buy,
            2000,
            100,
            90,
            "SOL".to_string(),
            "USDC".to_string(),
            "owner".to_string(),
            0,
        );
        let bucket_max = order_max.compute_bucket_index(1000, 2000);
        assert_eq!(bucket_max, (crate::config::buckets::DEFAULT_NUM_BUCKETS - 1) as u16);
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
}

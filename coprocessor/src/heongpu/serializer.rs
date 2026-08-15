//! Serialization Support for Network Transport
//!
//! This module provides traits and implementations for serializing
//! HEonGPU types for network transport over gRPC.
//!
//! # Wire Format
//!
//! All serialized data uses a simple format:
//! ```text
//! [4 bytes: version] [4 bytes: type_id] [8 bytes: data_len] [data...]
//! ```
//!
//! Ciphertexts are optionally compressed using zstd for bandwidth reduction.

use std::sync::Arc;
use super::context::BfvContext;
use super::keys::{SecretKey, PublicKey, RelinKey, GaloisKey};
use super::ciphertext::{EncryptedInt, EncryptedBool};
use super::{Result, HEonGpuError};

/// Current serialization format version
pub const SERIALIZATION_VERSION: u32 = 1;

/// Type identifiers for serialized data
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SerializedType {
    SecretKey = 1,
    PublicKey = 2,
    RelinKey = 3,
    GaloisKey = 4,
    Ciphertext = 5,
    EncryptedOrder = 6,
    BatchedCiphertexts = 7,
}

impl SerializedType {
    pub fn from_u32(value: u32) -> Option<Self> {
        match value {
            1 => Some(SerializedType::SecretKey),
            2 => Some(SerializedType::PublicKey),
            3 => Some(SerializedType::RelinKey),
            4 => Some(SerializedType::GaloisKey),
            5 => Some(SerializedType::Ciphertext),
            6 => Some(SerializedType::EncryptedOrder),
            7 => Some(SerializedType::BatchedCiphertexts),
            _ => None,
        }
    }
}

/// Trait for types that can be serialized
pub trait Serializable {
    /// Serialize to bytes
    fn serialize(&self) -> Result<Vec<u8>>;

    /// Serialize with compression
    fn serialize_compressed(&self) -> Result<Vec<u8>> {
        let data = self.serialize()?;
        compress(&data)
    }
}

/// Trait for types that can be deserialized
pub trait Deserializable: Sized {
    /// Deserialize from bytes
    fn deserialize(ctx: Arc<BfvContext>, data: &[u8]) -> Result<Self>;

    /// Deserialize with decompression
    fn deserialize_compressed(ctx: Arc<BfvContext>, data: &[u8]) -> Result<Self> {
        let decompressed = decompress(data)?;
        Self::deserialize(ctx, &decompressed)
    }
}

// =========================================================================
// Header Utilities
// =========================================================================

/// Write serialization header
fn write_header(writer: &mut Vec<u8>, type_id: SerializedType, data_len: usize) {
    writer.extend_from_slice(&SERIALIZATION_VERSION.to_le_bytes());
    writer.extend_from_slice(&(type_id as u32).to_le_bytes());
    writer.extend_from_slice(&(data_len as u64).to_le_bytes());
}

/// Read and validate serialization header
fn read_header(data: &[u8]) -> Result<(SerializedType, &[u8])> {
    if data.len() < 16 {
        return Err(HEonGpuError::SerializationError("Data too short for header".to_string()));
    }

    // H13 fix: Replace unwrap() with proper error propagation (defense-in-depth)
    let version = u32::from_le_bytes(data[0..4].try_into()
        .map_err(|_| HEonGpuError::SerializationError("Version parse error".to_string()))?);
    if version != SERIALIZATION_VERSION {
        return Err(HEonGpuError::SerializationError(
            format!("Unsupported version: {} (expected {})", version, SERIALIZATION_VERSION)
        ));
    }

    let type_id_raw = u32::from_le_bytes(data[4..8].try_into()
        .map_err(|_| HEonGpuError::SerializationError("Type ID parse error".to_string()))?);
    let type_id = SerializedType::from_u32(type_id_raw)
        .ok_or_else(|| HEonGpuError::SerializationError(format!("Unknown type ID: {}", type_id_raw)))?;

    let data_len = u64::from_le_bytes(data[8..16].try_into()
        .map_err(|_| HEonGpuError::SerializationError("Data length parse error".to_string()))?) as usize;

    if data.len() < 16 + data_len {
        return Err(HEonGpuError::SerializationError(
            format!("Data length mismatch: expected {}, got {}", data_len, data.len() - 16)
        ));
    }

    Ok((type_id, &data[16..16 + data_len]))
}

// =========================================================================
// Compression Utilities
// =========================================================================

/// Compress data using zstd
#[cfg(feature = "compression")]
fn compress(data: &[u8]) -> Result<Vec<u8>> {
    zstd::encode_all(data, 3)
        .map_err(|e| HEonGpuError::SerializationError(format!("Compression failed: {}", e)))
}

#[cfg(not(feature = "compression"))]
fn compress(data: &[u8]) -> Result<Vec<u8>> {
    Ok(data.to_vec())
}

/// Decompress data using zstd
#[cfg(feature = "compression")]
fn decompress(data: &[u8]) -> Result<Vec<u8>> {
    zstd::decode_all(data)
        .map_err(|e| HEonGpuError::SerializationError(format!("Decompression failed: {}", e)))
}

#[cfg(not(feature = "compression"))]
fn decompress(data: &[u8]) -> Result<Vec<u8>> {
    Ok(data.to_vec())
}

// =========================================================================
// Key Serialization
// =========================================================================

impl Serializable for SecretKey {
    fn serialize(&self) -> Result<Vec<u8>> {
        let key_data = self.to_bytes()?;
        let mut result = Vec::with_capacity(16 + key_data.len());
        write_header(&mut result, SerializedType::SecretKey, key_data.len());
        result.extend_from_slice(&key_data);
        Ok(result)
    }
}

impl Deserializable for SecretKey {
    fn deserialize(ctx: Arc<BfvContext>, data: &[u8]) -> Result<Self> {
        let (type_id, key_data) = read_header(data)?;
        if type_id != SerializedType::SecretKey {
            return Err(HEonGpuError::SerializationError(
                format!("Expected SecretKey, got {:?}", type_id)
            ));
        }
        SecretKey::from_bytes(ctx, key_data)
    }
}

impl Serializable for PublicKey {
    fn serialize(&self) -> Result<Vec<u8>> {
        let key_data = self.to_bytes()?;
        let mut result = Vec::with_capacity(16 + key_data.len());
        write_header(&mut result, SerializedType::PublicKey, key_data.len());
        result.extend_from_slice(&key_data);
        Ok(result)
    }
}

impl Deserializable for PublicKey {
    fn deserialize(ctx: Arc<BfvContext>, data: &[u8]) -> Result<Self> {
        let (type_id, key_data) = read_header(data)?;
        if type_id != SerializedType::PublicKey {
            return Err(HEonGpuError::SerializationError(
                format!("Expected PublicKey, got {:?}", type_id)
            ));
        }
        PublicKey::from_bytes(ctx, key_data)
    }
}

impl Serializable for RelinKey {
    fn serialize(&self) -> Result<Vec<u8>> {
        let key_data = self.to_bytes()?;
        let mut result = Vec::with_capacity(16 + key_data.len());
        write_header(&mut result, SerializedType::RelinKey, key_data.len());
        result.extend_from_slice(&key_data);
        Ok(result)
    }
}

impl Deserializable for RelinKey {
    fn deserialize(ctx: Arc<BfvContext>, data: &[u8]) -> Result<Self> {
        let (type_id, key_data) = read_header(data)?;
        if type_id != SerializedType::RelinKey {
            return Err(HEonGpuError::SerializationError(
                format!("Expected RelinKey, got {:?}", type_id)
            ));
        }
        RelinKey::from_bytes(ctx, key_data)
    }
}

impl Serializable for GaloisKey {
    fn serialize(&self) -> Result<Vec<u8>> {
        let key_data = self.to_bytes()?;
        let mut result = Vec::with_capacity(16 + key_data.len());
        write_header(&mut result, SerializedType::GaloisKey, key_data.len());
        result.extend_from_slice(&key_data);
        Ok(result)
    }
}

impl Deserializable for GaloisKey {
    fn deserialize(ctx: Arc<BfvContext>, data: &[u8]) -> Result<Self> {
        let (type_id, key_data) = read_header(data)?;
        if type_id != SerializedType::GaloisKey {
            return Err(HEonGpuError::SerializationError(
                format!("Expected GaloisKey, got {:?}", type_id)
            ));
        }
        GaloisKey::from_bytes(ctx, key_data)
    }
}

// =========================================================================
// Ciphertext Serialization
// =========================================================================

impl Serializable for EncryptedInt {
    fn serialize(&self) -> Result<Vec<u8>> {
        let ct_data = self.to_bytes()?;

        // Include slot count in serialization
        let mut result = Vec::with_capacity(16 + 8 + ct_data.len());
        write_header(&mut result, SerializedType::Ciphertext, 8 + ct_data.len());
        result.extend_from_slice(&(self.slot_count() as u64).to_le_bytes());
        result.extend_from_slice(&ct_data);

        Ok(result)
    }
}

impl Deserializable for EncryptedInt {
    fn deserialize(ctx: Arc<BfvContext>, data: &[u8]) -> Result<Self> {
        let (type_id, payload) = read_header(data)?;
        if type_id != SerializedType::Ciphertext {
            return Err(HEonGpuError::SerializationError(
                format!("Expected Ciphertext, got {:?}", type_id)
            ));
        }

        if payload.len() < 8 {
            return Err(HEonGpuError::SerializationError("Payload too short".to_string()));
        }

        let slot_count = u64::from_le_bytes(payload[0..8].try_into()
            .map_err(|_| HEonGpuError::SerializationError("Ciphertext slot_count parse error".to_string()))?) as usize;
        let ct_data = &payload[8..];

        EncryptedInt::from_bytes(ctx, ct_data, slot_count)
    }
}

impl Serializable for EncryptedBool {
    fn serialize(&self) -> Result<Vec<u8>> {
        self.as_int().serialize()
    }
}

impl Deserializable for EncryptedBool {
    fn deserialize(ctx: Arc<BfvContext>, data: &[u8]) -> Result<Self> {
        let inner = EncryptedInt::deserialize(ctx, data)?;
        Ok(EncryptedBool::from_encrypted_int(inner))
    }
}

// =========================================================================
// Batch Serialization
// =========================================================================

/// Serialize multiple ciphertexts efficiently
pub fn serialize_batch(ciphertexts: &[EncryptedInt]) -> Result<Vec<u8>> {
    let mut parts: Vec<Vec<u8>> = Vec::with_capacity(ciphertexts.len());

    for ct in ciphertexts {
        parts.push(ct.to_bytes()?);
    }

    // Calculate total size
    let mut total_size = 8; // count
    for part in &parts {
        total_size += 8 + part.len(); // length prefix + data
    }

    let mut result = Vec::with_capacity(16 + total_size);
    write_header(&mut result, SerializedType::BatchedCiphertexts, total_size);

    // Write count
    result.extend_from_slice(&(ciphertexts.len() as u64).to_le_bytes());

    // Write each ciphertext with length prefix
    for (ct, part) in ciphertexts.iter().zip(parts.iter()) {
        let slot_count = ct.slot_count() as u64;
        let len = part.len() as u64;

        // [8 bytes: slot_count] [8 bytes: data_len] [data...]
        result.extend_from_slice(&slot_count.to_le_bytes());
        result.extend_from_slice(&len.to_le_bytes());
        result.extend_from_slice(part);
    }

    Ok(result)
}

/// Deserialize multiple ciphertexts
pub fn deserialize_batch(ctx: Arc<BfvContext>, data: &[u8]) -> Result<Vec<EncryptedInt>> {
    let (type_id, payload) = read_header(data)?;
    if type_id != SerializedType::BatchedCiphertexts {
        return Err(HEonGpuError::SerializationError(
            format!("Expected BatchedCiphertexts, got {:?}", type_id)
        ));
    }

    if payload.len() < 8 {
        return Err(HEonGpuError::SerializationError("Payload too short".to_string()));
    }

    let count = u64::from_le_bytes(payload[0..8].try_into()
        .map_err(|_| HEonGpuError::SerializationError("Batch count parse error".to_string()))?) as usize;
    let mut offset = 8;

    let mut results = Vec::with_capacity(count.min(10_000)); // Cap allocation to prevent OOM

    for i in 0..count {
        if offset + 16 > payload.len() {
            return Err(HEonGpuError::SerializationError(
                format!("Truncated batch data at ciphertext {}", i)
            ));
        }

        let slot_count = u64::from_le_bytes(payload[offset..offset + 8].try_into()
            .map_err(|_| HEonGpuError::SerializationError(format!("Batch slot_count parse error at {}", i)))?) as usize;
        let len = u64::from_le_bytes(payload[offset + 8..offset + 16].try_into()
            .map_err(|_| HEonGpuError::SerializationError(format!("Batch length parse error at {}", i)))?) as usize;
        offset += 16;

        if offset + len > payload.len() {
            return Err(HEonGpuError::SerializationError("Truncated ciphertext data".to_string()));
        }

        let ct_data = &payload[offset..offset + len];
        offset += len;

        results.push(EncryptedInt::from_bytes(ctx.clone(), ct_data, slot_count)?);
    }

    Ok(results)
}

// =========================================================================
// Encrypted Order Serialization
// =========================================================================

/// H13 fix: Read a length-prefixed encrypted field from a payload with bounds checking.
fn read_encrypted_field(
    ctx: Arc<BfvContext>,
    payload: &[u8],
    offset: &mut usize,
    field_name: &str,
) -> Result<EncryptedInt> {
    if *offset + 16 > payload.len() {
        return Err(HEonGpuError::SerializationError(
            format!("Truncated {} header at offset {}", field_name, offset)
        ));
    }
    let slots = u64::from_le_bytes(
        payload[*offset..*offset + 8].try_into()
            .map_err(|_| HEonGpuError::SerializationError(format!("{} slot_count parse error", field_name)))?
    ) as usize;
    let len = u64::from_le_bytes(
        payload[*offset + 8..*offset + 16].try_into()
            .map_err(|_| HEonGpuError::SerializationError(format!("{} length parse error", field_name)))?
    ) as usize;
    *offset += 16;

    if *offset + len > payload.len() {
        return Err(HEonGpuError::SerializationError(
            format!("Truncated {} data: need {} bytes at offset {}, have {}",
                field_name, len, offset, payload.len())
        ));
    }
    let ct = EncryptedInt::from_bytes(ctx, &payload[*offset..*offset + len], slots)?;
    *offset += len;
    Ok(ct)
}

/// Encrypted order for DEX matching
///
/// Contains encrypted price, amount, and other order fields.
pub struct SerializableOrder {
    pub price: EncryptedInt,
    pub amount: EncryptedInt,
    pub min_output: EncryptedInt,
    pub side: u8, // 0 = buy, 1 = sell (not encrypted for routing)
    pub bucket_index: u16, // Pre-computed bucket for O(1) matching
}

impl Serializable for SerializableOrder {
    fn serialize(&self) -> Result<Vec<u8>> {
        let price_bytes = self.price.to_bytes()?;
        let amount_bytes = self.amount.to_bytes()?;
        let min_output_bytes = self.min_output.to_bytes()?;

        // Calculate total size
        let total_size = 3 + // side (1) + bucket_index (2)
            3 * 8 + // three length prefixes
            3 * 8 + // three slot counts
            price_bytes.len() +
            amount_bytes.len() +
            min_output_bytes.len();

        let mut result = Vec::with_capacity(16 + total_size);
        write_header(&mut result, SerializedType::EncryptedOrder, total_size);

        // Write metadata
        result.push(self.side);
        result.extend_from_slice(&self.bucket_index.to_le_bytes());

        // Write price
        result.extend_from_slice(&(self.price.slot_count() as u64).to_le_bytes());
        result.extend_from_slice(&(price_bytes.len() as u64).to_le_bytes());
        result.extend_from_slice(&price_bytes);

        // Write amount
        result.extend_from_slice(&(self.amount.slot_count() as u64).to_le_bytes());
        result.extend_from_slice(&(amount_bytes.len() as u64).to_le_bytes());
        result.extend_from_slice(&amount_bytes);

        // Write min_output
        result.extend_from_slice(&(self.min_output.slot_count() as u64).to_le_bytes());
        result.extend_from_slice(&(min_output_bytes.len() as u64).to_le_bytes());
        result.extend_from_slice(&min_output_bytes);

        Ok(result)
    }
}

impl Deserializable for SerializableOrder {
    fn deserialize(ctx: Arc<BfvContext>, data: &[u8]) -> Result<Self> {
        let (type_id, payload) = read_header(data)?;
        if type_id != SerializedType::EncryptedOrder {
            return Err(HEonGpuError::SerializationError(
                format!("Expected EncryptedOrder, got {:?}", type_id)
            ));
        }

        if payload.len() < 3 {
            return Err(HEonGpuError::SerializationError("Payload too short".to_string()));
        }

        let side = payload[0];
        let bucket_index = u16::from_le_bytes([payload[1], payload[2]]);
        let mut offset = 3;

        // H13 fix: Bounds-checked field reads with proper error propagation
        let price = read_encrypted_field(ctx.clone(), payload, &mut offset, "price")?;
        let amount = read_encrypted_field(ctx.clone(), payload, &mut offset, "amount")?;
        let min_output = read_encrypted_field(ctx, payload, &mut offset, "min_output")?;

        Ok(Self {
            price,
            amount,
            min_output,
            side,
            bucket_index,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_serialization_version() {
        assert_eq!(SERIALIZATION_VERSION, 1);
    }

    #[test]
    fn test_serialized_type_roundtrip() {
        for type_id in [
            SerializedType::SecretKey,
            SerializedType::PublicKey,
            SerializedType::RelinKey,
            SerializedType::GaloisKey,
            SerializedType::Ciphertext,
            SerializedType::EncryptedOrder,
            SerializedType::BatchedCiphertexts,
        ] {
            let value = type_id as u32;
            let parsed = SerializedType::from_u32(value);
            assert_eq!(parsed, Some(type_id));
        }
    }

    #[test]
    fn test_header_format() {
        let mut buffer = Vec::new();
        write_header(&mut buffer, SerializedType::Ciphertext, 100);

        assert_eq!(buffer.len(), 16);

        let version = u32::from_le_bytes(buffer[0..4].try_into().unwrap());
        assert_eq!(version, SERIALIZATION_VERSION);

        let type_id = u32::from_le_bytes(buffer[4..8].try_into().unwrap());
        assert_eq!(type_id, SerializedType::Ciphertext as u32);

        let data_len = u64::from_le_bytes(buffer[8..16].try_into().unwrap());
        assert_eq!(data_len, 100);
    }
}

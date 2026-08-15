//! FHE Crate Compatibility Layer
//!
//! Bridges the `fhe` Rust crate (used by bfv-wasm clients) with the HEonGPU
//! C++ backend (used for GPU clearing). The two libraries use incompatible
//! serialization formats for keys and ciphertexts.
//!
//! This module generates `fhe` crate key pairs for client communication and
//! decrypts incoming ciphertexts on CPU. The plaintext values are then passed
//! to the HEonGPU SIMD matcher which re-encrypts them internally.

use std::sync::{Arc, Mutex};
use std::collections::HashMap;

use fhe::bfv::{
    BfvParametersBuilder, BfvParameters, SecretKey, PublicKey,
    Ciphertext, Encoding, Plaintext,
};
use fhe_traits::{
    FheDecrypter, FheEncoder, FheDecoder, FheEncrypter,
    Serialize as FheSerialize,
    DeserializeParametrized,
};
use prost::Message as ProstMessage;

use super::{Result, HEonGpuError};

/// Decrypted values from a BFVP (perp) wire-format payload.
pub struct PerpDecryptedValues {
    /// Position side: 0 = Long, 1 = Short
    pub side: u8,
    /// Market identifier (e.g., "HYPE-PERP")
    pub market: String,
    /// Owner's EVM address
    pub owner: String,
    /// Decrypted position size
    pub size: u64,
    /// Decrypted entry price in ticks
    pub entry_price: u64,
    /// Decrypted collateral in dollar ticks
    pub collateral: u64,
}

/// Minimal protobuf struct matching fhe crate's SecretKey serialization.
/// Schema: message SecretKey { repeated sint64 coeffs = 1; }
#[derive(Clone, prost::Message)]
struct SecretKeyProto {
    #[prost(sint64, repeated, tag = "1")]
    pub coeffs: Vec<i64>,
}

/// BFV parameters matching HEonGPU and bfv-wasm configuration (client context)
const BFV_POLY_DEGREE: usize = 8192;
const BFV_PLAIN_MODULUS: u64 = 786433;
const BFV_MODULI_SIZES: [usize; 4] = [60, 40, 40, 60];

/// SIMD BFV parameters for oblivious insertion (matches HEonGPU ranged comparison context)
pub const BFV_SIMD_POLY_DEGREE: usize = 16384;
pub const BFV_SIMD_PLAIN_MODULUS: u64 = 786433;
pub const BFV_SIMD_MODULI_SIZES: [usize; 7] = [60, 40, 40, 40, 40, 40, 60];

/// Client-compatible FHE key pair using the `fhe` Rust crate.
///
/// Used for:
/// - Serving public keys to clients (GetPublicKey RPC)
/// - Decrypting client-encrypted ciphertexts (SubmitOrder RPC)
pub struct FheCompatKeys {
    params: Arc<BfvParameters>,
    secret_key: SecretKey,
    public_key: PublicKey,
    public_key_bytes: Vec<u8>,
    /// TPS Tier 1: Cache deserialized user public keys to avoid re-parsing (~10ms/call)
    pk_cache: Mutex<HashMap<Vec<u8>, Arc<PublicKey>>>,
}

impl FheCompatKeys {
    /// Generate a new key pair compatible with bfv-wasm clients.
    pub fn generate() -> Result<Self> {
        let params = BfvParametersBuilder::new()
            .set_degree(BFV_POLY_DEGREE)
            .set_moduli_sizes(&BFV_MODULI_SIZES)
            .set_plaintext_modulus(BFV_PLAIN_MODULUS)
            .build_arc()
            .map_err(|e| HEonGpuError::InvalidParameter(
                format!("Failed to build fhe crate BFV params: {:?}", e),
            ))?;

        // Use thread_rng from rand 0.9 (fhe crate depends on rand 0.9, not 0.8)
        let mut rng = rand_09::thread_rng();
        let secret_key = SecretKey::random(&params, &mut rng);
        let public_key = PublicKey::new(&secret_key, &mut rng);

        let public_key_bytes = public_key.to_bytes();

        Ok(Self {
            params,
            secret_key,
            public_key,
            public_key_bytes,
            pk_cache: Mutex::new(HashMap::new()),
        })
    }

    /// Get the serialized public key bytes (fhe crate protobuf format).
    ///
    /// These bytes can be deserialized by bfv-wasm's `initBfv()`.
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.public_key_bytes
    }

    /// Decrypt a single u64 value from a wire-format ciphertext.
    ///
    /// Expects the ciphertext in the wire format produced by bfv-wasm:
    /// ```text
    /// [8 bytes: payload length (LE u64)]
    /// [4 bytes: magic "BFV1"]
    /// [4 bytes: poly_degree (LE u32)]
    /// [4 bytes: num_coeff_moduli (LE u32)]
    /// [4 bytes: format_version = 1 (LE u32)]
    /// [remaining: fhe crate serialized ciphertext]
    /// ```
    pub fn decrypt_wire_format(&self, wire_bytes: &[u8]) -> Result<u64> {
        // Parse wire header
        if wire_bytes.len() < 8 {
            return Err(HEonGpuError::SerializationError(
                "Wire format too short".to_string(),
            ));
        }

        let payload_len = u64::from_le_bytes(
            wire_bytes[0..8].try_into()
                .map_err(|_| HEonGpuError::SerializationError("wire format length slice error".into()))?,
        ) as usize;

        if wire_bytes.len() < 8 + payload_len {
            return Err(HEonGpuError::SerializationError(
                format!(
                    "Wire format truncated: expected {} bytes, got {}",
                    8 + payload_len,
                    wire_bytes.len()
                ),
            ));
        }

        let payload = &wire_bytes[8..8 + payload_len];

        // Verify magic
        if payload.len() < 16 || &payload[0..4] != b"BFV1" {
            return Err(HEonGpuError::SerializationError(
                "Invalid BFV1 magic".to_string(),
            ));
        }

        // Extract fhe crate serialized ciphertext (after 16-byte sub-header)
        let ct_data = &payload[16..];

        // Deserialize using fhe crate
        let ciphertext = Ciphertext::from_bytes(ct_data, &self.params)
            .map_err(|e| HEonGpuError::SerializationError(
                format!("fhe crate ciphertext deserialization failed: {:?}", e),
            ))?;

        // Decrypt to plaintext vector
        let plaintext: Plaintext = self.secret_key.try_decrypt(&ciphertext)
            .map_err(|e| HEonGpuError::SerializationError(
                format!("fhe crate decryption failed: {:?}", e),
            ))?;

        // Decode the first slot
        let values: Vec<u64> = Vec::<u64>::try_decode(&plaintext, Encoding::poly())
            .map_err(|e| HEonGpuError::SerializationError(
                format!("fhe crate plaintext decode failed: {:?}", e),
            ))?;

        values.first().copied().ok_or_else(|| {
            HEonGpuError::SerializationError("Empty plaintext".to_string())
        })
    }

    /// Get the BFV parameters (needed for per-user encryption).
    pub fn params(&self) -> &Arc<BfvParameters> {
        &self.params
    }

    /// Encrypt a u64 value using a user's BFV public key.
    ///
    /// Used to encrypt per-order fill amounts so only the user can decrypt them.
    /// Returns fhe crate serialized ciphertext bytes (~410KB).
    ///
    /// # Arguments
    /// * `user_pk_bytes` - Serialized BFV public key (from user's generateKeyPair)
    /// * `value` - The u64 value to encrypt (e.g., fill amount)
    pub fn encrypt_for_user(&self, user_pk_bytes: &[u8], value: u64) -> Result<Vec<u8>> {
        if user_pk_bytes.is_empty() {
            return Err(HEonGpuError::InvalidParameter(
                "Empty user public key".to_string(),
            ));
        }

        let user_pk = PublicKey::from_bytes(user_pk_bytes, &self.params)
            .map_err(|e| HEonGpuError::SerializationError(
                format!("Invalid user public key: {:?}", e),
            ))?;

        let plaintext = Plaintext::try_encode(&[value], Encoding::poly(), &self.params)
            .map_err(|e| HEonGpuError::SerializationError(
                format!("Plaintext encoding failed: {:?}", e),
            ))?;

        let mut rng = rand_09::thread_rng();
        let ciphertext = user_pk.try_encrypt(&plaintext, &mut rng)
            .map_err(|e| HEonGpuError::SerializationError(
                format!("Encryption for user failed: {:?}", e),
            ))?;

        Ok(ciphertext.to_bytes())
    }

    /// Encrypt a u64 value using a user's BFV public key, with PK caching.
    ///
    /// Caches deserialized public keys to avoid re-parsing (~10ms savings per
    /// repeated call for the same user). Thread-safe via Mutex.
    pub fn encrypt_for_user_cached(&self, user_pk_bytes: &[u8], value: u64) -> Result<Vec<u8>> {
        if user_pk_bytes.is_empty() {
            return Err(HEonGpuError::InvalidParameter(
                "Empty user public key".to_string(),
            ));
        }

        // Look up or deserialize the public key
        let user_pk = {
            let mut cache = self.pk_cache.lock().unwrap();
            if let Some(pk) = cache.get(user_pk_bytes) {
                Arc::clone(pk)
            } else {
                let pk = PublicKey::from_bytes(user_pk_bytes, &self.params)
                    .map_err(|e| HEonGpuError::SerializationError(
                        format!("Invalid user public key: {:?}", e),
                    ))?;
                let pk = Arc::new(pk);
                cache.insert(user_pk_bytes.to_vec(), Arc::clone(&pk));
                pk
            }
        };

        let plaintext = Plaintext::try_encode(&[value], Encoding::poly(), &self.params)
            .map_err(|e| HEonGpuError::SerializationError(
                format!("Plaintext encoding failed: {:?}", e),
            ))?;

        let mut rng = rand_09::thread_rng();
        let ciphertext = user_pk.try_encrypt(&plaintext, &mut rng)
            .map_err(|e| HEonGpuError::SerializationError(
                format!("Encryption for user failed: {:?}", e),
            ))?;

        Ok(ciphertext.to_bytes())
    }

    /// Encrypt multiple values in parallel using rayon, with PK caching.
    ///
    /// Each task is (user_pk_bytes, value). Returns Vec<Vec<u8>> where empty vec
    /// means that task had no PK or encryption failed.
    /// Parallel across CPU cores — avoids sharing &self by extracting Arc'd PKs first.
    pub fn encrypt_batch_for_users(&self, tasks: &[(&[u8], u64)]) -> Vec<Vec<u8>> {
        use rayon::prelude::*;

        if tasks.is_empty() {
            return vec![];
        }

        // Phase 1 (serial): resolve all PKs from cache, populating as needed
        let resolved_pks: Vec<Option<Arc<PublicKey>>> = tasks.iter().map(|(pk_bytes, _)| {
            if pk_bytes.is_empty() {
                return None;
            }
            let mut cache = self.pk_cache.lock().unwrap();
            if let Some(pk) = cache.get(*pk_bytes) {
                Some(Arc::clone(pk))
            } else {
                match PublicKey::from_bytes(pk_bytes, &self.params) {
                    Ok(pk) => {
                        let pk = Arc::new(pk);
                        cache.insert(pk_bytes.to_vec(), Arc::clone(&pk));
                        Some(pk)
                    }
                    Err(_) => None,
                }
            }
        }).collect();

        let params = Arc::clone(&self.params);

        // Phase 2 (parallel): encrypt using only Arc<PublicKey> + Arc<BfvParameters>
        resolved_pks.into_par_iter()
            .zip(tasks.par_iter())
            .map(|(pk_opt, (_, value))| {
                let pk = match pk_opt {
                    Some(pk) => pk,
                    None => return vec![],
                };
                let plaintext = match Plaintext::try_encode(&[*value], Encoding::poly(), &params) {
                    Ok(pt) => pt,
                    Err(_) => return vec![],
                };
                let mut rng = rand_09::thread_rng();
                match pk.try_encrypt(&plaintext, &mut rng) {
                    Ok(ct) => ct.to_bytes(),
                    Err(_) => vec![],
                }
            })
            .collect()
    }

    /// Decrypt a BFVP (perp) wire-format payload into plaintext values.
    ///
    /// Wire format:
    /// ```text
    /// [4 bytes: "BFVP" magic]
    /// [1 byte:  side (0=Long, 1=Short)]
    /// [4 bytes: market_len (LE u32)]
    /// [market_len bytes: market UTF-8]
    /// [4 bytes: owner_len (LE u32)]
    /// [owner_len bytes: owner UTF-8]
    /// [BFV1 wire: encrypted_size]
    /// [BFV1 wire: encrypted_entry_price]
    /// [BFV1 wire: encrypted_collateral]
    /// [32 bytes: SHA256 commitment]
    /// ```
    pub fn decrypt_perp_wire_format(&self, wire_bytes: &[u8]) -> Result<PerpDecryptedValues> {
        if wire_bytes.len() < 13 {
            return Err(HEonGpuError::SerializationError(
                "BFVP wire format too short".to_string(),
            ));
        }

        // Verify magic
        if &wire_bytes[0..4] != b"BFVP" {
            return Err(HEonGpuError::SerializationError(
                format!("Invalid BFVP magic: {:?}", &wire_bytes[0..4]),
            ));
        }

        let side = wire_bytes[4];
        if side > 1 {
            return Err(HEonGpuError::SerializationError(
                format!("Invalid perp side: {}", side),
            ));
        }

        let mut offset = 5;

        // Parse market
        if offset + 4 > wire_bytes.len() {
            return Err(HEonGpuError::SerializationError("BFVP truncated at market_len".into()));
        }
        let market_len = u32::from_le_bytes(
            wire_bytes[offset..offset + 4].try_into()
                .map_err(|_| HEonGpuError::SerializationError("market_len slice".into()))?
        ) as usize;
        offset += 4;

        if offset + market_len > wire_bytes.len() {
            return Err(HEonGpuError::SerializationError("BFVP truncated at market".into()));
        }
        let market = std::str::from_utf8(&wire_bytes[offset..offset + market_len])
            .map_err(|_| HEonGpuError::SerializationError("Invalid market UTF-8".into()))?
            .to_string();
        offset += market_len;

        // Parse owner
        if offset + 4 > wire_bytes.len() {
            return Err(HEonGpuError::SerializationError("BFVP truncated at owner_len".into()));
        }
        let owner_len = u32::from_le_bytes(
            wire_bytes[offset..offset + 4].try_into()
                .map_err(|_| HEonGpuError::SerializationError("owner_len slice".into()))?
        ) as usize;
        offset += 4;

        if offset + owner_len > wire_bytes.len() {
            return Err(HEonGpuError::SerializationError("BFVP truncated at owner".into()));
        }
        let owner = std::str::from_utf8(&wire_bytes[offset..offset + owner_len])
            .map_err(|_| HEonGpuError::SerializationError("Invalid owner UTF-8".into()))?
            .to_string();
        offset += owner_len;

        // Parse and decrypt 3 BFV1 wire ciphertexts
        let size = self.decrypt_bfv1_at_offset(wire_bytes, &mut offset)?;
        let entry_price = self.decrypt_bfv1_at_offset(wire_bytes, &mut offset)?;
        let collateral = self.decrypt_bfv1_at_offset(wire_bytes, &mut offset)?;

        // Verify commitment (32 bytes)
        if offset + 32 > wire_bytes.len() {
            return Err(HEonGpuError::SerializationError("BFVP truncated at commitment".into()));
        }
        let commitment = &wire_bytes[offset..offset + 32];

        // Recompute and verify commitment
        use sha2::{Sha256, Digest};
        let mut hasher = Sha256::new();
        hasher.update(b"PERP");
        hasher.update(&[side]);
        hasher.update(&size.to_le_bytes());
        hasher.update(&entry_price.to_le_bytes());
        hasher.update(&collateral.to_le_bytes());
        hasher.update(market.as_bytes());
        hasher.update(owner.as_bytes());
        let expected = hasher.finalize();

        if commitment != expected.as_slice() {
            return Err(HEonGpuError::SerializationError(
                "BFVP commitment mismatch — order data may be tampered".to_string(),
            ));
        }

        Ok(PerpDecryptedValues {
            side,
            market,
            owner,
            size,
            entry_price,
            collateral,
        })
    }

    /// Helper: decrypt one BFV1 wire-format ciphertext at a given offset.
    /// Advances `offset` past the ciphertext.
    fn decrypt_bfv1_at_offset(&self, data: &[u8], offset: &mut usize) -> Result<u64> {
        let off = *offset;
        if off + 8 > data.len() {
            return Err(HEonGpuError::SerializationError("BFV1 truncated at length prefix".into()));
        }

        let payload_len = u64::from_le_bytes(
            data[off..off + 8].try_into()
                .map_err(|_| HEonGpuError::SerializationError("BFV1 length slice".into()))?
        ) as usize;

        if off + 8 + payload_len > data.len() {
            return Err(HEonGpuError::SerializationError(
                format!("BFV1 truncated: need {} bytes at offset {}, have {}", 8 + payload_len, off, data.len()),
            ));
        }

        let payload = &data[off + 8..off + 8 + payload_len];

        // Verify BFV1 magic
        if payload.len() < 16 || &payload[0..4] != b"BFV1" {
            return Err(HEonGpuError::SerializationError("Invalid BFV1 magic inside BFVP".into()));
        }

        // Extract ciphertext bytes (after 16-byte sub-header)
        let ct_data = &payload[16..];

        let ciphertext = Ciphertext::from_bytes(ct_data, &self.params)
            .map_err(|e| HEonGpuError::SerializationError(
                format!("BFV1 ciphertext deserialization failed: {:?}", e),
            ))?;

        let plaintext: Plaintext = self.secret_key.try_decrypt(&ciphertext)
            .map_err(|e| HEonGpuError::SerializationError(
                format!("BFV1 decryption failed: {:?}", e),
            ))?;

        let values: Vec<u64> = Vec::<u64>::try_decode(&plaintext, Encoding::poly())
            .map_err(|e| HEonGpuError::SerializationError(
                format!("BFV1 decode failed: {:?}", e),
            ))?;

        *offset = off + 8 + payload_len;

        values.first().copied().ok_or_else(|| {
            HEonGpuError::SerializationError("Empty plaintext in BFV1".to_string())
        })
    }

    /// Extract the actual NTT coefficient modulus primes from the fhe crate parameters.
    ///
    /// Returns the raw u64 prime values that the fhe crate selected for the
    /// configured bit sizes. These can be compared with HEonGPU's primes to
    /// verify cross-library compatibility for ciphertext bridging.
    pub fn get_fhe_crate_moduli(&self) -> Vec<u64> {
        self.params.moduli().to_vec()
    }
}

/// Extract fhe crate NTT primes for arbitrary parameters.
///
/// Creates a temporary BfvParameters with the given configuration and returns
/// the actual primes the fhe crate generates. Used for cross-library prime
/// verification without generating a full key pair.
pub fn get_fhe_crate_primes_for_params(
    degree: usize,
    plain_modulus: u64,
    moduli_sizes: &[usize],
) -> Result<Vec<u64>> {
    let params = BfvParametersBuilder::new()
        .set_degree(degree)
        .set_moduli_sizes(moduli_sizes)
        .set_plaintext_modulus(plain_modulus)
        .build_arc()
        .map_err(|e| HEonGpuError::InvalidParameter(
            format!("Failed to build fhe crate params: {:?}", e),
        ))?;

    Ok(params.moduli().to_vec())
}

/// SIMD-parameter fhe crate keys for oblivious insertion.
///
/// Uses N=16384, p=786433, moduli=[60,40,40,40,40,40,60] to match
/// HEonGPU's ranged comparison context. Ciphertexts from these keys
/// can be bridged to HEonGPU if the NTT primes match.
pub struct FheCompatKeysSIMD {
    params: Arc<BfvParameters>,
    secret_key: SecretKey,
    public_key: PublicKey,
    public_key_bytes: Vec<u8>,
}

impl FheCompatKeysSIMD {
    /// Generate a new SIMD-parameter key pair.
    pub fn generate() -> Result<Self> {
        let params = BfvParametersBuilder::new()
            .set_degree(BFV_SIMD_POLY_DEGREE)
            .set_moduli_sizes(&BFV_SIMD_MODULI_SIZES)
            .set_plaintext_modulus(BFV_SIMD_PLAIN_MODULUS)
            .build_arc()
            .map_err(|e| HEonGpuError::InvalidParameter(
                format!("Failed to build SIMD fhe crate params: {:?}", e),
            ))?;

        let mut rng = rand_09::thread_rng();
        let secret_key = SecretKey::random(&params, &mut rng);
        let public_key = PublicKey::new(&secret_key, &mut rng);
        let public_key_bytes = public_key.to_bytes();

        Ok(Self {
            params,
            secret_key,
            public_key,
            public_key_bytes,
        })
    }

    /// Generate SIMD keys using explicit prime values (for cross-library compatibility).
    ///
    /// If HEonGPU and fhe crate generate different primes for the same bit sizes,
    /// use this to force the fhe crate to use HEonGPU's exact primes.
    pub fn generate_with_moduli(moduli: &[u64]) -> Result<Self> {
        let params = BfvParametersBuilder::new()
            .set_degree(BFV_SIMD_POLY_DEGREE)
            .set_moduli(moduli)
            .set_plaintext_modulus(BFV_SIMD_PLAIN_MODULUS)
            .build_arc()
            .map_err(|e| HEonGpuError::InvalidParameter(
                format!("Failed to build SIMD fhe crate params with explicit moduli: {:?}", e),
            ))?;

        let mut rng = rand_09::thread_rng();
        let secret_key = SecretKey::random(&params, &mut rng);
        let public_key = PublicKey::new(&secret_key, &mut rng);
        let public_key_bytes = public_key.to_bytes();

        Ok(Self {
            params,
            secret_key,
            public_key,
            public_key_bytes,
        })
    }

    /// Get the serialized SIMD public key bytes (~900KB-1MB).
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.public_key_bytes
    }

    /// Get the BFV parameters.
    pub fn params(&self) -> &Arc<BfvParameters> {
        &self.params
    }

    /// Extract the actual NTT primes from these parameters.
    pub fn get_moduli(&self) -> Vec<u64> {
        self.params.moduli().to_vec()
    }

    /// Export the secret key's raw ternary polynomial coefficients.
    ///
    /// Returns a Vec<i64> of length N (poly degree) with values in {-1, 0, 1}.
    /// Used for cross-library key compatibility: import this polynomial into
    /// HEonGPU via `SecretKey::from_poly()` / `KeyPair::from_secret_poly()`
    /// so both libraries share the same key.
    pub fn export_secret_key_poly(&self) -> Result<Vec<i64>> {
        let sk_bytes = self.secret_key.to_bytes();

        let proto = SecretKeyProto::decode(sk_bytes.as_slice())
            .map_err(|e| HEonGpuError::SerializationError(
                format!("Failed to parse fhe crate SK protobuf: {:?}", e),
            ))?;

        if proto.coeffs.len() != self.params.degree() {
            return Err(HEonGpuError::SerializationError(
                format!(
                    "SK polynomial length mismatch: got {}, expected {}",
                    proto.coeffs.len(),
                    self.params.degree(),
                ),
            ));
        }

        Ok(proto.coeffs)
    }

    /// Decrypt a SIMD-encoded ciphertext to a vector of u64 slot values.
    pub fn decrypt_simd(&self, ct_bytes: &[u8]) -> Result<Vec<u64>> {
        let ciphertext = Ciphertext::from_bytes(ct_bytes, &self.params)
            .map_err(|e| HEonGpuError::SerializationError(
                format!("SIMD ciphertext deserialization failed: {:?}", e),
            ))?;

        let plaintext: Plaintext = self.secret_key.try_decrypt(&ciphertext)
            .map_err(|e| HEonGpuError::SerializationError(
                format!("SIMD decryption failed: {:?}", e),
            ))?;

        Vec::<u64>::try_decode(&plaintext, Encoding::simd())
            .map_err(|e| HEonGpuError::SerializationError(
                format!("SIMD decode failed: {:?}", e),
            ))
    }

    /// Decrypt a BFV2 wire-framed poly-encoded scalar ciphertext.
    ///
    /// Used for the blind perp path: the client encrypts with `Encoding::poly()`
    /// and `&[value]`, creating a constant polynomial p(x) = value. After
    /// decryption, coefficient 0 is the scalar value.
    ///
    /// This is used to populate the `PlaintextPositionShadow` for PnL
    /// computation. In multi-node mode, this would be replaced by threshold peek.
    ///
    /// # Arguments
    /// * `wire_bytes` - Complete BFV2 wire bytes (8B length prefix + 19B header + CT)
    ///
    /// # Returns
    /// The decrypted scalar value (coefficient 0 of the polynomial).
    pub fn decrypt_bfv2_poly_scalar(&self, wire_bytes: &[u8]) -> Result<u64> {
        use super::ciphertext_bridge::WIRE_V2_HEADER_SIZE;

        if wire_bytes.len() < WIRE_V2_HEADER_SIZE {
            return Err(HEonGpuError::SerializationError(
                format!("BFV2 wire too short: {} bytes", wire_bytes.len()),
            ));
        }

        // Verify BFV2 magic
        if &wire_bytes[8..12] != b"BFV2" {
            return Err(HEonGpuError::SerializationError(
                "Expected BFV2 magic for poly scalar decryption".to_string(),
            ));
        }

        // Extract fhe crate ciphertext bytes (after the 27-byte header)
        let payload_len = u64::from_le_bytes(
            wire_bytes[0..8].try_into()
                .map_err(|_| HEonGpuError::SerializationError("length parse".into()))?
        ) as usize;

        if wire_bytes.len() < 8 + payload_len {
            return Err(HEonGpuError::SerializationError(
                format!("BFV2 truncated: need {}, have {}", 8 + payload_len, wire_bytes.len()),
            ));
        }

        let ct_bytes = &wire_bytes[WIRE_V2_HEADER_SIZE..8 + payload_len];

        let ciphertext = Ciphertext::from_bytes(ct_bytes, &self.params)
            .map_err(|e| HEonGpuError::SerializationError(
                format!("BFV2 poly scalar ciphertext deserialization failed: {:?}", e),
            ))?;

        let plaintext: Plaintext = self.secret_key.try_decrypt(&ciphertext)
            .map_err(|e| HEonGpuError::SerializationError(
                format!("BFV2 poly scalar decryption failed: {:?}", e),
            ))?;

        let coeffs: Vec<u64> = Vec::<u64>::try_decode(&plaintext, Encoding::poly())
            .map_err(|e| HEonGpuError::SerializationError(
                format!("BFV2 poly decode failed: {:?}", e),
            ))?;

        if coeffs.is_empty() {
            return Err(HEonGpuError::SerializationError(
                "Decoded polynomial has no coefficients".to_string(),
            ));
        }

        Ok(coeffs[0])
    }
}

unsafe impl Send for FheCompatKeysSIMD {}
unsafe impl Sync for FheCompatKeysSIMD {}

unsafe impl Send for FheCompatKeys {}
unsafe impl Sync for FheCompatKeys {}

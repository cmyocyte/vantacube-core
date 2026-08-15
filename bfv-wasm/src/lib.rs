//! BFV Client Encryption WASM Module
//!
//! Provides client-side BFV encryption compatible with HEonGPU's BFV scheme.
//! This allows orders to be encrypted in the browser and sent directly to the
//! coprocessor without server-side re-encryption.
//!
//! # Parameters
//!
//! BFV parameters must match HEonGPU server configuration:
//! - Polynomial degree (N): 8192
//! - Plaintext modulus: 786433 (supports ~20-bit integers)
//! - Coefficient modulus: 60, 40, 40, 60 bits
//! - Security level: 128-bit
//!
//! # Serialization Format (Wire Protocol v1)
//!
//! Ciphertexts are serialized in a standard RNS polynomial format:
//! ```text
//! [8 bytes: total payload length (LE u64)]
//! [4 bytes: magic "BFV1"]
//! [4 bytes: poly_degree N (LE u32)]
//! [4 bytes: num_coeff_moduli Q (LE u32)]
//! [4 bytes: format_version = 1 (LE u32)]
//! [remaining: fhe crate serialized ciphertext bytes]
//! ```
//!
//! # Usage
//!
//! ```javascript
//! import init, { initBfv, encryptOrder, computeBucketIndex } from '@fhe-dex/bfv-wasm';
//!
//! await init();
//! initBfv(publicKeyBytes);
//!
//! const bucketIndex = computeBucketIndex(price, minPrice, maxPrice);
//! const encryptedOrder = encryptOrder(isBuy, price, amount, minOutput, bucketIndex);
//! ```

use wasm_bindgen::prelude::*;
use serde::{Serialize, Deserialize};
use sha2::{Sha256, Digest};
use std::sync::Arc;
use std::cell::RefCell;

use fhe::bfv::{
    BfvParametersBuilder, BfvParameters, Encoding, Plaintext, PublicKey,
    SecretKey, Ciphertext,
};
use fhe_traits::{
    FheEncoder, FheEncrypter, FheDecrypter, FheDecoder,
    Serialize as FheSerialize,
    DeserializeParametrized,
};
use rand::rng as thread_rng;

/// BFV Parameters matching HEonGPU server configuration
pub const BFV_POLY_DEGREE: usize = 8192;
pub const BFV_PLAIN_MODULUS: u64 = 786433;
/// Coefficient modulus bit sizes (determines security level + noise budget)
pub const BFV_COEFF_MODULUS_BITS: [u32; 4] = [60, 40, 40, 60];
/// Wire format version
pub const WIRE_FORMAT_VERSION: u32 = 1;
/// Wire format magic bytes
pub const BFV_MAGIC: &[u8; 4] = b"BFV1";
/// Wire format header size: 8 (length) + 4 (magic) + 4 (degree) + 4 (num_moduli) + 4 (version)
pub const WIRE_HEADER_SIZE: usize = 24;

/// Default number of price buckets (server may override via initBfvWithBuckets)
pub const DEFAULT_NUM_BUCKETS: usize = 128;

/// Maximum safe value for BFV plaintext (must be < plaintext modulus)
pub const MAX_SAFE_VALUE: u64 = BFV_PLAIN_MODULUS - 1;

// ---------------------------------------------------------------------------
// SIMD parameters for oblivious insertion (matches HEonGPU ranged comparison)
// ---------------------------------------------------------------------------

/// SIMD polynomial degree (larger ring for depth-6 comparison)
pub const BFV_SIMD_POLY_DEGREE: usize = 16384;
/// SIMD plaintext modulus (same as client)
pub const BFV_SIMD_PLAIN_MODULUS: u64 = 786433;
/// SIMD coefficient modulus bit sizes (depth 6)
const BFV_SIMD_MODULI_SIZES: [usize; 7] = [60, 40, 40, 40, 40, 40, 60];
/// Wire format magic for oblivious (SIMD) orders
pub const BFV2_MAGIC: &[u8; 4] = b"BFV2";
/// Wire format version for oblivious orders
pub const WIRE_FORMAT_VERSION_2: u32 = 2;
/// SIMD wire header size: 8 (length) + 4 (magic) + 4 (degree) + 4 (num_moduli) + 4 (version) + 1 (side) + 2 (num_buckets) = 27
pub const SIMD_WIRE_HEADER_SIZE: usize = 27;

/// Coefficient modulus sizes in bits.
///
/// The fhe crate generates NTT-friendly primes deterministically from these sizes.
/// Each generated prime p satisfies p ≡ 1 (mod 2N) for NTT compatibility.
/// The server MUST use the same sizes (via set_moduli_sizes) so that
/// identical primes are generated, ensuring key/ciphertext compatibility.
const BFV_MODULI_SIZES: [usize; 4] = [60, 40, 40, 60];

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = console)]
    fn log(s: &str);
    #[wasm_bindgen(js_namespace = console)]
    fn error(s: &str);
}

macro_rules! console_log {
    ($($t:tt)*) => (log(&format_args!($($t)*).to_string()))
}

macro_rules! console_error {
    ($($t:tt)*) => (error(&format_args!($($t)*).to_string()))
}

/// Encrypted order data for transmission to coprocessor
#[derive(Serialize, Deserialize)]
pub struct EncryptedOrderData {
    /// Encrypted price (BFV ciphertext in wire format)
    pub encrypted_price: Vec<u8>,
    /// Encrypted amount (BFV ciphertext in wire format)
    pub encrypted_amount: Vec<u8>,
    /// Encrypted minimum output (BFV ciphertext in wire format)
    pub encrypted_min_output: Vec<u8>,
    /// Order side: 0 = buy, 1 = sell (not encrypted, needed for routing)
    pub side: u8,
    /// Bucket index (not encrypted, needed for O(1) matching, u16 for up to 4096 buckets)
    pub bucket_index: u16,
    /// Order commitment hash
    pub commitment: Vec<u8>,
}

/// BFV encryption state — holds parsed parameters and public key
struct BfvState {
    /// BFV parameters (shared reference)
    params: Arc<BfvParameters>,
    /// Deserialized public key for encryption
    public_key: PublicKey,
    /// Number of price buckets (configurable, default 128)
    num_buckets: usize,
}

/// SIMD BFV state for oblivious insertion — separate from client context
struct BfvSimdState {
    params: Arc<BfvParameters>,
    public_key: PublicKey,
    num_buckets: usize,
}

// Global state for the BFV encryption context.
// Uses thread_local + RefCell since WASM is single-threaded.
thread_local! {
    static BFV_STATE: RefCell<Option<BfvState>> = const { RefCell::new(None) };
    static BFV_SIMD_STATE: RefCell<Option<BfvSimdState>> = const { RefCell::new(None) };
}

/// Create BFV parameters matching the HeonGPU server configuration.
///
/// Returns an error string if parameters are invalid.
fn create_bfv_params() -> Result<Arc<BfvParameters>, String> {
    BfvParametersBuilder::new()
        .set_degree(BFV_POLY_DEGREE)
        .set_moduli_sizes(&BFV_MODULI_SIZES)
        .set_plaintext_modulus(BFV_PLAIN_MODULUS)
        .build_arc()
        .map_err(|e| format!("Failed to build BFV parameters: {:?}", e))
}

/// Create SIMD BFV parameters for oblivious insertion.
///
/// Uses N=16384, p=786433, moduli=[60,40,40,40,40,40,60].
fn create_bfv_simd_params() -> Result<Arc<BfvParameters>, String> {
    BfvParametersBuilder::new()
        .set_degree(BFV_SIMD_POLY_DEGREE)
        .set_moduli_sizes(&BFV_SIMD_MODULI_SIZES)
        .set_plaintext_modulus(BFV_SIMD_PLAIN_MODULUS)
        .build_arc()
        .map_err(|e| format!("Failed to build SIMD BFV parameters: {:?}", e))
}

/// Create SIMD BFV parameters with explicit prime values.
///
/// Used when HEonGPU and fhe crate generate different primes for the same
/// bit sizes. The server provides the exact moduli in the GetPublicKey response.
fn create_bfv_simd_params_with_moduli(moduli: &[u64]) -> Result<Arc<BfvParameters>, String> {
    BfvParametersBuilder::new()
        .set_degree(BFV_SIMD_POLY_DEGREE)
        .set_moduli(moduli)
        .set_plaintext_modulus(BFV_SIMD_PLAIN_MODULUS)
        .build_arc()
        .map_err(|e| format!("Failed to build SIMD BFV parameters with explicit moduli: {:?}", e))
}

/// Initialize panic hook for better error messages
#[wasm_bindgen(start)]
pub fn init_panic_hook() {
    console_error_panic_hook::set_once();
}

/// Initialize the BFV encryption system with the server's public key
///
/// The public key bytes must be serialized using the fhe crate's serialization format.
/// The server generates the key pair and provides the public key to clients.
///
/// # Arguments
/// * `public_key_bytes` - Serialized BFV public key from the server
///
/// # Returns
/// True if initialization succeeded
#[wasm_bindgen(js_name = initBfv)]
pub fn init_bfv(public_key_bytes: &[u8]) -> bool {
    if public_key_bytes.is_empty() {
        console_error!("BFV init failed: empty public key");
        return false;
    }

    // Create BFV parameters
    let params = match create_bfv_params() {
        Ok(p) => p,
        Err(e) => {
            console_error!("BFV init failed: {}", e);
            return false;
        }
    };

    // Deserialize the public key using DeserializeParametrized::from_bytes
    let public_key = match PublicKey::from_bytes(public_key_bytes, &params) {
        Ok(pk) => pk,
        Err(e) => {
            console_error!("BFV init failed: invalid public key ({:?})", e);
            return false;
        }
    };

    BFV_STATE.with(|state| {
        *state.borrow_mut() = Some(BfvState {
            params,
            public_key,
            num_buckets: DEFAULT_NUM_BUCKETS,
        });
    });

    console_log!(
        "BFV initialized: N={}, p={}, buckets={}, {} byte public key",
        BFV_POLY_DEGREE,
        BFV_PLAIN_MODULUS,
        DEFAULT_NUM_BUCKETS,
        public_key_bytes.len()
    );
    true
}

/// Initialize with a custom number of price buckets
///
/// Use this when the server is configured with a non-default bucket count (e.g., 4096).
///
/// # Arguments
/// * `public_key_bytes` - Serialized BFV public key from the server
/// * `num_buckets` - Number of price buckets (must match server config)
#[wasm_bindgen(js_name = initBfvWithBuckets)]
pub fn init_bfv_with_buckets(public_key_bytes: &[u8], num_buckets: usize) -> bool {
    if public_key_bytes.is_empty() {
        console_error!("BFV init failed: empty public key");
        return false;
    }

    let params = match create_bfv_params() {
        Ok(p) => p,
        Err(e) => {
            console_error!("BFV init failed: {}", e);
            return false;
        }
    };

    let public_key = match PublicKey::from_bytes(public_key_bytes, &params) {
        Ok(pk) => pk,
        Err(e) => {
            console_error!("BFV init failed: invalid public key ({:?})", e);
            return false;
        }
    };

    BFV_STATE.with(|state| {
        *state.borrow_mut() = Some(BfvState {
            params,
            public_key,
            num_buckets,
        });
    });

    console_log!(
        "BFV initialized: N={}, p={}, buckets={}, {} byte public key",
        BFV_POLY_DEGREE,
        BFV_PLAIN_MODULUS,
        num_buckets,
        public_key_bytes.len()
    );
    true
}

/// Check if BFV is initialized
#[wasm_bindgen(js_name = isBfvInitialized)]
pub fn is_bfv_initialized() -> bool {
    BFV_STATE.with(|state| state.borrow().is_some())
}

/// Compute bucket index for a price
///
/// Maps a price to one of `num_buckets` buckets for O(1) matching.
/// Uses the runtime bucket count from `initBfv` / `initBfvWithBuckets`.
/// Falls back to the default (128) if BFV is not yet initialized.
///
/// # Arguments
/// * `price` - Order price
/// * `min_price` - Minimum price in the trading range
/// * `max_price` - Maximum price in the trading range
///
/// # Returns
/// Bucket index (0..num_buckets-1), returned as u16 to support up to 4096 buckets
#[wasm_bindgen(js_name = computeBucketIndex)]
pub fn compute_bucket_index(price: u64, min_price: u64, max_price: u64) -> u16 {
    let num_buckets = BFV_STATE.with(|state| {
        state.borrow().as_ref().map(|s| s.num_buckets).unwrap_or(DEFAULT_NUM_BUCKETS)
    });

    if max_price <= min_price {
        return (num_buckets / 2) as u16; // Middle bucket if range is invalid
    }

    let range = max_price - min_price;
    let offset = price.saturating_sub(min_price);
    let max_idx = (num_buckets - 1) as u128;
    let bucket = (offset as u128 * max_idx / range as u128) as u16;
    bucket.min(max_idx as u16)
}

/// Compute order commitment hash
///
/// Creates a deterministic commitment for order verification.
#[wasm_bindgen(js_name = computeCommitment)]
pub fn compute_commitment(
    side: u8,
    price: u64,
    amount: u64,
    min_output: u64,
    input_mint: &str,
    output_mint: &str,
    owner: &str,
    expires_at: i64,
) -> Vec<u8> {
    let mut hasher = Sha256::new();

    hasher.update(&[side]);
    hasher.update(&price.to_le_bytes());
    hasher.update(&amount.to_le_bytes());
    hasher.update(&min_output.to_le_bytes());
    hasher.update(input_mint.as_bytes());
    hasher.update(output_mint.as_bytes());
    hasher.update(owner.as_bytes());
    hasher.update(&expires_at.to_le_bytes());

    hasher.finalize().to_vec()
}

/// Encrypt a single u64 value using BFV.
///
/// Encodes the value as a BFV plaintext polynomial, encrypts with the public key,
/// and serializes the ciphertext in wire format.
///
/// # Wire Format
/// ```text
/// [8 bytes: payload length]
/// [4 bytes: "BFV1" magic]
/// [4 bytes: poly_degree]
/// [4 bytes: num_coeff_moduli]
/// [4 bytes: format_version]
/// [remaining: serialized ciphertext]
/// ```
fn encrypt_u64(value: u64) -> Result<Vec<u8>, String> {
    // Validate input against plaintext modulus
    if value >= BFV_PLAIN_MODULUS {
        return Err(format!(
            "Value {} exceeds plaintext modulus {} (max encodable: {})",
            value, BFV_PLAIN_MODULUS, MAX_SAFE_VALUE
        ));
    }

    // Encrypt within the BFV state context
    let ct_bytes = BFV_STATE.with(|state| -> Result<Vec<u8>, String> {
        let borrow = state.borrow();
        let s = borrow.as_ref().ok_or("BFV not initialized — call initBfv() first")?;

        // Encode the value as a plaintext polynomial
        let plaintext = Plaintext::try_encode(&[value], Encoding::poly(), &s.params)
            .map_err(|e| format!("Plaintext encoding failed: {:?}", e))?;

        // Encrypt using the public key (with fresh randomness)
        let mut rng = thread_rng();
        let ciphertext = s.public_key.try_encrypt(&plaintext, &mut rng)
            .map_err(|e| format!("Encryption failed: {:?}", e))?;

        // Serialize the ciphertext using fhe crate's serialization
        Ok(ciphertext.to_bytes())
    })?;

    // Build wire format: header + ciphertext bytes
    let num_moduli = BFV_COEFF_MODULUS_BITS.len() as u32;
    let payload_len = 4 + 4 + 4 + 4 + ct_bytes.len(); // magic + degree + num_moduli + version + data

    let mut result = Vec::with_capacity(8 + payload_len);

    // Length prefix (8 bytes LE)
    result.extend_from_slice(&(payload_len as u64).to_le_bytes());
    // Magic bytes
    result.extend_from_slice(BFV_MAGIC);
    // Polynomial degree
    result.extend_from_slice(&(BFV_POLY_DEGREE as u32).to_le_bytes());
    // Number of coefficient moduli
    result.extend_from_slice(&num_moduli.to_le_bytes());
    // Format version
    result.extend_from_slice(&WIRE_FORMAT_VERSION.to_le_bytes());
    // Serialized ciphertext
    result.extend_from_slice(&ct_bytes);

    Ok(result)
}

/// Encrypt an order for submission to the coprocessor
///
/// Encrypts price, amount, and min_output using BFV encryption.
/// The side and bucket_index are left in plaintext for order routing.
///
/// # Arguments
/// * `is_buy` - True for buy order, false for sell
/// * `price` - Limit price (must be < plaintext modulus)
/// * `amount` - Order amount (must be < plaintext modulus)
/// * `min_output` - Minimum acceptable output (must be < plaintext modulus)
/// * `bucket_index` - Pre-computed bucket index
/// * `input_mint` - Token being sold
/// * `output_mint` - Token being bought
/// * `owner` - Owner's public key
/// * `expires_at` - Order expiration timestamp
///
/// # Returns
/// Serialized encrypted order (bincode format)
#[wasm_bindgen(js_name = encryptOrder)]
pub fn encrypt_order(
    is_buy: bool,
    price: u64,
    amount: u64,
    min_output: u64,
    bucket_index: u16,
    input_mint: &str,
    output_mint: &str,
    owner: &str,
    expires_at: i64,
) -> Result<Vec<u8>, JsValue> {
    // Encrypt each field
    let encrypted_price = encrypt_u64(price)
        .map_err(|e| JsValue::from_str(&format!("Failed to encrypt price: {}", e)))?;

    let encrypted_amount = encrypt_u64(amount)
        .map_err(|e| JsValue::from_str(&format!("Failed to encrypt amount: {}", e)))?;

    let encrypted_min_output = encrypt_u64(min_output)
        .map_err(|e| JsValue::from_str(&format!("Failed to encrypt min_output: {}", e)))?;

    // Compute commitment
    let side = if is_buy { 0u8 } else { 1u8 };
    let commitment = compute_commitment(
        side,
        price,
        amount,
        min_output,
        input_mint,
        output_mint,
        owner,
        expires_at,
    );

    // Create encrypted order
    let order = EncryptedOrderData {
        encrypted_price,
        encrypted_amount,
        encrypted_min_output,
        side,
        bucket_index,
        commitment,
    };

    // Serialize with bincode
    bincode::serialize(&order)
        .map_err(|e| JsValue::from_str(&format!("Serialization error: {}", e)))
}

/// Get BFV parameters as JSON
///
/// Returns the BFV parameters for display/debugging.
#[wasm_bindgen(js_name = getBfvParams)]
pub fn get_bfv_params() -> String {
    format!(
        r#"{{
    "poly_degree": {},
    "plain_modulus": {},
    "coeff_modulus_bits": {:?},
    "num_buckets": {},
    "max_safe_value": {},
    "wire_format_version": {}
}}"#,
        BFV_POLY_DEGREE,
        BFV_PLAIN_MODULUS,
        BFV_COEFF_MODULUS_BITS,
        BFV_STATE.with(|state| {
            state.borrow().as_ref().map(|s| s.num_buckets).unwrap_or(DEFAULT_NUM_BUCKETS)
        }),
        MAX_SAFE_VALUE,
        WIRE_FORMAT_VERSION
    )
}

/// Validate that a value can be safely encrypted
///
/// Values must be strictly less than the plaintext modulus.
#[wasm_bindgen(js_name = validateValue)]
pub fn validate_value(value: u64) -> bool {
    value < BFV_PLAIN_MODULUS
}

// ---------------------------------------------------------------------------
// Per-User Key Generation and Decryption (Gap Step 3)
// ---------------------------------------------------------------------------

/// Generate a BFV key pair for per-user encrypted fills.
///
/// The secret key stays in the browser (IndexedDB). The public key is sent
/// to the server with order submissions so the coprocessor can encrypt
/// fill results to the user.
///
/// # Returns
/// JS object `{ secretKey: Uint8Array, publicKey: Uint8Array }`
/// - secretKey: ~32KB serialized BFV secret key
/// - publicKey: ~205KB serialized BFV public key
#[wasm_bindgen(js_name = generateKeyPair)]
pub fn generate_key_pair() -> Result<JsValue, JsValue> {
    let params = create_bfv_params()
        .map_err(|e| JsValue::from_str(&format!("Failed to create BFV params: {}", e)))?;

    let mut rng = thread_rng();
    let sk = SecretKey::random(&params, &mut rng);
    let pk = PublicKey::new(&sk, &mut rng);

    let sk_bytes = sk.to_bytes();
    let pk_bytes = pk.to_bytes();

    let obj = js_sys::Object::new();
    let sk_array = js_sys::Uint8Array::from(&sk_bytes[..]);
    let pk_array = js_sys::Uint8Array::from(&pk_bytes[..]);
    js_sys::Reflect::set(&obj, &"secretKey".into(), &sk_array)
        .map_err(|_| JsValue::from_str("Failed to set secretKey on result object"))?;
    js_sys::Reflect::set(&obj, &"publicKey".into(), &pk_array)
        .map_err(|_| JsValue::from_str("Failed to set publicKey on result object"))?;

    console_log!(
        "Generated BFV key pair: sk={} bytes, pk={} bytes",
        sk_bytes.len(),
        pk_bytes.len()
    );

    Ok(obj.into())
}

/// Decrypt a fill ciphertext using the user's secret key.
///
/// After matching, the coprocessor encrypts each user's fill amount with
/// that user's public key. This function decrypts it client-side.
///
/// # Arguments
/// * `secret_key_bytes` - Serialized BFV secret key (from generateKeyPair)
/// * `ciphertext_bytes` - Serialized BFV ciphertext (fhe crate format, ~410KB)
///
/// # Returns
/// The decrypted fill amount as u64
#[wasm_bindgen(js_name = decryptFill)]
pub fn decrypt_fill(secret_key_bytes: &[u8], ciphertext_bytes: &[u8]) -> Result<u64, JsValue> {
    let params = create_bfv_params()
        .map_err(|e| JsValue::from_str(&format!("Failed to create BFV params: {}", e)))?;

    let sk = SecretKey::from_bytes(secret_key_bytes, &params)
        .map_err(|e| JsValue::from_str(&format!("Invalid secret key: {:?}", e)))?;

    let ct = Ciphertext::from_bytes(ciphertext_bytes, &params)
        .map_err(|e| JsValue::from_str(&format!("Invalid ciphertext: {:?}", e)))?;

    let plaintext: Plaintext = sk.try_decrypt(&ct)
        .map_err(|e| JsValue::from_str(&format!("Decryption failed: {:?}", e)))?;

    let values: Vec<u64> = Vec::<u64>::try_decode(&plaintext, Encoding::poly())
        .map_err(|e| JsValue::from_str(&format!("Decode failed: {:?}", e)))?;

    values.first().copied()
        .ok_or_else(|| JsValue::from_str("Empty plaintext after decryption"))
}

/// Regenerate a public key from a secret key.
///
/// Useful for recovery if the user has their secret key but lost the public key.
/// Note: the regenerated public key will differ from the original (BFV public
/// key generation is randomized), but it will be equally valid for encryption
/// that the same secret key can decrypt.
///
/// # Arguments
/// * `secret_key_bytes` - Serialized BFV secret key
///
/// # Returns
/// Serialized BFV public key (~205KB)
#[wasm_bindgen(js_name = getPublicKeyFromSecret)]
pub fn get_public_key_from_secret(secret_key_bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    let params = create_bfv_params()
        .map_err(|e| JsValue::from_str(&format!("Failed to create BFV params: {}", e)))?;

    let sk = SecretKey::from_bytes(secret_key_bytes, &params)
        .map_err(|e| JsValue::from_str(&format!("Invalid secret key: {:?}", e)))?;

    let mut rng = thread_rng();
    let pk = PublicKey::new(&sk, &mut rng);

    Ok(pk.to_bytes())
}

// ---------------------------------------------------------------------------
// Oblivious Insertion: SIMD One-Hot Encryption (Gap Step 1, Phase 1.2)
// ---------------------------------------------------------------------------

/// Initialize the SIMD BFV context for oblivious order insertion.
///
/// The SIMD public key is served by the server via the GetPublicKey RPC
/// or `/fhe/public-key` endpoint alongside the client public key.
/// It uses N=16384 and 7 moduli for depth-6 operations.
///
/// # Arguments
/// * `public_key_bytes` - Serialized SIMD BFV public key (~900KB-1MB)
/// * `num_buckets` - Number of price buckets (must match server)
#[wasm_bindgen(js_name = initBfvSimd)]
pub fn init_bfv_simd(public_key_bytes: &[u8], num_buckets: usize) -> bool {
    if public_key_bytes.is_empty() {
        console_error!("SIMD BFV init failed: empty public key");
        return false;
    }

    let params = match create_bfv_simd_params() {
        Ok(p) => p,
        Err(e) => {
            console_error!("SIMD BFV init failed: {}", e);
            return false;
        }
    };

    let public_key = match PublicKey::from_bytes(public_key_bytes, &params) {
        Ok(pk) => pk,
        Err(e) => {
            console_error!("SIMD BFV init failed: invalid public key ({:?})", e);
            return false;
        }
    };

    BFV_SIMD_STATE.with(|state| {
        *state.borrow_mut() = Some(BfvSimdState {
            params,
            public_key,
            num_buckets,
        });
    });

    console_log!(
        "SIMD BFV initialized: N={}, p={}, buckets={}, {} byte public key",
        BFV_SIMD_POLY_DEGREE,
        BFV_SIMD_PLAIN_MODULUS,
        num_buckets,
        public_key_bytes.len()
    );
    true
}

/// Initialize SIMD BFV with explicit moduli values.
///
/// Use this when the server reports that HEonGPU and fhe crate use different
/// primes. The server provides the exact moduli in the capabilities response.
///
/// # Arguments
/// * `public_key_bytes` - Serialized SIMD BFV public key
/// * `num_buckets` - Number of price buckets
/// * `moduli` - Exact NTT prime values from the server
#[wasm_bindgen(js_name = initBfvSimdWithModuli)]
pub fn init_bfv_simd_with_moduli(
    public_key_bytes: &[u8],
    num_buckets: usize,
    moduli: &[u64],
) -> bool {
    if public_key_bytes.is_empty() {
        console_error!("SIMD BFV init failed: empty public key");
        return false;
    }

    let params = match create_bfv_simd_params_with_moduli(moduli) {
        Ok(p) => p,
        Err(e) => {
            console_error!("SIMD BFV init (explicit moduli) failed: {}", e);
            return false;
        }
    };

    let public_key = match PublicKey::from_bytes(public_key_bytes, &params) {
        Ok(pk) => pk,
        Err(e) => {
            console_error!("SIMD BFV init failed: invalid public key ({:?})", e);
            return false;
        }
    };

    BFV_SIMD_STATE.with(|state| {
        *state.borrow_mut() = Some(BfvSimdState {
            params,
            public_key,
            num_buckets,
        });
    });

    console_log!(
        "SIMD BFV initialized (explicit moduli): N={}, p={}, buckets={}, {} moduli",
        BFV_SIMD_POLY_DEGREE,
        BFV_SIMD_PLAIN_MODULUS,
        num_buckets,
        moduli.len()
    );
    true
}

/// Check if SIMD BFV is initialized
#[wasm_bindgen(js_name = isBfvSimdInitialized)]
pub fn is_bfv_simd_initialized() -> bool {
    BFV_SIMD_STATE.with(|state| state.borrow().is_some())
}

/// Internal: encrypt an oblivious order, returning String errors (testable on native).
fn encrypt_oblivious_order_inner(
    is_buy: bool,
    volume: u64,
    bucket_index: u16,
) -> Result<Vec<u8>, String> {
    if volume >= BFV_SIMD_PLAIN_MODULUS {
        return Err(format!(
            "Volume {} exceeds plaintext modulus {}",
            volume, BFV_SIMD_PLAIN_MODULUS
        ));
    }
    if volume == 0 {
        return Err("Volume must be > 0".to_string());
    }

    let (ct_data, num_buckets) = BFV_SIMD_STATE.with(|state| -> Result<(Vec<u8>, usize), String> {
        let borrow = state.borrow();
        let s = borrow.as_ref().ok_or("SIMD BFV not initialized — call initBfvSimd() first")?;

        let num_buckets = s.num_buckets;
        let slot_count = BFV_SIMD_POLY_DEGREE / 2; // 8192 slots for N=16384

        if bucket_index as usize >= num_buckets {
            return Err(format!(
                "bucket_index {} >= num_buckets {}", bucket_index, num_buckets
            ));
        }

        // Build one-hot SIMD plaintext vector
        let mut slots = vec![0u64; slot_count];

        // Bucket inversion for BOTH sides:
        //   Buy orders: simd_slot = num_buckets - 1 - bucket_index
        //     (aggressive bids at LOW indices for SIMD prefix sum)
        //   Sell orders: simd_slot = num_buckets - 1 - bucket_index
        //     (aggressive asks at HIGH indices for SIMD suffix sum)
        // Matches V1 add_order_with_volume() convention.
        let simd_slot = num_buckets - 1 - bucket_index as usize;

        slots[simd_slot] = volume;

        // Encode with SIMD encoding (batching, NOT poly)
        let plaintext = Plaintext::try_encode(&slots, Encoding::simd(), &s.params)
            .map_err(|e| format!("SIMD plaintext encoding failed: {:?}", e))?;

        // Encrypt
        let mut rng = thread_rng();
        let ciphertext = s.public_key.try_encrypt(&plaintext, &mut rng)
            .map_err(|e| format!("SIMD encryption failed: {:?}", e))?;

        Ok((ciphertext.to_bytes(), num_buckets))
    })?;

    let side: u8 = if is_buy { 0 } else { 1 };

    // Build wire format v2
    let num_moduli = BFV_SIMD_MODULI_SIZES.len() as u32;
    // payload = magic(4) + degree(4) + num_moduli(4) + version(4) + side(1) + num_buckets(2) + ct_data
    let payload_len = 4 + 4 + 4 + 4 + 1 + 2 + ct_data.len();

    let mut result = Vec::with_capacity(8 + payload_len);

    // Length prefix
    result.extend_from_slice(&(payload_len as u64).to_le_bytes());
    // Magic
    result.extend_from_slice(BFV2_MAGIC);
    // Polynomial degree
    result.extend_from_slice(&(BFV_SIMD_POLY_DEGREE as u32).to_le_bytes());
    // Number of moduli
    result.extend_from_slice(&num_moduli.to_le_bytes());
    // Format version
    result.extend_from_slice(&WIRE_FORMAT_VERSION_2.to_le_bytes());
    // Side
    result.push(side);
    // Number of buckets
    result.extend_from_slice(&(num_buckets as u16).to_le_bytes());
    // SIMD ciphertext
    result.extend_from_slice(&ct_data);

    Ok(result)
}

/// Encrypt an oblivious order as a SIMD one-hot volume vector.
///
/// Instead of encrypting (side, bucket, volume) separately (which the server
/// must decrypt to insert into the order book), this function constructs a
/// SIMD plaintext vector where ALL slots are zero EXCEPT the target slot
/// which contains the volume. The coprocessor can homomorphically add this
/// to the existing book volumes without seeing any plaintext.
///
/// # Bucket Inversion
///
/// SIMD clearing needs aggressive bids at LOW slot indices and aggressive
/// asks at HIGH slot indices. `price_to_bucket()` maps high prices to high
/// indices. For buy orders: `simd_slot = num_buckets - 1 - bucket_index`.
/// For sell orders: `simd_slot = bucket_index`.
///
/// # Wire Format v2
///
/// ```text
/// [8 bytes: payload length (LE u64)]
/// [4 bytes: "BFV2" magic]
/// [4 bytes: poly_degree = 16384 (LE u32)]
/// [4 bytes: num_coeff_moduli = 7 (LE u32)]
/// [4 bytes: format_version = 2 (LE u32)]
/// [1 byte:  side (0=buy, 1=sell)]
/// [2 bytes: num_buckets (LE u16)]
/// [remaining: fhe crate serialized ciphertext (SIMD encoding)]
/// ```
///
/// # Arguments
/// * `is_buy` - True for buy order, false for sell
/// * `volume` - Order volume (must be < plaintext modulus)
/// * `bucket_index` - Pre-computed bucket index (0..num_buckets-1)
///
/// # Returns
/// Wire-format serialized SIMD ciphertext (~1.8MB)
#[wasm_bindgen(js_name = encryptObliviousOrder)]
pub fn encrypt_oblivious_order(
    is_buy: bool,
    volume: u64,
    bucket_index: u16,
) -> Result<Vec<u8>, JsValue> {
    encrypt_oblivious_order_inner(is_buy, volume, bucket_index)
        .map_err(|e| JsValue::from_str(&e))
}

// ---------------------------------------------------------------------------
// Perpetual Futures Encryption (Encrypted Perps, Phase 1)
// ---------------------------------------------------------------------------

/// Wire format magic for encrypted perp orders
pub const BFVP_MAGIC: &[u8; 4] = b"BFVP";

/// Encrypted perp order data for transmission to coprocessor
#[derive(Serialize, Deserialize)]
pub struct EncryptedPerpOrderData {
    /// Encrypted position size (BFV ciphertext in wire format)
    pub encrypted_size: Vec<u8>,
    /// Encrypted entry price (BFV ciphertext in wire format)
    pub encrypted_entry_price: Vec<u8>,
    /// Encrypted collateral (BFV ciphertext in wire format)
    pub encrypted_collateral: Vec<u8>,
    /// Position side: 0 = Long, 1 = Short (plaintext, needed for routing)
    pub side: u8,
    /// Market identifier (plaintext, needed for routing)
    pub market: String,
    /// Owner address (plaintext, needed for auth)
    pub owner: String,
    /// Order commitment hash
    pub commitment: Vec<u8>,
}

/// Compute perp order commitment hash
///
/// Creates a deterministic commitment for order integrity verification.
#[wasm_bindgen(js_name = computePerpCommitment)]
pub fn compute_perp_commitment(
    side: u8,
    size: u64,
    entry_price: u64,
    collateral: u64,
    market: &str,
    owner: &str,
) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(b"PERP");
    hasher.update(&[side]);
    hasher.update(&size.to_le_bytes());
    hasher.update(&entry_price.to_le_bytes());
    hasher.update(&collateral.to_le_bytes());
    hasher.update(market.as_bytes());
    hasher.update(owner.as_bytes());
    hasher.finalize().to_vec()
}

/// Encrypt a perpetual futures order for submission to the coprocessor.
///
/// Encrypts size, entry_price, and collateral using BFV encryption.
/// Side, market, and owner are left in plaintext for routing and auth.
///
/// The wire format wraps 3 BFV1 ciphertexts into a single BFVP payload:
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
///
/// Total payload ~3.6MB (3 ciphertexts at ~1.2MB each).
///
/// # Arguments
/// * `side` - 0 = Long, 1 = Short
/// * `size` - Position size in quantized lots (must be < plaintext modulus)
/// * `entry_price` - Entry price in quantized ticks (must be < plaintext modulus)
/// * `collateral` - Collateral in quantized dollar ticks (must be < plaintext modulus)
/// * `market` - Market identifier (e.g., "HYPE-PERP")
/// * `owner` - Owner's EVM address
///
/// # Returns
/// BFVP wire-format bytes (~3.6MB)

// ============================================================
// Encrypted trigger price (TP/SL)
// ============================================================

/// Encrypt a trigger price for server-side TP/SL evaluation.
///
/// Uses the client BFV context (N=8192) initialized by `initBfv()`.
/// The server stores the encrypted bytes at rest and transiently decrypts
/// during the 1s evaluation loop — the plaintext trigger price is never
/// persisted or logged on the server.
///
/// # Arguments
/// * `price_ticks` - Trigger price in quantized ticks (cents), e.g. 2547 = $25.47
///
/// # Returns
/// BFV1 wire-format bytes (~410KB)
#[wasm_bindgen(js_name = encryptTriggerPrice)]
pub fn encrypt_trigger_price(price_ticks: u64) -> Result<Vec<u8>, JsValue> {
    encrypt_u64(price_ticks)
        .map_err(|e| JsValue::from_str(&format!("Failed to encrypt trigger price: {}", e)))
}

// ============================================================
// Encrypted perp order (BFVP wire format)
// ============================================================

#[wasm_bindgen(js_name = encryptPerpOrder)]
pub fn encrypt_perp_order(
    side: u8,
    size: u64,
    entry_price: u64,
    collateral: u64,
    market: &str,
    owner: &str,
) -> Result<Vec<u8>, JsValue> {
    if side > 1 {
        return Err(JsValue::from_str("side must be 0 (Long) or 1 (Short)"));
    }
    if size == 0 || entry_price == 0 || collateral == 0 {
        return Err(JsValue::from_str("size, entry_price, and collateral must be > 0"));
    }

    // Encrypt each field using existing encrypt_u64 helper
    let encrypted_size = encrypt_u64(size)
        .map_err(|e| JsValue::from_str(&format!("Failed to encrypt size: {}", e)))?;
    let encrypted_entry_price = encrypt_u64(entry_price)
        .map_err(|e| JsValue::from_str(&format!("Failed to encrypt entry_price: {}", e)))?;
    let encrypted_collateral = encrypt_u64(collateral)
        .map_err(|e| JsValue::from_str(&format!("Failed to encrypt collateral: {}", e)))?;

    // Compute commitment
    let commitment = compute_perp_commitment(side, size, entry_price, collateral, market, owner);

    // Build BFVP wire format
    let market_bytes = market.as_bytes();
    let owner_bytes = owner.as_bytes();
    let total_len = 4 // BFVP magic
        + 1 // side
        + 4 + market_bytes.len() // market_len + market
        + 4 + owner_bytes.len() // owner_len + owner
        + encrypted_size.len()
        + encrypted_entry_price.len()
        + encrypted_collateral.len()
        + 32; // commitment

    let mut result = Vec::with_capacity(total_len);

    // Magic
    result.extend_from_slice(BFVP_MAGIC);
    // Side
    result.push(side);
    // Market
    result.extend_from_slice(&(market_bytes.len() as u32).to_le_bytes());
    result.extend_from_slice(market_bytes);
    // Owner
    result.extend_from_slice(&(owner_bytes.len() as u32).to_le_bytes());
    result.extend_from_slice(owner_bytes);
    // 3 BFV1 wire ciphertexts (each has its own 8-byte length prefix + 16-byte header)
    result.extend_from_slice(&encrypted_size);
    result.extend_from_slice(&encrypted_entry_price);
    result.extend_from_slice(&encrypted_collateral);
    // Commitment
    result.extend_from_slice(&commitment);

    Ok(result)
}

// ---------------------------------------------------------------------------
// Blind Perpetual Futures Encryption (Zero-Decryption Bridge)
// ---------------------------------------------------------------------------
//
// Uses SIMD context (N=16384) with Encoding::poly() to create broadcast
// ciphertexts. Encoding::poly() with &[value] creates constant polynomial
// p(x) = value, which evaluates to `value` at ALL NTT roots. After bridging
// to HEonGPU format (NO decryption), the server uses mul_plain(broadcast,
// one_hot_mask) to isolate the value to the correct SIMD slot.

/// Wire format magic for blind (SIMD-context) perp orders
pub const BFVS_MAGIC: &[u8; 4] = b"BFVS";

/// Encrypt a single scalar value as a broadcast polynomial using SIMD context.
///
/// Uses `Encoding::poly()` with `&[value]` → constant polynomial p(x) = value.
/// After bridging to HEonGPU, the value appears in ALL N/2 SIMD slots.
/// The server isolates to the target slot via `mul_plain(broadcast, one_hot_mask)`.
///
/// Returns the BFV2 wire-framed ciphertext (~1.8MB).
fn encrypt_simd_scalar(value: u64) -> Result<Vec<u8>, String> {
    if value >= BFV_SIMD_PLAIN_MODULUS {
        return Err(format!(
            "Value {} exceeds SIMD plaintext modulus {}",
            value, BFV_SIMD_PLAIN_MODULUS
        ));
    }

    let ct_data = BFV_SIMD_STATE.with(|state| -> Result<Vec<u8>, String> {
        let borrow = state.borrow();
        let s = borrow.as_ref().ok_or("SIMD BFV not initialized — call initBfvSimd() first")?;

        // Encoding::poly() with &[value] creates constant polynomial p(x) = value.
        // This evaluates to `value` at ALL NTT roots → broadcast to all SIMD slots.
        let plaintext = Plaintext::try_encode(&[value], Encoding::poly(), &s.params)
            .map_err(|e| format!("Poly scalar encoding failed: {:?}", e))?;

        let mut rng = thread_rng();
        let ciphertext = s.public_key.try_encrypt(&plaintext, &mut rng)
            .map_err(|e| format!("SIMD scalar encryption failed: {:?}", e))?;

        Ok(ciphertext.to_bytes())
    })?;

    // Wrap in BFV2 wire format (side=0, buckets=0 — metadata not used for perps)
    let num_moduli = BFV_SIMD_MODULI_SIZES.len() as u32;
    let payload_len = 4 + 4 + 4 + 4 + 1 + 2 + ct_data.len();
    let mut result = Vec::with_capacity(8 + payload_len);

    result.extend_from_slice(&(payload_len as u64).to_le_bytes()); // length prefix
    result.extend_from_slice(BFV2_MAGIC);
    result.extend_from_slice(&(BFV_SIMD_POLY_DEGREE as u32).to_le_bytes());
    result.extend_from_slice(&num_moduli.to_le_bytes());
    result.extend_from_slice(&WIRE_FORMAT_VERSION_2.to_le_bytes());
    result.push(0); // side placeholder (not used, actual side is in BFVS envelope)
    result.extend_from_slice(&0u16.to_le_bytes()); // buckets=0 (scalar, not one-hot)
    result.extend_from_slice(&ct_data);

    Ok(result)
}

/// Encrypt a perpetual futures position using the SIMD context (blind path).
///
/// Unlike `encryptPerpOrder()` which uses the client BFV context (N=8192)
/// requiring server-side decryption, this function encrypts with the SIMD
/// context (N=16384) using `Encoding::poly()`. The resulting ciphertexts can
/// be bridged to HEonGPU format WITHOUT decryption via `ciphertext_bridge.rs`.
///
/// # Wire Format (BFVS)
///
/// ```text
/// [4 bytes: "BFVS" magic]
/// [1 byte:  side (0=Long, 1=Short)]
/// [4 bytes: market_len (LE u32)]
/// [market_len bytes: market UTF-8]
/// [4 bytes: owner_len (LE u32)]
/// [owner_len bytes: owner UTF-8]
/// [BFV2 wire: encrypted_size (~1.8MB)]
/// [BFV2 wire: encrypted_entry_price (~1.8MB)]
/// [BFV2 wire: encrypted_collateral (~1.8MB)]
/// [32 bytes: SHA256 commitment]
/// ```
///
/// Total payload: ~5.4MB (3 × ~1.8MB SIMD ciphertexts).
///
/// # Arguments
/// * `side` - 0 = Long, 1 = Short
/// * `size` - Position size (must be < plaintext modulus)
/// * `entry_price` - Entry price in ticks (must be < plaintext modulus)
/// * `collateral` - Collateral in ticks (must be < plaintext modulus)
/// * `market` - Market identifier (e.g., "HYPE-PERP")
/// * `owner` - Owner's EVM address
///
/// # Returns
/// BFVS wire-format bytes (~5.4MB)
#[wasm_bindgen(js_name = encryptPerpPositionBlind)]
pub fn encrypt_perp_position_blind(
    side: u8,
    size: u64,
    entry_price: u64,
    collateral: u64,
    market: &str,
    owner: &str,
) -> Result<Vec<u8>, JsValue> {
    encrypt_perp_position_blind_inner(side, size, entry_price, collateral, market, owner)
        .map_err(|e| JsValue::from_str(&e))
}

/// Internal implementation (returns String errors for testability).
fn encrypt_perp_position_blind_inner(
    side: u8,
    size: u64,
    entry_price: u64,
    collateral: u64,
    market: &str,
    owner: &str,
) -> Result<Vec<u8>, String> {
    // Validate inputs
    if side > 1 {
        return Err("side must be 0 (Long) or 1 (Short)".to_string());
    }
    if size == 0 || entry_price == 0 || collateral == 0 {
        return Err("size, entry_price, and collateral must be > 0".to_string());
    }
    if size >= BFV_SIMD_PLAIN_MODULUS {
        return Err(format!("size {} exceeds plaintext modulus {}", size, BFV_SIMD_PLAIN_MODULUS));
    }
    if entry_price >= BFV_SIMD_PLAIN_MODULUS {
        return Err(format!("entry_price {} exceeds plaintext modulus {}", entry_price, BFV_SIMD_PLAIN_MODULUS));
    }
    if collateral >= BFV_SIMD_PLAIN_MODULUS {
        return Err(format!("collateral {} exceeds plaintext modulus {}", collateral, BFV_SIMD_PLAIN_MODULUS));
    }

    // Encrypt 3 scalar values with SIMD context (poly encoding → broadcast).
    // Signed-size encoding: for short positions (side=1), encrypt `p - size` instead
    // of `size`. This encodes the position side into the size ciphertext, so the
    // server can compute PnL via (entry - mark) × signed_size without knowing the side.
    // The modular product automatically gives the correct PnL direction.
    let signed_size = if side == 1 {
        BFV_SIMD_PLAIN_MODULUS - size  // short: negate via modular arithmetic
    } else {
        size
    };
    let encrypted_size = encrypt_simd_scalar(signed_size)?;
    let encrypted_entry_price = encrypt_simd_scalar(entry_price)?;
    let encrypted_collateral = encrypt_simd_scalar(collateral)?;

    // Compute commitment
    let commitment = compute_perp_commitment(side, size, entry_price, collateral, market, owner);

    // Build BFVS wire format
    let market_bytes = market.as_bytes();
    let owner_bytes = owner.as_bytes();
    let total_len = 4 // BFVS magic
        + 1 // side
        + 4 + market_bytes.len()
        + 4 + owner_bytes.len()
        + encrypted_size.len()
        + encrypted_entry_price.len()
        + encrypted_collateral.len()
        + 32; // commitment

    let mut result = Vec::with_capacity(total_len);

    result.extend_from_slice(BFVS_MAGIC);
    result.push(side);
    result.extend_from_slice(&(market_bytes.len() as u32).to_le_bytes());
    result.extend_from_slice(market_bytes);
    result.extend_from_slice(&(owner_bytes.len() as u32).to_le_bytes());
    result.extend_from_slice(owner_bytes);
    result.extend_from_slice(&encrypted_size);
    result.extend_from_slice(&encrypted_entry_price);
    result.extend_from_slice(&encrypted_collateral);
    result.extend_from_slice(&commitment);

    Ok(result)
}

/// Encrypt a single u64 value using a specific public key (not the global BFV state).
///
/// Used internally for testing and for encrypting with per-user keys.
/// Returns raw fhe crate serialized ciphertext bytes (no wire format header).
fn encrypt_with_key(value: u64, pk: &PublicKey, params: &Arc<BfvParameters>) -> Result<Vec<u8>, String> {
    if value >= BFV_PLAIN_MODULUS {
        return Err(format!("Value {} exceeds plaintext modulus {}", value, BFV_PLAIN_MODULUS));
    }

    let plaintext = Plaintext::try_encode(&[value], Encoding::poly(), params)
        .map_err(|e| format!("Encoding failed: {:?}", e))?;

    let mut rng = thread_rng();
    let ciphertext = pk.try_encrypt(&plaintext, &mut rng)
        .map_err(|e| format!("Encryption failed: {:?}", e))?;

    Ok(ciphertext.to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bucket_index() {
        // With default 128 buckets:
        // Middle of range → bucket 63 (= 127/2 truncated)
        assert_eq!(compute_bucket_index(1500, 1000, 2000), 63);

        // Min price = bucket 0
        assert_eq!(compute_bucket_index(1000, 1000, 2000), 0);

        // Max price = bucket 127
        assert_eq!(compute_bucket_index(2000, 1000, 2000), 127);
    }

    #[test]
    fn test_commitment_deterministic() {
        let c1 = compute_commitment(0, 1000, 100, 90, "SOL", "USDC", "owner", 12345);
        let c2 = compute_commitment(0, 1000, 100, 90, "SOL", "USDC", "owner", 12345);
        assert_eq!(c1, c2);
    }

    #[test]
    fn test_validate_value() {
        assert!(validate_value(1000));
        assert!(validate_value(0));
        assert!(validate_value(BFV_PLAIN_MODULUS - 1));
        assert!(!validate_value(BFV_PLAIN_MODULUS));
        assert!(!validate_value(BFV_PLAIN_MODULUS + 1));
    }

    #[test]
    fn test_bfv_params() {
        let params = get_bfv_params();
        assert!(params.contains("8192"));
        assert!(params.contains("786433"));
    }

    #[test]
    fn test_create_bfv_params() {
        let params = create_bfv_params();
        assert!(params.is_ok(), "BFV parameter creation failed: {:?}", params.err());
    }

    #[test]
    fn test_encrypt_u64_roundtrip() {
        // Generate a key pair for testing
        let params = create_bfv_params().expect("params");
        let mut rng = thread_rng();

        use fhe::bfv::SecretKey;
        let sk = SecretKey::random(&params, &mut rng);
        let pk = PublicKey::new(&sk, &mut rng);

        // Initialize BFV state
        BFV_STATE.with(|state| {
            *state.borrow_mut() = Some(BfvState {
                params: params.clone(),
                public_key: pk,
                num_buckets: DEFAULT_NUM_BUCKETS,
            });
        });

        // Encrypt a value
        let value = 42u64;
        let wire_bytes = encrypt_u64(value).expect("encryption should succeed");

        // Verify wire format header
        assert!(wire_bytes.len() > WIRE_HEADER_SIZE);

        // Check length prefix
        let payload_len = u64::from_le_bytes(wire_bytes[0..8].try_into().unwrap()) as usize;
        assert_eq!(payload_len + 8, wire_bytes.len());

        // Check magic
        assert_eq!(&wire_bytes[8..12], BFV_MAGIC);

        // Check poly degree
        let degree = u32::from_le_bytes(wire_bytes[12..16].try_into().unwrap());
        assert_eq!(degree, BFV_POLY_DEGREE as u32);

        // Check num moduli
        let num_moduli = u32::from_le_bytes(wire_bytes[16..20].try_into().unwrap());
        assert_eq!(num_moduli, BFV_COEFF_MODULUS_BITS.len() as u32);

        // Check version
        let version = u32::from_le_bytes(wire_bytes[20..24].try_into().unwrap());
        assert_eq!(version, WIRE_FORMAT_VERSION);

        // Extract ciphertext bytes and decrypt
        use fhe::bfv::Ciphertext;
        let ct_bytes = &wire_bytes[WIRE_HEADER_SIZE..];
        let ct = Ciphertext::from_bytes(ct_bytes, &params)
            .expect("ciphertext deserialization should succeed");

        use fhe_traits::{FheDecrypter, FheDecoder};
        let decrypted = sk.try_decrypt(&ct).expect("decryption should succeed");
        let result: Vec<u64> = Vec::<u64>::try_decode(&decrypted, Encoding::poly())
            .expect("decoding should succeed");

        assert_eq!(result[0], value);

        // Cleanup
        BFV_STATE.with(|state| *state.borrow_mut() = None);
    }

    #[test]
    fn test_encrypt_different_ciphertexts() {
        // Same value should produce different ciphertexts (randomized encryption)
        let params = create_bfv_params().expect("params");
        let mut rng = thread_rng();

        use fhe::bfv::SecretKey;
        let sk = SecretKey::random(&params, &mut rng);
        let pk = PublicKey::new(&sk, &mut rng);

        BFV_STATE.with(|state| {
            *state.borrow_mut() = Some(BfvState {
                params: params.clone(),
                public_key: pk,
                num_buckets: DEFAULT_NUM_BUCKETS,
            });
        });

        let ct1 = encrypt_u64(100).expect("encryption 1");
        let ct2 = encrypt_u64(100).expect("encryption 2");

        // Same plaintext should produce different ciphertexts
        assert_ne!(ct1, ct2, "Ciphertexts for same value should differ (randomized encryption)");

        // But both should be substantial in size (not placeholder ~300 bytes)
        assert!(ct1.len() > 10_000, "Ciphertext should be large (~512KB), got {} bytes", ct1.len());

        BFV_STATE.with(|state| *state.borrow_mut() = None);
    }

    #[test]
    fn test_encrypt_rejects_too_large() {
        let params = create_bfv_params().expect("params");
        let mut rng = thread_rng();

        use fhe::bfv::SecretKey;
        let sk = SecretKey::random(&params, &mut rng);
        let pk = PublicKey::new(&sk, &mut rng);

        BFV_STATE.with(|state| {
            *state.borrow_mut() = Some(BfvState {
                params: params.clone(),
                public_key: pk,
                num_buckets: DEFAULT_NUM_BUCKETS,
            });
        });

        // Value equal to plaintext modulus should fail
        let result = encrypt_u64(BFV_PLAIN_MODULUS);
        assert!(result.is_err());

        // Value exceeding plaintext modulus should fail
        let result = encrypt_u64(BFV_PLAIN_MODULUS + 1);
        assert!(result.is_err());

        BFV_STATE.with(|state| *state.borrow_mut() = None);
    }

    #[test]
    fn test_encrypt_without_init() {
        // Ensure state is cleared
        BFV_STATE.with(|state| *state.borrow_mut() = None);

        let result = encrypt_u64(42);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("not initialized"));
    }

    #[test]
    fn test_generate_keypair_and_decrypt_roundtrip() {
        // Generate a key pair
        let params = create_bfv_params().expect("params");
        let mut rng = thread_rng();

        let sk = SecretKey::random(&params, &mut rng);
        let pk = PublicKey::new(&sk, &mut rng);

        let sk_bytes = sk.to_bytes();
        let pk_bytes = pk.to_bytes();

        // Verify key sizes are reasonable
        assert!(sk_bytes.len() > 1000, "Secret key should be substantial, got {} bytes", sk_bytes.len());
        assert!(pk_bytes.len() > 100_000, "Public key should be ~205KB, got {} bytes", pk_bytes.len());

        // Encrypt a value using the public key
        let value = 12345u64;
        let ct_bytes = encrypt_with_key(value, &pk, &params).expect("encryption");

        // Decrypt using the secret key
        let sk_restored = SecretKey::from_bytes(&sk_bytes, &params)
            .expect("secret key deserialization");
        let ct = Ciphertext::from_bytes(&ct_bytes, &params)
            .expect("ciphertext deserialization");
        let plaintext: Plaintext = sk_restored.try_decrypt(&ct)
            .expect("decryption");
        let values: Vec<u64> = Vec::<u64>::try_decode(&plaintext, Encoding::poly())
            .expect("decode");

        assert_eq!(values[0], value, "Decrypted value should match original");
    }

    #[test]
    fn test_decrypt_fill_multiple_values() {
        // Test decrypting various fill amounts
        let params = create_bfv_params().expect("params");
        let mut rng = thread_rng();

        let sk = SecretKey::random(&params, &mut rng);
        let pk = PublicKey::new(&sk, &mut rng);
        let sk_bytes = sk.to_bytes();

        for &value in &[0u64, 1, 100, 50000, 786432] {
            let ct_bytes = encrypt_with_key(value, &pk, &params)
                .expect("encryption");
            let sk_restored = SecretKey::from_bytes(&sk_bytes, &params)
                .expect("sk deser");
            let ct = Ciphertext::from_bytes(&ct_bytes, &params)
                .expect("ct deser");
            let plaintext: Plaintext = sk_restored.try_decrypt(&ct).expect("decrypt");
            let vals: Vec<u64> = Vec::<u64>::try_decode(&plaintext, Encoding::poly())
                .expect("decode");
            assert_eq!(vals[0], value, "Roundtrip failed for value {}", value);
        }
    }

    #[test]
    fn test_simd_encrypt_oblivious_roundtrip() {
        // Generate a SIMD key pair for testing oblivious orders
        let params = create_bfv_simd_params().expect("simd params");
        let mut rng = thread_rng();

        let sk = SecretKey::random(&params, &mut rng);
        let pk = PublicKey::new(&sk, &mut rng);

        let num_buckets: usize = 128;

        // Initialize SIMD state
        BFV_SIMD_STATE.with(|state| {
            *state.borrow_mut() = Some(BfvSimdState {
                params: params.clone(),
                public_key: pk,
                num_buckets,
            });
        });

        // Encrypt a buy order: volume 42 at bucket 10
        let volume = 42u64;
        let bucket_index = 10u16;
        let wire_bytes = encrypt_oblivious_order_inner(true, volume, bucket_index)
            .expect("oblivious encryption should succeed");

        // Verify wire format v2 header
        assert!(wire_bytes.len() > SIMD_WIRE_HEADER_SIZE);
        let payload_len = u64::from_le_bytes(wire_bytes[0..8].try_into().unwrap()) as usize;
        assert_eq!(payload_len + 8, wire_bytes.len());
        assert_eq!(&wire_bytes[8..12], BFV2_MAGIC);
        let degree = u32::from_le_bytes(wire_bytes[12..16].try_into().unwrap());
        assert_eq!(degree, BFV_SIMD_POLY_DEGREE as u32);
        let num_mod = u32::from_le_bytes(wire_bytes[16..20].try_into().unwrap());
        assert_eq!(num_mod, BFV_SIMD_MODULI_SIZES.len() as u32);
        let version = u32::from_le_bytes(wire_bytes[20..24].try_into().unwrap());
        assert_eq!(version, WIRE_FORMAT_VERSION_2);
        let side = wire_bytes[24];
        assert_eq!(side, 0); // buy
        let nb = u16::from_le_bytes(wire_bytes[25..27].try_into().unwrap());
        assert_eq!(nb, num_buckets as u16);

        // Extract ciphertext and decrypt
        let ct_bytes = &wire_bytes[SIMD_WIRE_HEADER_SIZE..];
        let ct = Ciphertext::from_bytes(ct_bytes, &params)
            .expect("ciphertext deserialization");
        let plaintext: Plaintext = sk.try_decrypt(&ct).expect("decryption");
        let slots: Vec<u64> = Vec::<u64>::try_decode(&plaintext, Encoding::simd())
            .expect("SIMD decode");

        // For buy: simd_slot = num_buckets - 1 - bucket_index = 128 - 1 - 10 = 117
        let expected_slot = num_buckets - 1 - bucket_index as usize;
        assert_eq!(slots[expected_slot], volume, "Volume at inverted slot should match");

        // All other slots in the bucket range should be zero
        for i in 0..num_buckets {
            if i != expected_slot {
                assert_eq!(slots[i], 0, "Slot {} should be zero", i);
            }
        }

        // Test sell order too
        let sell_wire = encrypt_oblivious_order_inner(false, 77, 5)
            .expect("sell oblivious encryption");
        let sell_side = sell_wire[24];
        assert_eq!(sell_side, 1); // sell
        let sell_ct_bytes = &sell_wire[SIMD_WIRE_HEADER_SIZE..];
        let sell_ct = Ciphertext::from_bytes(sell_ct_bytes, &params)
            .expect("sell ct deser");
        let sell_pt: Plaintext = sk.try_decrypt(&sell_ct).expect("sell decrypt");
        let sell_slots: Vec<u64> = Vec::<u64>::try_decode(&sell_pt, Encoding::simd())
            .expect("sell SIMD decode");
        // For sell: simd_slot = bucket_index = 5
        assert_eq!(sell_slots[5], 77, "Sell volume at slot 5");

        // Cleanup
        BFV_SIMD_STATE.with(|state| *state.borrow_mut() = None);
    }

    #[test]
    fn test_simd_encrypt_validation() {
        // Initialize SIMD state for validation tests
        let params = create_bfv_simd_params().expect("simd params");
        let mut rng = thread_rng();
        let sk = SecretKey::random(&params, &mut rng);
        let pk = PublicKey::new(&sk, &mut rng);

        BFV_SIMD_STATE.with(|state| {
            *state.borrow_mut() = Some(BfvSimdState {
                params: params.clone(),
                public_key: pk,
                num_buckets: 128,
            });
        });

        // Volume exceeds plaintext modulus
        let result = encrypt_oblivious_order_inner(true, BFV_SIMD_PLAIN_MODULUS, 0);
        assert!(result.is_err());

        // Zero volume
        let result = encrypt_oblivious_order_inner(true, 0, 0);
        assert!(result.is_err());

        // Bucket index out of range
        let result = encrypt_oblivious_order_inner(true, 42, 128);
        assert!(result.is_err());

        // Cleanup
        BFV_SIMD_STATE.with(|state| *state.borrow_mut() = None);
    }

    #[test]
    fn test_simd_encrypt_without_init() {
        BFV_SIMD_STATE.with(|state| *state.borrow_mut() = None);
        let result = encrypt_oblivious_order_inner(true, 42, 0);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("not initialized"));
    }

    #[test]
    fn test_create_bfv_simd_params() {
        let params = create_bfv_simd_params();
        assert!(params.is_ok(), "SIMD BFV parameter creation failed: {:?}", params.err());
    }

    #[test]
    fn test_get_public_key_from_secret() {
        // Generate a key pair
        let params = create_bfv_params().expect("params");
        let mut rng = thread_rng();

        let sk = SecretKey::random(&params, &mut rng);
        let sk_bytes = sk.to_bytes();

        // Regenerate public key from secret key
        let sk_restored = SecretKey::from_bytes(&sk_bytes, &params).expect("sk deser");
        let pk_new = PublicKey::new(&sk_restored, &mut rng);

        // Encrypt with the new public key
        let value = 42u64;
        let ct_bytes = encrypt_with_key(value, &pk_new, &params).expect("encryption");

        // Decrypt with the original secret key
        let ct = Ciphertext::from_bytes(&ct_bytes, &params).expect("ct deser");
        let plaintext: Plaintext = sk.try_decrypt(&ct).expect("decrypt");
        let vals: Vec<u64> = Vec::<u64>::try_decode(&plaintext, Encoding::poly())
            .expect("decode");
        assert_eq!(vals[0], value, "Decryption with original sk should work for regenerated pk");
    }

    // ---------------------------------------------------------------
    // Perp encryption tests
    // ---------------------------------------------------------------

    #[test]
    fn test_perp_commitment_deterministic() {
        let c1 = compute_perp_commitment(0, 100, 2500, 500, "HYPE-PERP", "0xAlice");
        let c2 = compute_perp_commitment(0, 100, 2500, 500, "HYPE-PERP", "0xAlice");
        assert_eq!(c1, c2);
        assert_eq!(c1.len(), 32);
    }

    #[test]
    fn test_perp_commitment_differs_on_side() {
        let c_long = compute_perp_commitment(0, 100, 2500, 500, "HYPE-PERP", "0xAlice");
        let c_short = compute_perp_commitment(1, 100, 2500, 500, "HYPE-PERP", "0xAlice");
        assert_ne!(c_long, c_short);
    }

    #[test]
    fn test_encrypt_perp_order_roundtrip() {
        // Set up BFV state with test keys
        let params = create_bfv_params().expect("params");
        let mut rng = thread_rng();
        let sk = SecretKey::random(&params, &mut rng);
        let pk = PublicKey::new(&sk, &mut rng);

        BFV_STATE.with(|state| {
            *state.borrow_mut() = Some(BfvState {
                params: params.clone(),
                public_key: pk,
                num_buckets: DEFAULT_NUM_BUCKETS,
            });
        });

        let side = 0u8; // Long
        let size = 10u64;
        let entry_price = 2500u64;
        let collateral = 500u64;
        let market = "HYPE-PERP";
        let owner = "0xAlice";

        let wire_bytes = encrypt_perp_order(side, size, entry_price, collateral, market, owner)
            .expect("perp encryption should succeed");

        // Verify BFVP header
        assert_eq!(&wire_bytes[0..4], BFVP_MAGIC);
        assert_eq!(wire_bytes[4], 0); // side = Long

        // Parse market
        let market_len = u32::from_le_bytes(wire_bytes[5..9].try_into().unwrap()) as usize;
        assert_eq!(market_len, market.len());
        let parsed_market = std::str::from_utf8(&wire_bytes[9..9 + market_len]).unwrap();
        assert_eq!(parsed_market, market);

        // Parse owner
        let owner_offset = 9 + market_len;
        let owner_len = u32::from_le_bytes(wire_bytes[owner_offset..owner_offset + 4].try_into().unwrap()) as usize;
        assert_eq!(owner_len, owner.len());
        let parsed_owner = std::str::from_utf8(&wire_bytes[owner_offset + 4..owner_offset + 4 + owner_len]).unwrap();
        assert_eq!(parsed_owner, owner);

        // Parse and decrypt the 3 BFV1 ciphertexts
        let mut offset = owner_offset + 4 + owner_len;

        // Helper: parse one BFV1 wire ciphertext, decrypt, return (value, new_offset)
        let parse_and_decrypt = |data: &[u8], off: usize| -> (u64, usize) {
            let payload_len = u64::from_le_bytes(data[off..off + 8].try_into().unwrap()) as usize;
            let ct_bytes = &data[off + 8 + 16..off + 8 + payload_len]; // skip header (16 bytes inside payload)
            let ct = Ciphertext::from_bytes(ct_bytes, &params).expect("ct deser");
            let pt: Plaintext = sk.try_decrypt(&ct).expect("decrypt");
            let vals: Vec<u64> = Vec::<u64>::try_decode(&pt, Encoding::poly()).expect("decode");
            (vals[0], off + 8 + payload_len)
        };

        let (decrypted_size, new_off) = parse_and_decrypt(&wire_bytes, offset);
        assert_eq!(decrypted_size, size);
        offset = new_off;

        let (decrypted_entry_price, new_off) = parse_and_decrypt(&wire_bytes, offset);
        assert_eq!(decrypted_entry_price, entry_price);
        offset = new_off;

        let (decrypted_collateral, new_off) = parse_and_decrypt(&wire_bytes, offset);
        assert_eq!(decrypted_collateral, collateral);
        offset = new_off;

        // Verify commitment (last 32 bytes)
        let commitment = &wire_bytes[offset..offset + 32];
        let expected = compute_perp_commitment(side, size, entry_price, collateral, market, owner);
        assert_eq!(commitment, expected.as_slice());
        assert_eq!(offset + 32, wire_bytes.len());

        // Cleanup
        BFV_STATE.with(|state| *state.borrow_mut() = None);
    }

    #[test]
    fn test_encrypt_perp_order_validation() {
        // Set up BFV state
        let params = create_bfv_params().expect("params");
        let mut rng = thread_rng();
        let sk = SecretKey::random(&params, &mut rng);
        let pk = PublicKey::new(&sk, &mut rng);

        BFV_STATE.with(|state| {
            *state.borrow_mut() = Some(BfvState {
                params: params.clone(),
                public_key: pk,
                num_buckets: DEFAULT_NUM_BUCKETS,
            });
        });

        // Invalid side
        let result = encrypt_perp_order(2, 10, 2500, 500, "HYPE-PERP", "0xAlice");
        assert!(result.is_err());

        // Zero size
        let result = encrypt_perp_order(0, 0, 2500, 500, "HYPE-PERP", "0xAlice");
        assert!(result.is_err());

        // Zero entry_price
        let result = encrypt_perp_order(0, 10, 0, 500, "HYPE-PERP", "0xAlice");
        assert!(result.is_err());

        // Zero collateral
        let result = encrypt_perp_order(0, 10, 2500, 0, "HYPE-PERP", "0xAlice");
        assert!(result.is_err());

        // Value exceeding plaintext modulus
        let result = encrypt_perp_order(0, BFV_PLAIN_MODULUS, 2500, 500, "HYPE-PERP", "0xAlice");
        assert!(result.is_err());

        // Cleanup
        BFV_STATE.with(|state| *state.borrow_mut() = None);
    }

    #[test]
    fn test_encrypt_perp_order_without_init() {
        BFV_STATE.with(|state| *state.borrow_mut() = None);
        let result = encrypt_perp_order(0, 10, 2500, 500, "HYPE-PERP", "0xAlice");
        assert!(result.is_err());
    }

    #[test]
    fn test_encrypt_perp_order_short() {
        // Verify short side encoding
        let params = create_bfv_params().expect("params");
        let mut rng = thread_rng();
        let sk = SecretKey::random(&params, &mut rng);
        let pk = PublicKey::new(&sk, &mut rng);

        BFV_STATE.with(|state| {
            *state.borrow_mut() = Some(BfvState {
                params: params.clone(),
                public_key: pk,
                num_buckets: DEFAULT_NUM_BUCKETS,
            });
        });

        let wire_bytes = encrypt_perp_order(1, 5, 3000, 1000, "ETH-PERP", "0xBob")
            .expect("short perp encryption");

        assert_eq!(&wire_bytes[0..4], BFVP_MAGIC);
        assert_eq!(wire_bytes[4], 1); // side = Short

        let market_len = u32::from_le_bytes(wire_bytes[5..9].try_into().unwrap()) as usize;
        assert_eq!(market_len, 8); // "ETH-PERP"

        // Cleanup
        BFV_STATE.with(|state| *state.borrow_mut() = None);
    }

    // ---------------------------------------------------------------
    // Blind perp encryption tests (BFVS)
    // ---------------------------------------------------------------

    #[test]
    fn test_encrypt_simd_scalar_roundtrip() {
        let params = create_bfv_simd_params().expect("simd params");
        let mut rng = thread_rng();
        let sk = SecretKey::random(&params, &mut rng);
        let pk = PublicKey::new(&sk, &mut rng);

        BFV_SIMD_STATE.with(|state| {
            *state.borrow_mut() = Some(BfvSimdState {
                params: params.clone(),
                public_key: pk,
                num_buckets: 128,
            });
        });

        let value = 2500u64;
        let wire_bytes = encrypt_simd_scalar(value).expect("scalar encryption");

        // Verify BFV2 wire header
        assert!(wire_bytes.len() > SIMD_WIRE_HEADER_SIZE);
        assert_eq!(&wire_bytes[8..12], BFV2_MAGIC);
        let degree = u32::from_le_bytes(wire_bytes[12..16].try_into().unwrap());
        assert_eq!(degree, BFV_SIMD_POLY_DEGREE as u32);

        // Decrypt and verify it's a broadcast (same value in all slots)
        let ct_bytes = &wire_bytes[SIMD_WIRE_HEADER_SIZE..];
        let ct = Ciphertext::from_bytes(ct_bytes, &params).expect("ct deser");
        let pt: Plaintext = sk.try_decrypt(&ct).expect("decrypt");

        // Poly decode → coefficient 0 should be the value
        let poly_vals: Vec<u64> = Vec::<u64>::try_decode(&pt, Encoding::poly()).expect("poly decode");
        assert_eq!(poly_vals[0], value, "Coefficient 0 should be the scalar value");

        // SIMD decode → ALL slots should have the value (constant polynomial)
        let simd_vals: Vec<u64> = Vec::<u64>::try_decode(&pt, Encoding::simd()).expect("simd decode");
        for (i, &v) in simd_vals.iter().take(128).enumerate() {
            assert_eq!(v, value, "Slot {} should have broadcast value {}", i, value);
        }

        BFV_SIMD_STATE.with(|state| *state.borrow_mut() = None);
    }

    #[test]
    fn test_encrypt_perp_position_blind_roundtrip() {
        let params = create_bfv_simd_params().expect("simd params");
        let mut rng = thread_rng();
        let sk = SecretKey::random(&params, &mut rng);
        let pk = PublicKey::new(&sk, &mut rng);

        BFV_SIMD_STATE.with(|state| {
            *state.borrow_mut() = Some(BfvSimdState {
                params: params.clone(),
                public_key: pk,
                num_buckets: 128,
            });
        });

        let side = 0u8;
        let size = 100u64;
        let entry_price = 2500u64;
        let collateral = 500u64;
        let market = "HYPE-PERP";
        let owner = "0xAlice";

        let wire_bytes = encrypt_perp_position_blind_inner(
            side, size, entry_price, collateral, market, owner
        ).expect("blind perp encryption");

        // Verify BFVS header
        assert_eq!(&wire_bytes[0..4], BFVS_MAGIC);
        assert_eq!(wire_bytes[4], 0); // side = Long

        // Parse market
        let market_len = u32::from_le_bytes(wire_bytes[5..9].try_into().unwrap()) as usize;
        assert_eq!(market_len, market.len());
        let parsed_market = std::str::from_utf8(&wire_bytes[9..9 + market_len]).unwrap();
        assert_eq!(parsed_market, market);

        // Parse owner
        let owner_offset = 9 + market_len;
        let owner_len = u32::from_le_bytes(wire_bytes[owner_offset..owner_offset + 4].try_into().unwrap()) as usize;
        let parsed_owner = std::str::from_utf8(&wire_bytes[owner_offset + 4..owner_offset + 4 + owner_len]).unwrap();
        assert_eq!(parsed_owner, owner);

        // Parse 3 BFV2 sub-ciphertexts and decrypt
        let mut offset = owner_offset + 4 + owner_len;

        let parse_bfv2_and_decrypt = |data: &[u8], off: usize| -> (u64, usize) {
            let payload_len = u64::from_le_bytes(data[off..off + 8].try_into().unwrap()) as usize;
            let ct_bytes = &data[off + SIMD_WIRE_HEADER_SIZE..off + 8 + payload_len];
            let ct = Ciphertext::from_bytes(ct_bytes, &params).expect("ct deser");
            let pt: Plaintext = sk.try_decrypt(&ct).expect("decrypt");
            let vals: Vec<u64> = Vec::<u64>::try_decode(&pt, Encoding::poly()).expect("poly decode");
            (vals[0], off + 8 + payload_len)
        };

        let (dec_size, new_off) = parse_bfv2_and_decrypt(&wire_bytes, offset);
        assert_eq!(dec_size, size);
        offset = new_off;

        let (dec_price, new_off) = parse_bfv2_and_decrypt(&wire_bytes, offset);
        assert_eq!(dec_price, entry_price);
        offset = new_off;

        let (dec_collateral, new_off) = parse_bfv2_and_decrypt(&wire_bytes, offset);
        assert_eq!(dec_collateral, collateral);
        offset = new_off;

        // Verify commitment
        let commitment = &wire_bytes[offset..offset + 32];
        let expected = compute_perp_commitment(side, size, entry_price, collateral, market, owner);
        assert_eq!(commitment, expected.as_slice());
        assert_eq!(offset + 32, wire_bytes.len());

        BFV_SIMD_STATE.with(|state| *state.borrow_mut() = None);
    }

    #[test]
    fn test_encrypt_perp_position_blind_validation() {
        let params = create_bfv_simd_params().expect("simd params");
        let mut rng = thread_rng();
        let sk = SecretKey::random(&params, &mut rng);
        let pk = PublicKey::new(&sk, &mut rng);

        BFV_SIMD_STATE.with(|state| {
            *state.borrow_mut() = Some(BfvSimdState {
                params: params.clone(),
                public_key: pk,
                num_buckets: 128,
            });
        });

        // Invalid side
        assert!(encrypt_perp_position_blind_inner(2, 10, 2500, 500, "M", "O").is_err());
        // Zero size
        assert!(encrypt_perp_position_blind_inner(0, 0, 2500, 500, "M", "O").is_err());
        // Zero entry_price
        assert!(encrypt_perp_position_blind_inner(0, 10, 0, 500, "M", "O").is_err());
        // Zero collateral
        assert!(encrypt_perp_position_blind_inner(0, 10, 2500, 0, "M", "O").is_err());
        // Value exceeds modulus
        assert!(encrypt_perp_position_blind_inner(0, BFV_SIMD_PLAIN_MODULUS, 2500, 500, "M", "O").is_err());

        BFV_SIMD_STATE.with(|state| *state.borrow_mut() = None);
    }

    #[test]
    fn test_encrypt_perp_position_blind_without_simd_init() {
        BFV_SIMD_STATE.with(|state| *state.borrow_mut() = None);
        let result = encrypt_perp_position_blind_inner(0, 10, 2500, 500, "HYPE-PERP", "0xAlice");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("not initialized"));
    }
}

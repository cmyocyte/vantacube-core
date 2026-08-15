//! HTTP API request/response types.
//!
//! These mirror the TypeScript server's JSON API shape for backward compatibility.
//! Field names use camelCase in JSON (via serde rename_all) to match the existing
//! client code in bfv-wasm and the React frontend.

use serde::{Deserialize, Serialize};

/// POST /order JSON request body.
///
/// Matches the TypeScript server's `/order` endpoint:
/// - `ciphertextList`: base64-encoded BFV ciphertext (~1.6MB)
/// - `ciphertextSize`: original byte count before base64
/// - `inputMint` / `outputMint`: token addresses (hex)
/// - `owner`: wallet address (hex)
/// - `commitment`: 32-byte hex
/// - `nonce`: replay protection
/// - `expiresAt`: Unix timestamp (ms)
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubmitOrderJsonRequest {
    pub ciphertext_list: String,
    pub ciphertext_size: Option<usize>,
    pub input_mint: String,
    pub output_mint: String,
    pub owner: String,
    pub commitment: Option<String>,
    pub order_type: Option<u8>,
    pub user_public_key: Option<String>,
    pub nonce: Option<u64>,
    pub expires_at: Option<u64>,
    pub encryption_epoch: Option<u64>,
    pub commitment_nonce: Option<String>,
    /// Phase 3: EIP-712 signature for order authentication (optional).
    pub signature: Option<String>,
}

/// Generic JSON response for order submission.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubmitOrderResponse {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub order_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// GET /health response.
#[derive(Serialize)]
pub struct HealthResponse {
    pub status: String,
    pub ready: bool,
    pub live: bool,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

/// GET /fhe/public-key response.
///
/// Keys are base64-encoded to match the TypeScript server's format.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyResponse {
    pub public_key: String,
    pub epoch: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub simd_public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub num_buckets: Option<u32>,
}

/// DELETE /order/{id} request body (when EIP-712 auth is required).
///
/// Optional — when `REQUIRE_EIP712_AUTH=false`, the DELETE endpoint works
/// without a body (backward compatible).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CancelOrderRequest {
    /// EIP-712 signature for cancel authorization.
    pub signature: Option<String>,
    /// Timestamp used in the EIP-712 CancelOrder struct (milliseconds).
    pub timestamp: Option<u64>,
}

//! HTTP route handlers for the axum server.
//!
//! These handlers replace the TypeScript Express server's endpoints,
//! talking directly to the FHE engine via shared `Arc` references
//! instead of going through gRPC.

use axum::{
    extract::State,
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use std::sync::Arc;
use tracing::info;

use super::types::*;
use super::HttpApiState;

// ============================================================
// POST /order — JSON order submission (backward compatible)
// ============================================================

pub async fn submit_order_json(
    State(state): State<Arc<HttpApiState>>,
    Json(req): Json<SubmitOrderJsonRequest>,
) -> impl IntoResponse {
    let order_id = uuid::Uuid::new_v4().to_string();

    // Decode ciphertext from base64
    let ciphertext = match BASE64.decode(&req.ciphertext_list) {
        Ok(ct) => ct,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, Json(SubmitOrderResponse {
                success: false,
                order_id: None,
                status: None,
                error: Some(format!("Invalid base64 ciphertext: {}", e)),
            }));
        }
    };

    // Phase 3: EIP-712 signature verification (before processing)
    if state.eip712_config.required || req.signature.is_some() {
        if let Some(ref sig) = req.signature {
            let commitment_hex = req.commitment.as_deref().unwrap_or("");
            let nonce = req.nonce.unwrap_or(0);
            let expires_at = req.expires_at.unwrap_or(0);

            if let Err(reason) = super::eip712_auth::verify_order_signature(
                commitment_hex,
                nonce,
                expires_at,
                sig,
                &req.owner,
                &state.eip712_config,
            ) {
                return (StatusCode::UNAUTHORIZED, Json(SubmitOrderResponse {
                    success: false,
                    order_id: None,
                    status: None,
                    error: Some(format!("EIP-712 auth failed: {}", reason)),
                }));
            }

            // Nonce replay protection
            if !state.nonce_tracker.check_and_record(&req.owner, nonce) {
                return (StatusCode::CONFLICT, Json(SubmitOrderResponse {
                    success: false,
                    order_id: None,
                    status: None,
                    error: Some("Nonce already used (replay protection)".into()),
                }));
            }
        } else if state.eip712_config.required {
            return (StatusCode::UNAUTHORIZED, Json(SubmitOrderResponse {
                success: false,
                order_id: None,
                status: None,
                error: Some("EIP-712 signature required".into()),
            }));
        }
    }

    // Clone fields needed for OrderStore before they move into process_order
    let input_mint_clone = req.input_mint.clone();
    let output_mint_clone = req.output_mint.clone();
    let owner_clone = req.owner.clone();
    let order_type_val = req.order_type.unwrap_or(0);
    let nonce_val = req.nonce.unwrap_or(0);
    let epoch_val = req.encryption_epoch.unwrap_or(1);

    // Process the order (shared logic for both JSON and binary paths)
    match process_order(
        &state,
        order_id.clone(),
        ciphertext,
        req.input_mint,
        req.output_mint,
        req.owner,
        req.commitment.unwrap_or_default(),
        order_type_val,
        req.user_public_key,
        req.commitment_nonce,
    ).await {
        Ok(_msg) => {
            // Phase 2: Insert order metadata into the OrderStore
            state.order_store.insert(super::order_store::OrderMeta {
                id: order_id.clone(),
                input_mint: input_mint_clone,
                output_mint: output_mint_clone,
                owner: owner_clone,
                status: super::order_store::OrderStatus::Pending,
                order_type: order_type_val,
                created_at: super::order_store::now_ms(),
                nonce: nonce_val,
                encryption_epoch: epoch_val,
                matched_at: None,
                match_id: None,
                fill_amount: None,
                clearing_price: None,
                fully_filled: None,
                settled_at: None,
                tx_hash: None,
                cancel_reason: None,
                post_only_rejected: None,
                encrypted_fill: None,
            });

            (StatusCode::OK, Json(SubmitOrderResponse {
                success: true,
                order_id: Some(order_id),
                status: Some("pending".into()),
                error: None,
            }))
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(SubmitOrderResponse {
            success: false,
            order_id: None,
            status: None,
            error: Some(e),
        })),
    }
}

// ============================================================
// POST /order/binary — Raw binary order submission
// ============================================================

/// Binary order format (zero base64 overhead):
///
/// ```text
/// [42B input_mint_utf8_padded]
/// [42B output_mint_utf8_padded]
/// [42B owner_utf8_padded]
/// [64B commitment_hex]
/// [1B order_type]
/// [remaining: raw ciphertext bytes]
/// ```
///
/// Total header: 191 bytes fixed + variable-length ciphertext.
/// This saves ~33% bandwidth vs base64-in-JSON (1.2MB vs 1.6MB).
pub async fn submit_order_binary(
    State(state): State<Arc<HttpApiState>>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    const HEADER_SIZE: usize = 42 + 42 + 42 + 64 + 1; // 191 bytes

    if body.len() < HEADER_SIZE + 100 {
        return (StatusCode::BAD_REQUEST, Json(SubmitOrderResponse {
            success: false,
            order_id: None,
            status: None,
            error: Some("Request too small for binary format".into()),
        }));
    }

    // Parse fixed-size header fields
    let input_mint = String::from_utf8_lossy(&body[0..42]).trim_end_matches('\0').to_string();
    let output_mint = String::from_utf8_lossy(&body[42..84]).trim_end_matches('\0').to_string();
    let owner = String::from_utf8_lossy(&body[84..126]).trim_end_matches('\0').to_string();
    let commitment_hex = String::from_utf8_lossy(&body[126..190]).trim_end_matches('\0').to_string();
    let order_type = body[190];
    let ciphertext = body[HEADER_SIZE..].to_vec();

    let order_id = uuid::Uuid::new_v4().to_string();

    // Clone fields needed for OrderStore before they move into process_order
    let input_mint_clone = input_mint.clone();
    let output_mint_clone = output_mint.clone();
    let owner_clone = owner.clone();

    match process_order(
        &state,
        order_id.clone(),
        ciphertext,
        input_mint,
        output_mint,
        owner,
        commitment_hex,
        order_type,
        None, // user_public_key not supported in binary v1
        None, // commitment_nonce
    ).await {
        Ok(_msg) => {
            // Phase 2: Insert order metadata into the OrderStore
            state.order_store.insert(super::order_store::OrderMeta {
                id: order_id.clone(),
                input_mint: input_mint_clone,
                output_mint: output_mint_clone,
                owner: owner_clone,
                status: super::order_store::OrderStatus::Pending,
                order_type,
                created_at: super::order_store::now_ms(),
                nonce: 0,
                encryption_epoch: 1,
                matched_at: None,
                match_id: None,
                fill_amount: None,
                clearing_price: None,
                fully_filled: None,
                settled_at: None,
                tx_hash: None,
                cancel_reason: None,
                post_only_rejected: None,
                encrypted_fill: None,
            });

            (StatusCode::OK, Json(SubmitOrderResponse {
                success: true,
                order_id: Some(order_id),
                status: Some("pending".into()),
                error: None,
            }))
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(SubmitOrderResponse {
            success: false,
            order_id: None,
            status: None,
            error: Some(e),
        })),
    }
}

// ============================================================
// GET /health
// ============================================================

pub async fn health_check(
    State(state): State<Arc<HttpApiState>>,
) -> Json<HealthResponse> {
    let ready = state.health.is_ready();
    let live = state.health.is_live();
    let details = state.health.to_json();

    Json(HealthResponse {
        status: if ready && live { "ok".into() } else { "degraded".into() },
        ready,
        live,
        version: env!("CARGO_PKG_VERSION").to_string(),
        details: Some(details),
    })
}

// ============================================================
// GET /fhe/public-key
// ============================================================

pub async fn get_public_key(
    State(state): State<Arc<HttpApiState>>,
) -> Json<PublicKeyResponse> {
    let coprocessor = state.coprocessor_state.read().await;

    let pk_bytes = coprocessor.fhe_compat_keys.public_key_bytes();
    let pk_base64 = BASE64.encode(pk_bytes);

    let simd_pk_base64 = coprocessor.fhe_compat_keys_simd
        .as_ref()
        .map(|k| BASE64.encode(k.public_key_bytes()));

    let num_buckets = {
        let batch = state.batch_state.read().await;
        batch.matcher.stats().num_buckets as u32
    };

    Json(PublicKeyResponse {
        public_key: pk_base64,
        epoch: 1,
        simd_public_key: simd_pk_base64,
        num_buckets: Some(num_buckets),
    })
}

// ============================================================
// GET /stats — basic statistics
// ============================================================

pub async fn get_stats(
    State(state): State<Arc<HttpApiState>>,
) -> Json<serde_json::Value> {
    let batch = state.batch_state.read().await;
    let queue_depth = state.ingestion_queue.queue_depth();

    Json(serde_json::json!({
        "success": true,
        "pending": batch.pending_orders + queue_depth as u64,
        "totalOrders": batch.total_orders_queued,
        "totalClearings": batch.total_clearings,
        "activePairs": batch.matcher.active_pairs().len(),
        "uptime": state.health.uptime_secs(),
        "orderStore": state.order_store.stats(),
    }))
}

// ============================================================
// GET /metrics/batch — batch orchestrator timing
// ============================================================

pub async fn get_batch_metrics(
    State(state): State<Arc<HttpApiState>>,
) -> Json<serde_json::Value> {
    match state.batch_orchestrator.last_timing().await {
        Some(timing) => Json(serde_json::json!({
            "success": true,
            "timing": timing,
        })),
        None => Json(serde_json::json!({
            "success": true,
            "timing": null,
            "message": "No batch cycle completed yet",
        })),
    }
}

// ============================================================
// Shared order processing logic
// ============================================================

/// Process an incoming order: detect wire format, parse/decrypt as needed,
/// and stage into the lock-free ingestion queue.
///
/// This is the core logic shared between JSON and binary HTTP handlers,
/// and also used by the binary WebSocket handler (Phase 4).
/// It mirrors `process_streamed_order` in main.rs but returns a Result
/// instead of a proto response type.
pub(crate) async fn process_order(
    state: &HttpApiState,
    order_id: String,
    ciphertext: Vec<u8>,
    input_mint: String,
    output_mint: String,
    owner: String,
    _commitment_hex: String,
    order_type_u8: u8,
    user_public_key_b64: Option<String>,
    commitment_nonce_hex: Option<String>,
) -> Result<String, String> {
    use fhe_dex_coprocessor::heongpu::{
        self as heongpu_mod,
        StagedOrder, StagedOrderType,
    };

    // Validate basics
    if ciphertext.is_empty() {
        return Err("Empty ciphertext".into());
    }
    if ciphertext.len() > 16 * 1024 * 1024 {
        return Err("Ciphertext exceeds 16MB limit".into());
    }
    if input_mint.is_empty() || output_mint.is_empty() || owner.is_empty() {
        return Err("Missing required fields (inputMint, outputMint, owner)".into());
    }

    // Decode optional fields
    let user_pk = user_public_key_b64
        .and_then(|b64| BASE64.decode(&b64).ok())
        .filter(|pk| !pk.is_empty());

    let commitment_nonce: Option<Vec<u8>> = commitment_nonce_hex
        .and_then(|h| hex::decode(&h).ok());

    // Detect wire format: BFV2 = oblivious insertion, BFV1 = legacy
    let is_v2 = ciphertext.len() > 12 && &ciphertext[8..12] == b"BFV2";

    if is_v2 {
        // === Oblivious insertion path (Gap Step 1) ===
        let bit_widths = state.coprocessor_state.read().await.simd_q_prime_bit_widths.clone();
        let parsed = heongpu_mod::ciphertext_bridge::parse_wire_v2_cpu(
            &ciphertext,
            &bit_widths,
        ).map_err(|e| format!("V2 parse failed: {}", e))?;

        state.ingestion_queue.stage_order(StagedOrder {
            order_id: order_id.clone(),
            order_type: StagedOrderType::V2 {
                parsed,
                input_mint,
                output_mint,
            },
            user_public_key: user_pk,
            metadata: None,
        });

        info!("[HTTP] Order {} accepted (oblivious SIMD, {} bytes)", order_id, ciphertext.len());
        return Ok("Accepted (oblivious SIMD)".into());
    }

    // === Legacy V1 path: deferred FHE processing ===
    //
    // Stage the raw ciphertext immediately (microseconds). FHE decrypt + re-encrypt
    // happens during drain_into_matcher() in the batch processing phase, using rayon
    // parallelism across all available CPU cores.
    let ct_len = ciphertext.len();
    state.ingestion_queue.stage_order(StagedOrder {
        order_id: order_id.clone(),
        order_type: StagedOrderType::RawV1 {
            raw_ciphertext: ciphertext,
            input_mint,
            output_mint,
            owner,
            order_type_u8,
            commitment_nonce,
        },
        user_public_key: user_pk,
        metadata: None, // proof data computed during drain phase
    });

    info!("[HTTP] Order {} staged (deferred V1, {} bytes)", order_id, ct_len);
    Ok("Accepted (deferred V1)".into())
}

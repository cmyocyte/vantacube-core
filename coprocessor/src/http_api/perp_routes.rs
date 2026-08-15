//! Axum handlers for perpetual futures REST API.
//!
//! All handlers extract `State(Arc<HttpApiState>)` and interact with:
//! - `perp_managers` (PerpPositionManager) for FHE position operations
//! - `perp_store` (PerpStore) for metadata storage
//! - `mark_price_oracle` for current mark prices
//!
//! **Critical**: Never hold `perp_managers.write()` across an EVM call.
//! Acquire lock → do PerpPositionManager op → drop lock → then do async EVM.

use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde::Deserialize;
use std::sync::Arc;
use tracing::{info, warn};
use uuid::Uuid;

use super::HttpApiState;
use super::perp_store::{PerpPositionMeta, PerpStatus, TriggerType};
use super::perp_types::*;

#[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
use crate::heongpu::PerpSide;

/// Plaintext modulus for BFV SIMD context (same as perp_engine::PLAIN_MODULUS).
const BFV_SIMD_PLAIN_MODULUS: u64 = 786_433;

// ============================================================
// POST /perp/open
// ============================================================

pub async fn open_position_handler(
    State(state): State<Arc<HttpApiState>>,
    Json(req): Json<OpenPositionRequest>,
) -> impl IntoResponse {
    // Determine if this is an encrypted or plaintext submission
    // Three paths: BFVS (blind bridge, no decryption), BFVP (decrypt), plaintext

    // Detect BFVS blind path early — needs separate flow through PerpPositionManager
    let is_bfvs = req.encrypted_order.as_ref().map(|b64| {
        BASE64.decode(b64).ok().map(|bytes| bytes.len() >= 4 && &bytes[0..4] == b"BFVS").unwrap_or(false)
    }).unwrap_or(false);

    if is_bfvs {
        // ============================================================
        // BLIND PATH (BFVS): Bridge to HEonGPU WITHOUT decryption
        // ============================================================
        return open_position_blind_path(state, req).await;
    }

    let (owner, market, side_u32, size, entry_price, collateral, is_encrypted) =
        if let Some(ref encrypted_b64) = req.encrypted_order {
            // BFVP path: decode and decrypt server-side
            let wire_bytes = match BASE64.decode(encrypted_b64) {
                Ok(b) => b,
                Err(e) => {
                    return (StatusCode::BAD_REQUEST, Json(OpenPositionResponse {
                        success: false, position_id: None, slot_index: None, tx_hash: None,
                        bracket_order_ids: None, error: Some(format!("Invalid base64 in encryptedOrder: {}", e)),
                    }));
                }
            };

            // Decrypt using coprocessor's FHE keys
            let decrypted = {
                let cs = state.coprocessor_state.read().await;
                match cs.fhe_compat_keys.decrypt_perp_wire_format(&wire_bytes) {
                    Ok(v) => v,
                    Err(e) => {
                        return (StatusCode::BAD_REQUEST, Json(OpenPositionResponse {
                            success: false, position_id: None, slot_index: None, tx_hash: None,
                            bracket_order_ids: None, error: Some(format!("BFVP decryption failed: {}", e)),
                        }));
                    }
                }
            };

            info!(
                "[Perp] Decrypted encrypted perp order: market={}, side={}, size={}, price={}, collateral={}",
                decrypted.market, decrypted.side, decrypted.size, decrypted.entry_price, decrypted.collateral
            );

            (
                decrypted.owner,
                decrypted.market,
                decrypted.side as u32,
                decrypted.size,
                decrypted.entry_price,
                decrypted.collateral,
                true,
            )
        } else {
            // Plaintext path: validate required fields
            if req.owner.is_empty() || req.market.is_empty() {
                return (StatusCode::BAD_REQUEST, Json(OpenPositionResponse {
                    success: false, position_id: None, slot_index: None, tx_hash: None,
                    bracket_order_ids: None, error: Some("Missing required fields: owner, market".to_string()),
                }));
            }
            if req.side > 1 {
                return (StatusCode::BAD_REQUEST, Json(OpenPositionResponse {
                    success: false, position_id: None, slot_index: None, tx_hash: None,
                    bracket_order_ids: None, error: Some("side must be 0 (Long) or 1 (Short)".to_string()),
                }));
            }
            if req.size == 0 || req.collateral == 0 {
                return (StatusCode::BAD_REQUEST, Json(OpenPositionResponse {
                    success: false, position_id: None, slot_index: None, tx_hash: None,
                    bracket_order_ids: None, error: Some("size and collateral must be > 0".to_string()),
                }));
            }
            (req.owner.clone(), req.market.clone(), req.side, req.size, req.entry_price, req.collateral, false)
        };

    let position_id = Uuid::new_v4().to_string();
    let side_str = if side_u32 == 0 { "long" } else { "short" };

    // Reduce-only check: reject if no existing same-market position to reduce
    if req.reduce_only {
        let has_existing = state.perp_store.get_active_by_market(&market)
            .into_iter()
            .any(|p| p.owner.to_lowercase() == owner.to_lowercase());
        if !has_existing {
            return (StatusCode::BAD_REQUEST, Json(OpenPositionResponse {
                success: false, position_id: None, slot_index: None, tx_hash: None,
                bracket_order_ids: None,
                error: Some("Reduce-only: no existing position to reduce".to_string()),
            }));
        }
    }

    // Open on PerpPositionManager (in-process, no gRPC hop)
    let slot_index = {
        #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
        {
            let side = if side_u32 == 0 { PerpSide::Long } else { PerpSide::Short };
            let mut managers = state.perp_managers.write().await;
            let manager = managers.entry(market.clone()).or_insert_with(|| {
                crate::heongpu::PerpPositionManager::new_plaintext_only(
                    &market, 500, 0, // 5% maintenance margin, mark price updated by oracle
                )
            });
            match manager.open_position(
                position_id.clone(), owner.clone(), side,
                size, entry_price, collateral,
            ) {
                Some(slot) => slot as u32,
                None => {
                    return (StatusCode::INTERNAL_SERVER_ERROR, Json(OpenPositionResponse {
                        success: false, position_id: None, slot_index: None, tx_hash: None,
                        bracket_order_ids: None, error: Some("Failed to allocate SIMD slot".to_string()),
                    }));
                }
            }
        }
        #[cfg(not(all(feature = "heongpu", not(feature = "tfhe-backend"))))]
        { 0u32 }
    };
    // Lock dropped here — safe to do EVM call now

    // TODO: EVM lockCollateral call when PerpVault is configured
    let tx_hash: Option<String> = None;

    // Decode user public key if provided (for per-user encrypted PnL)
    let user_pk_bytes = req.user_public_key.as_ref().and_then(|pk_b64| {
        BASE64.decode(pk_b64).ok()
    });

    // Persist to PerpStore
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    state.perp_store.insert(PerpPositionMeta {
        position_id: position_id.clone(),
        owner: owner.clone(),
        market: market.clone(),
        side: side_str.to_string(),
        size,
        entry_price,
        collateral,
        slot_index,
        status: PerpStatus::Active,
        created_at: now,
        closed_at: None,
        close_price: None,
        pnl_amount: None,
        is_profit: None,
        returned_collateral: None,
        tx_hash: tx_hash.clone(),
        user_public_key: user_pk_bytes,
        encrypted_pnl: None,
        encrypted_returned: None,
        is_encrypted: if is_encrypted { Some(true) } else { None },
    });

    info!(
        "[Perp] Opened {} {} position {} for {} (size={}, entry={}, collateral={}, slot={}, encrypted={})",
        market, side_str, position_id, owner, size, entry_price, collateral, slot_index, is_encrypted
    );

    // Bracket orders: create TP and SL conditionals atomically (OCO linked)
    let mut bracket_ids: Vec<String> = Vec::new();

    // Take-profit
    let tp_id = if let Some(ref enc_tp) = req.encrypted_tp_price {
        if let Ok(bytes) = BASE64.decode(enc_tp) {
            if bytes.len() >= 24 {
                Some(state.perp_store.add_conditional_order_encrypted(
                    &position_id, &owner, &market, TriggerType::TakeProfit, bytes,
                ))
            } else { None }
        } else { None }
    } else if let Some(tp) = req.tp_price {
        if tp > 0 {
            Some(state.perp_store.add_conditional_order(
                &position_id, &owner, &market, TriggerType::TakeProfit, tp,
            ))
        } else { None }
    } else { None };

    // Stop-loss
    let sl_id = if let Some(ref enc_sl) = req.encrypted_sl_price {
        if let Ok(bytes) = BASE64.decode(enc_sl) {
            if bytes.len() >= 24 {
                Some(state.perp_store.add_conditional_order_encrypted(
                    &position_id, &owner, &market, TriggerType::StopLoss, bytes,
                ))
            } else { None }
        } else { None }
    } else if let Some(sl) = req.sl_price {
        if sl > 0 {
            Some(state.perp_store.add_conditional_order(
                &position_id, &owner, &market, TriggerType::StopLoss, sl,
            ))
        } else { None }
    } else { None };

    // Link TP and SL as OCO pair
    if let (Some(ref tp), Some(ref sl)) = (&tp_id, &sl_id) {
        state.perp_store.link_conditional_orders(tp, sl);
        info!("[Perp] Bracket OCO linked: TP {} <-> SL {}", tp, sl);
    }
    if let Some(ref id) = tp_id { bracket_ids.push(id.clone()); }
    if let Some(ref id) = sl_id { bracket_ids.push(id.clone()); }

    (StatusCode::OK, Json(OpenPositionResponse {
        success: true,
        position_id: Some(position_id),
        slot_index: Some(slot_index),
        tx_hash,
        bracket_order_ids: if bracket_ids.is_empty() { None } else { Some(bracket_ids) },
        error: None,
    }))
}

/// BFVS blind path: bridge encrypted perp values to HEonGPU without decryption.
///
/// 1. Parse BFVS wire format → extract 3 BFV2 sub-ciphertexts
/// 2. Bridge each to HEonGPU via ciphertext_bridge (byte re-arrangement + GPU NTT)
/// 3. Decrypt shadow values via decrypt_bfv2_poly_scalar (single-node mode)
/// 4. Call open_position_blind() on PerpPositionManager
#[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
async fn open_position_blind_path(
    state: Arc<HttpApiState>,
    req: OpenPositionRequest,
) -> (StatusCode, Json<OpenPositionResponse>) {
    use crate::heongpu::ciphertext_bridge;

    let encrypted_b64 = match req.encrypted_order.as_ref() {
        Some(b) => b,
        None => return (StatusCode::BAD_REQUEST, Json(OpenPositionResponse {
            success: false, position_id: None, slot_index: None, tx_hash: None,
            bracket_order_ids: None, error: Some("Missing encryptedOrder for BFVS path".to_string()),
        })),
    };

    let wire_bytes = match BASE64.decode(encrypted_b64) {
        Ok(b) => b,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(OpenPositionResponse {
            success: false, position_id: None, slot_index: None, tx_hash: None,
            bracket_order_ids: None, error: Some(format!("Invalid base64: {}", e)),
        })),
    };

    // Parse BFVS envelope (extract metadata + 3 BFV2 sub-ciphertext slices)
    let parsed = match ciphertext_bridge::parse_bfvs_wire_format(&wire_bytes) {
        Ok(p) => p,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(OpenPositionResponse {
            success: false, position_id: None, slot_index: None, tx_hash: None,
            bracket_order_ids: None, error: Some(format!("BFVS parse error: {}", e)),
        })),
    };

    let owner = parsed.header.owner.clone();
    let market = parsed.header.market.clone();
    let side_u8 = parsed.header.side;
    let side_str = if side_u8 == 0 { "long" } else { "short" };

    // Decrypt shadow values using SIMD secret key (single-node mode)
    // In multi-node mode, this would use threshold peek instead
    let (shadow_size, shadow_entry_price, shadow_collateral) = {
        let cs = state.coprocessor_state.read().await;
        let simd_keys = match cs.fhe_compat_keys_simd.as_ref() {
            Some(k) => k,
            None => return (StatusCode::INTERNAL_SERVER_ERROR, Json(OpenPositionResponse {
                success: false, position_id: None, slot_index: None, tx_hash: None,
                error: Some("SIMD keys not initialized".to_string()),
            })),
        };

        let size = match simd_keys.decrypt_bfv2_poly_scalar(parsed.size_wire) {
            Ok(v) => v,
            Err(e) => return (StatusCode::BAD_REQUEST, Json(OpenPositionResponse {
                success: false, position_id: None, slot_index: None, tx_hash: None,
                error: Some(format!("Failed to decrypt size: {}", e)),
            })),
        };
        let entry_price = match simd_keys.decrypt_bfv2_poly_scalar(parsed.entry_price_wire) {
            Ok(v) => v,
            Err(e) => return (StatusCode::BAD_REQUEST, Json(OpenPositionResponse {
                success: false, position_id: None, slot_index: None, tx_hash: None,
                error: Some(format!("Failed to decrypt entry_price: {}", e)),
            })),
        };
        let collateral = match simd_keys.decrypt_bfv2_poly_scalar(parsed.collateral_wire) {
            Ok(v) => v,
            Err(e) => return (StatusCode::BAD_REQUEST, Json(OpenPositionResponse {
                success: false, position_id: None, slot_index: None, tx_hash: None,
                error: Some(format!("Failed to decrypt collateral: {}", e)),
            })),
        };

        // Un-sign the shadow size: client encodes short size as `p - size` (signed-size
        // encoding). The shadow needs the unsigned value for health check (required_margin
        // = size × mark_price × margin_bps / 10000). If size > p/2, it was negated.
        let actual_size = if side_u8 == 1 && size > BFV_SIMD_PLAIN_MODULUS / 2 {
            BFV_SIMD_PLAIN_MODULUS - size
        } else {
            size
        };

        (actual_size, entry_price, collateral)
    };

    info!(
        "[Perp] BFVS blind path: market={}, side={}, shadow_size={}, shadow_price={}, shadow_collateral={}",
        market, side_str, shadow_size, shadow_entry_price, shadow_collateral
    );

    // Bridge to HEonGPU (NO decryption — byte re-arrangement + GPU NTT)
    let (enc_size, enc_entry_price, enc_collateral) = {
        let cs = state.coprocessor_state.read().await;
        let simd_ctx = cs.simd_ctx.clone();
        let bit_widths = cs.simd_q_prime_bit_widths.clone();
        drop(cs); // release read lock before GPU bridge

        match ciphertext_bridge::bridge_bfvs_to_heongpu(&wire_bytes, simd_ctx, &bit_widths) {
            Ok((s, p, c, _header)) => (s, p, c),
            Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(OpenPositionResponse {
                success: false, position_id: None, slot_index: None, tx_hash: None,
                error: Some(format!("BFVS bridge failed: {}", e)),
            })),
        }
    };

    // Open on PerpPositionManager using blind path
    let position_id = Uuid::new_v4().to_string();
    let slot_index = {
        let side = if side_u8 == 0 { PerpSide::Long } else { PerpSide::Short };
        let mut managers = state.perp_managers.write().await;
        let manager = managers.entry(market.clone()).or_insert_with(|| {
            crate::heongpu::PerpPositionManager::new_plaintext_only(
                &market, 500, 0,
            )
        });
        match manager.open_position_blind(
            position_id.clone(), owner.clone(), side,
            &enc_size, &enc_entry_price, &enc_collateral,
            shadow_size, shadow_entry_price, shadow_collateral,
        ) {
            Ok(slot) => slot as u32,
            Err(e) => {
                return (StatusCode::INTERNAL_SERVER_ERROR, Json(OpenPositionResponse {
                    success: false, position_id: None, slot_index: None, tx_hash: None,
                    bracket_order_ids: None, error: Some(format!("Failed to open blind position: {}", e)),
                }));
            }
        }
    };

    // Decode user public key if provided
    let user_pk_bytes = req.user_public_key.as_ref().and_then(|pk_b64| {
        BASE64.decode(pk_b64).ok()
    });

    // Persist to PerpStore
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    state.perp_store.insert(PerpPositionMeta {
        position_id: position_id.clone(),
        owner: owner.clone(),
        market: market.clone(),
        side: side_str.to_string(),
        size: shadow_size,
        entry_price: shadow_entry_price,
        collateral: shadow_collateral,
        slot_index,
        status: PerpStatus::Active,
        created_at: now,
        closed_at: None,
        close_price: None,
        pnl_amount: None,
        is_profit: None,
        returned_collateral: None,
        tx_hash: None,
        user_public_key: user_pk_bytes,
        encrypted_pnl: None,
        encrypted_returned: None,
        is_encrypted: Some(true),
    });

    info!(
        "[Perp] Opened BLIND {} {} position {} for {} (shadow: size={}, entry={}, collateral={}, slot={})",
        market, side_str, position_id, owner, shadow_size, shadow_entry_price, shadow_collateral, slot_index
    );

    (StatusCode::OK, Json(OpenPositionResponse {
        success: true,
        position_id: Some(position_id),
        slot_index: Some(slot_index),
        tx_hash: None,
        bracket_order_ids: None, // BFVS blind path doesn't support bracket orders yet
        error: None,
    }))
}

/// Fallback for non-heongpu builds — BFVS path is GPU-only.
#[cfg(not(all(feature = "heongpu", not(feature = "tfhe-backend"))))]
async fn open_position_blind_path(
    _state: Arc<HttpApiState>,
    _req: OpenPositionRequest,
) -> (StatusCode, Json<OpenPositionResponse>) {
    (StatusCode::NOT_IMPLEMENTED, Json(OpenPositionResponse {
        success: false,
        position_id: None,
        slot_index: None,
        tx_hash: None,
        bracket_order_ids: None,
        error: Some("BFVS blind path requires GPU (heongpu feature)".to_string()),
    }))
}

// ============================================================
// POST /perp/close
// ============================================================

pub async fn close_position_handler(
    State(state): State<Arc<HttpApiState>>,
    Json(req): Json<ClosePositionRequest>,
) -> impl IntoResponse {
    if req.position_id.is_empty() || req.market.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(ClosePositionResponse {
            success: false, position_id: None, pnl_amount: None, is_profit: None,
            returned_collateral: None, tx_hash: None,
            error: Some("Missing required fields: positionId, market".to_string()),
        }));
    }

    // Verify position exists and is active
    let pos = match state.perp_store.get(&req.position_id) {
        Some(p) => p,
        None => return (StatusCode::NOT_FOUND, Json(ClosePositionResponse {
            success: false, position_id: None, pnl_amount: None, is_profit: None,
            returned_collateral: None, tx_hash: None,
            error: Some("Position not found".to_string()),
        })),
    };

    if pos.status != PerpStatus::Active {
        return (StatusCode::BAD_REQUEST, Json(ClosePositionResponse {
            success: false, position_id: None, pnl_amount: None, is_profit: None,
            returned_collateral: None, tx_hash: None,
            error: Some("Position is not active".to_string()),
        }));
    }

    // Verify ownership
    if !req.owner.is_empty() && req.owner.to_lowercase() != pos.owner.to_lowercase() {
        return (StatusCode::FORBIDDEN, Json(ClosePositionResponse {
            success: false, position_id: None, pnl_amount: None, is_profit: None,
            returned_collateral: None, tx_hash: None,
            error: Some("Not position owner".to_string()),
        }));
    }

    // Close on PerpPositionManager
    // For encrypted (BFVS) positions, use homomorphic PnL computation.
    // Clone SIMD SK before acquiring perp_managers write lock (lock ordering).
    #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
    let simd_sk = {
        let cs = state.coprocessor_state.read().await;
        cs.simd_secret_key.clone()
    };

    let close_result = {
        #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
        {
            let mut managers = state.perp_managers.write().await;
            match managers.get_mut(&req.market) {
                Some(manager) => {
                    if pos.is_encrypted == Some(true) && manager.has_encrypted_pnl() {
                        // Encrypted PnL path: compute (entry - mark) * size homomorphically
                        match manager.close_position_with_encrypted_pnl(&req.position_id, &simd_sk) {
                            Ok(r) => Some(r),
                            Err(e) => {
                                warn!("[Perp] Encrypted PnL failed, falling back to plaintext: {}", e);
                                manager.close_position(&req.position_id)
                            }
                        }
                    } else {
                        // Plaintext PnL path
                        manager.close_position(&req.position_id)
                    }
                }
                None => None,
            }
        }
        #[cfg(not(all(feature = "heongpu", not(feature = "tfhe-backend"))))]
        { None::<()> }
    };

    #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
    let (pnl_amount, is_profit, returned_collateral) = match close_result {
        Some(r) => (r.pnl_amount, r.is_profit, r.returned_collateral),
        None => {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(ClosePositionResponse {
                success: false, position_id: None, pnl_amount: None, is_profit: None,
                returned_collateral: None, tx_hash: None,
                error: Some("Failed to close position on engine".to_string()),
            }));
        }
    };

    #[cfg(not(all(feature = "heongpu", not(feature = "tfhe-backend"))))]
    let (pnl_amount, is_profit, returned_collateral) = (0u64, true, pos.collateral);

    // Get current mark price for close_price
    let close_price = state.mark_price_oracle.get_price_ticks(&req.market).await.unwrap_or(0);

    // TODO: EVM settlePosition call when PerpVault is configured
    let tx_hash: Option<String> = None;

    // Update PerpStore
    state.perp_store.close_position(
        &req.position_id, close_price, pnl_amount, is_profit, returned_collateral, tx_hash.clone(),
    );

    // Queue per-user encrypted PnL if the user provided a BFV public key at open time
    if let Some(ref user_pk) = pos.user_public_key {
        if !user_pk.is_empty() {
            use super::encryption_worker::PerpEncryptionTask;
            state.encryption_worker.queue_perp_close(vec![PerpEncryptionTask {
                position_id: req.position_id.clone(),
                owner: pos.owner.to_lowercase(),
                user_pk_bytes: user_pk.clone(),
                pnl_amount,
                returned_collateral,
            }]);
        }
    }

    info!(
        "[Perp] Closed position {} — pnl={} profit={} returned={}",
        req.position_id, pnl_amount, is_profit, returned_collateral
    );

    (StatusCode::OK, Json(ClosePositionResponse {
        success: true,
        position_id: Some(req.position_id),
        pnl_amount: Some(pnl_amount),
        is_profit: Some(is_profit),
        returned_collateral: Some(returned_collateral),
        tx_hash,
        error: None,
    }))
}

// ============================================================
// POST /perp/add-collateral
// ============================================================

pub async fn add_collateral_handler(
    State(state): State<Arc<HttpApiState>>,
    Json(req): Json<AddCollateralRequest>,
) -> impl IntoResponse {
    if req.position_id.is_empty() || req.amount == 0 {
        return (StatusCode::BAD_REQUEST, Json(AddCollateralResponse {
            success: false, new_collateral: None,
            error: Some("Missing required fields: positionId, amount".to_string()),
        }));
    }

    let pos = match state.perp_store.get(&req.position_id) {
        Some(p) => p,
        None => return (StatusCode::NOT_FOUND, Json(AddCollateralResponse {
            success: false, new_collateral: None,
            error: Some("Position not found".to_string()),
        })),
    };

    if pos.status != PerpStatus::Active {
        return (StatusCode::BAD_REQUEST, Json(AddCollateralResponse {
            success: false, new_collateral: None,
            error: Some("Position is not active".to_string()),
        }));
    }

    let new_collateral = pos.collateral + req.amount;
    state.perp_store.update_collateral(&req.position_id, new_collateral);

    (StatusCode::OK, Json(AddCollateralResponse {
        success: true,
        new_collateral: Some(new_collateral),
        error: None,
    }))
}

// ============================================================
// GET /perp/position/{id}
// ============================================================

pub async fn get_position_handler(
    State(state): State<Arc<HttpApiState>>,
    Path(position_id): Path<String>,
) -> impl IntoResponse {
    match state.perp_store.get(&position_id) {
        Some(pos) => (StatusCode::OK, Json(serde_json::json!({
            "success": true,
            "position": pos,
        }))),
        None => (StatusCode::NOT_FOUND, Json(serde_json::json!({
            "success": false,
            "error": "Position not found",
        }))),
    }
}

// ============================================================
// GET /perp/positions/{address}
// ============================================================

pub async fn get_user_positions_handler(
    State(state): State<Arc<HttpApiState>>,
    Path(address): Path<String>,
) -> impl IntoResponse {
    let positions = state.perp_store.get_by_owner(&address);
    Json(serde_json::json!({
        "success": true,
        "positions": positions,
    }))
}

// ============================================================
// GET /perp/market/{market}
// ============================================================

pub async fn get_market_info_handler(
    State(state): State<Arc<HttpApiState>>,
    Path(market): Path<String>,
) -> impl IntoResponse {
    let mark_price = state.mark_price_oracle.get_price(&market).await;
    let mark_price_ticks = state.mark_price_oracle.get_price_ticks(&market).await;
    let active_count = state.perp_store.active_count(Some(&market));
    let funding = state.perp_store.get_funding_history(&market, 1);
    let last_funding = funding.first().map(|f| FundingRateInfo {
        rate_bps: f.rate_bps,
        long_size: f.long_size,
        short_size: f.short_size,
        applied_at: f.applied_at,
    });

    Json(MarketInfoResponse {
        success: true,
        market,
        mark_price,
        mark_price_ticks,
        open_interest: active_count,
        last_funding_rate: last_funding,
    })
}

// ============================================================
// POST /perp/stop-loss
// ============================================================

pub async fn stop_loss_handler(
    State(state): State<Arc<HttpApiState>>,
    Json(req): Json<ConditionalOrderRequest>,
) -> impl IntoResponse {
    conditional_order_handler(state, req, TriggerType::StopLoss).await
}

// ============================================================
// POST /perp/take-profit
// ============================================================

pub async fn take_profit_handler(
    State(state): State<Arc<HttpApiState>>,
    Json(req): Json<ConditionalOrderRequest>,
) -> impl IntoResponse {
    conditional_order_handler(state, req, TriggerType::TakeProfit).await
}

async fn conditional_order_handler(
    state: Arc<HttpApiState>,
    req: ConditionalOrderRequest,
    trigger_type: TriggerType,
) -> impl IntoResponse {
    let has_encrypted = req.encrypted_trigger_price.is_some();

    // Must have either plaintext trigger or encrypted trigger
    if req.position_id.is_empty() || (!has_encrypted && req.trigger_price == 0) {
        return (StatusCode::BAD_REQUEST, Json(ConditionalOrderResponse {
            success: false, id: None, trigger_type: None, is_encrypted: None,
            error: Some("Missing required fields: positionId, triggerPrice or encryptedTriggerPrice".to_string()),
        }));
    }

    let pos = match state.perp_store.get(&req.position_id) {
        Some(p) if p.status == PerpStatus::Active => p,
        _ => return (StatusCode::NOT_FOUND, Json(ConditionalOrderResponse {
            success: false, id: None, trigger_type: None, is_encrypted: None,
            error: Some("Active position not found".to_string()),
        })),
    };

    let trigger_name = match trigger_type {
        TriggerType::StopLoss => "stop_loss",
        TriggerType::TakeProfit => "take_profit",
    };

    let id = if let Some(ref encrypted_b64) = req.encrypted_trigger_price {
        // Encrypted path: decode base64, validate BFV1 header, store encrypted bytes
        let encrypted_bytes = match BASE64.decode(encrypted_b64) {
            Ok(b) => b,
            Err(e) => return (StatusCode::BAD_REQUEST, Json(ConditionalOrderResponse {
                success: false, id: None, trigger_type: None, is_encrypted: None,
                error: Some(format!("Invalid base64 in encryptedTriggerPrice: {}", e)),
            })),
        };

        // Basic BFV1 wire format validation: [8B length][4B magic "BFV1"...]
        if encrypted_bytes.len() < 24 {
            return (StatusCode::BAD_REQUEST, Json(ConditionalOrderResponse {
                success: false, id: None, trigger_type: None, is_encrypted: None,
                error: Some("Encrypted trigger too short for BFV1 wire format".to_string()),
            }));
        }

        state.perp_store.add_conditional_order_encrypted(
            &req.position_id, &pos.owner, &pos.market, trigger_type, encrypted_bytes,
        )
    } else {
        // Plaintext path (unchanged)
        state.perp_store.add_conditional_order(
            &req.position_id, &pos.owner, &pos.market, trigger_type, req.trigger_price,
        )
    };

    (StatusCode::OK, Json(ConditionalOrderResponse {
        success: true,
        id: Some(id),
        trigger_type: Some(trigger_name.to_string()),
        is_encrypted: if has_encrypted { Some(true) } else { None },
        error: None,
    }))
}

// ============================================================
// DELETE /perp/conditional/{id}
// ============================================================

pub async fn cancel_conditional_handler(
    State(state): State<Arc<HttpApiState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    use super::perp_store::ConditionalStatus;
    state.perp_store.update_conditional_order_status(&id, ConditionalStatus::Cancelled);
    Json(serde_json::json!({
        "success": true,
        "id": id,
        "status": "cancelled",
    }))
}

// ============================================================
// GET /perp/conditionals/{positionId}
// ============================================================

pub async fn get_conditionals_handler(
    State(state): State<Arc<HttpApiState>>,
    Path(position_id): Path<String>,
) -> impl IntoResponse {
    let orders = state.perp_store.get_conditional_orders_for_position(&position_id);
    Json(serde_json::json!({
        "success": true,
        "orders": orders,
    }))
}

// ============================================================
// GET /perp/funding/{market}
// ============================================================

#[derive(Debug, Deserialize)]
pub struct FundingQuery {
    pub limit: Option<usize>,
}

pub async fn funding_history_handler(
    State(state): State<Arc<HttpApiState>>,
    Path(market): Path<String>,
    Query(query): Query<FundingQuery>,
) -> impl IntoResponse {
    let limit = query.limit.unwrap_or(24);
    let history = state.perp_store.get_funding_history(&market, limit);
    let info: Vec<FundingRateInfo> = history.iter().map(|f| FundingRateInfo {
        rate_bps: f.rate_bps,
        long_size: f.long_size,
        short_size: f.short_size,
        applied_at: f.applied_at,
    }).collect();

    Json(FundingHistoryResponse {
        success: true,
        history: info,
    })
}

// ============================================================
// GET /perp/leaderboard
// ============================================================

#[derive(Debug, Deserialize)]
pub struct LeaderboardQuery {
    pub limit: Option<usize>,
}

/// Public PnL leaderboard — ranked by cumulative net realized PnL.
///
/// **Privacy property:** This endpoint reveals only aggregate realized PnL per
/// address (total profit, total loss, net PnL, win rate). It does NOT reveal:
/// - Current open positions or their sizes
/// - Entry prices or leverage ratios
/// - Stop-loss or take-profit trigger levels
/// - Whether positions are encrypted (BFVS) or plaintext
///
/// Knowing a trader's cumulative PnL provides no information about their
/// current exposure, because PnL is computed homomorphically and only the
/// scalar result (not the encrypted operands) feeds into the leaderboard.
pub async fn leaderboard_handler(
    State(state): State<Arc<HttpApiState>>,
    Query(query): Query<LeaderboardQuery>,
) -> impl IntoResponse {
    let limit = query.limit.unwrap_or(100);
    let entries = state.perp_store.get_leaderboard(limit);
    let total = state.perp_store.leaderboard_size();

    Json(LeaderboardResponse {
        success: true,
        entries,
        total_traders: total,
    })
}

// ============================================================
// GET /perp/leaderboard/{address}
// ============================================================

pub async fn leaderboard_entry_handler(
    State(state): State<Arc<HttpApiState>>,
    Path(address): Path<String>,
) -> impl IntoResponse {
    match state.perp_store.get_leaderboard_entry(&address) {
        Some(entry) => (StatusCode::OK, Json(serde_json::json!({
            "success": true,
            "entry": entry,
        }))),
        None => (StatusCode::NOT_FOUND, Json(serde_json::json!({
            "success": false,
            "error": "No trading history for this address",
        }))),
    }
}

// ============================================================
// POST /perp/trailing-stop
// ============================================================

pub async fn trailing_stop_handler(
    State(state): State<Arc<HttpApiState>>,
    Json(req): Json<TrailingStopRequest>,
) -> impl IntoResponse {
    // Validate position exists and is active
    let pos = match state.perp_store.get(&req.position_id) {
        Some(p) if p.status == PerpStatus::Active => p,
        _ => {
            return (StatusCode::NOT_FOUND, Json(ConditionalOrderResponse {
                success: false,
                id: None,
                trigger_type: None,
                is_encrypted: None,
                error: Some("Position not found or not active".into()),
            }));
        }
    };

    // Owner check
    let owner = req.owner.as_deref().unwrap_or(&pos.owner);
    if owner.to_lowercase() != pos.owner.to_lowercase() {
        return (StatusCode::FORBIDDEN, Json(ConditionalOrderResponse {
            success: false,
            id: None,
            trigger_type: None,
            is_encrypted: None,
            error: Some("Owner mismatch".into()),
        }));
    }

    // Get current mark price for initial peak/trough
    let mark_ticks = state.mark_price_oracle.get_price_ticks(&pos.market).await.unwrap_or(pos.entry_price);

    // Resolve trail distance (plaintext or encrypted)
    let (trail_distance, is_encrypted) = if let Some(ref enc_b64) = req.encrypted_trail_distance {
        // Transient decrypt to get initial trigger, store encrypted bytes for re-decrypt
        let bytes = match BASE64.decode(enc_b64) {
            Ok(b) => b,
            Err(_) => {
                return (StatusCode::BAD_REQUEST, Json(ConditionalOrderResponse {
                    success: false, id: None, trigger_type: None, is_encrypted: None,
                    error: Some("Invalid base64 for encrypted trail distance".into()),
                }));
            }
        };
        let cs = state.coprocessor_state.read().await;
        match cs.fhe_compat_keys.as_ref() {
            Some(keys) => match keys.decrypt_wire_format(&bytes) {
                Ok(val) => (val, true),
                Err(e) => {
                    return (StatusCode::BAD_REQUEST, Json(ConditionalOrderResponse {
                        success: false, id: None, trigger_type: None, is_encrypted: None,
                        error: Some(format!("Failed to decrypt trail distance: {}", e)),
                    }));
                }
            },
            None => {
                return (StatusCode::SERVICE_UNAVAILABLE, Json(ConditionalOrderResponse {
                    success: false, id: None, trigger_type: None, is_encrypted: None,
                    error: Some("FHE keys not available".into()),
                }));
            }
        }
    } else {
        if req.trail_distance == 0 {
            return (StatusCode::BAD_REQUEST, Json(ConditionalOrderResponse {
                success: false, id: None, trigger_type: None, is_encrypted: None,
                error: Some("trail_distance must be > 0".into()),
            }));
        }
        (req.trail_distance, false)
    };

    let id = state.perp_store.add_trailing_stop(
        &req.position_id, &pos.owner, &pos.market,
        trail_distance, mark_ticks, &pos.side,
    );

    info!(
        "[PerpRoutes] Trailing stop created: {} for position {} (trail={}t, mark={}t, encrypted={})",
        id, req.position_id, trail_distance, mark_ticks, is_encrypted
    );

    (StatusCode::OK, Json(ConditionalOrderResponse {
        success: true,
        id: Some(id),
        trigger_type: Some("trailing_stop".into()),
        is_encrypted: Some(is_encrypted),
        error: None,
    }))
}

// ============================================================
// POST /perp/twap
// ============================================================

pub async fn twap_order_handler(
    State(state): State<Arc<HttpApiState>>,
    Json(req): Json<TwapOrderRequest>,
) -> impl IntoResponse {
    // Validate params
    if req.num_slices < 2 || req.num_slices > 100 {
        return (StatusCode::BAD_REQUEST, Json(TwapOrderResponse {
            success: false, twap_id: None, num_slices: None,
            slice_interval_secs: None,
            error: Some("num_slices must be 2-100".into()),
        }));
    }
    if req.duration_secs < 10 {
        return (StatusCode::BAD_REQUEST, Json(TwapOrderResponse {
            success: false, twap_id: None, num_slices: None,
            slice_interval_secs: None,
            error: Some("duration_secs must be >= 10".into()),
        }));
    }
    if req.total_size == 0 || req.collateral == 0 {
        return (StatusCode::BAD_REQUEST, Json(TwapOrderResponse {
            success: false, twap_id: None, num_slices: None,
            slice_interval_secs: None,
            error: Some("total_size and collateral must be > 0".into()),
        }));
    }

    let side_str = if req.side == 0 { "long" } else { "short" };
    let collateral_per_slice = req.collateral / req.num_slices as u64;
    let interval_secs = if req.num_slices > 1 {
        req.duration_secs / (req.num_slices as u64 - 1)
    } else {
        req.duration_secs
    };

    let twap_id = state.perp_store.add_twap_order(
        &req.owner, &req.market, side_str,
        req.total_size, req.num_slices, req.duration_secs,
        collateral_per_slice,
    );

    info!(
        "[PerpRoutes] TWAP order created: {} ({} {} slices over {}s)",
        twap_id, side_str, req.num_slices, req.duration_secs
    );

    (StatusCode::OK, Json(TwapOrderResponse {
        success: true,
        twap_id: Some(twap_id),
        num_slices: Some(req.num_slices),
        slice_interval_secs: Some(interval_secs),
        error: None,
    }))
}

// ============================================================
// DELETE /perp/twap/{id}
// ============================================================

pub async fn cancel_twap_handler(
    State(state): State<Arc<HttpApiState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if state.perp_store.cancel_twap(&id) {
        info!("[PerpRoutes] TWAP order cancelled: {}", id);
        (StatusCode::OK, Json(SimpleResponse { success: true, error: None }))
    } else {
        (StatusCode::NOT_FOUND, Json(SimpleResponse {
            success: false,
            error: Some("TWAP order not found or not active".into()),
        }))
    }
}

// ============================================================
// GET /perp/twap/orders/{address}
// ============================================================

pub async fn get_twap_orders_handler(
    State(state): State<Arc<HttpApiState>>,
    Path(address): Path<String>,
) -> impl IntoResponse {
    let orders = state.perp_store.get_twap_orders_by_owner(&address);
    Json(serde_json::json!({
        "success": true,
        "orders": orders,
    }))
}

// ============================================================
// POST /perp/scaled
// ============================================================

pub async fn scaled_order_handler(
    State(state): State<Arc<HttpApiState>>,
    Json(req): Json<ScaledOrderRequest>,
) -> impl IntoResponse {
    // Validate params
    if req.num_orders < 2 || req.num_orders > 50 {
        return (StatusCode::BAD_REQUEST, Json(ScaledOrderResponse {
            success: false, position_ids: None, num_created: None,
            error: Some("num_orders must be 2-50".into()),
        }));
    }
    if req.price_low >= req.price_high {
        return (StatusCode::BAD_REQUEST, Json(ScaledOrderResponse {
            success: false, position_ids: None, num_created: None,
            error: Some("price_low must be < price_high".into()),
        }));
    }
    if req.total_size == 0 || req.collateral_per_order == 0 {
        return (StatusCode::BAD_REQUEST, Json(ScaledOrderResponse {
            success: false, position_ids: None, num_created: None,
            error: Some("total_size and collateral_per_order must be > 0".into()),
        }));
    }

    let side_str = if req.side == 0 { "long" } else { "short" };
    let n = req.num_orders as u64;
    let mut position_ids = Vec::new();

    for i in 0..req.num_orders {
        let entry_price = req.price_low + (i as u64) * (req.price_high - req.price_low) / (n - 1);
        let size = if i == req.num_orders - 1 {
            // Last slice gets remainder
            req.total_size - (req.total_size / n) * (n - 1)
        } else {
            req.total_size / n
        };

        let slot_index = state.perp_store.next_slot_index();

        let pos = PerpPositionMeta {
            position_id: Uuid::new_v4().to_string(),
            owner: req.owner.to_lowercase(),
            market: req.market.clone(),
            side: side_str.to_string(),
            size,
            entry_price,
            collateral: req.collateral_per_order,
            slot_index,
            status: PerpStatus::Active,
            created_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
            closed_at: None,
            close_price: None,
            pnl_amount: None,
            is_profit: None,
            returned_collateral: None,
            tx_hash: None,
            user_public_key: None,
            is_encrypted: Some(false),
        };

        let pid = pos.position_id.clone();

        // Open on engine if available
        #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
        {
            let mut managers = state.perp_managers.write().await;
            if let Some(manager) = managers.get_mut(&req.market) {
                let _ = manager.open_position(
                    pid.clone(),
                    req.owner.to_lowercase(),
                    if req.side == 0 { PerpSide::Long } else { PerpSide::Short },
                    size,
                    entry_price,
                    req.collateral_per_order,
                );
            }
        }

        state.perp_store.insert(pos);
        position_ids.push(pid);
    }

    info!(
        "[PerpRoutes] Scaled order: {} {} positions in {} [{}-{}t]",
        position_ids.len(), side_str, req.market, req.price_low, req.price_high
    );

    (StatusCode::OK, Json(ScaledOrderResponse {
        success: true,
        position_ids: Some(position_ids.clone()),
        num_created: Some(position_ids.len() as u32),
        error: None,
    }))
}

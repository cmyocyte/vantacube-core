//! REST endpoints for order queries and cancellation.
//!
//! - `GET /order/{id}` — Get order details by ID
//! - `GET /orders/{address}` — Get all orders for a user
//! - `DELETE /order/{id}` — Cancel a pending order

use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use std::sync::Arc;

use super::HttpApiState;

/// GET /order/{id} — Get order details
pub async fn get_order(
    Path(order_id): Path<String>,
    State(state): State<Arc<HttpApiState>>,
) -> impl IntoResponse {
    match state.order_store.get(&order_id) {
        Some(order) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "success": true,
                "order": order,
            })),
        ),
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "success": false,
                "error": "Order not found",
            })),
        ),
    }
}

/// GET /orders/{address} — Get all orders for a user
pub async fn get_user_orders(
    Path(address): Path<String>,
    State(state): State<Arc<HttpApiState>>,
) -> impl IntoResponse {
    let orders = state.order_store.get_by_owner(&address);
    Json(serde_json::json!({
        "success": true,
        "orders": orders,
        "count": orders.len(),
    }))
}

/// DELETE /order/{id} — Cancel a pending order
///
/// When `REQUIRE_EIP712_AUTH=true`, requires a JSON body with signature.
/// When auth is not required, works without a body (backward compatible).
pub async fn cancel_order(
    Path(order_id): Path<String>,
    State(state): State<Arc<HttpApiState>>,
    body: Option<Json<super::types::CancelOrderRequest>>,
) -> impl IntoResponse {
    // Phase 3: EIP-712 cancel signature verification
    if state.eip712_config.required {
        // Look up order owner for signature verification
        let owner = match state.order_store.get(&order_id) {
            Some(order) => order.owner.clone(),
            None => {
                return (
                    StatusCode::NOT_FOUND,
                    Json(serde_json::json!({
                        "success": false,
                        "error": "Order not found",
                    })),
                );
            }
        };

        let cancel_req = body.map(|b| b.0);
        match cancel_req {
            Some(req) if req.signature.is_some() => {
                let sig = req.signature.unwrap();
                let timestamp = req.timestamp.unwrap_or(0);
                if let Err(reason) = super::eip712_auth::verify_cancel_signature(
                    &order_id,
                    timestamp,
                    &sig,
                    &owner,
                    &state.eip712_config,
                ) {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(serde_json::json!({
                            "success": false,
                            "error": format!("Cancel auth failed: {}", reason),
                        })),
                    );
                }
            }
            _ => {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({
                        "success": false,
                        "error": "Cancel signature required when REQUIRE_EIP712_AUTH=true",
                    })),
                );
            }
        }
    }

    // Proceed with cancellation
    if state.order_store.cancel(&order_id) {
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "success": true,
                "orderId": order_id,
                "status": "cancelled",
            })),
        )
    } else {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "success": false,
                "error": "Order not found or not cancellable (only pending/queued orders can be cancelled)",
            })),
        )
    }
}

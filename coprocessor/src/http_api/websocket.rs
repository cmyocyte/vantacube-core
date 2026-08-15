//! WebSocket handler for real-time order notifications.
//!
//! Each client connects to `GET /ws`, sends a `subscribe` message with their
//! wallet address, and receives targeted events (match found, settlement, etc).
//!
//! Uses `tokio::sync::broadcast` for fan-out from the clearing loop to all
//! WebSocket connections. Each connection filters events by its subscribed address.

use axum::{
    extract::{
        ws::{Message, WebSocket},
        State, WebSocketUpgrade,
    },
    response::IntoResponse,
};
use futures::{SinkExt, StreamExt};
use std::sync::Arc;
use tokio::sync::broadcast;
use tracing::{info, warn};

use super::order_store::{WsEvent, TargetedWsEvent};
use super::ws_binary;
use super::HttpApiState;

// ============================================================
// Rate limiter
// ============================================================

struct WsRateLimit {
    count: u32,
    window_start: std::time::Instant,
}

impl WsRateLimit {
    const MAX_PER_WINDOW: u32 = 10;
    const WINDOW_MS: u128 = 1000;

    fn new() -> Self {
        Self {
            count: 0,
            window_start: std::time::Instant::now(),
        }
    }

    /// Returns true if the message is allowed, false if rate-limited.
    fn check(&mut self) -> bool {
        let elapsed = self.window_start.elapsed().as_millis();
        if elapsed >= Self::WINDOW_MS {
            self.count = 1;
            self.window_start = std::time::Instant::now();
            true
        } else {
            self.count += 1;
            self.count <= Self::MAX_PER_WINDOW
        }
    }
}

// ============================================================
// Handler
// ============================================================

/// axum handler for `GET /ws` — upgrades HTTP to WebSocket.
pub async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<HttpApiState>>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_socket(socket, state))
}

/// Per-connection WebSocket task.
///
/// 1. Waits for a `{ "type": "subscribe", "userAddress": "0x..." }` message
/// 2. Filters broadcast events by the subscribed address
/// 3. Sends matching events as JSON text frames
async fn handle_socket(socket: WebSocket, state: Arc<HttpApiState>) {
    let (mut sender, mut receiver) = socket.split();

    let mut subscribed_address: Option<String> = None;
    // Phase 4: Binary WS authentication (set on MSG_AUTHENTICATE)
    let mut authenticated_owner: Option<String> = None;
    // Track connection mode: text (JSON) or binary (frame protocol)
    let mut binary_mode = false;
    let mut rate_limit = WsRateLimit::new();

    // Subscribe to the broadcast channel for WS events
    let mut ws_rx = state.order_store.ws_sender().subscribe();

    loop {
        tokio::select! {
            // Incoming message from client
            msg = receiver.next() => {
                match msg {
                    Some(Ok(Message::Text(text))) => {
                        if !rate_limit.check() {
                            let error_json = serde_json::to_string(&WsEvent::Error {
                                error: "Rate limit exceeded".into(),
                            }).unwrap_or_default();
                            let _ = sender.send(Message::Text(error_json.into())).await;
                            continue;
                        }

                        // Parse subscribe/unsubscribe
                        if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&text) {
                            match parsed.get("type").and_then(|t| t.as_str()) {
                                Some("subscribe") => {
                                    if let Some(addr) = parsed.get("userAddress").and_then(|a| a.as_str()) {
                                        subscribed_address = Some(addr.to_lowercase());
                                        info!("[WS] Client subscribed: {}", addr);
                                    }
                                }
                                Some("unsubscribe") => {
                                    info!("[WS] Client unsubscribed");
                                    subscribed_address = None;
                                }
                                _ => {
                                    // Unknown message type — ignore
                                }
                            }
                        }
                    }
                    // Phase 4: Binary frame handling
                    Some(Ok(Message::Binary(data))) => {
                        if !rate_limit.check() {
                            let _ = sender.send(Message::Binary(
                                ws_binary::encode_order_rejected("Rate limit exceeded").into()
                            )).await;
                            continue;
                        }

                        match ws_binary::parse_inbound(&data) {
                            Ok(ws_binary::InboundFrame::Authenticate { address, signature, timestamp }) => {
                                handle_ws_authenticate(
                                    &state, &mut sender, &mut authenticated_owner,
                                    &mut subscribed_address, &mut binary_mode,
                                    &address, &signature, timestamp,
                                ).await;
                            }
                            Ok(ws_binary::InboundFrame::SubmitOrder {
                                input_mint, output_mint, owner, commitment,
                                order_type, ciphertext,
                            }) => {
                                handle_ws_submit(
                                    &state, &mut sender, &authenticated_owner,
                                    input_mint, output_mint, owner, commitment,
                                    order_type, ciphertext,
                                ).await;
                            }
                            Ok(ws_binary::InboundFrame::CancelOrder { order_id }) => {
                                handle_ws_cancel(
                                    &state, &mut sender, &authenticated_owner,
                                    &order_id,
                                ).await;
                            }
                            Err(e) => {
                                warn!("[WS-BIN] Parse error: {}", e);
                                let _ = sender.send(Message::Binary(
                                    ws_binary::encode_order_rejected(&format!("Parse error: {}", e)).into()
                                )).await;
                            }
                        }
                    }
                    Some(Ok(Message::Ping(data))) => {
                        let _ = sender.send(Message::Pong(data)).await;
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    _ => {}
                }
            }

            // Outgoing broadcast event from clearing loop / order store
            event = ws_rx.recv() => {
                match event {
                    Ok(targeted) => {
                        // Only send events for the subscribed address
                        if let Some(ref addr) = subscribed_address {
                            if targeted.address == *addr {
                                if binary_mode {
                                    // Send as binary frame
                                    if let Some(frame) = encode_targeted_event_binary(&targeted) {
                                        if sender.send(Message::Binary(frame.into())).await.is_err() {
                                            break;
                                        }
                                    }
                                } else {
                                    // Send as JSON text
                                    if let Ok(json) = serde_json::to_string(&targeted.event) {
                                        if sender.send(Message::Text(json.into())).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        warn!("[WS] Lagged by {} events, some notifications lost", n);
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        break; // Channel closed (server shutdown)
                    }
                }
            }
        }
    }

    info!("[WS] Connection closed");
}

// ============================================================
// Phase 4: Binary WebSocket handlers
// ============================================================

/// Handle MSG_AUTHENTICATE: verify EIP-712 signature, set authenticated_owner.
async fn handle_ws_authenticate(
    state: &HttpApiState,
    sender: &mut futures::stream::SplitSink<WebSocket, Message>,
    authenticated_owner: &mut Option<String>,
    subscribed_address: &mut Option<String>,
    binary_mode: &mut bool,
    address: &str,
    signature: &str,
    timestamp: u64,
) {
    use super::eip712_auth;

    // Build a simple auth verification using the cancel signature path
    // (address + timestamp, no order-specific data)
    let auth_order_id = format!("ws_auth_{}", timestamp);

    let result = eip712_auth::verify_cancel_signature(
        &auth_order_id,
        timestamp,
        signature,
        address,
        &state.eip712_config,
    );

    match result {
        Ok(()) => {
            *authenticated_owner = Some(address.to_lowercase());
            *subscribed_address = Some(address.to_lowercase());
            *binary_mode = true;
            info!("[WS-BIN] Authenticated: {}", address);
            let _ = sender
                .send(Message::Binary(ws_binary::encode_auth_ok().into()))
                .await;
        }
        Err(reason) => {
            // If auth is not required, allow anyway but log warning
            if !state.eip712_config.required {
                *authenticated_owner = Some(address.to_lowercase());
                *subscribed_address = Some(address.to_lowercase());
                *binary_mode = true;
                info!(
                    "[WS-BIN] Auth not required, accepting {} (sig check: {})",
                    address, reason
                );
                let _ = sender
                    .send(Message::Binary(ws_binary::encode_auth_ok().into()))
                    .await;
            } else {
                warn!("[WS-BIN] Auth failed for {}: {}", address, reason);
                let _ = sender
                    .send(Message::Binary(
                        ws_binary::encode_auth_failed(&reason).into(),
                    ))
                    .await;
            }
        }
    }
}

/// Handle MSG_SUBMIT_ORDER: process order via shared logic.
async fn handle_ws_submit(
    state: &HttpApiState,
    sender: &mut futures::stream::SplitSink<WebSocket, Message>,
    authenticated_owner: &Option<String>,
    input_mint: String,
    output_mint: String,
    owner: String,
    commitment: String,
    order_type: u8,
    ciphertext: Vec<u8>,
) {
    // Require authentication
    if authenticated_owner.is_none() {
        let _ = sender
            .send(Message::Binary(
                ws_binary::encode_order_rejected("Not authenticated — send MSG_AUTHENTICATE first")
                    .into(),
            ))
            .await;
        return;
    }

    let order_id = uuid::Uuid::new_v4().to_string();
    let input_mint_clone = input_mint.clone();
    let output_mint_clone = output_mint.clone();
    let owner_clone = owner.clone();

    match super::routes::process_order(
        state,
        order_id.clone(),
        ciphertext,
        input_mint,
        output_mint,
        owner,
        commitment,
        order_type,
        None, // user_public_key not supported in binary WS v1
        None, // commitment_nonce
    )
    .await
    {
        Ok(_msg) => {
            // Insert into order store
            state
                .order_store
                .insert(super::order_store::OrderMeta {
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

            let _ = sender
                .send(Message::Binary(
                    ws_binary::encode_order_accepted(&order_id).into(),
                ))
                .await;
        }
        Err(e) => {
            let _ = sender
                .send(Message::Binary(
                    ws_binary::encode_order_rejected(&e).into(),
                ))
                .await;
        }
    }
}

/// Handle MSG_CANCEL_ORDER: cancel via order store.
async fn handle_ws_cancel(
    state: &HttpApiState,
    sender: &mut futures::stream::SplitSink<WebSocket, Message>,
    authenticated_owner: &Option<String>,
    order_id: &str,
) {
    if authenticated_owner.is_none() {
        let _ = sender
            .send(Message::Binary(
                ws_binary::encode_order_rejected("Not authenticated").into(),
            ))
            .await;
        return;
    }

    // Verify the authenticated user owns this order
    if let Some(order) = state.order_store.get(order_id) {
        if let Some(ref auth_addr) = authenticated_owner {
            if order.owner.to_lowercase() != *auth_addr {
                let _ = sender
                    .send(Message::Binary(
                        ws_binary::encode_order_rejected("Not authorized to cancel this order")
                            .into(),
                    ))
                    .await;
                return;
            }
        }
    }

    if state.order_store.cancel(order_id) {
        let _ = sender
            .send(Message::Binary(
                ws_binary::encode_order_accepted(order_id).into(),
            ))
            .await;
    } else {
        let _ = sender
            .send(Message::Binary(
                ws_binary::encode_order_rejected("Order not found or not cancellable").into(),
            ))
            .await;
    }
}

/// Encode a TargetedWsEvent as a binary frame for binary-mode connections.
fn encode_targeted_event_binary(targeted: &TargetedWsEvent) -> Option<Vec<u8>> {
    match &targeted.event {
        WsEvent::MatchFound {
            order_id,
            match_id,
            fill_amount,
            clearing_price,
            fully_filled,
            ..
        } => Some(ws_binary::encode_match_notification(
            order_id,
            match_id,
            *fill_amount,
            *clearing_price,
            *fully_filled,
        )),
        WsEvent::SettlementComplete {
            order_id, tx_hash, ..
        } => Some(ws_binary::encode_settlement_notification(order_id, tx_hash)),
        WsEvent::EncryptedFillReady {
            order_id,
            encrypted_fill,
        } => Some(ws_binary::encode_encrypted_fill(order_id, encrypted_fill)),
        // Other events (OrderSubmitted, OrderCancelled, etc.) don't have
        // binary frame encodings — skip for binary mode clients.
        _ => None,
    }
}

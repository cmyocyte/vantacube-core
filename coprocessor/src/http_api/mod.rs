//! HTTP API module for the FHE DEX Coprocessor.
//!
//! Provides an axum-based HTTP server that runs alongside the existing gRPC server.
//! Orders submitted via HTTP go directly into the `DoubleBufferedSimdBook` ingestion
//! queue — no gRPC hop, no inter-process serialization. This eliminates the Node.js
//! JSON parsing bottleneck (1.6MB base64 per order) and the protobuf round-trip.
//!
//! # Architecture
//!
//! The HTTP server shares the same `Arc` state as the gRPC service:
//! - `coprocessor_state`: FHE keys, fhe_compat_keys for decryption
//! - `batch_state`: SimdMatcher for clearing stats
//! - `ingestion_queue`: Lock-free staging queue (microsecond mutex)
//! - `health`: Liveness/readiness tracking
//! - `order_store`: DashMap-based concurrent order metadata (Phase 2)
//!
//! # Endpoints
//!
//! | Method | Path             | Description                                    |
//! |--------|------------------|------------------------------------------------|
//! | POST   | /order           | Submit encrypted order (JSON, base64 ciphertext) |
//! | POST   | /order/binary    | Submit encrypted order (raw binary, zero base64) |
//! | GET    | /order/{id}      | Get order details by ID                        |
//! | DELETE | /order/{id}      | Cancel a pending order                         |
//! | GET    | /orders/{addr}   | Get all orders for a user                      |
//! | GET    | /health          | Server health + readiness                      |
//! | GET    | /fhe/public-key  | FHE public key for client encryption           |
//! | GET    | /stats           | Order pool statistics                          |
//! | GET    | /metrics/batch   | Batch orchestrator timing (Phase 5)            |
//! | GET    | /ws              | WebSocket: text JSON + binary frames (Phase 4) |
//! | GET    | /perp/leaderboard | Public PnL leaderboard (net PnL ranking)      |
//! | GET    | /perp/leaderboard/{addr} | Individual trader PnL stats             |

pub mod batch_orchestrator;
pub mod conditional_orders;
pub mod eip712_auth;
pub mod encryption_worker;
pub mod mark_price_oracle;
pub mod order_routes;
pub mod order_store;
pub mod perp_routes;
pub mod perp_store;
pub mod perp_types;
pub mod routes;
pub mod types;
pub mod websocket;
pub mod ws_binary;

use axum::{
    Router,
    routing::{delete, get, post},
};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use tower_http::cors::CorsLayer;
use tower_http::limit::RequestBodyLimitLayer;

use fhe_dex_coprocessor::health::HealthStatus;
use fhe_dex_coprocessor::heongpu::DoubleBufferedSimdBook;

#[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
use fhe_dex_coprocessor::heongpu::PerpPositionManager;

pub use order_store::OrderStore;

// CoprocessorState, BatchState, OrderProofData are defined in main.rs
use super::{CoprocessorState, BatchState};

/// Shared state for the HTTP API handlers.
///
/// All fields are `Arc`-wrapped and shared with the gRPC service and clearing loop.
/// No duplication of state — just multiple access paths to the same data.
pub struct HttpApiState {
    pub coprocessor_state: Arc<RwLock<CoprocessorState>>,
    pub batch_state: Arc<RwLock<BatchState>>,
    pub health: Arc<HealthStatus>,
    pub ingestion_queue: Arc<DoubleBufferedSimdBook>,
    /// Phase 2: In-process order metadata storage (DashMap-based, lock-free reads).
    pub order_store: Arc<OrderStore>,
    /// Phase 3: EIP-712 auth configuration.
    pub eip712_config: eip712_auth::Eip712AuthConfig,
    /// Phase 3: Nonce replay protection.
    pub nonce_tracker: Arc<eip712_auth::NonceTracker>,
    /// Phase 5: Batch orchestrator for clearing loop metrics.
    pub batch_orchestrator: Arc<batch_orchestrator::BatchOrchestrator>,
    /// Async per-user encryption worker pool.
    pub encryption_worker: Arc<encryption_worker::EncryptionWorker>,
    /// Perpetual position metadata store (DashMap-based, lock-free reads).
    pub perp_store: Arc<perp_store::PerpStore>,
    /// Mark price oracle for perp markets.
    pub mark_price_oracle: Arc<mark_price_oracle::MarkPriceOracle>,
    /// Perpetual position managers: market -> PerpPositionManager.
    /// Extracted from BatchState to avoid RwLock contention with spot clearing.
    #[cfg(all(feature = "heongpu", not(feature = "tfhe-backend")))]
    pub perp_managers: Arc<RwLock<HashMap<String, PerpPositionManager>>>,
}

/// Build the axum router with all HTTP endpoints.
pub fn create_router(state: Arc<HttpApiState>) -> Router {
    Router::new()
        // Order submission (Phase 1)
        .route("/order", post(routes::submit_order_json))
        .route("/order/binary", post(routes::submit_order_binary))
        // Order queries + cancellation (Phase 2)
        .route("/order/{id}", get(order_routes::get_order).delete(order_routes::cancel_order))
        .route("/orders/{address}", get(order_routes::get_user_orders))
        // WebSocket (Phase 2)
        .route("/ws", get(websocket::ws_handler))
        // Read-only endpoints
        .route("/health", get(routes::health_check))
        .route("/fhe/public-key", get(routes::get_public_key))
        .route("/stats", get(routes::get_stats))
        .route("/pool/stats", get(routes::get_stats)) // Alias for frontend compat
        // Batch orchestrator metrics (Phase 5)
        .route("/metrics/batch", get(routes::get_batch_metrics))
        // Perpetual futures endpoints
        .route("/perp/open", post(perp_routes::open_position_handler))
        .route("/perp/close", post(perp_routes::close_position_handler))
        .route("/perp/add-collateral", post(perp_routes::add_collateral_handler))
        .route("/perp/position/{id}", get(perp_routes::get_position_handler))
        .route("/perp/positions/{address}", get(perp_routes::get_user_positions_handler))
        .route("/perp/market/{market}", get(perp_routes::get_market_info_handler))
        .route("/perp/stop-loss", post(perp_routes::stop_loss_handler))
        .route("/perp/take-profit", post(perp_routes::take_profit_handler))
        .route("/perp/conditional/{id}", delete(perp_routes::cancel_conditional_handler))
        .route("/perp/conditionals/{positionId}", get(perp_routes::get_conditionals_handler))
        .route("/perp/funding/{market}", get(perp_routes::funding_history_handler))
        .route("/perp/leaderboard", get(perp_routes::leaderboard_handler))
        .route("/perp/leaderboard/{address}", get(perp_routes::leaderboard_entry_handler))
        // Advanced order types
        .route("/perp/trailing-stop", post(perp_routes::trailing_stop_handler))
        .route("/perp/twap", post(perp_routes::twap_order_handler))
        .route("/perp/twap/{id}", delete(perp_routes::cancel_twap_handler))
        .route("/perp/twap/orders/{address}", get(perp_routes::get_twap_orders_handler))
        .route("/perp/scaled", post(perp_routes::scaled_order_handler))
        // Middleware
        .layer(CorsLayer::permissive())
        .layer(RequestBodyLimitLayer::new(16 * 1024 * 1024)) // 16MB max body
        // State
        .with_state(state)
}

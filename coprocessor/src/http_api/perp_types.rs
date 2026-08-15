//! Serde request/response types for the perpetual futures REST API.

use serde::{Deserialize, Serialize};

// ============================================================
// POST /perp/open
// ============================================================

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenPositionRequest {
    /// Owner address — required for plaintext mode, extracted from BFVP in encrypted mode
    #[serde(default)]
    pub owner: String,
    /// Market identifier — required for plaintext mode, extracted from BFVP in encrypted mode
    #[serde(default)]
    pub market: String,
    /// 0 = Long, 1 = Short (matches PerpSide enum)
    #[serde(default)]
    pub side: u32,
    /// Position size in quantized lots
    #[serde(default)]
    pub size: u64,
    /// Entry price in quantized ticks (cents)
    #[serde(default)]
    pub entry_price: u64,
    /// Collateral in quantized dollar ticks
    #[serde(default)]
    pub collateral: u64,
    /// Optional EIP-712 signature
    pub signature: Option<String>,
    /// Base64-encoded BFVP wire-format payload (encrypted perp order).
    /// When present, size/entry_price/collateral/side/market/owner are extracted
    /// from the encrypted payload after server-side decryption.
    pub encrypted_order: Option<String>,
    /// Base64-encoded BFV public key (~205KB) for per-user encrypted PnL.
    /// If provided, the server encrypts PnL under this key on position close.
    pub user_public_key: Option<String>,
    /// If true, this order can ONLY reduce an existing same-market position.
    /// The server rejects the request if no active position exists.
    #[serde(default)]
    pub reduce_only: bool,
    /// Take-profit trigger price (ticks). Creates a bracket (OCO) order with the position.
    pub tp_price: Option<u64>,
    /// Stop-loss trigger price (ticks). Creates a bracket (OCO) order with the position.
    pub sl_price: Option<u64>,
    /// Encrypted take-profit trigger price (base64 BFV1 wire format).
    pub encrypted_tp_price: Option<String>,
    /// Encrypted stop-loss trigger price (base64 BFV1 wire format).
    pub encrypted_sl_price: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenPositionResponse {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub position_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slot_index: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_hash: Option<String>,
    /// IDs of bracket (OCO) conditional orders created with this position.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bracket_order_ids: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

// ============================================================
// POST /perp/close
// ============================================================

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClosePositionRequest {
    pub position_id: String,
    pub market: String,
    pub owner: String,
    pub signature: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClosePositionResponse {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub position_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pnl_amount: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_profit: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub returned_collateral: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

// ============================================================
// POST /perp/add-collateral
// ============================================================

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddCollateralRequest {
    pub position_id: String,
    pub amount: u64,
    pub owner: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AddCollateralResponse {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_collateral: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

// ============================================================
// POST /perp/stop-loss and /perp/take-profit
// ============================================================

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConditionalOrderRequest {
    pub position_id: String,
    /// Trigger price in quantized ticks (cents). 0 when encrypted path used.
    #[serde(default)]
    pub trigger_price: u64,
    pub owner: Option<String>,
    /// Base64-encoded BFV1 wire-format encrypted trigger price (~550KB base64).
    /// When present, the server stores encrypted bytes at rest and transiently
    /// decrypts during the 1s evaluation loop.
    pub encrypted_trigger_price: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConditionalOrderResponse {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trigger_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_encrypted: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

// ============================================================
// GET /perp/market/{market}
// ============================================================

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MarketInfoResponse {
    pub success: bool,
    pub market: String,
    pub mark_price: Option<f64>,
    pub mark_price_ticks: Option<u64>,
    pub open_interest: usize,
    pub last_funding_rate: Option<FundingRateInfo>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FundingRateInfo {
    pub rate_bps: i64,
    pub long_size: u64,
    pub short_size: u64,
    pub applied_at: u64,
}

// ============================================================
// GET /perp/funding/{market}
// ============================================================

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FundingHistoryResponse {
    pub success: bool,
    pub history: Vec<FundingRateInfo>,
}

// ============================================================
// GET /perp/leaderboard
// ============================================================

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LeaderboardResponse {
    pub success: bool,
    pub entries: Vec<super::perp_store::LeaderboardEntry>,
    pub total_traders: usize,
}

// ============================================================
// POST /perp/trailing-stop
// ============================================================

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrailingStopRequest {
    pub position_id: String,
    /// Trail distance in ticks (cents). 0 when encrypted path used.
    #[serde(default)]
    pub trail_distance: u64,
    pub owner: Option<String>,
    /// Base64-encoded BFV1 encrypted trail distance.
    pub encrypted_trail_distance: Option<String>,
}

// ============================================================
// POST /perp/twap
// ============================================================

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TwapOrderRequest {
    pub owner: String,
    pub market: String,
    /// 0 = Long, 1 = Short
    pub side: u32,
    /// Total position size across all slices
    pub total_size: u64,
    /// Number of slices (2-100)
    pub num_slices: u32,
    /// Total duration in seconds
    pub duration_secs: u64,
    /// Total collateral (split evenly across slices)
    pub collateral: u64,
    pub signature: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TwapOrderResponse {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub twap_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub num_slices: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slice_interval_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

// ============================================================
// POST /perp/scaled
// ============================================================

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScaledOrderRequest {
    pub owner: String,
    pub market: String,
    /// 0 = Long, 1 = Short
    pub side: u32,
    /// Total position size across all orders
    pub total_size: u64,
    /// Number of sub-orders (2-50)
    pub num_orders: u32,
    /// Lowest entry price (ticks)
    pub price_low: u64,
    /// Highest entry price (ticks)
    pub price_high: u64,
    /// Collateral per sub-order (ticks)
    pub collateral_per_order: u64,
    pub signature: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScaledOrderResponse {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub position_ids: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub num_created: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

// ============================================================
// Generic success/error
// ============================================================

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SimpleResponse {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

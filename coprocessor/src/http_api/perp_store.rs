//! In-process perpetual position metadata storage with concurrent access.
//!
//! Uses `DashMap` for lock-free concurrent reads (HTTP GET) while background
//! loops write status updates. Mirrors the `OrderStore` pattern — no global lock,
//! each DashMap shard is independent.

use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::broadcast;
use tracing::info;
use uuid::Uuid;

use super::order_store::{TargetedWsEvent, WsEvent};

// ============================================================
// Position status
// ============================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PerpStatus {
    Active,
    Closing,
    Closed,
    Liquidated,
}

// ============================================================
// Position metadata
// ============================================================

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PerpPositionMeta {
    pub position_id: String,
    pub owner: String,
    pub market: String,
    pub side: String,          // "long" or "short"
    pub size: u64,
    pub entry_price: u64,
    pub collateral: u64,
    pub slot_index: u32,
    pub status: PerpStatus,
    pub created_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub closed_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub close_price: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pnl_amount: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_profit: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub returned_collateral: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_hash: Option<String>,
    /// User's BFV public key for per-user encrypted PnL (raw bytes, not serialized to JSON)
    #[serde(skip)]
    pub user_public_key: Option<Vec<u8>>,
    /// Base64-encoded encrypted PnL amount (set on close, only if user provided BFV PK)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_pnl: Option<String>,
    /// Base64-encoded encrypted returned collateral (set on close)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_returned: Option<String>,
    /// Whether this position was opened with encrypted order data
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_encrypted: Option<bool>,
}

// ============================================================
// Conditional order (stop-loss / take-profit)
// ============================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerType {
    StopLoss,
    TakeProfit,
    TrailingStop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionalStatus {
    Active,
    Triggered,
    Cancelled,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConditionalOrderMeta {
    pub id: String,
    pub position_id: String,
    pub owner: String,
    pub market: String,
    pub trigger_type: TriggerType,
    /// Plaintext trigger price in ticks. 0 when `encrypted_trigger` is present.
    pub trigger_price: u64,
    pub status: ConditionalStatus,
    pub created_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub triggered_at: Option<u64>,
    /// BFV1 wire-format encrypted trigger price (~410KB).
    /// When present, `trigger_price` is 0 and the evaluation loop
    /// transiently decrypts this for comparison.
    #[serde(skip)]
    pub encrypted_trigger: Option<Vec<u8>>,
    /// Whether this trigger uses encrypted price (for JSON responses).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_encrypted: Option<bool>,
    /// OCO link: when this order triggers, the linked order is auto-cancelled.
    #[serde(skip)]
    pub linked_order_id: Option<String>,
    /// Trailing stop runtime state. Only set when trigger_type == TrailingStop.
    #[serde(skip)]
    pub trailing_state: Option<TrailingStopState>,
}

/// Runtime state for trailing stop orders — updated every evaluation tick.
#[derive(Debug, Clone)]
pub struct TrailingStopState {
    /// Trail distance in ticks (offset from peak/trough)
    pub trail_distance: u64,
    /// Highest mark price seen since creation (for long positions)
    pub peak_price: u64,
    /// Lowest mark price seen since creation (for short positions)
    pub trough_price: u64,
    /// Current computed trigger price = peak - trail (long) or trough + trail (short)
    pub computed_trigger: u64,
}

// ============================================================
// TWAP order
// ============================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TwapStatus {
    Active,
    Completed,
    Cancelled,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TwapOrderMeta {
    pub id: String,
    pub owner: String,
    pub market: String,
    pub side: String,
    pub total_size: u64,
    pub num_slices: u32,
    pub duration_secs: u64,
    pub collateral_per_slice: u64,
    pub status: TwapStatus,
    pub created_at: u64,
    pub slices_executed: u32,
    pub size_executed: u64,
    pub next_slice_at: u64,
    pub position_ids: Vec<String>,
}

// ============================================================
// Funding rate record
// ============================================================

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FundingRecord {
    pub market: String,
    pub rate_bps: i64,
    pub long_size: u64,
    pub short_size: u64,
    pub applied_at: u64,
}

// ============================================================
// PerpStore
// ============================================================

// ============================================================
// Leaderboard entry
// ============================================================

/// Cumulative realized PnL for a single address.
///
/// **Privacy property:** The leaderboard reveals only aggregate realized PnL.
/// It does NOT reveal entry prices, position sizes, leverage ratios, stop-loss
/// levels, or any details about open positions. Knowing a trader's cumulative
/// PnL does not allow reconstruction of their individual trades.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LeaderboardEntry {
    pub address: String,
    /// Cumulative profit (sum of all profitable position closes).
    pub total_profit: u64,
    /// Cumulative loss (sum of all losing position closes).
    pub total_loss: u64,
    /// Net PnL = total_profit - total_loss (can be negative via signed representation).
    pub net_pnl: i64,
    /// Number of positions closed.
    pub trades_closed: u64,
    /// Win rate: trades_won / trades_closed (0.0-1.0). Computed on read.
    pub win_rate: f64,
    /// Number of profitable closes.
    pub trades_won: u64,
    /// Last trade timestamp (ms since UNIX epoch).
    pub last_trade_at: u64,
}

pub struct PerpStore {
    /// Primary index: position_id -> PerpPositionMeta
    positions: DashMap<String, PerpPositionMeta>,
    /// Secondary index: owner (lowercase) -> Set<position_id>
    by_owner: DashMap<String, HashSet<String>>,
    /// Secondary index: market -> Set<position_id>
    by_market: DashMap<String, HashSet<String>>,
    /// Conditional orders: id -> ConditionalOrderMeta
    conditional_orders: DashMap<String, ConditionalOrderMeta>,
    /// Secondary: market -> Set<conditional_order_id>
    conditional_by_market: DashMap<String, HashSet<String>>,
    /// Funding history: market -> Vec<FundingRecord> (append-only, capped)
    funding_history: DashMap<String, Vec<FundingRecord>>,
    /// TWAP orders: id -> TwapOrderMeta
    twap_orders: DashMap<String, TwapOrderMeta>,
    /// Secondary: market -> Set<twap_id>
    twap_by_market: DashMap<String, HashSet<String>>,
    /// PnL leaderboard: owner (lowercase) -> cumulative PnL stats.
    /// Updated on every position close. Only realized PnL — never reveals
    /// open position details.
    leaderboard: DashMap<String, LeaderboardEntry>,
    /// WebSocket broadcast channel (shared with OrderStore)
    ws_tx: broadcast::Sender<TargetedWsEvent>,
    /// Statistics
    pub total_opened: AtomicU64,
    pub total_closed: AtomicU64,
    pub total_liquidated: AtomicU64,
}

impl PerpStore {
    /// Create a new PerpStore sharing the WebSocket broadcast channel from OrderStore.
    pub fn new(ws_tx: broadcast::Sender<TargetedWsEvent>) -> Self {
        Self {
            positions: DashMap::new(),
            by_owner: DashMap::new(),
            by_market: DashMap::new(),
            conditional_orders: DashMap::new(),
            conditional_by_market: DashMap::new(),
            twap_orders: DashMap::new(),
            twap_by_market: DashMap::new(),
            funding_history: DashMap::new(),
            leaderboard: DashMap::new(),
            ws_tx,
            total_opened: AtomicU64::new(0),
            total_closed: AtomicU64::new(0),
            total_liquidated: AtomicU64::new(0),
        }
    }

    /// Monotonic slot index counter (for non-GPU positions like scaled/TWAP).
    pub fn next_slot_index(&self) -> u32 {
        self.total_opened.fetch_add(0, Ordering::Relaxed) as u32
    }

    /// Public broadcast helper for TWAP/trailing stop events from conditional_orders loop.
    pub fn broadcast_event(&self, owner: &str, event: WsEvent) -> Result<usize, broadcast::error::SendError<TargetedWsEvent>> {
        self.ws_tx.send(TargetedWsEvent {
            address: owner.to_lowercase(),
            event,
        })
    }

    // ============================================================
    // Position operations
    // ============================================================

    /// Insert a new position. Updates all indexes and broadcasts WS event.
    pub fn insert(&self, meta: PerpPositionMeta) {
        let id = meta.position_id.clone();
        let owner = meta.owner.to_lowercase();
        let market = meta.market.clone();
        let side = meta.side.clone();
        let tx_hash = meta.tx_hash.clone();

        // Update secondary indexes
        self.by_owner.entry(owner.clone()).or_default().insert(id.clone());
        self.by_market.entry(market.clone()).or_default().insert(id.clone());

        // Primary insert
        self.positions.insert(id.clone(), meta);
        self.total_opened.fetch_add(1, Ordering::Relaxed);

        // Broadcast
        let _ = self.ws_tx.send(TargetedWsEvent {
            address: owner,
            event: WsEvent::PerpPositionOpened {
                position_id: id,
                market,
                side,
                tx_hash,
            },
        });
    }

    /// Get a position by ID.
    pub fn get(&self, position_id: &str) -> Option<PerpPositionMeta> {
        self.positions.get(position_id).map(|r| r.clone())
    }

    /// Get all positions for an owner.
    pub fn get_by_owner(&self, owner: &str) -> Vec<PerpPositionMeta> {
        let owner_lower = owner.to_lowercase();
        let ids = self.by_owner.get(&owner_lower);
        match ids {
            Some(set) => set.iter()
                .filter_map(|id| self.positions.get(id).map(|r| r.clone()))
                .collect(),
            None => Vec::new(),
        }
    }

    /// Get active positions for a market.
    pub fn get_active_by_market(&self, market: &str) -> Vec<PerpPositionMeta> {
        let ids = self.by_market.get(market);
        match ids {
            Some(set) => set.iter()
                .filter_map(|id| self.positions.get(id).map(|r| r.clone()))
                .filter(|p| p.status == PerpStatus::Active)
                .collect(),
            None => Vec::new(),
        }
    }

    /// Close a position with PnL result.
    pub fn close_position(
        &self,
        position_id: &str,
        close_price: u64,
        pnl_amount: u64,
        is_profit: bool,
        returned_collateral: u64,
        tx_hash: Option<String>,
    ) {
        let now = now_ms();
        let mut owner = String::new();

        if let Some(mut pos) = self.positions.get_mut(position_id) {
            pos.status = PerpStatus::Closed;
            pos.closed_at = Some(now);
            pos.close_price = Some(close_price);
            pos.pnl_amount = Some(pnl_amount);
            pos.is_profit = Some(is_profit);
            pos.returned_collateral = Some(returned_collateral);
            pos.tx_hash = tx_hash.clone();
            owner = pos.owner.clone();
        }

        if !owner.is_empty() {
            self.total_closed.fetch_add(1, Ordering::Relaxed);

            // Update leaderboard with realized PnL
            self.update_leaderboard(&owner, pnl_amount, is_profit);

            // Cancel any conditional orders for this position
            self.cancel_conditional_orders_for_position(position_id);

            let _ = self.ws_tx.send(TargetedWsEvent {
                address: owner,
                event: WsEvent::PerpPositionClosed {
                    position_id: position_id.to_string(),
                    reason: "user_close".to_string(),
                    pnl_amount,
                    is_profit,
                    tx_hash,
                },
            });
        }
    }

    /// Liquidate a position.
    pub fn liquidate_position(&self, position_id: &str, tx_hash: &str) {
        let now = now_ms();
        let mut owner = String::new();

        if let Some(mut pos) = self.positions.get_mut(position_id) {
            pos.status = PerpStatus::Liquidated;
            pos.closed_at = Some(now);
            pos.tx_hash = Some(tx_hash.to_string());
            owner = pos.owner.clone();
        }

        if !owner.is_empty() {
            self.total_liquidated.fetch_add(1, Ordering::Relaxed);

            // Liquidation = full loss of collateral
            if let Some(pos) = self.positions.get(position_id) {
                self.update_leaderboard(&owner, pos.collateral, false);
            }

            self.cancel_conditional_orders_for_position(position_id);

            let _ = self.ws_tx.send(TargetedWsEvent {
                address: owner.clone(),
                event: WsEvent::PerpLiquidation {
                    position_id: position_id.to_string(),
                    owner: owner.clone(),
                    tx_hash: tx_hash.to_string(),
                },
            });
        }
    }

    /// Update collateral for a position.
    pub fn update_collateral(&self, position_id: &str, new_collateral: u64) {
        if let Some(mut pos) = self.positions.get_mut(position_id) {
            pos.collateral = new_collateral;
        }
    }

    /// Update encrypted PnL fields after background encryption completes.
    ///
    /// Called by the EncryptionWorker when per-user PnL encryption finishes.
    pub fn update_encrypted_pnl(
        &self,
        position_id: &str,
        encrypted_pnl: &str,
        encrypted_returned: &str,
    ) {
        if let Some(mut pos) = self.positions.get_mut(position_id) {
            pos.encrypted_pnl = Some(encrypted_pnl.to_string());
            pos.encrypted_returned = Some(encrypted_returned.to_string());
        }
    }

    /// Count active positions, optionally filtered by market.
    pub fn active_count(&self, market: Option<&str>) -> usize {
        match market {
            Some(m) => self.get_active_by_market(m).len(),
            None => self.positions.iter()
                .filter(|r| r.status == PerpStatus::Active)
                .count(),
        }
    }

    // ============================================================
    // Conditional orders
    // ============================================================

    /// Add a conditional order (stop-loss or take-profit). Returns the order ID.
    pub fn add_conditional_order(
        &self,
        position_id: &str,
        owner: &str,
        market: &str,
        trigger_type: TriggerType,
        trigger_price: u64,
    ) -> String {
        self.add_conditional_order_linked(position_id, owner, market, trigger_type, trigger_price, None)
    }

    /// Add a conditional order with OCO linking.
    pub fn add_conditional_order_linked(
        &self,
        position_id: &str,
        owner: &str,
        market: &str,
        trigger_type: TriggerType,
        trigger_price: u64,
        linked_order_id: Option<String>,
    ) -> String {
        let id = Uuid::new_v4().to_string();
        let meta = ConditionalOrderMeta {
            id: id.clone(),
            position_id: position_id.to_string(),
            owner: owner.to_lowercase(),
            market: market.to_string(),
            trigger_type,
            trigger_price,
            status: ConditionalStatus::Active,
            created_at: now_ms(),
            triggered_at: None,
            encrypted_trigger: None,
            is_encrypted: None,
            linked_order_id,
            trailing_state: None,
        };

        self.conditional_by_market.entry(market.to_string()).or_default().insert(id.clone());
        self.conditional_orders.insert(id.clone(), meta);

        info!(
            "[PerpStore] Conditional order created: {} ({:?}) for position {} at price {}",
            id, trigger_type, position_id, trigger_price
        );

        id
    }

    /// Add a conditional order with an encrypted trigger price.
    pub fn add_conditional_order_encrypted(
        &self,
        position_id: &str,
        owner: &str,
        market: &str,
        trigger_type: TriggerType,
        encrypted_trigger: Vec<u8>,
    ) -> String {
        self.add_conditional_order_encrypted_linked(position_id, owner, market, trigger_type, encrypted_trigger, None)
    }

    /// Add an encrypted conditional order with OCO linking.
    pub fn add_conditional_order_encrypted_linked(
        &self,
        position_id: &str,
        owner: &str,
        market: &str,
        trigger_type: TriggerType,
        encrypted_trigger: Vec<u8>,
        linked_order_id: Option<String>,
    ) -> String {
        let id = Uuid::new_v4().to_string();
        let ct_len = encrypted_trigger.len();
        let meta = ConditionalOrderMeta {
            id: id.clone(),
            position_id: position_id.to_string(),
            owner: owner.to_lowercase(),
            market: market.to_string(),
            trigger_type,
            trigger_price: 0, // sentinel — encrypted path
            status: ConditionalStatus::Active,
            created_at: now_ms(),
            triggered_at: None,
            encrypted_trigger: Some(encrypted_trigger),
            is_encrypted: Some(true),
            linked_order_id,
            trailing_state: None,
        };

        self.conditional_by_market.entry(market.to_string()).or_default().insert(id.clone());
        self.conditional_orders.insert(id.clone(), meta);

        info!(
            "[PerpStore] Encrypted conditional order: {} ({:?}) for position {} ({}B ciphertext)",
            id, trigger_type, position_id, ct_len
        );

        id
    }

    /// Set OCO link between two existing conditional orders.
    pub fn link_conditional_orders(&self, id_a: &str, id_b: &str) {
        if let Some(mut a) = self.conditional_orders.get_mut(id_a) {
            a.linked_order_id = Some(id_b.to_string());
        }
        if let Some(mut b) = self.conditional_orders.get_mut(id_b) {
            b.linked_order_id = Some(id_a.to_string());
        }
    }

    /// Add a trailing stop order. Returns the order ID.
    pub fn add_trailing_stop(
        &self,
        position_id: &str,
        owner: &str,
        market: &str,
        trail_distance: u64,
        initial_mark_price: u64,
        side: &str,
    ) -> String {
        let id = Uuid::new_v4().to_string();
        let (peak, trough) = if side == "long" {
            (initial_mark_price, 0)
        } else {
            (0, initial_mark_price)
        };
        let computed_trigger = if side == "long" {
            initial_mark_price.saturating_sub(trail_distance)
        } else {
            initial_mark_price + trail_distance
        };

        let meta = ConditionalOrderMeta {
            id: id.clone(),
            position_id: position_id.to_string(),
            owner: owner.to_lowercase(),
            market: market.to_string(),
            trigger_type: TriggerType::TrailingStop,
            trigger_price: computed_trigger,
            status: ConditionalStatus::Active,
            created_at: now_ms(),
            triggered_at: None,
            encrypted_trigger: None,
            is_encrypted: None,
            linked_order_id: None,
            trailing_state: Some(TrailingStopState {
                trail_distance,
                peak_price: peak,
                trough_price: trough,
                computed_trigger,
            }),
        };

        self.conditional_by_market.entry(market.to_string()).or_default().insert(id.clone());
        self.conditional_orders.insert(id.clone(), meta);

        info!(
            "[PerpStore] Trailing stop created: {} for position {} (trail={}t, initial_trigger={}t)",
            id, position_id, trail_distance, computed_trigger
        );

        id
    }

    /// Update trailing stop peak/trough state. Called every evaluation tick.
    pub fn update_trailing_stop_state(&self, id: &str, peak: u64, trough: u64, computed_trigger: u64) {
        if let Some(mut order) = self.conditional_orders.get_mut(id) {
            order.trigger_price = computed_trigger;
            if let Some(ref mut state) = order.trailing_state {
                state.peak_price = peak;
                state.trough_price = trough;
                state.computed_trigger = computed_trigger;
            }
        }
    }

    /// Get all active conditional orders for a market.
    pub fn get_active_conditional_orders(&self, market: &str) -> Vec<ConditionalOrderMeta> {
        let ids = self.conditional_by_market.get(market);
        match ids {
            Some(set) => set.iter()
                .filter_map(|id| self.conditional_orders.get(id).map(|r| r.clone()))
                .filter(|o| o.status == ConditionalStatus::Active)
                .collect(),
            None => Vec::new(),
        }
    }

    /// Update status of a conditional order.
    pub fn update_conditional_order_status(&self, id: &str, status: ConditionalStatus) {
        if let Some(mut order) = self.conditional_orders.get_mut(id) {
            order.status = status;
            if status == ConditionalStatus::Triggered {
                order.triggered_at = Some(now_ms());
            }
        }
    }

    /// Get active conditional orders for a specific position.
    pub fn get_conditional_orders_for_position(&self, position_id: &str) -> Vec<ConditionalOrderMeta> {
        self.conditional_orders.iter()
            .filter(|entry| entry.position_id == position_id && entry.status == ConditionalStatus::Active)
            .map(|entry| entry.clone())
            .collect()
    }

    /// Cancel all conditional orders for a position. Returns count cancelled.
    pub fn cancel_conditional_orders_for_position(&self, position_id: &str) -> usize {
        let mut cancelled = 0;
        for mut entry in self.conditional_orders.iter_mut() {
            if entry.position_id == position_id && entry.status == ConditionalStatus::Active {
                entry.status = ConditionalStatus::Cancelled;
                cancelled += 1;
            }
        }
        cancelled
    }

    // ============================================================
    // Funding history
    // ============================================================

    /// Record a funding rate application.
    pub fn add_funding_record(&self, record: FundingRecord) {
        let market = record.market.clone();
        let mut history = self.funding_history.entry(market).or_default();
        history.push(record);
        // Cap at 1000 entries per market
        if history.len() > 1000 {
            let drain_count = history.len() - 1000;
            history.drain(0..drain_count);
        }
    }

    /// Get funding rate history for a market (most recent first).
    pub fn get_funding_history(&self, market: &str, limit: usize) -> Vec<FundingRecord> {
        match self.funding_history.get(market) {
            Some(history) => {
                let len = history.len();
                let start = if len > limit { len - limit } else { 0 };
                history[start..].iter().rev().cloned().collect()
            }
            None => Vec::new(),
        }
    }

    // ============================================================
    // TWAP orders
    // ============================================================

    /// Create a TWAP order. First slice executes immediately (next_slice_at = now).
    pub fn add_twap_order(
        &self,
        owner: &str,
        market: &str,
        side: &str,
        total_size: u64,
        num_slices: u32,
        duration_secs: u64,
        collateral_per_slice: u64,
    ) -> String {
        let id = Uuid::new_v4().to_string();
        let now = now_ms();
        let meta = TwapOrderMeta {
            id: id.clone(),
            owner: owner.to_lowercase(),
            market: market.to_string(),
            side: side.to_string(),
            total_size,
            num_slices,
            duration_secs,
            collateral_per_slice,
            status: TwapStatus::Active,
            created_at: now,
            slices_executed: 0,
            size_executed: 0,
            next_slice_at: now, // first slice fires immediately
            position_ids: Vec::new(),
        };

        self.twap_by_market.entry(market.to_string()).or_default().insert(id.clone());
        self.twap_orders.insert(id.clone(), meta);

        info!(
            "[PerpStore] TWAP order created: {} ({} {} slices over {}s, total_size={})",
            id, side, num_slices, duration_secs, total_size
        );

        id
    }

    /// Get active TWAP orders for a market.
    pub fn get_active_twap_orders(&self, market: &str) -> Vec<TwapOrderMeta> {
        let ids = self.twap_by_market.get(market);
        match ids {
            Some(set) => set.iter()
                .filter_map(|id| self.twap_orders.get(id).map(|r| r.clone()))
                .filter(|o| o.status == TwapStatus::Active)
                .collect(),
            None => Vec::new(),
        }
    }

    /// Advance a TWAP order by one slice.
    pub fn advance_twap_slice(&self, id: &str, position_id: &str, slice_size: u64) {
        if let Some(mut twap) = self.twap_orders.get_mut(id) {
            twap.slices_executed += 1;
            twap.size_executed += slice_size;
            twap.position_ids.push(position_id.to_string());
            // Schedule next slice
            if twap.num_slices > 1 {
                let interval_ms = (twap.duration_secs * 1000) / (twap.num_slices as u64 - 1).max(1);
                twap.next_slice_at = now_ms() + interval_ms;
            }
        }
    }

    /// Mark a TWAP order as completed.
    pub fn complete_twap(&self, id: &str) {
        if let Some(mut twap) = self.twap_orders.get_mut(id) {
            twap.status = TwapStatus::Completed;
        }
    }

    /// Cancel a TWAP order.
    pub fn cancel_twap(&self, id: &str) -> bool {
        if let Some(mut twap) = self.twap_orders.get_mut(id) {
            if twap.status == TwapStatus::Active {
                twap.status = TwapStatus::Cancelled;
                return true;
            }
        }
        false
    }

    /// Get TWAP orders by owner.
    pub fn get_twap_orders_by_owner(&self, owner: &str) -> Vec<TwapOrderMeta> {
        let owner_lower = owner.to_lowercase();
        self.twap_orders.iter()
            .filter(|entry| entry.owner == owner_lower)
            .map(|entry| entry.clone())
            .collect()
    }

    /// Get a single TWAP order by ID.
    pub fn get_twap(&self, id: &str) -> Option<TwapOrderMeta> {
        self.twap_orders.get(id).map(|r| r.clone())
    }

    // ============================================================
    // PnL Leaderboard
    // ============================================================

    /// Update leaderboard for an address after a position close.
    fn update_leaderboard(&self, owner: &str, pnl_amount: u64, is_profit: bool) {
        let owner_lower = owner.to_lowercase();
        let now = now_ms();

        let mut entry = self.leaderboard.entry(owner_lower.clone()).or_insert_with(|| {
            LeaderboardEntry {
                address: owner_lower.clone(),
                total_profit: 0,
                total_loss: 0,
                net_pnl: 0,
                trades_closed: 0,
                win_rate: 0.0,
                trades_won: 0,
                last_trade_at: 0,
            }
        });

        if is_profit {
            entry.total_profit += pnl_amount;
            entry.net_pnl += pnl_amount as i64;
            entry.trades_won += 1;
        } else {
            entry.total_loss += pnl_amount;
            entry.net_pnl -= pnl_amount as i64;
        }
        entry.trades_closed += 1;
        entry.win_rate = if entry.trades_closed > 0 {
            entry.trades_won as f64 / entry.trades_closed as f64
        } else {
            0.0
        };
        entry.last_trade_at = now;

        // Broadcast leaderboard update (public event — not targeted to a specific address)
        let snapshot = entry.clone();
        drop(entry);

        let _ = self.ws_tx.send(TargetedWsEvent {
            address: String::new(), // empty = broadcast to all subscribers
            event: WsEvent::LeaderboardUpdate {
                address: owner_lower,
                net_pnl: snapshot.net_pnl,
                trades_closed: snapshot.trades_closed,
                win_rate: snapshot.win_rate,
            },
        });
    }

    /// Get the leaderboard sorted by net PnL (descending). Returns top N entries.
    pub fn get_leaderboard(&self, limit: usize) -> Vec<LeaderboardEntry> {
        let mut entries: Vec<LeaderboardEntry> = self.leaderboard.iter()
            .map(|r| r.value().clone())
            .collect();
        entries.sort_by(|a, b| b.net_pnl.cmp(&a.net_pnl));
        entries.truncate(limit);
        entries
    }

    /// Get leaderboard entry for a specific address.
    pub fn get_leaderboard_entry(&self, owner: &str) -> Option<LeaderboardEntry> {
        self.leaderboard.get(&owner.to_lowercase()).map(|r| r.clone())
    }

    /// Number of unique addresses on the leaderboard.
    pub fn leaderboard_size(&self) -> usize {
        self.leaderboard.len()
    }

    // ============================================================
    // Stats
    // ============================================================

    pub fn stats(&self) -> serde_json::Value {
        serde_json::json!({
            "totalOpened": self.total_opened.load(Ordering::Relaxed),
            "totalClosed": self.total_closed.load(Ordering::Relaxed),
            "totalLiquidated": self.total_liquidated.load(Ordering::Relaxed),
            "activePositions": self.active_count(None),
            "conditionalOrders": self.conditional_orders.len(),
            "leaderboardEntries": self.leaderboard.len(),
        })
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

// ============================================================
// Tests
// ============================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn make_store() -> PerpStore {
        let (tx, _) = broadcast::channel(64);
        PerpStore::new(tx)
    }

    fn make_position(id: &str, owner: &str, market: &str) -> PerpPositionMeta {
        PerpPositionMeta {
            position_id: id.to_string(),
            owner: owner.to_string(),
            market: market.to_string(),
            side: "long".to_string(),
            size: 10,
            entry_price: 2500,
            collateral: 500,
            slot_index: 0,
            status: PerpStatus::Active,
            created_at: now_ms(),
            closed_at: None,
            close_price: None,
            pnl_amount: None,
            is_profit: None,
            returned_collateral: None,
            tx_hash: None,
            user_public_key: None,
            encrypted_pnl: None,
            encrypted_returned: None,
            is_encrypted: None,
        }
    }

    #[test]
    fn test_insert_and_get() {
        let store = make_store();
        let pos = make_position("p1", "0xAlice", "HYPE-PERP");
        store.insert(pos);

        let retrieved = store.get("p1").unwrap();
        assert_eq!(retrieved.owner, "0xAlice");
        assert_eq!(retrieved.market, "HYPE-PERP");
        assert_eq!(store.active_count(None), 1);
    }

    #[test]
    fn test_get_by_owner() {
        let store = make_store();
        store.insert(make_position("p1", "0xAlice", "HYPE-PERP"));
        store.insert(make_position("p2", "0xAlice", "ETH-PERP"));
        store.insert(make_position("p3", "0xBob", "HYPE-PERP"));

        let alice_positions = store.get_by_owner("0xalice"); // case-insensitive
        assert_eq!(alice_positions.len(), 2);

        let bob_positions = store.get_by_owner("0xBob");
        assert_eq!(bob_positions.len(), 1);
    }

    #[test]
    fn test_close_position() {
        let store = make_store();
        store.insert(make_position("p1", "0xAlice", "HYPE-PERP"));

        store.close_position("p1", 2700, 200, true, 700, Some("0xabc".to_string()));

        let pos = store.get("p1").unwrap();
        assert_eq!(pos.status, PerpStatus::Closed);
        assert_eq!(pos.pnl_amount, Some(200));
        assert_eq!(pos.is_profit, Some(true));
        assert_eq!(pos.returned_collateral, Some(700));
        assert_eq!(store.active_count(None), 0);
    }

    #[test]
    fn test_conditional_orders() {
        let store = make_store();
        store.insert(make_position("p1", "0xAlice", "HYPE-PERP"));

        let sl_id = store.add_conditional_order("p1", "0xAlice", "HYPE-PERP", TriggerType::StopLoss, 2300);
        let tp_id = store.add_conditional_order("p1", "0xAlice", "HYPE-PERP", TriggerType::TakeProfit, 2800);

        let active = store.get_active_conditional_orders("HYPE-PERP");
        assert_eq!(active.len(), 2);

        // Trigger the stop-loss
        store.update_conditional_order_status(&sl_id, ConditionalStatus::Triggered);
        let active = store.get_active_conditional_orders("HYPE-PERP");
        assert_eq!(active.len(), 1);

        // Close position should cancel remaining
        store.close_position("p1", 2300, 200, false, 300, None);
        let active = store.get_active_conditional_orders("HYPE-PERP");
        assert_eq!(active.len(), 0);
    }

    #[test]
    fn test_funding_history() {
        let store = make_store();
        for i in 0..5 {
            store.add_funding_record(FundingRecord {
                market: "HYPE-PERP".to_string(),
                rate_bps: i as i64,
                long_size: 100,
                short_size: 80,
                applied_at: 1000 + i,
            });
        }

        let history = store.get_funding_history("HYPE-PERP", 3);
        assert_eq!(history.len(), 3);
        // Most recent first
        assert_eq!(history[0].rate_bps, 4);
        assert_eq!(history[2].rate_bps, 2);
    }

    // ============================================================
    // Leaderboard tests
    // ============================================================

    #[test]
    fn test_leaderboard_basic_profit() {
        let store = make_store();
        store.insert(make_position("p1", "0xAlice", "HYPE-PERP"));
        store.close_position("p1", 2700, 2000, true, 2500, None);

        let entry = store.get_leaderboard_entry("0xAlice").unwrap();
        assert_eq!(entry.total_profit, 2000);
        assert_eq!(entry.total_loss, 0);
        assert_eq!(entry.net_pnl, 2000);
        assert_eq!(entry.trades_closed, 1);
        assert_eq!(entry.trades_won, 1);
        assert!((entry.win_rate - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn test_leaderboard_cumulative() {
        let store = make_store();

        // Trade 1: profit of 2000
        store.insert(make_position("p1", "0xAlice", "HYPE-PERP"));
        store.close_position("p1", 2700, 2000, true, 2500, None);

        // Trade 2: loss of 500
        store.insert(make_position("p2", "0xAlice", "HYPE-PERP"));
        store.close_position("p2", 2450, 500, false, 0, None);

        // Trade 3: profit of 1000
        store.insert(make_position("p3", "0xAlice", "HYPE-PERP"));
        store.close_position("p3", 2600, 1000, true, 1500, None);

        let entry = store.get_leaderboard_entry("0xAlice").unwrap();
        assert_eq!(entry.total_profit, 3000);
        assert_eq!(entry.total_loss, 500);
        assert_eq!(entry.net_pnl, 2500);
        assert_eq!(entry.trades_closed, 3);
        assert_eq!(entry.trades_won, 2);
        assert!((entry.win_rate - 2.0 / 3.0).abs() < 0.001);
    }

    #[test]
    fn test_leaderboard_multi_trader_ranking() {
        let store = make_store();

        // Alice: net +3000
        store.insert(make_position("p1", "0xAlice", "HYPE-PERP"));
        store.close_position("p1", 2800, 3000, true, 3500, None);

        // Bob: net -500
        store.insert(make_position("p2", "0xBob", "HYPE-PERP"));
        store.close_position("p2", 2450, 500, false, 0, None);

        // Charlie: net +1500
        store.insert(make_position("p3", "0xCharlie", "HYPE-PERP"));
        store.close_position("p3", 2650, 1500, true, 2000, None);

        let leaderboard = store.get_leaderboard(10);
        assert_eq!(leaderboard.len(), 3);
        // Sorted by net_pnl descending
        assert_eq!(leaderboard[0].address, "0xalice");
        assert_eq!(leaderboard[0].net_pnl, 3000);
        assert_eq!(leaderboard[1].address, "0xcharlie");
        assert_eq!(leaderboard[1].net_pnl, 1500);
        assert_eq!(leaderboard[2].address, "0xbob");
        assert_eq!(leaderboard[2].net_pnl, -500);
    }

    #[test]
    fn test_leaderboard_liquidation_counts_as_loss() {
        let store = make_store();
        store.insert(make_position("p1", "0xAlice", "HYPE-PERP"));

        store.liquidate_position("p1", "0x_liq_tx");

        let entry = store.get_leaderboard_entry("0xAlice").unwrap();
        assert_eq!(entry.total_loss, 500); // collateral = 500 from make_position
        assert_eq!(entry.net_pnl, -500);
        assert_eq!(entry.trades_closed, 1);
        assert_eq!(entry.trades_won, 0);
        assert!((entry.win_rate - 0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn test_leaderboard_limit() {
        let store = make_store();

        for i in 0..10 {
            let id = format!("p{}", i);
            let owner = format!("0xTrader{}", i);
            let mut pos = make_position(&id, &owner, "HYPE-PERP");
            pos.size = 1;
            store.insert(pos);
            store.close_position(&id, 2600, (i as u64 + 1) * 100, true, 600, None);
        }

        let top5 = store.get_leaderboard(5);
        assert_eq!(top5.len(), 5);
        // Highest PnL first
        assert_eq!(top5[0].net_pnl, 1000); // Trader9
        assert_eq!(top5[4].net_pnl, 600);  // Trader5
    }

    #[test]
    fn test_leaderboard_case_insensitive() {
        let store = make_store();

        store.insert(make_position("p1", "0xAlice", "HYPE-PERP"));
        store.close_position("p1", 2700, 100, true, 600, None);

        // Look up with different case
        assert!(store.get_leaderboard_entry("0xALICE").is_some());
        assert!(store.get_leaderboard_entry("0xalice").is_some());
    }

    #[test]
    fn test_leaderboard_nonexistent_address() {
        let store = make_store();
        assert!(store.get_leaderboard_entry("0xNobody").is_none());
    }
}

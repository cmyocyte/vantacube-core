//! In-process order metadata storage with concurrent access.
//!
//! Uses `DashMap` for lock-free concurrent reads (HTTP GET) while the clearing
//! thread writes status updates. No global lock — each DashMap shard is
//! independent, so reads and writes to different orders never contend.
//!
//! Order metadata only (~300 bytes per order). The 1.2MB BFV ciphertext stays
//! in `SimdMatcher`, not here.

use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::broadcast;
use tracing::info;

// ============================================================
// Order status enum (mirrors TypeScript OrderStatus)
// ============================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrderStatus {
    Pending,
    Queued,
    Matching,
    Matched,
    Decrypting,
    Settling,
    Settled,
    Failed,
    Expired,
    Cancelled,
}

impl std::fmt::Display for OrderStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pending => write!(f, "pending"),
            Self::Queued => write!(f, "queued"),
            Self::Matching => write!(f, "matching"),
            Self::Matched => write!(f, "matched"),
            Self::Decrypting => write!(f, "decrypting"),
            Self::Settling => write!(f, "settling"),
            Self::Settled => write!(f, "settled"),
            Self::Failed => write!(f, "failed"),
            Self::Expired => write!(f, "expired"),
            Self::Cancelled => write!(f, "cancelled"),
        }
    }
}

// ============================================================
// Order metadata (NO ciphertext — that stays in SimdMatcher)
// ============================================================

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OrderMeta {
    pub id: String,
    pub input_mint: String,
    pub output_mint: String,
    pub owner: String,
    pub status: OrderStatus,
    pub order_type: u8, // 0=Limit, 1=Market, 2=IOC, 3=PostOnly, 4=GTC
    pub created_at: u64, // Unix timestamp ms
    pub nonce: u64,
    pub encryption_epoch: u64,
    // Populated after matching
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub match_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fill_amount: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clearing_price: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fully_filled: Option<bool>,
    // Populated after settlement
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settled_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_hash: Option<String>,
    // Cancellation
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cancel_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub post_only_rejected: Option<bool>,
    /// Per-user encrypted fill (base64-encoded fhe crate ciphertext, ~550KB).
    /// Populated asynchronously by EncryptionWorker after matching.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_fill: Option<String>,
}

// ============================================================
// WebSocket event types
// ============================================================

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsEvent {
    OrderSubmitted {
        #[serde(rename = "orderId")]
        order_id: String,
        status: OrderStatus,
    },
    MatchFound {
        #[serde(rename = "orderId")]
        order_id: String,
        #[serde(rename = "matchId")]
        match_id: String,
        #[serde(rename = "fillAmount")]
        fill_amount: u64,
        #[serde(rename = "clearingPrice")]
        clearing_price: u64,
        #[serde(rename = "fullyFilled")]
        fully_filled: bool,
        #[serde(skip_serializing_if = "Option::is_none", rename = "encryptedFill")]
        encrypted_fill: Option<String>, // base64
    },
    SettlementComplete {
        #[serde(rename = "orderId")]
        order_id: String,
        #[serde(rename = "matchId")]
        match_id: String,
        #[serde(rename = "txHash")]
        tx_hash: String,
    },
    OrderCancelled {
        #[serde(rename = "orderId")]
        order_id: String,
    },
    OrderRejected {
        #[serde(rename = "orderId")]
        order_id: String,
        reason: String,
    },
    Error {
        error: String,
    },
    /// Per-user encrypted fill delivered asynchronously after matching.
    EncryptedFillReady {
        #[serde(rename = "orderId")]
        order_id: String,
        #[serde(rename = "encryptedFill")]
        encrypted_fill: String, // base64
    },
    // ---- Perpetual futures events ----
    PerpPositionOpened {
        #[serde(rename = "positionId")]
        position_id: String,
        market: String,
        side: String,
        #[serde(skip_serializing_if = "Option::is_none", rename = "txHash")]
        tx_hash: Option<String>,
    },
    PerpPositionClosed {
        #[serde(rename = "positionId")]
        position_id: String,
        reason: String,
        #[serde(rename = "pnlAmount")]
        pnl_amount: u64,
        #[serde(rename = "isProfit")]
        is_profit: bool,
        #[serde(skip_serializing_if = "Option::is_none", rename = "txHash")]
        tx_hash: Option<String>,
    },
    PerpLiquidation {
        #[serde(rename = "positionId")]
        position_id: String,
        owner: String,
        #[serde(rename = "txHash")]
        tx_hash: String,
    },
    /// Per-user encrypted PnL delivered asynchronously after position close.
    PerpEncryptedPnlReady {
        #[serde(rename = "positionId")]
        position_id: String,
        #[serde(rename = "encryptedPnl")]
        encrypted_pnl: String,
        #[serde(rename = "encryptedReturned")]
        encrypted_returned: String,
    },
    // ---- TWAP events ----
    TwapSliceExecuted {
        #[serde(rename = "twapId")]
        twap_id: String,
        #[serde(rename = "sliceIndex")]
        slice_index: u32,
        #[serde(rename = "positionId")]
        position_id: String,
        size: u64,
        price: u64,
    },
    TwapCompleted {
        #[serde(rename = "twapId")]
        twap_id: String,
        #[serde(rename = "positionIds")]
        position_ids: Vec<String>,
    },
    /// Public leaderboard update — broadcast to all connected clients.
    /// Reveals only aggregate realized PnL, never position details.
    LeaderboardUpdate {
        address: String,
        #[serde(rename = "netPnl")]
        net_pnl: i64,
        #[serde(rename = "tradesClosed")]
        trades_closed: u64,
        #[serde(rename = "winRate")]
        win_rate: f64,
    },
}

/// A targeted WebSocket event: the event plus the address to route it to.
#[derive(Debug, Clone)]
pub struct TargetedWsEvent {
    pub address: String, // lowercase owner address
    pub event: WsEvent,
}

// ============================================================
// OrderStore: DashMap-based concurrent order storage
// ============================================================

pub struct OrderStore {
    /// Primary index: order_id -> OrderMeta
    by_id: DashMap<String, OrderMeta>,
    /// Secondary index: owner (lowercase) -> Set<order_id>
    by_owner: DashMap<String, HashSet<String>>,
    /// Secondary index: canonical pair key -> Set<order_id>
    by_pair: DashMap<String, HashSet<String>>,
    /// Secondary index: OrderStatus -> Set<order_id>
    by_status: DashMap<OrderStatus, HashSet<String>>,
    /// Broadcast channel for WebSocket events
    ws_tx: broadcast::Sender<TargetedWsEvent>,
    /// Statistics
    total_submitted: AtomicU64,
    total_matched: AtomicU64,
    total_settled: AtomicU64,
    total_cancelled: AtomicU64,
}

impl OrderStore {
    /// Create a new order store with a broadcast channel for WebSocket events.
    pub fn new() -> Self {
        let (ws_tx, _) = broadcast::channel(4096);
        Self {
            by_id: DashMap::new(),
            by_owner: DashMap::new(),
            by_pair: DashMap::new(),
            by_status: DashMap::new(),
            ws_tx,
            total_submitted: AtomicU64::new(0),
            total_matched: AtomicU64::new(0),
            total_settled: AtomicU64::new(0),
            total_cancelled: AtomicU64::new(0),
        }
    }

    /// Insert a new order. Updates all indexes and broadcasts OrderSubmitted.
    pub fn insert(&self, meta: OrderMeta) {
        let id = meta.id.clone();
        let owner = meta.owner.to_lowercase();
        let pair_key = canonical_pair_key(&meta.input_mint, &meta.output_mint);
        let status = meta.status;

        // Broadcast before insert (clone fields we need)
        let _ = self.ws_tx.send(TargetedWsEvent {
            address: owner.clone(),
            event: WsEvent::OrderSubmitted {
                order_id: id.clone(),
                status,
            },
        });

        // Primary index
        self.by_id.insert(id.clone(), meta);

        // Secondary indexes
        self.by_owner
            .entry(owner)
            .or_insert_with(HashSet::new)
            .insert(id.clone());
        self.by_pair
            .entry(pair_key)
            .or_insert_with(HashSet::new)
            .insert(id.clone());
        self.by_status
            .entry(status)
            .or_insert_with(HashSet::new)
            .insert(id);

        self.total_submitted.fetch_add(1, Ordering::Relaxed);
    }

    /// Get a single order by ID.
    pub fn get(&self, order_id: &str) -> Option<OrderMeta> {
        self.by_id.get(order_id).map(|r| r.clone())
    }

    /// Get all orders for an owner address (case-insensitive).
    pub fn get_by_owner(&self, owner: &str) -> Vec<OrderMeta> {
        let owner_lower = owner.to_lowercase();
        match self.by_owner.get(&owner_lower) {
            Some(ids) => ids
                .iter()
                .filter_map(|id| self.by_id.get(id).map(|r| r.clone()))
                .collect(),
            None => Vec::new(),
        }
    }

    /// Update order status, applying lifecycle timestamps.
    /// Moves the order between status indexes.
    pub fn update_status(&self, order_id: &str, new_status: OrderStatus) {
        if let Some(mut entry) = self.by_id.get_mut(order_id) {
            let old_status = entry.status;
            if old_status == new_status {
                return;
            }

            // Update lifecycle timestamps
            let now = now_ms();
            match new_status {
                OrderStatus::Matched => entry.matched_at = Some(now),
                OrderStatus::Settled => entry.settled_at = Some(now),
                _ => {}
            }
            entry.status = new_status;

            // Update status index
            if let Some(mut old_set) = self.by_status.get_mut(&old_status) {
                old_set.remove(order_id);
            }
            self.by_status
                .entry(new_status)
                .or_insert_with(HashSet::new)
                .insert(order_id.to_string());
        }
    }

    /// Record a match result for an order.
    /// Sets status=Matched, populates fill fields, broadcasts MatchFound.
    pub fn record_match(
        &self,
        order_id: &str,
        match_id: &str,
        fill_amount: u64,
        clearing_price: u64,
        fully_filled: bool,
        encrypted_fill_b64: Option<String>,
    ) {
        let owner = if let Some(mut entry) = self.by_id.get_mut(order_id) {
            let old_status = entry.status;
            let now = now_ms();
            entry.status = OrderStatus::Matched;
            entry.matched_at = Some(now);
            entry.match_id = Some(match_id.to_string());
            entry.fill_amount = Some(fill_amount);
            entry.clearing_price = Some(clearing_price);
            entry.fully_filled = Some(fully_filled);

            // Update status index
            if let Some(mut old_set) = self.by_status.get_mut(&old_status) {
                old_set.remove(order_id);
            }
            self.by_status
                .entry(OrderStatus::Matched)
                .or_insert_with(HashSet::new)
                .insert(order_id.to_string());

            self.total_matched.fetch_add(1, Ordering::Relaxed);
            Some(entry.owner.to_lowercase())
        } else {
            None
        };

        // Broadcast outside of DashMap lock
        if let Some(addr) = owner {
            let _ = self.ws_tx.send(TargetedWsEvent {
                address: addr,
                event: WsEvent::MatchFound {
                    order_id: order_id.to_string(),
                    match_id: match_id.to_string(),
                    fill_amount,
                    clearing_price,
                    fully_filled,
                    encrypted_fill: encrypted_fill_b64,
                },
            });
        }
    }

    /// Record settlement completion.
    /// Sets status=Settled, populates tx_hash, broadcasts SettlementComplete.
    pub fn record_settlement(&self, order_id: &str, tx_hash: &str) {
        let (owner, match_id) = if let Some(mut entry) = self.by_id.get_mut(order_id) {
            let old_status = entry.status;
            let now = now_ms();
            entry.status = OrderStatus::Settled;
            entry.settled_at = Some(now);
            entry.tx_hash = Some(tx_hash.to_string());

            // Update status index
            if let Some(mut old_set) = self.by_status.get_mut(&old_status) {
                old_set.remove(order_id);
            }
            self.by_status
                .entry(OrderStatus::Settled)
                .or_insert_with(HashSet::new)
                .insert(order_id.to_string());

            self.total_settled.fetch_add(1, Ordering::Relaxed);
            (
                Some(entry.owner.to_lowercase()),
                entry.match_id.clone().unwrap_or_default(),
            )
        } else {
            (None, String::new())
        };

        if let Some(addr) = owner {
            let _ = self.ws_tx.send(TargetedWsEvent {
                address: addr,
                event: WsEvent::SettlementComplete {
                    order_id: order_id.to_string(),
                    match_id,
                    tx_hash: tx_hash.to_string(),
                },
            });
        }
    }

    /// Update an order's encrypted fill (delivered asynchronously by EncryptionWorker).
    ///
    /// Sets the `encrypted_fill` field and broadcasts `EncryptedFillReady`.
    /// Returns quietly if the order is not found (may have been cancelled).
    pub fn update_encrypted_fill(&self, order_id: &str, owner: &str, encrypted_fill_b64: &str) {
        if let Some(mut entry) = self.by_id.get_mut(order_id) {
            entry.encrypted_fill = Some(encrypted_fill_b64.to_string());
        } else {
            return; // Order not found — may have been cancelled
        }

        // Broadcast outside of DashMap lock
        let _ = self.ws_tx.send(TargetedWsEvent {
            address: owner.to_lowercase(),
            event: WsEvent::EncryptedFillReady {
                order_id: order_id.to_string(),
                encrypted_fill: encrypted_fill_b64.to_string(),
            },
        });
    }

    /// Cancel an order (only if still Pending or Queued).
    /// Returns true if cancelled, false if not found or not cancellable.
    pub fn cancel(&self, order_id: &str) -> bool {
        let owner = if let Some(mut entry) = self.by_id.get_mut(order_id) {
            let old_status = entry.status;
            if old_status != OrderStatus::Pending && old_status != OrderStatus::Queued {
                return false;
            }
            entry.status = OrderStatus::Cancelled;
            entry.cancel_reason = Some("user_cancelled".to_string());

            // Update status index
            if let Some(mut old_set) = self.by_status.get_mut(&old_status) {
                old_set.remove(order_id);
            }
            self.by_status
                .entry(OrderStatus::Cancelled)
                .or_insert_with(HashSet::new)
                .insert(order_id.to_string());

            self.total_cancelled.fetch_add(1, Ordering::Relaxed);
            Some(entry.owner.to_lowercase())
        } else {
            return false;
        };

        if let Some(addr) = owner {
            let _ = self.ws_tx.send(TargetedWsEvent {
                address: addr,
                event: WsEvent::OrderCancelled {
                    order_id: order_id.to_string(),
                },
            });
        }
        true
    }

    /// Get the broadcast sender (each WS connection subscribes to this).
    pub fn ws_sender(&self) -> broadcast::Sender<TargetedWsEvent> {
        self.ws_tx.clone()
    }

    /// Get summary statistics.
    pub fn stats(&self) -> serde_json::Value {
        serde_json::json!({
            "totalSubmitted": self.total_submitted.load(Ordering::Relaxed),
            "totalMatched": self.total_matched.load(Ordering::Relaxed),
            "totalSettled": self.total_settled.load(Ordering::Relaxed),
            "totalCancelled": self.total_cancelled.load(Ordering::Relaxed),
            "activeOrders": self.by_id.len(),
        })
    }

    /// Total number of orders in the store.
    pub fn len(&self) -> usize {
        self.by_id.len()
    }
}

// ============================================================
// Helpers
// ============================================================

/// Canonical pair key: lexicographic ordering of (mint_a, mint_b).
fn canonical_pair_key(a: &str, b: &str) -> String {
    let a_lower = a.to_lowercase();
    let b_lower = b.to_lowercase();
    if a_lower <= b_lower {
        format!("{}:{}", a_lower, b_lower)
    } else {
        format!("{}:{}", b_lower, a_lower)
    }
}

/// Current time in milliseconds since Unix epoch.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

// ============================================================
// Settlement pipeline integration
// ============================================================

impl fhe_dex_coprocessor::evm::settlement_pipeline::SettlementOrderCallbacks for OrderStore {
    fn mark_settling(&self, order_id: &str) {
        self.update_status(order_id, OrderStatus::Settling);
    }

    fn record_settlement(&self, order_id: &str, tx_hash: &str) {
        OrderStore::record_settlement(self, order_id, tx_hash);
    }

    fn mark_failed(&self, order_id: &str) {
        self.update_status(order_id, OrderStatus::Failed);
    }
}

// ============================================================
// Tests
// ============================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn make_order(id: &str, owner: &str) -> OrderMeta {
        OrderMeta {
            id: id.to_string(),
            input_mint: "0xAAAA".to_string(),
            output_mint: "0xBBBB".to_string(),
            owner: owner.to_string(),
            status: OrderStatus::Pending,
            order_type: 0,
            created_at: now_ms(),
            nonce: 1,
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
        }
    }

    #[test]
    fn test_insert_and_get() {
        let store = OrderStore::new();
        let order = make_order("order-1", "0xUser1");
        store.insert(order);

        let fetched = store.get("order-1").unwrap();
        assert_eq!(fetched.id, "order-1");
        assert_eq!(fetched.status, OrderStatus::Pending);
        assert_eq!(fetched.owner, "0xUser1");
    }

    #[test]
    fn test_get_nonexistent() {
        let store = OrderStore::new();
        assert!(store.get("nonexistent").is_none());
    }

    #[test]
    fn test_get_by_owner() {
        let store = OrderStore::new();
        store.insert(make_order("o1", "0xAlice"));
        store.insert(make_order("o2", "0xAlice"));
        store.insert(make_order("o3", "0xBob"));

        let alice_orders = store.get_by_owner("0xalice"); // case insensitive
        assert_eq!(alice_orders.len(), 2);

        let bob_orders = store.get_by_owner("0xBob");
        assert_eq!(bob_orders.len(), 1);

        let nobody_orders = store.get_by_owner("0xNobody");
        assert_eq!(nobody_orders.len(), 0);
    }

    #[test]
    fn test_update_status_lifecycle() {
        let store = OrderStore::new();
        store.insert(make_order("o1", "0xUser"));

        store.update_status("o1", OrderStatus::Queued);
        assert_eq!(store.get("o1").unwrap().status, OrderStatus::Queued);

        store.update_status("o1", OrderStatus::Matching);
        assert_eq!(store.get("o1").unwrap().status, OrderStatus::Matching);

        store.update_status("o1", OrderStatus::Matched);
        let order = store.get("o1").unwrap();
        assert_eq!(order.status, OrderStatus::Matched);
        assert!(order.matched_at.is_some());
    }

    #[test]
    fn test_record_match() {
        let store = OrderStore::new();
        store.insert(make_order("o1", "0xUser"));

        store.record_match("o1", "match-1", 500, 100, true, None);

        let order = store.get("o1").unwrap();
        assert_eq!(order.status, OrderStatus::Matched);
        assert_eq!(order.match_id, Some("match-1".to_string()));
        assert_eq!(order.fill_amount, Some(500));
        assert_eq!(order.clearing_price, Some(100));
        assert_eq!(order.fully_filled, Some(true));
    }

    #[test]
    fn test_record_settlement() {
        let store = OrderStore::new();
        store.insert(make_order("o1", "0xUser"));
        store.record_match("o1", "match-1", 500, 100, true, None);

        store.record_settlement("o1", "0xTxHash123");

        let order = store.get("o1").unwrap();
        assert_eq!(order.status, OrderStatus::Settled);
        assert_eq!(order.tx_hash, Some("0xTxHash123".to_string()));
        assert!(order.settled_at.is_some());
    }

    #[test]
    fn test_cancel_only_pending() {
        let store = OrderStore::new();
        store.insert(make_order("o1", "0xUser"));
        store.insert(make_order("o2", "0xUser"));

        // Cancel pending order → success
        assert!(store.cancel("o1"));
        assert_eq!(store.get("o1").unwrap().status, OrderStatus::Cancelled);

        // Move o2 to Matched, then try cancel → fail
        store.record_match("o2", "match-1", 500, 100, true, None);
        assert!(!store.cancel("o2"));
        assert_eq!(store.get("o2").unwrap().status, OrderStatus::Matched);
    }

    #[test]
    fn test_cancel_nonexistent() {
        let store = OrderStore::new();
        assert!(!store.cancel("nonexistent"));
    }

    #[test]
    fn test_cancel_queued() {
        let store = OrderStore::new();
        store.insert(make_order("o1", "0xUser"));
        store.update_status("o1", OrderStatus::Queued);

        // Cancel queued order → success
        assert!(store.cancel("o1"));
        assert_eq!(store.get("o1").unwrap().status, OrderStatus::Cancelled);
    }

    #[test]
    fn test_broadcast_on_insert() {
        let store = OrderStore::new();
        let mut rx = store.ws_sender().subscribe();

        store.insert(make_order("o1", "0xUser"));

        let event = rx.try_recv().unwrap();
        assert_eq!(event.address, "0xuser"); // lowercase
        match event.event {
            WsEvent::OrderSubmitted { order_id, status } => {
                assert_eq!(order_id, "o1");
                assert_eq!(status, OrderStatus::Pending);
            }
            _ => panic!("Expected OrderSubmitted"),
        }
    }

    #[test]
    fn test_broadcast_on_match() {
        let store = OrderStore::new();
        let mut rx = store.ws_sender().subscribe();

        store.insert(make_order("o1", "0xUser"));
        let _ = rx.try_recv(); // consume OrderSubmitted

        store.record_match("o1", "match-1", 500, 100, true, None);

        let event = rx.try_recv().unwrap();
        match event.event {
            WsEvent::MatchFound {
                order_id,
                fill_amount,
                ..
            } => {
                assert_eq!(order_id, "o1");
                assert_eq!(fill_amount, 500);
            }
            _ => panic!("Expected MatchFound"),
        }
    }

    #[test]
    fn test_broadcast_on_cancel() {
        let store = OrderStore::new();
        let mut rx = store.ws_sender().subscribe();

        store.insert(make_order("o1", "0xUser"));
        let _ = rx.try_recv(); // consume OrderSubmitted

        store.cancel("o1");

        let event = rx.try_recv().unwrap();
        match event.event {
            WsEvent::OrderCancelled { order_id } => {
                assert_eq!(order_id, "o1");
            }
            _ => panic!("Expected OrderCancelled"),
        }
    }

    #[test]
    fn test_stats() {
        let store = OrderStore::new();
        store.insert(make_order("o1", "0xUser"));
        store.insert(make_order("o2", "0xUser"));
        store.record_match("o1", "m1", 100, 50, true, None);
        store.cancel("o2");

        let stats = store.stats();
        assert_eq!(stats["totalSubmitted"], 2);
        assert_eq!(stats["totalMatched"], 1);
        assert_eq!(stats["totalCancelled"], 1);
        assert_eq!(stats["activeOrders"], 2);
    }

    #[test]
    fn test_secondary_index_consistency() {
        let store = OrderStore::new();
        store.insert(make_order("o1", "0xUser"));

        // Initially in Pending status index
        assert!(store
            .by_status
            .get(&OrderStatus::Pending)
            .map(|s| s.contains("o1"))
            .unwrap_or(false));

        // Move to Matched
        store.record_match("o1", "m1", 100, 50, true, None);

        // Should no longer be in Pending index
        let in_pending = store
            .by_status
            .get(&OrderStatus::Pending)
            .map(|s| s.contains("o1"))
            .unwrap_or(false);
        assert!(!in_pending);

        // Should be in Matched index
        assert!(store
            .by_status
            .get(&OrderStatus::Matched)
            .map(|s| s.contains("o1"))
            .unwrap_or(false));
    }

    #[test]
    fn test_canonical_pair_key() {
        assert_eq!(canonical_pair_key("0xBBBB", "0xAAAA"), "0xaaaa:0xbbbb");
        assert_eq!(canonical_pair_key("0xAAAA", "0xBBBB"), "0xaaaa:0xbbbb");
    }

    #[test]
    fn test_concurrent_insert_and_query() {
        use std::sync::Arc;
        use std::thread;

        let store = Arc::new(OrderStore::new());
        let mut handles = Vec::new();

        // 10 inserter threads
        for t in 0..10 {
            let store = store.clone();
            handles.push(thread::spawn(move || {
                for i in 0..100 {
                    let id = format!("t{}-o{}", t, i);
                    store.insert(make_order(&id, &format!("0xUser{}", t)));
                }
            }));
        }

        // 5 reader threads
        for t in 0..5 {
            let store = store.clone();
            handles.push(thread::spawn(move || {
                for _ in 0..200 {
                    let _ = store.get_by_owner(&format!("0xUser{}", t));
                    let _ = store.stats();
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }

        assert_eq!(store.len(), 1000);
    }
}

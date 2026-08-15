//! Resting Book — Persistent Encrypted Orders Across Batch Windows
//!
//! Orders with resting order types (Limit, GTC, PostOnly) survive clearing
//! windows when they are not matched. They are merged with fresh orders in
//! the next batch clearing.
//!
//! # Architecture
//!
//! ```text
//! ┌──────────────┐    ┌─────────────────┐    ┌───────────────┐
//! │  Fresh batch  │───>│  Batch clearing  │───>│  Settlement   │
//! └──────────────┘    └─────────────────┘    └───────────────┘
//!                            │                       │
//!                            │ unmatched             │ matched
//!                            ▼                       ▼
//!                     ┌─────────────┐         ┌───────────┐
//!                     │ Resting book │         │  Archive  │
//!                     └─────────────┘         └───────────┘
//!                            │
//!                            │ merge next batch
//!                            ▼
//!                     ┌──────────────┐
//!                     │  Next batch   │
//!                     └──────────────┘
//! ```
//!
//! # Encrypted State
//!
//! Resting orders keep their encrypted amounts. After a partial fill,
//! the remaining amount is computed via encrypted subtraction and stored
//! as the new `remaining_amount`.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::heongpu::order::OrderType;

/// A resting order entry in the book.
///
/// Contains the order metadata needed for re-injection into the next
/// clearing batch, plus TTL management fields.
#[derive(Debug, Clone)]
pub struct RestingOrder {
    /// Unique order identifier
    pub order_id: String,
    /// Trading pair: (base_mint, quote_mint)
    pub pair: (String, String),
    /// Whether this is a bid (true) or ask (false)
    pub is_bid: bool,
    /// Price bucket index (0..127)
    pub bucket_index: u8,
    /// Order type (only resting types should be here)
    pub order_type: OrderType,
    /// Owner address
    pub owner: String,
    /// Original order expiration (Unix timestamp seconds)
    pub expires_at: i64,
    /// When this order was first placed
    pub created_at: Instant,
    /// When this order was last involved in a clearing
    pub last_clearing_at: Instant,
    /// Number of clearing windows this order has survived
    pub clearing_count: u32,
    /// Original plaintext volume (used for SIMD re-packing).
    /// The encrypted amount is held externally by the HEonGPU order store.
    pub volume: u64,
    /// Remaining volume after partial fills (starts equal to `volume`)
    pub remaining_volume: u64,
}

impl RestingOrder {
    /// Check if the order has expired based on its expiry timestamp.
    pub fn is_expired(&self, current_time_secs: i64) -> bool {
        self.expires_at > 0 && current_time_secs >= self.expires_at
    }

    /// Check if the order has exceeded a maximum idle duration.
    pub fn is_stale(&self, max_idle: Duration) -> bool {
        self.last_clearing_at.elapsed() > max_idle
    }

    /// Check if the order still has volume to fill.
    pub fn has_remaining(&self) -> bool {
        self.remaining_volume > 0
    }

    /// Apply a partial fill, reducing the remaining volume.
    /// Returns the filled amount (clamped to remaining).
    pub fn apply_fill(&mut self, fill_volume: u64) -> u64 {
        let filled = fill_volume.min(self.remaining_volume);
        self.remaining_volume -= filled;
        filled
    }

    /// Record that this order survived a clearing window.
    pub fn record_clearing(&mut self) {
        self.clearing_count += 1;
        self.last_clearing_at = Instant::now();
    }
}

/// Configuration for the resting book.
#[derive(Debug, Clone)]
pub struct RestingBookConfig {
    /// Maximum time an order can rest without being involved in a clearing.
    /// Orders exceeding this are evicted. Default: 1 hour.
    pub max_idle: Duration,
    /// Maximum number of clearing windows an order can survive.
    /// Prevents orders from resting indefinitely. Default: 100.
    pub max_clearings: u32,
    /// Maximum number of resting orders per trading pair.
    /// Prevents unbounded memory growth. Default: 10,000.
    pub max_orders_per_pair: usize,
}

impl Default for RestingBookConfig {
    fn default() -> Self {
        Self {
            max_idle: Duration::from_secs(3600),
            max_clearings: 100,
            max_orders_per_pair: 10_000,
        }
    }
}

/// Resting book: stores orders that survive clearing windows.
///
/// Orders are organized by trading pair and side for efficient
/// re-injection into the next batch clearing.
pub struct RestingBook {
    /// Resting orders indexed by order ID for O(1) lookup
    orders: HashMap<String, RestingOrder>,
    /// Order IDs grouped by (pair, is_bid) for efficient batch retrieval
    pair_index: HashMap<(String, String), PairRestingOrders>,
    /// Configuration
    config: RestingBookConfig,
}

/// Per-pair resting order tracking.
struct PairRestingOrders {
    /// Bid order IDs
    bid_ids: Vec<String>,
    /// Ask order IDs
    ask_ids: Vec<String>,
}

impl PairRestingOrders {
    fn new() -> Self {
        Self {
            bid_ids: Vec::new(),
            ask_ids: Vec::new(),
        }
    }

    fn total(&self) -> usize {
        self.bid_ids.len() + self.ask_ids.len()
    }
}

impl RestingBook {
    /// Create a new resting book with the given configuration.
    pub fn new(config: RestingBookConfig) -> Self {
        Self {
            orders: HashMap::new(),
            pair_index: HashMap::new(),
            config,
        }
    }

    /// Create with default configuration.
    pub fn with_defaults() -> Self {
        Self::new(RestingBookConfig::default())
    }

    /// Add an unmatched order to the resting book.
    ///
    /// Only orders with resting order types (Limit, GTC, PostOnly) should
    /// be added. Market and IOC orders should be discarded.
    ///
    /// Returns `false` if the order was rejected (wrong type or pair full).
    pub fn add_resting_order(&mut self, order: RestingOrder) -> bool {
        if !order.order_type.should_rest() {
            return false;
        }

        if !order.has_remaining() {
            return false;
        }

        let pair_key = order.pair.clone();

        // Check per-pair capacity
        let pair_orders = self.pair_index
            .entry(pair_key.clone())
            .or_insert_with(PairRestingOrders::new);

        if pair_orders.total() >= self.config.max_orders_per_pair {
            return false;
        }

        // Add to pair index
        if order.is_bid {
            pair_orders.bid_ids.push(order.order_id.clone());
        } else {
            pair_orders.ask_ids.push(order.order_id.clone());
        }

        // Store order
        self.orders.insert(order.order_id.clone(), order);
        true
    }

    /// Remove an order from the resting book (e.g., after fill or cancellation).
    pub fn remove_order(&mut self, order_id: &str) -> Option<RestingOrder> {
        let order = self.orders.remove(order_id)?;

        // Remove from pair index
        if let Some(pair_orders) = self.pair_index.get_mut(&order.pair) {
            if order.is_bid {
                pair_orders.bid_ids.retain(|id| id != order_id);
            } else {
                pair_orders.ask_ids.retain(|id| id != order_id);
            }
        }

        Some(order)
    }

    /// Get all resting orders for a trading pair, ready to merge with
    /// the next fresh batch.
    ///
    /// Returns (bid_orders, ask_orders).
    pub fn get_orders_for_pair(
        &self,
        pair: &(String, String),
    ) -> (Vec<&RestingOrder>, Vec<&RestingOrder>) {
        let pair_orders = match self.pair_index.get(pair) {
            Some(p) => p,
            None => return (Vec::new(), Vec::new()),
        };

        let bids: Vec<&RestingOrder> = pair_orders.bid_ids.iter()
            .filter_map(|id| self.orders.get(id))
            .collect();

        let asks: Vec<&RestingOrder> = pair_orders.ask_ids.iter()
            .filter_map(|id| self.orders.get(id))
            .collect();

        (bids, asks)
    }

    /// Drain all resting orders for a pair (consuming them for merge).
    ///
    /// After calling this, the pair has no resting orders. The caller
    /// is responsible for re-adding unmatched orders after clearing.
    pub fn drain_orders_for_pair(
        &mut self,
        pair: &(String, String),
    ) -> Vec<RestingOrder> {
        let pair_orders = match self.pair_index.get_mut(pair) {
            Some(p) => p,
            None => return Vec::new(),
        };

        let all_ids: Vec<String> = pair_orders.bid_ids.drain(..)
            .chain(pair_orders.ask_ids.drain(..))
            .collect();

        all_ids.into_iter()
            .filter_map(|id| self.orders.remove(&id))
            .collect()
    }

    /// Record that all resting orders for a pair survived a clearing.
    pub fn record_clearing_for_pair(&mut self, pair: &(String, String)) {
        let ids: Vec<String> = if let Some(pair_orders) = self.pair_index.get(pair) {
            pair_orders.bid_ids.iter()
                .chain(pair_orders.ask_ids.iter())
                .cloned()
                .collect()
        } else {
            return;
        };

        for id in ids {
            if let Some(order) = self.orders.get_mut(&id) {
                order.record_clearing();
            }
        }
    }

    /// Evict expired and stale orders from the book.
    ///
    /// Returns the number of orders evicted.
    pub fn cleanup(&mut self, current_time_secs: i64) -> usize {
        let ids_to_remove: Vec<String> = self.orders.iter()
            .filter(|(_, order)| {
                order.is_expired(current_time_secs)
                    || order.is_stale(self.config.max_idle)
                    || order.clearing_count > self.config.max_clearings
                    || !order.has_remaining()
            })
            .map(|(id, _)| id.clone())
            .collect();

        let count = ids_to_remove.len();
        for id in ids_to_remove {
            self.remove_order(&id);
        }
        count
    }

    /// Get a specific resting order.
    pub fn get_order(&self, order_id: &str) -> Option<&RestingOrder> {
        self.orders.get(order_id)
    }

    /// Get a mutable reference to a resting order.
    pub fn get_order_mut(&mut self, order_id: &str) -> Option<&mut RestingOrder> {
        self.orders.get_mut(order_id)
    }

    /// Total number of resting orders.
    pub fn total_orders(&self) -> usize {
        self.orders.len()
    }

    /// Number of trading pairs with resting orders.
    pub fn active_pairs(&self) -> usize {
        self.pair_index.values().filter(|p| p.total() > 0).count()
    }

    /// Get statistics.
    pub fn stats(&self) -> RestingBookStats {
        let mut bids = 0;
        let mut asks = 0;
        for pair_orders in self.pair_index.values() {
            bids += pair_orders.bid_ids.len();
            asks += pair_orders.ask_ids.len();
        }

        RestingBookStats {
            total_orders: self.orders.len(),
            total_bids: bids,
            total_asks: asks,
            active_pairs: self.active_pairs(),
        }
    }
}

/// Resting book statistics.
#[derive(Debug, Clone)]
pub struct RestingBookStats {
    pub total_orders: usize,
    pub total_bids: usize,
    pub total_asks: usize,
    pub active_pairs: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_resting_order(
        id: &str,
        pair: (&str, &str),
        is_bid: bool,
        order_type: OrderType,
        volume: u64,
    ) -> RestingOrder {
        RestingOrder {
            order_id: id.to_string(),
            pair: (pair.0.to_string(), pair.1.to_string()),
            is_bid,
            bucket_index: 64,
            order_type,
            owner: "0xowner".to_string(),
            expires_at: i64::MAX,
            created_at: Instant::now(),
            last_clearing_at: Instant::now(),
            clearing_count: 0,
            volume,
            remaining_volume: volume,
        }
    }

    #[test]
    fn test_add_resting_order() {
        let mut book = RestingBook::with_defaults();

        let order = make_resting_order("o1", ("SOL", "USDC"), true, OrderType::GTC, 100);
        assert!(book.add_resting_order(order));
        assert_eq!(book.total_orders(), 1);
    }

    #[test]
    fn test_reject_market_order() {
        let mut book = RestingBook::with_defaults();

        let order = make_resting_order("o1", ("SOL", "USDC"), true, OrderType::Market, 100);
        assert!(!book.add_resting_order(order));
        assert_eq!(book.total_orders(), 0);
    }

    #[test]
    fn test_reject_ioc_order() {
        let mut book = RestingBook::with_defaults();

        let order = make_resting_order("o1", ("SOL", "USDC"), true, OrderType::IOC, 100);
        assert!(!book.add_resting_order(order));
    }

    #[test]
    fn test_reject_zero_volume() {
        let mut book = RestingBook::with_defaults();

        let order = make_resting_order("o1", ("SOL", "USDC"), true, OrderType::GTC, 0);
        assert!(!book.add_resting_order(order));
    }

    #[test]
    fn test_remove_order() {
        let mut book = RestingBook::with_defaults();

        let order = make_resting_order("o1", ("SOL", "USDC"), true, OrderType::Limit, 100);
        book.add_resting_order(order);

        let removed = book.remove_order("o1");
        assert!(removed.is_some());
        assert_eq!(book.total_orders(), 0);
    }

    #[test]
    fn test_get_orders_for_pair() {
        let mut book = RestingBook::with_defaults();

        let bid1 = make_resting_order("b1", ("SOL", "USDC"), true, OrderType::GTC, 50);
        let bid2 = make_resting_order("b2", ("SOL", "USDC"), true, OrderType::GTC, 75);
        let ask1 = make_resting_order("a1", ("SOL", "USDC"), false, OrderType::Limit, 100);

        book.add_resting_order(bid1);
        book.add_resting_order(bid2);
        book.add_resting_order(ask1);

        let pair = ("SOL".to_string(), "USDC".to_string());
        let (bids, asks) = book.get_orders_for_pair(&pair);
        assert_eq!(bids.len(), 2);
        assert_eq!(asks.len(), 1);
    }

    #[test]
    fn test_drain_orders() {
        let mut book = RestingBook::with_defaults();

        let order = make_resting_order("o1", ("SOL", "USDC"), true, OrderType::GTC, 100);
        book.add_resting_order(order);

        let pair = ("SOL".to_string(), "USDC".to_string());
        let drained = book.drain_orders_for_pair(&pair);
        assert_eq!(drained.len(), 1);
        assert_eq!(book.total_orders(), 0);
    }

    #[test]
    fn test_partial_fill() {
        let mut order = make_resting_order("o1", ("SOL", "USDC"), true, OrderType::GTC, 100);

        let filled = order.apply_fill(40);
        assert_eq!(filled, 40);
        assert_eq!(order.remaining_volume, 60);
        assert!(order.has_remaining());

        let filled = order.apply_fill(80);
        assert_eq!(filled, 60); // clamped
        assert_eq!(order.remaining_volume, 0);
        assert!(!order.has_remaining());
    }

    #[test]
    fn test_cleanup_expired() {
        let mut book = RestingBook::with_defaults();

        let mut order = make_resting_order("o1", ("SOL", "USDC"), true, OrderType::GTC, 100);
        order.expires_at = 1000; // Already expired
        book.add_resting_order(order);

        let removed = book.cleanup(2000);
        assert_eq!(removed, 1);
        assert_eq!(book.total_orders(), 0);
    }

    #[test]
    fn test_cleanup_over_max_clearings() {
        let config = RestingBookConfig {
            max_clearings: 5,
            ..Default::default()
        };
        let mut book = RestingBook::new(config);

        let mut order = make_resting_order("o1", ("SOL", "USDC"), true, OrderType::GTC, 100);
        order.clearing_count = 6;
        book.add_resting_order(order);

        let removed = book.cleanup(0);
        assert_eq!(removed, 1);
    }

    #[test]
    fn test_per_pair_capacity() {
        let config = RestingBookConfig {
            max_orders_per_pair: 2,
            ..Default::default()
        };
        let mut book = RestingBook::new(config);

        let o1 = make_resting_order("o1", ("SOL", "USDC"), true, OrderType::GTC, 50);
        let o2 = make_resting_order("o2", ("SOL", "USDC"), false, OrderType::GTC, 60);
        let o3 = make_resting_order("o3", ("SOL", "USDC"), true, OrderType::GTC, 70);

        assert!(book.add_resting_order(o1));
        assert!(book.add_resting_order(o2));
        assert!(!book.add_resting_order(o3)); // capacity exceeded
        assert_eq!(book.total_orders(), 2);
    }

    #[test]
    fn test_stats() {
        let mut book = RestingBook::with_defaults();

        let b1 = make_resting_order("b1", ("SOL", "USDC"), true, OrderType::GTC, 50);
        let a1 = make_resting_order("a1", ("SOL", "USDC"), false, OrderType::Limit, 60);
        let b2 = make_resting_order("b2", ("ETH", "USDC"), true, OrderType::GTC, 70);

        book.add_resting_order(b1);
        book.add_resting_order(a1);
        book.add_resting_order(b2);

        let stats = book.stats();
        assert_eq!(stats.total_orders, 3);
        assert_eq!(stats.total_bids, 2);
        assert_eq!(stats.total_asks, 1);
        assert_eq!(stats.active_pairs, 2);
    }

    #[test]
    fn test_record_clearing() {
        let mut book = RestingBook::with_defaults();

        let order = make_resting_order("o1", ("SOL", "USDC"), true, OrderType::GTC, 100);
        book.add_resting_order(order);

        let pair = ("SOL".to_string(), "USDC".to_string());
        book.record_clearing_for_pair(&pair);

        let o = book.get_order("o1").unwrap();
        assert_eq!(o.clearing_count, 1);
    }

    #[test]
    fn test_order_expiration_check() {
        let order = RestingOrder {
            expires_at: 1000,
            ..make_resting_order("o1", ("SOL", "USDC"), true, OrderType::GTC, 100)
        };

        assert!(!order.is_expired(999));
        assert!(order.is_expired(1000));
        assert!(order.is_expired(1001));
    }

    #[test]
    fn test_order_no_expiry() {
        let order = RestingOrder {
            expires_at: 0, // No expiry
            ..make_resting_order("o1", ("SOL", "USDC"), true, OrderType::GTC, 100)
        };

        assert!(!order.is_expired(i64::MAX));
    }
}

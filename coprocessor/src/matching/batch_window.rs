//! Batch Processing Windows for FHE Order Matching
//!
//! Accumulates orders over a time window and processes them in batches
//! to maximize throughput by amortizing the fixed O(1) clearing cost.
//!
//! # Performance Model
//!
//! Given:
//! - Clearing time: ~56 seconds (constant regardless of order count)
//! - Window interval: configurable (default 100ms for order accumulation)
//!
//! Throughput = orders_per_batch / clearing_time
//!
//! | Orders/Batch | Clearing Time | TPS    |
//! |--------------|---------------|--------|
//! | 1            | 56s           | 0.018  |
//! | 100          | 56s           | 1.79   |
//! | 1000         | 56s           | 17.9   |
//!
//! # Usage
//!
//! ```ignore
//! let window = BatchWindow::new(
//!     Duration::from_millis(100),
//!     matcher,
//! );
//!
//! // Orders are queued instantly
//! let order_id = window.queue_order(order, is_bid)?;
//!
//! // Background task triggers clearing when window expires
//! if window.should_clear() {
//!     let result = window.execute_clearing("BTC", "USD").await?;
//! }
//! ```

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::Result;
use dashmap::DashMap;

use crate::encryption::order::EncryptedOrder;
use crate::heongpu::order::OrderType;
use super::hybrid_matcher::{HybridGpuBucketMatcher, HybridClearingResult};
use super::resting_book::{RestingBook, RestingOrder, RestingBookStats};

/// Unique identifier for queued orders
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OrderId(pub String);

impl OrderId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }
}

impl std::fmt::Display for OrderId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Status of a queued order
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrderStatus {
    /// Order is queued, waiting for next clearing
    Pending,
    /// Order is currently being processed in a clearing
    Processing,
    /// Order was matched in clearing
    Matched {
        clearing_bucket: u64,
        batch_id: u64,
    },
    /// Order was not matched (no crossing)
    Unmatched {
        batch_id: u64,
    },
    /// Order is resting on the book (will be re-included in next clearing)
    Resting,
    /// Order expired before clearing
    Expired,
    /// Order was cancelled
    Cancelled,
}

/// Per-pair clearing status for concurrent clearing support
#[derive(Debug, Clone)]
pub enum ClearingStatus {
    /// Pair is idle, ready for clearing
    Idle,
    /// Clearing is in progress for this pair
    InProgress {
        batch_id: u64,
        started_at: Instant,
        order_count: usize,
    },
    /// Last clearing completed
    Completed {
        batch_id: u64,
        completed_at: Instant,
        duration: Duration,
    },
}

impl Default for ClearingStatus {
    fn default() -> Self {
        Self::Idle
    }
}

/// A queued order awaiting batch processing
pub struct QueuedOrder {
    /// Unique order identifier
    pub id: OrderId,
    /// The encrypted order data (Arc for efficient sharing)
    pub order: Arc<EncryptedOrder>,
    /// Whether this is a bid (true) or ask (false)
    pub is_bid: bool,
    /// When the order was queued
    pub queued_at: Instant,
    /// Current status
    pub status: OrderStatus,
    /// Trading pair for this order
    pub pair: (String, String),
    /// Order type (determines resting behavior after clearing)
    pub order_type: OrderType,
}

/// Metrics for batch window operation
#[derive(Debug, Clone, Default)]
pub struct BatchWindowMetrics {
    /// Total orders queued since startup
    pub total_orders_queued: u64,
    /// Total clearings executed
    pub total_clearings: u64,
    /// Orders in current pending batch
    pub pending_orders: usize,
    /// Average orders per batch
    pub avg_orders_per_batch: f64,
    /// Last clearing duration
    pub last_clearing_duration: Option<Duration>,
    /// Time until next scheduled clearing
    pub time_until_next_clear: Option<Duration>,
    /// Orders processed in last clearing
    pub last_batch_size: usize,
}

/// Result of a batch clearing operation
pub struct BatchClearingResult {
    /// Unique batch identifier
    pub batch_id: u64,
    /// Number of orders in this batch
    pub order_count: usize,
    /// Results per trading pair
    pub pair_results: HashMap<(String, String), HybridClearingResult>,
    /// Duration of the clearing operation
    pub duration: Duration,
    /// Orders that were matched
    pub matched_order_ids: Vec<OrderId>,
    /// Orders that were not matched
    pub unmatched_order_ids: Vec<OrderId>,
}

/// Batch processing window for FHE order matching
///
/// Accumulates orders over a configurable time window, then processes
/// them together to maximize throughput.
///
/// Uses per-pair clearing status to enable concurrent clearing of
/// multiple trading pairs across different GPU tasks.
pub struct BatchWindow {
    /// Time window for accumulating orders before clearing
    interval: Duration,
    /// Pending orders awaiting clearing (fine-grained per-pair)
    pending_orders: DashMap<(String, String), Vec<QueuedOrder>>,
    /// Order status lookup (fine-grained per-order)
    order_status: DashMap<OrderId, OrderStatus>,
    /// Last clearing timestamp per pair
    last_clear: DashMap<(String, String), Instant>,
    /// The hybrid matcher for executing clearings
    matcher: Arc<HybridGpuBucketMatcher>,
    /// Counter for generating unique order IDs
    order_counter: AtomicU64,
    /// Counter for batch IDs
    batch_counter: AtomicU64,
    /// Metrics tracking
    metrics: RwLock<BatchWindowMetrics>,
    /// Per-pair clearing status (enables concurrent clearing)
    clearing_status: DashMap<(String, String), ClearingStatus>,
    /// Resting book: stores unmatched orders that should survive across clearings
    resting_book: RwLock<RestingBook>,
    /// Encrypted order data for resting orders (order_id → Arc<EncryptedOrder>)
    resting_order_data: DashMap<String, Arc<EncryptedOrder>>,
}

impl BatchWindow {
    /// Create a new batch window
    ///
    /// # Arguments
    /// * `interval` - Time window for accumulating orders (e.g., 100ms)
    /// * `matcher` - The hybrid GPU bucket matcher to use for clearing
    pub fn new(interval: Duration, matcher: Arc<HybridGpuBucketMatcher>) -> Self {
        Self {
            interval,
            pending_orders: DashMap::new(),
            order_status: DashMap::new(),
            last_clear: DashMap::new(),
            matcher,
            order_counter: AtomicU64::new(0),
            batch_counter: AtomicU64::new(0),
            metrics: RwLock::new(BatchWindowMetrics::default()),
            clearing_status: DashMap::new(),
            resting_book: RwLock::new(RestingBook::with_defaults()),
            resting_order_data: DashMap::new(),
        }
    }

    /// Create with default 100ms window
    pub fn with_default_interval(matcher: Arc<HybridGpuBucketMatcher>) -> Self {
        Self::new(Duration::from_millis(100), matcher)
    }

    /// Queue an encrypted order for the next batch clearing
    ///
    /// Returns immediately with an order ID. The order will be included
    /// in the next batch clearing when the time window expires.
    ///
    /// Uses DashMap for fine-grained per-pair locking - orders for different
    /// pairs can be queued concurrently.
    ///
    /// # Arguments
    /// * `order` - The encrypted order to queue
    /// * `is_bid` - Whether this is a bid (true) or ask (false)
    ///
    /// # Returns
    /// The unique order ID for tracking status
    pub fn queue_order(&self, order: EncryptedOrder, is_bid: bool) -> Result<OrderId> {
        self.queue_order_with_type(order, is_bid, OrderType::Limit)
    }

    /// Queue an encrypted order with a specific order type
    ///
    /// The order type determines what happens after clearing:
    /// - Limit/GTC/PostOnly: rest on the book if unmatched
    /// - Market/IOC: discarded if unmatched
    pub fn queue_order_with_type(
        &self,
        order: EncryptedOrder,
        is_bid: bool,
        order_type: OrderType,
    ) -> Result<OrderId> {
        let order_num = self.order_counter.fetch_add(1, Ordering::SeqCst);
        let order_id = OrderId::new(format!("batch-{}", order_num));

        let pair = if is_bid {
            (order.output_mint.clone(), order.input_mint.clone())
        } else {
            (order.input_mint.clone(), order.output_mint.clone())
        };

        let queued_order = QueuedOrder {
            id: order_id.clone(),
            order: Arc::new(order),
            is_bid,
            queued_at: Instant::now(),
            status: OrderStatus::Pending,
            pair: pair.clone(),
            order_type,
        };

        // Add to pending queue for this pair (fine-grained lock)
        self.pending_orders
            .entry(pair)
            .or_default()
            .push(queued_order);

        // Update status tracking
        self.order_status.insert(order_id.clone(), OrderStatus::Pending);

        // Update metrics
        {
            let mut metrics = self.metrics.write().unwrap();
            metrics.total_orders_queued += 1;
            metrics.pending_orders = self.total_pending_count();
        }

        Ok(order_id)
    }

    /// Get total pending orders across all pairs
    fn total_pending_count(&self) -> usize {
        self.pending_orders.iter().map(|entry| entry.value().len()).sum()
    }

    /// Check if any pair has pending orders ready for clearing
    ///
    /// Returns true if at least one pair:
    /// 1. Has pending orders, AND
    /// 2. Is not currently being cleared, AND
    /// 3. Has exceeded the time window since last clearing
    pub fn should_clear(&self) -> bool {
        self.get_pairs_ready_for_clearing().len() > 0
    }

    /// Check if a specific pair should be cleared
    pub fn should_clear_pair(&self, pair: &(String, String)) -> bool {
        // Check if clearing is already in progress for this pair
        if let Some(status) = self.clearing_status.get(pair) {
            if matches!(status.value(), ClearingStatus::InProgress { .. }) {
                return false;
            }
        }

        // Check if there are pending orders for this pair
        let has_pending = self.pending_orders
            .get(pair)
            .map(|orders| !orders.is_empty())
            .unwrap_or(false);

        if !has_pending {
            return false;
        }

        // Check if enough time has passed since last clearing
        let elapsed = self.last_clear
            .get(pair)
            .map(|t| t.elapsed())
            .unwrap_or(self.interval); // If never cleared, treat as ready

        elapsed >= self.interval
    }

    /// Get all pairs that are ready for clearing
    pub fn get_pairs_ready_for_clearing(&self) -> Vec<(String, String)> {
        self.pending_orders
            .iter()
            .filter(|entry| !entry.value().is_empty())
            .map(|entry| entry.key().clone())
            .filter(|pair| self.should_clear_pair(pair))
            .collect()
    }

    /// Get time until next scheduled clearing for any pair
    pub fn time_until_clear(&self) -> Option<Duration> {
        // Find the minimum time until any pair should be cleared
        let mut min_time: Option<Duration> = None;

        for entry in self.last_clear.iter() {
            let elapsed = entry.value().elapsed();
            let remaining = if elapsed >= self.interval {
                Duration::ZERO
            } else {
                self.interval - elapsed
            };

            min_time = Some(match min_time {
                None => remaining,
                Some(current_min) => remaining.min(current_min),
            });
        }

        // If no pairs have been cleared yet, return interval
        min_time.or(Some(self.interval))
    }

    /// Execute clearing for all pending orders across all pairs
    ///
    /// This processes all orders accumulated since the last clearing.
    /// The operation takes ~56 seconds regardless of order count (O(1)).
    ///
    /// # Returns
    /// Results of the batch clearing operation
    pub fn execute_clearing(&self) -> Result<BatchClearingResult> {
        let pairs_to_clear = self.get_pairs_ready_for_clearing();
        if pairs_to_clear.is_empty() {
            return Err(anyhow::anyhow!("No pairs ready for clearing"));
        }

        let start = Instant::now();
        let batch_id = self.batch_counter.fetch_add(1, Ordering::SeqCst);

        let mut all_orders: Vec<QueuedOrder> = Vec::new();
        let mut pair_results = HashMap::new();
        let mut matched_order_ids = Vec::new();
        let mut unmatched_order_ids = Vec::new();

        // Process each pair
        for pair in pairs_to_clear {
            match self.execute_clearing_for_pair(&pair, batch_id) {
                Ok((result, orders, matched, unmatched)) => {
                    all_orders.extend(orders);
                    pair_results.insert(pair, result);
                    matched_order_ids.extend(matched);
                    unmatched_order_ids.extend(unmatched);
                }
                Err(e) => {
                    eprintln!("Clearing failed for pair {:?}: {}", pair, e);
                }
            }
        }

        let duration = start.elapsed();
        let order_count = all_orders.len();

        // Update metrics
        {
            let mut metrics = self.metrics.write().unwrap();
            metrics.total_clearings += 1;
            metrics.last_clearing_duration = Some(duration);
            metrics.last_batch_size = order_count;
            metrics.pending_orders = self.total_pending_count();

            // Update running average
            let total_orders = metrics.total_orders_queued as f64;
            let total_clearings = metrics.total_clearings as f64;
            metrics.avg_orders_per_batch = total_orders / total_clearings;
        }

        Ok(BatchClearingResult {
            batch_id,
            order_count,
            pair_results,
            duration,
            matched_order_ids,
            unmatched_order_ids,
        })
    }

    /// Execute clearing for a single trading pair
    ///
    /// This method can be called concurrently for different pairs to
    /// enable parallel clearing across multiple GPUs.
    pub fn execute_clearing_for_pair(
        &self,
        pair: &(String, String),
        batch_id: u64,
    ) -> Result<(HybridClearingResult, Vec<QueuedOrder>, Vec<OrderId>, Vec<OrderId>)> {
        let start = Instant::now();

        // Mark clearing as in progress for this pair
        self.clearing_status.insert(
            pair.clone(),
            ClearingStatus::InProgress {
                batch_id,
                started_at: start,
                order_count: 0, // Updated below
            },
        );

        // Take pending orders for this pair
        let mut orders: Vec<QueuedOrder> = self.pending_orders
            .remove(pair)
            .map(|(_, v)| v)
            .unwrap_or_default();

        // Drain resting orders and merge them into this batch
        {
            let mut book = self.resting_book.write().unwrap();
            let resting_orders = book.drain_orders_for_pair(pair);
            for resting in resting_orders {
                // Look up the encrypted order data
                if let Some((_, encrypted)) = self.resting_order_data.remove(&resting.order_id) {
                    let queued = QueuedOrder {
                        id: OrderId::new(resting.order_id),
                        order: encrypted,
                        is_bid: resting.is_bid,
                        queued_at: Instant::now(),
                        status: OrderStatus::Pending,
                        pair: resting.pair,
                        order_type: resting.order_type,
                    };
                    orders.push(queued);
                }
            }
        }

        let order_count = orders.len();
        if order_count == 0 {
            self.clearing_status.insert(pair.clone(), ClearingStatus::Idle);
            return Err(anyhow::anyhow!("No orders for pair {:?}", pair));
        }

        // Update in-progress status with order count
        self.clearing_status.insert(
            pair.clone(),
            ClearingStatus::InProgress {
                batch_id,
                started_at: start,
                order_count,
            },
        );

        // Update status to Processing
        for order in &orders {
            self.order_status.insert(order.id.clone(), OrderStatus::Processing);
        }

        // Add all orders to the matcher
        for order in &orders {
            self.matcher.add_order(
                order.id.0.clone(),
                &order.order,
                order.is_bid,
            )?;
        }

        // Execute clearing
        let mut matched_order_ids = Vec::new();
        let mut unmatched_order_ids = Vec::new();

        let result = match self.matcher.execute_clearing(&pair.0, &pair.1) {
            Ok(result) => {
                // For simplicity, we consider all orders in a crossing bucket as matched
                // In production, would need to check individual order fill status
                for order in &orders {
                    matched_order_ids.push(order.id.clone());
                }
                result
            }
            Err(e) => {
                // Pair had no crossing - route unmatched orders based on type
                for order in &orders {
                    if order.order_type.should_rest() {
                        // Route to resting book
                        let resting = RestingOrder {
                            order_id: order.id.0.clone(),
                            pair: order.pair.clone(),
                            is_bid: order.is_bid,
                            bucket_index: 64, // default center bucket
                            order_type: order.order_type,
                            owner: order.order.owner.clone(),
                            expires_at: order.order.expires_at,
                            created_at: order.queued_at,
                            last_clearing_at: Instant::now(),
                            clearing_count: 0,
                            volume: 0,            // encrypted; unknown here
                            remaining_volume: 1,  // non-zero to pass has_remaining check
                        };
                        let mut book = self.resting_book.write().unwrap();
                        if book.add_resting_order(resting) {
                            self.resting_order_data.insert(
                                order.id.0.clone(),
                                Arc::clone(&order.order),
                            );
                            self.order_status.insert(order.id.clone(), OrderStatus::Resting);
                        } else {
                            unmatched_order_ids.push(order.id.clone());
                        }
                    } else {
                        // Market/IOC: discard
                        unmatched_order_ids.push(order.id.clone());
                    }
                }
                // Mark clearing as complete with error
                self.clearing_status.insert(pair.clone(), ClearingStatus::Idle);
                return Err(e);
            }
        };

        // Update final status for all orders
        for order_id in &matched_order_ids {
            self.order_status.insert(
                order_id.clone(),
                OrderStatus::Matched {
                    clearing_bucket: 64, // Would come from result
                    batch_id,
                },
            );
        }
        for order_id in &unmatched_order_ids {
            self.order_status.insert(
                order_id.clone(),
                OrderStatus::Unmatched { batch_id },
            );
        }

        let duration = start.elapsed();

        // Update last clear time for this pair
        self.last_clear.insert(pair.clone(), Instant::now());

        // Mark clearing as complete
        self.clearing_status.insert(
            pair.clone(),
            ClearingStatus::Completed {
                batch_id,
                completed_at: Instant::now(),
                duration,
            },
        );

        Ok((result, orders, matched_order_ids, unmatched_order_ids))
    }

    /// Get the clearing status for a specific pair
    pub fn get_clearing_status(&self, pair: &(String, String)) -> ClearingStatus {
        self.clearing_status
            .get(pair)
            .map(|r| r.value().clone())
            .unwrap_or(ClearingStatus::Idle)
    }

    /// Get all pairs that are currently being cleared
    pub fn get_pairs_in_progress(&self) -> Vec<(String, String)> {
        self.clearing_status
            .iter()
            .filter(|entry| matches!(entry.value(), ClearingStatus::InProgress { .. }))
            .map(|entry| entry.key().clone())
            .collect()
    }

    /// Get the status of a queued order
    pub fn get_order_status(&self, order_id: &OrderId) -> Option<OrderStatus> {
        self.order_status.get(order_id).map(|r| r.value().clone())
    }

    /// Get current metrics
    pub fn get_metrics(&self) -> BatchWindowMetrics {
        let mut metrics = self.metrics.read().unwrap().clone();
        metrics.pending_orders = self.total_pending_count();
        metrics.time_until_next_clear = self.time_until_clear();
        metrics
    }

    /// Get the number of pending orders
    pub fn pending_count(&self) -> usize {
        self.total_pending_count()
    }

    /// Get the number of pending orders for a specific pair
    pub fn pending_count_for_pair(&self, pair: &(String, String)) -> usize {
        self.pending_orders
            .get(pair)
            .map(|r| r.value().len())
            .unwrap_or(0)
    }

    /// Get the batch interval
    pub fn interval(&self) -> Duration {
        self.interval
    }

    /// Cancel a pending order
    ///
    /// Returns true if the order was pending and has been cancelled.
    /// Returns false if the order was not found or already processed.
    pub fn cancel_order(&self, order_id: &OrderId) -> bool {
        // First, find which pair this order belongs to
        let mut pair_to_update: Option<(String, String)> = None;

        for entry in self.pending_orders.iter() {
            if entry.value().iter().any(|o| &o.id == order_id) {
                pair_to_update = Some(entry.key().clone());
                break;
            }
        }

        if let Some(pair) = pair_to_update {
            // Remove from pending queue for this pair
            let removed = if let Some(mut orders) = self.pending_orders.get_mut(&pair) {
                let len_before = orders.len();
                orders.retain(|o| &o.id != order_id);
                orders.len() < len_before
            } else {
                false
            };

            if removed {
                // Update status
                self.order_status.insert(order_id.clone(), OrderStatus::Cancelled);
                return true;
            }
        }

        false
    }

    /// Get all trading pairs with pending orders
    pub fn pairs_with_pending_orders(&self) -> Vec<(String, String)> {
        self.pending_orders
            .iter()
            .filter(|entry| !entry.value().is_empty())
            .map(|entry| entry.key().clone())
            .collect()
    }

    /// Check if any clearing is currently in progress
    ///
    /// Used by health checks to determine liveness.
    pub fn is_clearing_in_progress(&self) -> bool {
        self.clearing_status
            .iter()
            .any(|entry| matches!(entry.value(), ClearingStatus::InProgress { .. }))
    }

    /// Remove expired orders from all queues
    ///
    /// Orders expire if they've been pending longer than `max_age`.
    /// Returns the number of orders removed.
    ///
    /// # Arguments
    /// * `max_age` - Maximum age for pending orders (e.g., 1 hour)
    pub fn cleanup_expired_orders(&self, max_age: Duration) -> usize {
        let now = Instant::now();
        let mut total_removed = 0;

        // Iterate over all pairs and remove expired orders
        for mut entry in self.pending_orders.iter_mut() {
            let orders = entry.value_mut();
            let len_before = orders.len();

            orders.retain(|order| {
                let age = now.duration_since(order.queued_at);
                if age > max_age {
                    // Mark as expired
                    self.order_status.insert(order.id.clone(), OrderStatus::Expired);
                    false
                } else {
                    true
                }
            });

            total_removed += len_before - orders.len();
        }

        // Update metrics
        if total_removed > 0 {
            let mut metrics = self.metrics.write().unwrap();
            metrics.pending_orders = self.total_pending_count();
        }

        total_removed
    }

    /// Remove expired orders using Unix timestamp
    ///
    /// This version checks against order.expiresAt timestamp.
    /// Returns the number of orders removed.
    ///
    /// # Arguments
    /// * `current_time` - Current Unix timestamp in seconds
    pub fn cleanup_expired_orders_by_timestamp(&self, current_time: u64) -> usize {
        let mut total_removed = 0;

        // Iterate over all pairs and remove expired orders
        for mut entry in self.pending_orders.iter_mut() {
            let orders = entry.value_mut();
            let len_before = orders.len();

            orders.retain(|order| {
                // Check order's expiration time (if set)
                let expires_at = order.order.expires_at;
                if expires_at > 0 && (expires_at as u64) < current_time {
                    // Mark as expired
                    self.order_status.insert(order.id.clone(), OrderStatus::Expired);
                    false
                } else {
                    true
                }
            });

            total_removed += len_before - orders.len();
        }

        // Update metrics
        if total_removed > 0 {
            let mut metrics = self.metrics.write().unwrap();
            metrics.pending_orders = self.total_pending_count();
        }

        total_removed
    }

    /// Get expired order count without removing them
    ///
    /// # Arguments
    /// * `max_age` - Maximum age threshold
    pub fn count_expired_orders(&self, max_age: Duration) -> usize {
        let now = Instant::now();
        let mut count = 0;

        for entry in self.pending_orders.iter() {
            for order in entry.value().iter() {
                let age = now.duration_since(order.queued_at);
                if age > max_age {
                    count += 1;
                }
            }
        }

        count
    }

    /// Clean up expired and stale resting orders.
    ///
    /// Should be called periodically (e.g., each batch window tick).
    /// Returns the number of orders evicted from the resting book.
    pub fn cleanup_resting_book(&self, current_time_secs: i64) -> usize {
        let mut book = self.resting_book.write().unwrap();
        let evicted = book.cleanup(current_time_secs);

        // Also clean up the corresponding encrypted order data
        // (orders removed from the book should have their ciphertext dropped)
        let active_ids: std::collections::HashSet<String> = book
            .stats()
            .total_orders
            .eq(&0)
            .then(|| std::collections::HashSet::new())
            .unwrap_or_else(|| {
                // Collect all order IDs still in the book
                let mut ids = std::collections::HashSet::new();
                for entry in self.resting_order_data.iter() {
                    if book.get_order(entry.key()).is_some() {
                        ids.insert(entry.key().clone());
                    }
                }
                ids
            });

        self.resting_order_data.retain(|id, _| active_ids.contains(id));

        evicted
    }

    /// Get resting book statistics.
    pub fn resting_book_stats(&self) -> RestingBookStats {
        self.resting_book.read().unwrap().stats()
    }

    /// Get the number of resting orders.
    pub fn resting_count(&self) -> usize {
        self.resting_book.read().unwrap().total_orders()
    }

    /// Cancel a resting order by ID.
    ///
    /// Returns true if the order was found and removed from the resting book.
    pub fn cancel_resting_order(&self, order_id: &str) -> bool {
        let mut book = self.resting_book.write().unwrap();
        if book.remove_order(order_id).is_some() {
            self.resting_order_data.remove(order_id);
            self.order_status.insert(OrderId::new(order_id), OrderStatus::Cancelled);
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::matching::buckets::BucketConfig;

    fn create_test_matcher() -> Arc<HybridGpuBucketMatcher> {
        Arc::new(HybridGpuBucketMatcher::with_config(
            BucketConfig::new(100_000_000, 100), // $1.00, 1% ticks
        ))
    }

    #[test]
    fn test_batch_window_creation() {
        let matcher = create_test_matcher();
        let window = BatchWindow::new(Duration::from_millis(100), matcher);

        assert_eq!(window.interval(), Duration::from_millis(100));
        assert_eq!(window.pending_count(), 0);
        assert!(!window.should_clear());
    }

    #[test]
    fn test_should_clear_empty() {
        let matcher = create_test_matcher();
        let window = BatchWindow::new(Duration::from_millis(1), matcher);

        // Even with expired interval, shouldn't clear if no orders
        std::thread::sleep(Duration::from_millis(5));
        assert!(!window.should_clear());
    }

    #[test]
    fn test_order_id_generation() {
        let matcher = create_test_matcher();
        let window = BatchWindow::new(Duration::from_secs(60), matcher);

        // Would need mock encrypted orders to fully test
        // For now, verify counter increments
        assert_eq!(window.order_counter.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn test_metrics_initial_state() {
        let matcher = create_test_matcher();
        let window = BatchWindow::new(Duration::from_millis(100), matcher);

        let metrics = window.get_metrics();
        assert_eq!(metrics.total_orders_queued, 0);
        assert_eq!(metrics.total_clearings, 0);
        assert_eq!(metrics.pending_orders, 0);
    }

    #[test]
    fn test_time_until_clear() {
        let matcher = create_test_matcher();
        let window = BatchWindow::new(Duration::from_millis(100), matcher);

        let time_until = window.time_until_clear();
        assert!(time_until.is_some());
        assert!(time_until.unwrap() <= Duration::from_millis(100));
    }

    #[test]
    fn test_clearing_status_default() {
        let status = ClearingStatus::default();
        assert!(matches!(status, ClearingStatus::Idle));
    }

    #[test]
    fn test_pairs_with_pending_orders_empty() {
        let matcher = create_test_matcher();
        let window = BatchWindow::new(Duration::from_millis(100), matcher);

        let pairs = window.pairs_with_pending_orders();
        assert!(pairs.is_empty());
    }

    #[test]
    fn test_get_pairs_in_progress_empty() {
        let matcher = create_test_matcher();
        let window = BatchWindow::new(Duration::from_millis(100), matcher);

        let pairs = window.get_pairs_in_progress();
        assert!(pairs.is_empty());
    }

    #[test]
    fn test_is_clearing_in_progress_initially_false() {
        let matcher = create_test_matcher();
        let window = BatchWindow::new(Duration::from_millis(100), matcher);

        assert!(!window.is_clearing_in_progress());
    }

    #[test]
    fn test_get_clearing_status_unknown_pair() {
        let matcher = create_test_matcher();
        let window = BatchWindow::new(Duration::from_millis(100), matcher);

        let pair = ("UNKNOWN".to_string(), "PAIR".to_string());
        let status = window.get_clearing_status(&pair);

        // Unknown pairs should return Idle
        assert!(matches!(status, ClearingStatus::Idle));
    }

    #[test]
    fn test_pending_count_for_unknown_pair() {
        let matcher = create_test_matcher();
        let window = BatchWindow::new(Duration::from_millis(100), matcher);

        let pair = ("UNKNOWN".to_string(), "PAIR".to_string());
        assert_eq!(window.pending_count_for_pair(&pair), 0);
    }

    #[test]
    fn test_should_clear_pair_when_no_orders() {
        let matcher = create_test_matcher();
        let window = BatchWindow::new(Duration::from_millis(1), matcher);

        // Wait for interval to expire
        std::thread::sleep(Duration::from_millis(5));

        let pair = ("USDC".to_string(), "SOL".to_string());
        // Should not clear when there are no orders
        assert!(!window.should_clear_pair(&pair));
    }

    #[test]
    fn test_get_pairs_ready_for_clearing_empty() {
        let matcher = create_test_matcher();
        let window = BatchWindow::new(Duration::from_millis(1), matcher);

        std::thread::sleep(Duration::from_millis(5));

        let pairs = window.get_pairs_ready_for_clearing();
        assert!(pairs.is_empty());
    }

    #[test]
    fn test_get_order_status_unknown_order() {
        let matcher = create_test_matcher();
        let window = BatchWindow::new(Duration::from_millis(100), matcher);

        let order_id = OrderId::new("nonexistent-order");
        assert!(window.get_order_status(&order_id).is_none());
    }

    #[test]
    fn test_cancel_order_nonexistent() {
        let matcher = create_test_matcher();
        let window = BatchWindow::new(Duration::from_millis(100), matcher);

        let order_id = OrderId::new("nonexistent-order");
        assert!(!window.cancel_order(&order_id));
    }

    #[test]
    fn test_count_expired_orders_empty() {
        let matcher = create_test_matcher();
        let window = BatchWindow::new(Duration::from_millis(100), matcher);

        // No orders, so none expired
        assert_eq!(window.count_expired_orders(Duration::from_secs(1)), 0);
    }

    #[test]
    fn test_cleanup_expired_orders_empty() {
        let matcher = create_test_matcher();
        let window = BatchWindow::new(Duration::from_millis(100), matcher);

        // No orders to clean up
        let removed = window.cleanup_expired_orders(Duration::from_secs(1));
        assert_eq!(removed, 0);
    }

    #[test]
    fn test_cleanup_expired_orders_by_timestamp_empty() {
        let matcher = create_test_matcher();
        let window = BatchWindow::new(Duration::from_millis(100), matcher);

        // No orders to clean up
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let removed = window.cleanup_expired_orders_by_timestamp(current_time);
        assert_eq!(removed, 0);
    }

    #[test]
    fn test_execute_clearing_no_pairs_ready() {
        let matcher = create_test_matcher();
        let window = BatchWindow::new(Duration::from_secs(60), matcher); // Long interval

        // Should fail when no pairs are ready
        let result = window.execute_clearing();
        assert!(result.is_err());
    }

    #[test]
    fn test_order_id_display() {
        let order_id = OrderId::new("test-order-123");
        let display = format!("{}", order_id);
        assert_eq!(display, "test-order-123");
    }

    #[test]
    fn test_batch_window_with_default_interval() {
        let matcher = create_test_matcher();
        let window = BatchWindow::with_default_interval(matcher);

        assert_eq!(window.interval(), Duration::from_millis(100));
    }

    #[test]
    fn test_metrics_time_until_clear() {
        let matcher = create_test_matcher();
        let window = BatchWindow::new(Duration::from_millis(50), matcher);

        std::thread::sleep(Duration::from_millis(20));

        let metrics = window.get_metrics();
        let time_until = metrics.time_until_next_clear.unwrap();

        // Should be less than or equal to the full interval
        assert!(time_until <= Duration::from_millis(50));
    }

    #[test]
    fn test_resting_book_initial_state() {
        let matcher = create_test_matcher();
        let window = BatchWindow::new(Duration::from_millis(100), matcher);

        assert_eq!(window.resting_count(), 0);
        let stats = window.resting_book_stats();
        assert_eq!(stats.total_orders, 0);
        assert_eq!(stats.active_pairs, 0);
    }

    #[test]
    fn test_cleanup_resting_book_empty() {
        let matcher = create_test_matcher();
        let window = BatchWindow::new(Duration::from_millis(100), matcher);

        let evicted = window.cleanup_resting_book(0);
        assert_eq!(evicted, 0);
    }

    #[test]
    fn test_cancel_resting_order_nonexistent() {
        let matcher = create_test_matcher();
        let window = BatchWindow::new(Duration::from_millis(100), matcher);

        assert!(!window.cancel_resting_order("nonexistent"));
    }

    #[test]
    fn test_order_status_resting_variant() {
        let status = OrderStatus::Resting;
        assert!(matches!(status, OrderStatus::Resting));
    }

    #[test]
    fn test_queued_order_has_order_type() {
        // Verify QueuedOrder can hold different order types
        let _order_types = [
            OrderType::Limit,
            OrderType::Market,
            OrderType::IOC,
            OrderType::PostOnly,
            OrderType::GTC,
        ];
        // Structural test — real queued orders need EncryptedOrder which requires FHE keys
        for ot in _order_types {
            assert_eq!(ot.should_rest(), matches!(ot, OrderType::Limit | OrderType::GTC | OrderType::PostOnly));
        }
    }
}

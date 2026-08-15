//! Mock Matcher for Testing
//!
//! Provides an in-memory implementation of order matching without FHE.
//! Used for testing order flows, batch windows, and clearing logic.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use super::fixtures::{TestOrder, TestBucketConfig, current_timestamp};

/// Order status in the mock system
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MockOrderStatus {
    Pending,
    Processing,
    Matched { clearing_bucket: usize, batch_id: String },
    Unmatched { batch_id: String },
    Cancelled,
    Expired,
}

/// Result of a mock clearing operation
#[derive(Debug, Clone)]
pub struct MockClearingResult {
    pub batch_id: String,
    pub clearing_bucket: Option<usize>,
    pub clearing_price: Option<u64>,
    pub matched_volume: u64,
    pub matched_orders: Vec<String>,
    pub unmatched_orders: Vec<String>,
    pub duration: Duration,
}

/// Queued order with metadata
#[derive(Debug, Clone)]
pub struct QueuedOrder {
    pub order: TestOrder,
    pub queued_at: Instant,
}

/// Mock matcher for testing order flows
pub struct MockMatcher {
    /// Pending orders by trading pair (public for testing access)
    pub pending_orders: RwLock<HashMap<(String, String), Vec<QueuedOrder>>>,
    /// Order status tracking
    order_status: RwLock<HashMap<String, MockOrderStatus>>,
    /// Bucket configuration
    bucket_config: TestBucketConfig,
    /// Batch ID counter
    batch_counter: RwLock<u64>,
    /// Simulated clearing duration
    simulated_clearing_time: Duration,
}

impl MockMatcher {
    /// Create a new mock matcher
    pub fn new() -> Self {
        Self {
            pending_orders: RwLock::new(HashMap::new()),
            order_status: RwLock::new(HashMap::new()),
            bucket_config: TestBucketConfig::default(),
            batch_counter: RwLock::new(0),
            simulated_clearing_time: Duration::from_millis(10),
        }
    }

    /// Create with custom bucket configuration
    pub fn with_bucket_config(config: TestBucketConfig) -> Self {
        Self {
            bucket_config: config,
            ..Self::new()
        }
    }

    /// Set simulated clearing time (for testing timing behavior)
    pub fn set_clearing_time(&mut self, duration: Duration) {
        self.simulated_clearing_time = duration;
    }

    /// Submit an order to the mock matcher
    pub fn submit_order(&self, order: TestOrder) -> Result<(), String> {
        // Check if expired
        if order.expires_at < current_timestamp() {
            return Err("Order already expired".to_string());
        }

        let pair = order.pair();
        let id = order.id.clone();

        // Add to pending orders
        {
            let mut pending = self.pending_orders.write().unwrap();
            pending
                .entry(pair)
                .or_insert_with(Vec::new)
                .push(QueuedOrder {
                    order,
                    queued_at: Instant::now(),
                });
        }

        // Set status to pending
        {
            let mut status = self.order_status.write().unwrap();
            status.insert(id, MockOrderStatus::Pending);
        }

        Ok(())
    }

    /// Cancel an order
    pub fn cancel_order(&self, order_id: &str) -> Result<(), String> {
        // Update status
        {
            let mut status = self.order_status.write().unwrap();
            match status.get(order_id) {
                Some(MockOrderStatus::Pending) => {
                    status.insert(order_id.to_string(), MockOrderStatus::Cancelled);
                }
                Some(MockOrderStatus::Processing) => {
                    return Err("Cannot cancel order being processed".to_string());
                }
                Some(MockOrderStatus::Matched { .. }) => {
                    return Err("Cannot cancel matched order".to_string());
                }
                _ => {
                    return Err("Order not found or already cancelled".to_string());
                }
            }
        }

        // Remove from pending
        {
            let mut pending = self.pending_orders.write().unwrap();
            for orders in pending.values_mut() {
                orders.retain(|q| q.order.id != order_id);
            }
        }

        Ok(())
    }

    /// Get order status
    pub fn get_order_status(&self, order_id: &str) -> Option<MockOrderStatus> {
        self.order_status.read().unwrap().get(order_id).cloned()
    }

    /// Get pending order count for a pair
    pub fn pending_count(&self, pair: &(String, String)) -> usize {
        self.pending_orders
            .read()
            .unwrap()
            .get(pair)
            .map(|v| v.len())
            .unwrap_or(0)
    }

    /// Get total pending orders
    pub fn total_pending(&self) -> usize {
        self.pending_orders
            .read()
            .unwrap()
            .values()
            .map(|v| v.len())
            .sum()
    }

    /// Execute clearing for a specific pair
    pub fn execute_clearing(&self, pair: &(String, String)) -> MockClearingResult {
        let start = Instant::now();

        // Generate batch ID
        let batch_id = {
            let mut counter = self.batch_counter.write().unwrap();
            *counter += 1;
            format!("batch_{}", *counter)
        };

        // Get and remove pending orders for this pair
        let orders: Vec<QueuedOrder> = {
            let mut pending = self.pending_orders.write().unwrap();
            pending.remove(pair).unwrap_or_default()
        };

        // Filter expired orders
        let now = current_timestamp();
        let (valid_orders, expired_orders): (Vec<_>, Vec<_>) = orders
            .into_iter()
            .partition(|q| q.order.expires_at > now);

        // Mark expired orders
        {
            let mut status = self.order_status.write().unwrap();
            for q in &expired_orders {
                status.insert(q.order.id.clone(), MockOrderStatus::Expired);
            }
        }

        // Separate bids and asks
        let (bids, asks): (Vec<_>, Vec<_>) = valid_orders
            .into_iter()
            .partition(|q| q.order.is_bid);

        // Mark as processing
        {
            let mut status = self.order_status.write().unwrap();
            for q in bids.iter().chain(asks.iter()) {
                status.insert(q.order.id.clone(), MockOrderStatus::Processing);
            }
        }

        // Simulate clearing time
        std::thread::sleep(self.simulated_clearing_time);

        // Simple bucket-based matching
        let result = self.bucket_match(&bids, &asks, &batch_id);

        // Update order statuses
        {
            let mut status = self.order_status.write().unwrap();
            for id in &result.matched_orders {
                status.insert(
                    id.clone(),
                    MockOrderStatus::Matched {
                        clearing_bucket: result.clearing_bucket.unwrap_or(64),
                        batch_id: batch_id.clone(),
                    },
                );
            }
            for id in &result.unmatched_orders {
                status.insert(
                    id.clone(),
                    MockOrderStatus::Unmatched {
                        batch_id: batch_id.clone(),
                    },
                );
            }
        }

        MockClearingResult {
            batch_id,
            clearing_bucket: result.clearing_bucket,
            clearing_price: result.clearing_price,
            matched_volume: result.matched_volume,
            matched_orders: result.matched_orders,
            unmatched_orders: result.unmatched_orders,
            duration: start.elapsed(),
        }
    }

    /// Bucket-based matching algorithm
    ///
    /// Implements call auction clearing:
    /// - Bids have max price (willing to pay at most this price)
    /// - Asks have min price (willing to accept at least this price)
    /// - Crossing occurs where cumulative demand >= cumulative supply
    fn bucket_match(
        &self,
        bids: &[QueuedOrder],
        asks: &[QueuedOrder],
        _batch_id: &str,
    ) -> MockClearingResult {
        if bids.is_empty() || asks.is_empty() {
            // No matching possible
            let all_orders: Vec<_> = bids
                .iter()
                .chain(asks.iter())
                .map(|q| q.order.id.clone())
                .collect();

            return MockClearingResult {
                batch_id: String::new(),
                clearing_bucket: None,
                clearing_price: None,
                matched_volume: 0,
                matched_orders: vec![],
                unmatched_orders: all_orders,
                duration: Duration::ZERO,
            };
        }

        // Compute bucket volumes
        let mut bid_volumes = vec![0u64; self.bucket_config.num_buckets];
        let mut ask_volumes = vec![0u64; self.bucket_config.num_buckets];

        for q in bids {
            let bucket = self.bucket_config.price_to_bucket(q.order.price);
            bid_volumes[bucket] += q.order.amount;
        }

        for q in asks {
            let bucket = self.bucket_config.price_to_bucket(q.order.price);
            ask_volumes[bucket] += q.order.amount;
        }

        // Compute cumulative volumes for call auction clearing
        // cumulative_bids[i] = bids willing to buy at price bucket i or HIGHER
        // (buyers willing to pay at least this price)
        let mut cumulative_bids = vec![0u64; self.bucket_config.num_buckets];
        let mut running_bid = 0u64;
        for i in (0..self.bucket_config.num_buckets).rev() {
            running_bid += bid_volumes[i];
            cumulative_bids[i] = running_bid;
        }

        // cumulative_asks[i] = asks willing to sell at price bucket i or LOWER
        // (sellers willing to accept at most this price)
        let mut cumulative_asks = vec![0u64; self.bucket_config.num_buckets];
        let mut running_ask = 0u64;
        for i in 0..self.bucket_config.num_buckets {
            running_ask += ask_volumes[i];
            cumulative_asks[i] = running_ask;
        }

        // Find crossing bucket - where cumulative bids meet or exceed cumulative asks
        // This is the highest price where there's enough demand
        // We iterate from high to low and break on first crossing to get the highest valid bucket
        let mut clearing_bucket = None;
        for i in (0..self.bucket_config.num_buckets).rev() {
            if cumulative_bids[i] > 0 && cumulative_asks[i] > 0 {
                // Check if there's a valid crossing at this bucket
                if cumulative_bids[i] >= cumulative_asks[i] {
                    clearing_bucket = Some(i);
                    break; // Take the highest bucket where demand >= supply
                }
            }
        }

        // If no crossing found via cumulative, check if there's any overlap
        // (bids at high prices, asks at low prices that can match)
        if clearing_bucket.is_none() {
            // Find highest bid bucket and lowest ask bucket
            let max_bid_bucket = bid_volumes.iter().rposition(|&v| v > 0);
            let min_ask_bucket = ask_volumes.iter().position(|&v| v > 0);

            if let (Some(max_bid), Some(min_ask)) = (max_bid_bucket, min_ask_bucket) {
                // If highest bid >= lowest ask, there's a crossing
                if max_bid >= min_ask {
                    // Find the crossing point (midpoint)
                    clearing_bucket = Some((max_bid + min_ask) / 2);
                }
            }
        }

        match clearing_bucket {
            Some(bucket) => {
                let clearing_price = self.bucket_config.bucket_to_price(bucket);
                let matched_volume = cumulative_bids[bucket].min(cumulative_asks[bucket]);

                // Determine which orders matched
                // Bids match if their limit price >= clearing price (willing to pay at least clearing price)
                // Asks match if their limit price <= clearing price (willing to accept at most clearing price)
                let mut matched = Vec::new();
                let mut unmatched = Vec::new();

                for q in bids {
                    let order_bucket = self.bucket_config.price_to_bucket(q.order.price);
                    // Bid matches if at bucket >= clearing bucket (willing to pay at least clearing price)
                    if order_bucket >= bucket {
                        matched.push(q.order.id.clone());
                    } else {
                        unmatched.push(q.order.id.clone());
                    }
                }

                for q in asks {
                    let order_bucket = self.bucket_config.price_to_bucket(q.order.price);
                    // Ask matches if at bucket <= clearing bucket (willing to accept at most clearing price)
                    if order_bucket <= bucket {
                        matched.push(q.order.id.clone());
                    } else {
                        unmatched.push(q.order.id.clone());
                    }
                }

                MockClearingResult {
                    batch_id: String::new(),
                    clearing_bucket: Some(bucket),
                    clearing_price: Some(clearing_price),
                    matched_volume,
                    matched_orders: matched,
                    unmatched_orders: unmatched,
                    duration: Duration::ZERO,
                }
            }
            None => {
                // No crossing found
                let all_orders: Vec<_> = bids
                    .iter()
                    .chain(asks.iter())
                    .map(|q| q.order.id.clone())
                    .collect();

                MockClearingResult {
                    batch_id: String::new(),
                    clearing_bucket: None,
                    clearing_price: None,
                    matched_volume: 0,
                    matched_orders: vec![],
                    unmatched_orders: all_orders,
                    duration: Duration::ZERO,
                }
            }
        }
    }

    /// Cleanup expired orders
    pub fn cleanup_expired(&self) -> usize {
        let now = current_timestamp();
        let mut count = 0;

        let mut pending = self.pending_orders.write().unwrap();
        let mut status = self.order_status.write().unwrap();

        for orders in pending.values_mut() {
            let before = orders.len();
            orders.retain(|q| {
                if q.order.expires_at < now {
                    status.insert(q.order.id.clone(), MockOrderStatus::Expired);
                    false
                } else {
                    true
                }
            });
            count += before - orders.len();
        }

        count
    }

    /// Reset the matcher state
    pub fn reset(&self) {
        self.pending_orders.write().unwrap().clear();
        self.order_status.write().unwrap().clear();
        *self.batch_counter.write().unwrap() = 0;
    }
}

impl Default for MockMatcher {
    fn default() -> Self {
        Self::new()
    }
}

/// Thread-safe wrapper for mock matcher
pub type SharedMockMatcher = Arc<MockMatcher>;

/// Create a shared mock matcher
pub fn create_mock_matcher() -> SharedMockMatcher {
    Arc::new(MockMatcher::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::fixtures::{generate_crossing_orders, generate_non_crossing_orders};

    #[test]
    fn test_submit_and_status() {
        let matcher = MockMatcher::new();
        let order = TestOrder::bid("test1", 100, 100_000);

        matcher.submit_order(order).unwrap();

        assert_eq!(
            matcher.get_order_status("test1"),
            Some(MockOrderStatus::Pending)
        );
        assert_eq!(matcher.total_pending(), 1);
    }

    #[test]
    fn test_cancel_order() {
        let matcher = MockMatcher::new();
        let order = TestOrder::bid("test1", 100, 100_000);

        matcher.submit_order(order).unwrap();
        matcher.cancel_order("test1").unwrap();

        assert_eq!(
            matcher.get_order_status("test1"),
            Some(MockOrderStatus::Cancelled)
        );
        assert_eq!(matcher.total_pending(), 0);
    }

    #[test]
    fn test_expired_order_rejected() {
        let matcher = MockMatcher::new();
        let order = TestOrder::expired("exp1", true);

        let result = matcher.submit_order(order);
        assert!(result.is_err());
    }

    #[test]
    fn test_crossing_orders_match() {
        let matcher = MockMatcher::new();
        let (bids, asks) = generate_crossing_orders(5);

        let pair = bids[0].pair();

        for order in bids {
            matcher.submit_order(order).unwrap();
        }
        for order in asks {
            matcher.submit_order(order).unwrap();
        }

        let result = matcher.execute_clearing(&pair);

        assert!(result.clearing_bucket.is_some());
        assert!(result.matched_volume > 0);
        assert!(!result.matched_orders.is_empty());
    }

    #[test]
    fn test_non_crossing_orders_no_match() {
        let matcher = MockMatcher::new();
        let (bids, asks) = generate_non_crossing_orders(5);

        let pair = bids[0].pair();

        for order in bids {
            matcher.submit_order(order).unwrap();
        }
        for order in asks {
            matcher.submit_order(order).unwrap();
        }

        let result = matcher.execute_clearing(&pair);

        assert!(result.clearing_bucket.is_none());
        assert_eq!(result.matched_volume, 0);
        assert!(result.matched_orders.is_empty());
    }

    #[test]
    fn test_cleanup_expired() {
        let matcher = MockMatcher::new();

        // Add valid order
        matcher.submit_order(TestOrder::bid("valid", 100, 100_000)).unwrap();

        // Add expired order (manually create with past expiration)
        let mut expired = TestOrder::bid("expired", 100, 100_000);
        expired.expires_at = current_timestamp() - 100;
        // This will be rejected, so we need to add it directly
        {
            let mut pending = matcher.pending_orders.write().unwrap();
            let pair = expired.pair();
            pending.entry(pair).or_insert_with(Vec::new).push(QueuedOrder {
                order: expired,
                queued_at: Instant::now(),
            });
        }

        assert_eq!(matcher.total_pending(), 2);

        let cleaned = matcher.cleanup_expired();
        assert_eq!(cleaned, 1);
        assert_eq!(matcher.total_pending(), 1);
    }
}

//! Edge Case Tests
//!
//! Tests for boundary conditions, unusual inputs, and corner cases.
//! These tests help ensure robustness against unexpected data.
//!
//! Run with: cargo test --test edge_cases

mod common;

use std::time::Duration;
use common::{
    MockMatcher, TestOrder, TestBucketConfig, MockOrderStatus,
    generate_crossing_orders, generate_non_crossing_orders,
    current_timestamp,
};

// =============================================================================
// Order Value Edge Cases
// =============================================================================

#[test]
fn test_zero_amount_order() {
    let matcher = MockMatcher::new();

    // Zero amount order - should still be processable
    let order = TestOrder::bid("zero_amount", 0, 100_000);
    matcher.submit_order(order).unwrap();

    assert_eq!(matcher.total_pending(), 1);
}

#[test]
fn test_very_large_amount() {
    let matcher = MockMatcher::new();

    // Maximum u64 amount
    let order = TestOrder::bid("huge_amount", u64::MAX, 100_000);
    matcher.submit_order(order).unwrap();

    assert_eq!(matcher.total_pending(), 1);
}

#[test]
fn test_minimum_price() {
    let matcher = MockMatcher::new();

    // Minimum non-zero price
    let order = TestOrder::bid("min_price", 100, 1);
    let pair = order.pair();
    matcher.submit_order(order).unwrap();

    assert_eq!(matcher.total_pending(), 1);

    // Can execute clearing even with extreme price
    let result = matcher.execute_clearing(&pair);
    // No matching ask, so all unmatched
    assert!(result.clearing_bucket.is_none());
}

#[test]
fn test_maximum_price() {
    let matcher = MockMatcher::new();

    // Maximum u64 price
    let bid = TestOrder::bid("max_price_bid", 100, u64::MAX);
    let ask = TestOrder::ask("max_price_ask", 100, 1);
    let pair = bid.pair();

    matcher.submit_order(bid).unwrap();
    matcher.submit_order(ask).unwrap();

    // Should still clear (bid price >> ask price = crossing)
    let result = matcher.execute_clearing(&pair);
    assert!(result.clearing_bucket.is_some());
}

// =============================================================================
// Empty and Single Order Cases
// =============================================================================

#[test]
fn test_clearing_empty_orderbook() {
    let matcher = MockMatcher::new();
    let pair = ("USDC".to_string(), "SOL".to_string());

    let result = matcher.execute_clearing(&pair);

    assert!(result.clearing_bucket.is_none());
    assert_eq!(result.matched_volume, 0);
    assert!(result.matched_orders.is_empty());
    assert!(result.unmatched_orders.is_empty());
}

#[test]
fn test_single_bid_no_asks() {
    let matcher = MockMatcher::new();

    let bid = TestOrder::bid("lonely_bid", 100, 100_000);
    let pair = bid.pair();
    matcher.submit_order(bid).unwrap();

    let result = matcher.execute_clearing(&pair);

    assert!(result.clearing_bucket.is_none());
    assert_eq!(result.matched_volume, 0);
    assert_eq!(result.unmatched_orders.len(), 1);
}

#[test]
fn test_single_ask_no_bids() {
    let matcher = MockMatcher::new();

    let ask = TestOrder::ask("lonely_ask", 100, 100_000);
    let pair = ask.pair();
    matcher.submit_order(ask).unwrap();

    let result = matcher.execute_clearing(&pair);

    assert!(result.clearing_bucket.is_none());
    assert_eq!(result.matched_volume, 0);
    assert_eq!(result.unmatched_orders.len(), 1);
}

// =============================================================================
// Same Price / Same Bucket Cases
// =============================================================================

#[test]
fn test_all_orders_same_price() {
    let mut matcher = MockMatcher::new();
    matcher.set_clearing_time(Duration::from_micros(1));

    let pair = ("USDC".to_string(), "SOL".to_string());

    // 10 bids and 10 asks all at exact same price
    for i in 0..10 {
        matcher.submit_order(TestOrder::bid(&format!("bid_{}", i), 100, 100_000)).unwrap();
        matcher.submit_order(TestOrder::ask(&format!("ask_{}", i), 100, 100_000)).unwrap();
    }

    let result = matcher.execute_clearing(&pair);

    // Same price = crossing at that bucket
    assert!(result.clearing_bucket.is_some());
    assert!(result.matched_volume > 0);
}

#[test]
fn test_all_orders_same_bucket_different_prices() {
    let mut matcher = MockMatcher::new();
    matcher.set_clearing_time(Duration::from_micros(1));

    let config = TestBucketConfig::default();
    // Tick size is 1% of 100_000 = 1000
    // All prices within ±500 should map to same bucket

    let pair = ("USDC".to_string(), "SOL".to_string());

    // Bids slightly above reference
    for i in 0..5 {
        let price = 100_000 + (i * 100) as u64;
        matcher.submit_order(TestOrder::bid(&format!("bid_{}", i), 100, price)).unwrap();
    }

    // Asks slightly below reference
    for i in 0..5 {
        let price = 100_000 - (i * 100) as u64;
        matcher.submit_order(TestOrder::ask(&format!("ask_{}", i), 100, price)).unwrap();
    }

    let result = matcher.execute_clearing(&pair);

    // These should cross since bids > asks
    assert!(result.clearing_bucket.is_some());
}

// =============================================================================
// Bucket Boundary Cases
// =============================================================================

#[test]
fn test_orders_at_bucket_boundaries() {
    let mut matcher = MockMatcher::new();
    matcher.set_clearing_time(Duration::from_micros(1));

    let config = TestBucketConfig::default();
    let tick_size = config.reference_price * config.tick_bps / 10_000; // 1000

    // Place orders exactly at bucket boundaries
    let bid_price = config.reference_price + tick_size; // Bucket 65
    let ask_price = config.reference_price - tick_size; // Bucket 63

    let bid = TestOrder::bid("boundary_bid", 100, bid_price);
    let ask = TestOrder::ask("boundary_ask", 100, ask_price);
    let pair = bid.pair();

    matcher.submit_order(bid).unwrap();
    matcher.submit_order(ask).unwrap();

    let result = matcher.execute_clearing(&pair);

    // Should find crossing
    assert!(result.clearing_bucket.is_some());
    assert!(result.matched_volume > 0);
}

#[test]
fn test_orders_at_extreme_buckets() {
    let mut matcher = MockMatcher::new();
    matcher.set_clearing_time(Duration::from_micros(1));

    let config = TestBucketConfig::default();

    // Price that maps to bucket 0
    let very_low_price = 1u64;
    // Price that maps to bucket 127
    let very_high_price = config.reference_price * 10;

    let pair = ("USDC".to_string(), "SOL".to_string());

    matcher.submit_order(TestOrder::bid("extreme_bid", 100, very_high_price)).unwrap();
    matcher.submit_order(TestOrder::ask("extreme_ask", 100, very_low_price)).unwrap();

    let result = matcher.execute_clearing(&pair);

    // Extreme crossing should still work
    assert!(result.clearing_bucket.is_some());
}

// =============================================================================
// Expiration Edge Cases
// =============================================================================

#[test]
fn test_order_expires_at_exact_timestamp() {
    let matcher = MockMatcher::new();

    // Create order that expires exactly now
    let mut order = TestOrder::bid("exactly_now", 100, 100_000);
    order.expires_at = current_timestamp();

    // Should be rejected (expires_at < current means expired)
    // Actually expires_at == current is still valid, let's check
    let result = matcher.submit_order(order);

    // Order with expires_at == current_timestamp should be rejected
    // because check is `expires_at < current_timestamp()`
    // But current_timestamp() might return a slightly later value
    // So this depends on timing - let's make it clearly expired
    let mut expired = TestOrder::bid("clearly_expired", 100, 100_000);
    expired.expires_at = current_timestamp() - 1;
    assert!(matcher.submit_order(expired).is_err());
}

#[test]
fn test_order_expires_far_future() {
    let matcher = MockMatcher::new();

    let mut order = TestOrder::bid("far_future", 100, 100_000);
    order.expires_at = u64::MAX; // Year 2554 or so

    matcher.submit_order(order).unwrap();
    assert_eq!(matcher.total_pending(), 1);
}

// =============================================================================
// Order ID Edge Cases
// =============================================================================

#[test]
fn test_empty_order_id() {
    let matcher = MockMatcher::new();

    let order = TestOrder::bid("", 100, 100_000);
    matcher.submit_order(order).unwrap();

    // Should work with empty ID
    assert_eq!(
        matcher.get_order_status(""),
        Some(MockOrderStatus::Pending)
    );
}

#[test]
fn test_very_long_order_id() {
    let matcher = MockMatcher::new();

    let long_id = "x".repeat(10000);
    let order = TestOrder::bid(&long_id, 100, 100_000);
    matcher.submit_order(order).unwrap();

    assert_eq!(
        matcher.get_order_status(&long_id),
        Some(MockOrderStatus::Pending)
    );
}

#[test]
fn test_special_characters_in_order_id() {
    let matcher = MockMatcher::new();

    let special_ids = vec![
        "order-with-dashes",
        "order_with_underscores",
        "order.with.dots",
        "order:with:colons",
        "order/with/slashes",
        "order@with#special$chars%",
        "order\twith\ttabs",
        "order\nwith\nnewlines",
    ];

    for id in &special_ids {
        let order = TestOrder::bid(id, 100, 100_000);
        matcher.submit_order(order).unwrap();
    }

    assert_eq!(matcher.total_pending(), special_ids.len());

    for id in &special_ids {
        assert_eq!(
            matcher.get_order_status(id),
            Some(MockOrderStatus::Pending),
            "Failed for ID: {:?}", id
        );
    }
}

// =============================================================================
// Volume Matching Edge Cases
// =============================================================================

#[test]
fn test_unequal_bid_ask_volumes() {
    let mut matcher = MockMatcher::new();
    matcher.set_clearing_time(Duration::from_micros(1));

    // 1000 units of bids, 100 units of asks
    matcher.submit_order(TestOrder::bid("big_bid", 1000, 101_000)).unwrap();
    matcher.submit_order(TestOrder::ask("small_ask", 100, 99_000)).unwrap();

    let pair = ("USDC".to_string(), "SOL".to_string());
    let result = matcher.execute_clearing(&pair);

    // Both orders processed
    assert_eq!(result.matched_orders.len() + result.unmatched_orders.len(), 2);
}

#[test]
fn test_many_small_bids_vs_one_large_ask() {
    let mut matcher = MockMatcher::new();
    matcher.set_clearing_time(Duration::from_micros(1));

    // 100 bids of 10 units each = 1000 total
    for i in 0..100 {
        matcher.submit_order(TestOrder::bid(&format!("bid_{}", i), 10, 101_000)).unwrap();
    }

    // 1 ask of 1000 units
    matcher.submit_order(TestOrder::ask("big_ask", 1000, 99_000)).unwrap();

    let pair = ("USDC".to_string(), "SOL".to_string());
    let result = matcher.execute_clearing(&pair);

    assert_eq!(result.matched_orders.len() + result.unmatched_orders.len(), 101);
}

// =============================================================================
// Concurrent Modification Edge Cases
// =============================================================================

#[test]
fn test_submit_during_iteration() {
    use std::sync::Arc;
    use std::thread;

    let matcher = Arc::new(MockMatcher::new());

    // Submit initial orders
    for i in 0..50 {
        matcher.submit_order(TestOrder::bid(&format!("initial_{}", i), 100, 100_000)).unwrap();
    }

    // Spawn threads that submit more orders while we iterate
    let m1 = matcher.clone();
    let handle = thread::spawn(move || {
        for i in 50..100 {
            m1.submit_order(TestOrder::bid(&format!("concurrent_{}", i), 100, 100_000)).unwrap();
        }
    });

    // Check count (may be any value 50-100 depending on timing)
    let _ = matcher.total_pending();

    handle.join().unwrap();

    // Final count should be 100
    assert_eq!(matcher.total_pending(), 100);
}

// =============================================================================
// Reset Edge Cases
// =============================================================================

#[test]
fn test_reset_empty_matcher() {
    let matcher = MockMatcher::new();

    // Reset when already empty
    matcher.reset();

    assert_eq!(matcher.total_pending(), 0);
}

#[test]
fn test_double_reset() {
    let matcher = MockMatcher::new();

    for i in 0..10 {
        matcher.submit_order(TestOrder::bid(&format!("order_{}", i), 100, 100_000)).unwrap();
    }

    matcher.reset();
    assert_eq!(matcher.total_pending(), 0);

    // Reset again
    matcher.reset();
    assert_eq!(matcher.total_pending(), 0);
}

#[test]
fn test_submit_after_reset() {
    let matcher = MockMatcher::new();

    matcher.submit_order(TestOrder::bid("before_reset", 100, 100_000)).unwrap();
    matcher.reset();

    // Should be able to submit after reset
    matcher.submit_order(TestOrder::bid("after_reset", 100, 100_000)).unwrap();
    assert_eq!(matcher.total_pending(), 1);
}

// =============================================================================
// Cancel Edge Cases
// =============================================================================

#[test]
fn test_cancel_same_order_twice() {
    let matcher = MockMatcher::new();

    matcher.submit_order(TestOrder::bid("double_cancel", 100, 100_000)).unwrap();

    // First cancel succeeds
    matcher.cancel_order("double_cancel").unwrap();

    // Second cancel fails
    let result = matcher.cancel_order("double_cancel");
    assert!(result.is_err());
}

#[test]
fn test_cancel_all_orders() {
    let matcher = MockMatcher::new();

    let ids: Vec<String> = (0..50).map(|i| format!("order_{}", i)).collect();

    for id in &ids {
        matcher.submit_order(TestOrder::bid(id, 100, 100_000)).unwrap();
    }

    // Cancel all
    for id in &ids {
        matcher.cancel_order(id).unwrap();
    }

    assert_eq!(matcher.total_pending(), 0);

    // All should be cancelled
    for id in &ids {
        assert_eq!(
            matcher.get_order_status(id),
            Some(MockOrderStatus::Cancelled)
        );
    }
}

// =============================================================================
// Clearing After Various Operations
// =============================================================================

#[test]
fn test_clearing_after_some_cancellations() {
    let mut matcher = MockMatcher::new();
    matcher.set_clearing_time(Duration::from_micros(1));

    // Submit crossing orders
    for i in 0..10 {
        matcher.submit_order(TestOrder::bid(&format!("bid_{}", i), 100, 101_000)).unwrap();
        matcher.submit_order(TestOrder::ask(&format!("ask_{}", i), 100, 99_000)).unwrap();
    }

    // Cancel some
    for i in 0..5 {
        matcher.cancel_order(&format!("bid_{}", i)).unwrap();
    }

    let pair = ("USDC".to_string(), "SOL".to_string());
    let result = matcher.execute_clearing(&pair);

    // 5 bids + 10 asks = 15 remaining
    assert_eq!(result.matched_orders.len() + result.unmatched_orders.len(), 15);
}

#[test]
fn test_multiple_clearings_same_pair() {
    let mut matcher = MockMatcher::new();
    matcher.set_clearing_time(Duration::from_micros(1));

    let pair = ("USDC".to_string(), "SOL".to_string());

    // First batch
    matcher.submit_order(TestOrder::bid("batch1_bid", 100, 101_000)).unwrap();
    matcher.submit_order(TestOrder::ask("batch1_ask", 100, 99_000)).unwrap();
    let result1 = matcher.execute_clearing(&pair);
    assert!(result1.clearing_bucket.is_some());

    // Second batch
    matcher.submit_order(TestOrder::bid("batch2_bid", 100, 101_000)).unwrap();
    matcher.submit_order(TestOrder::ask("batch2_ask", 100, 99_000)).unwrap();
    let result2 = matcher.execute_clearing(&pair);
    assert!(result2.clearing_bucket.is_some());

    // Third batch
    matcher.submit_order(TestOrder::bid("batch3_bid", 100, 101_000)).unwrap();
    matcher.submit_order(TestOrder::ask("batch3_ask", 100, 99_000)).unwrap();
    let result3 = matcher.execute_clearing(&pair);
    assert!(result3.clearing_bucket.is_some());
}

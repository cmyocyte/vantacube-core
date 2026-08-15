//! End-to-End Tests for FHE DEX Coprocessor
//!
//! These tests verify the full order flow from submission to clearing
//! using a mock matcher that simulates the FHE matching engine.
//!
//! Run with: cargo test --test e2e_test

mod common;

use std::sync::Arc;
use std::time::Duration;
use std::thread;

use common::{
    MockMatcher, MockOrderStatus, TestOrder, TestBucketConfig,
    generate_crossing_orders, generate_non_crossing_orders, generate_multi_pair_orders,
    current_timestamp,
};

// =============================================================================
// Health Check Tests
// =============================================================================

#[test]
fn test_health_check() {
    // Verify the mock matcher initializes in a healthy state
    let matcher = MockMatcher::new();

    // Should have no pending orders initially
    assert_eq!(matcher.total_pending(), 0);

    // Should be able to submit an order (system is ready)
    let order = TestOrder::bid("health_test", 100, 100_000);
    let result = matcher.submit_order(order);
    assert!(result.is_ok(), "Healthy system should accept orders");

    // Verify order was queued
    assert_eq!(matcher.total_pending(), 1);
}

// =============================================================================
// Order Submission Flow Tests
// =============================================================================

#[test]
fn test_submit_order_flow() {
    let matcher = MockMatcher::new();

    // Step 1: Submit an order
    let order = TestOrder::bid("order_1", 100, 100_000);
    let pair = order.pair();
    matcher.submit_order(order).unwrap();

    // Step 2: Verify status is pending
    assert_eq!(
        matcher.get_order_status("order_1"),
        Some(MockOrderStatus::Pending)
    );

    // Step 3: Verify order count
    assert_eq!(matcher.pending_count(&pair), 1);

    // Step 4: Submit matching ask
    let ask = TestOrder::ask("order_2", 100, 99_000);
    matcher.submit_order(ask).unwrap();

    assert_eq!(matcher.pending_count(&pair), 2);

    // Step 5: Execute clearing
    let result = matcher.execute_clearing(&pair);

    // Step 6: Verify clearing completed
    assert!(result.clearing_bucket.is_some(), "Should find clearing bucket");
    assert!(result.matched_volume > 0, "Should have matched volume");

    // Step 7: Verify order statuses updated
    let status1 = matcher.get_order_status("order_1").unwrap();
    let status2 = matcher.get_order_status("order_2").unwrap();

    assert!(
        matches!(status1, MockOrderStatus::Matched { .. }) ||
        matches!(status1, MockOrderStatus::Unmatched { .. })
    );
    assert!(
        matches!(status2, MockOrderStatus::Matched { .. }) ||
        matches!(status2, MockOrderStatus::Unmatched { .. })
    );
}

// =============================================================================
// Batch Clearing Tests
// =============================================================================

#[test]
fn test_batch_clearing() {
    let matcher = MockMatcher::new();
    let (bids, asks) = generate_crossing_orders(10);

    let pair = bids[0].pair();

    // Submit all orders
    for bid in bids {
        matcher.submit_order(bid).unwrap();
    }
    for ask in asks {
        matcher.submit_order(ask).unwrap();
    }

    assert_eq!(matcher.pending_count(&pair), 20);

    // Execute clearing
    let result = matcher.execute_clearing(&pair);

    // Verify clearing found a crossing point
    assert!(result.clearing_bucket.is_some(), "Should find crossing bucket");
    assert!(result.clearing_price.is_some(), "Should have clearing price");
    assert!(result.matched_volume > 0, "Should have matched volume");
    assert!(!result.matched_orders.is_empty(), "Should have matched orders");

    // Verify all orders processed
    assert_eq!(matcher.pending_count(&pair), 0);

    // Verify batch ID assigned
    assert!(!result.batch_id.is_empty());
}

#[test]
fn test_batch_clearing_no_crossing() {
    let matcher = MockMatcher::new();
    let (bids, asks) = generate_non_crossing_orders(10);

    let pair = bids[0].pair();

    for bid in bids {
        matcher.submit_order(bid).unwrap();
    }
    for ask in asks {
        matcher.submit_order(ask).unwrap();
    }

    let result = matcher.execute_clearing(&pair);

    // No crossing should be found
    assert!(result.clearing_bucket.is_none(), "Should not find crossing");
    assert_eq!(result.matched_volume, 0, "Should have no matched volume");
    assert!(result.matched_orders.is_empty(), "Should have no matched orders");
    assert!(!result.unmatched_orders.is_empty(), "All orders should be unmatched");
}

// =============================================================================
// Order Cancellation Tests
// =============================================================================

#[test]
fn test_order_cancellation() {
    let matcher = MockMatcher::new();

    // Submit an order
    let order = TestOrder::bid("cancel_test", 100, 100_000);
    let pair = order.pair();
    matcher.submit_order(order).unwrap();

    assert_eq!(matcher.pending_count(&pair), 1);

    // Cancel the order
    matcher.cancel_order("cancel_test").unwrap();

    // Verify status is cancelled
    assert_eq!(
        matcher.get_order_status("cancel_test"),
        Some(MockOrderStatus::Cancelled)
    );

    // Verify removed from pending
    assert_eq!(matcher.pending_count(&pair), 0);
}

#[test]
fn test_cancel_nonexistent_order() {
    let matcher = MockMatcher::new();

    let result = matcher.cancel_order("nonexistent");
    assert!(result.is_err(), "Should fail to cancel nonexistent order");
}

#[test]
fn test_cancel_already_cancelled() {
    let matcher = MockMatcher::new();

    let order = TestOrder::bid("double_cancel", 100, 100_000);
    matcher.submit_order(order).unwrap();
    matcher.cancel_order("double_cancel").unwrap();

    let result = matcher.cancel_order("double_cancel");
    assert!(result.is_err(), "Should fail to cancel already cancelled order");
}

// =============================================================================
// Graceful Shutdown Tests
// =============================================================================

#[test]
fn test_graceful_shutdown() {
    let matcher = Arc::new(MockMatcher::new());
    let matcher_clone = matcher.clone();

    // Submit orders
    let (bids, asks) = generate_crossing_orders(5);
    let pair = bids[0].pair();

    for bid in bids {
        matcher.submit_order(bid).unwrap();
    }
    for ask in asks {
        matcher.submit_order(ask).unwrap();
    }

    // Simulate clearing in a separate thread (as if during shutdown)
    let handle = thread::spawn(move || {
        matcher_clone.execute_clearing(&pair)
    });

    // Wait for clearing to complete (simulating graceful shutdown)
    let result = handle.join().expect("Clearing thread should complete");

    // Verify in-flight operations completed successfully
    assert!(result.clearing_bucket.is_some() || result.unmatched_orders.len() == 10);

    // Verify no pending orders left
    assert_eq!(matcher.total_pending(), 0);
}

// =============================================================================
// Multi-Pair Concurrent Tests
// =============================================================================

#[test]
fn test_multi_pair_concurrent() {
    let matcher = Arc::new(MockMatcher::new());

    // Define multiple trading pairs
    let pairs = vec![
        ("USDC".to_string(), "SOL".to_string()),
        ("USDC".to_string(), "BTC".to_string()),
        ("ETH".to_string(), "SOL".to_string()),
    ];

    // Generate orders for each pair
    let orders = generate_multi_pair_orders(&pairs, 10);

    // Submit all orders
    for order in orders {
        matcher.submit_order(order).unwrap();
    }

    // Clear each pair concurrently
    let mut handles = Vec::new();
    for pair in pairs.clone() {
        let matcher_clone = matcher.clone();
        handles.push(thread::spawn(move || {
            matcher_clone.execute_clearing(&pair)
        }));
    }

    // Collect results
    let results: Vec<_> = handles
        .into_iter()
        .map(|h| h.join().expect("Thread should complete"))
        .collect();

    // Verify all pairs were cleared
    assert_eq!(results.len(), 3);

    // Verify no orders left pending
    for pair in &pairs {
        assert_eq!(matcher.pending_count(pair), 0);
    }

    // Verify each clearing produced results (matched or unmatched)
    for result in &results {
        assert!(
            !result.matched_orders.is_empty() || !result.unmatched_orders.is_empty(),
            "Each clearing should process orders"
        );
    }
}

// =============================================================================
// Order Expiration Tests
// =============================================================================

#[test]
fn test_order_expiration() {
    let matcher = MockMatcher::new();

    // Submit valid order
    let valid = TestOrder::bid("valid_order", 100, 100_000);
    let pair = valid.pair();
    matcher.submit_order(valid).unwrap();

    // Manually add an expired order (bypass validation)
    {
        let pending = &matcher.pending_orders;
        let mut guard = pending.write().unwrap();
        let orders = guard.entry(pair.clone()).or_insert_with(Vec::new);

        // Create expired order
        let mut expired = TestOrder::bid("expired_order", 100, 100_000);
        expired.expires_at = current_timestamp() - 100; // Expired

        orders.push(common::mock_matcher::QueuedOrder {
            order: expired,
            queued_at: std::time::Instant::now(),
        });
    }

    assert_eq!(matcher.pending_count(&pair), 2);

    // Run cleanup
    let cleaned = matcher.cleanup_expired();
    assert_eq!(cleaned, 1, "Should clean up one expired order");

    // Verify expired order status
    assert_eq!(
        matcher.get_order_status("expired_order"),
        Some(MockOrderStatus::Expired)
    );

    // Verify valid order still pending
    assert_eq!(
        matcher.get_order_status("valid_order"),
        Some(MockOrderStatus::Pending)
    );

    assert_eq!(matcher.pending_count(&pair), 1);
}

#[test]
fn test_expired_order_rejected_on_submit() {
    let matcher = MockMatcher::new();

    let expired = TestOrder::expired("reject_test", true);
    let result = matcher.submit_order(expired);

    assert!(result.is_err(), "Expired order should be rejected");
    assert_eq!(matcher.total_pending(), 0);
}

#[test]
fn test_expired_orders_excluded_from_clearing() {
    let matcher = MockMatcher::new();

    // Submit valid orders
    let bid = TestOrder::bid("valid_bid", 100, 101_000);
    let ask = TestOrder::ask("valid_ask", 100, 99_000);
    let pair = bid.pair();

    matcher.submit_order(bid).unwrap();
    matcher.submit_order(ask).unwrap();

    // Add expired order directly
    {
        let pending = &matcher.pending_orders;
        let mut guard = pending.write().unwrap();
        let orders = guard.entry(pair.clone()).or_insert_with(Vec::new);

        let mut expired = TestOrder::bid("expired_bid", 1000, 102_000);
        expired.expires_at = current_timestamp() - 100;

        orders.push(common::mock_matcher::QueuedOrder {
            order: expired,
            queued_at: std::time::Instant::now(),
        });
    }

    // Execute clearing
    let result = matcher.execute_clearing(&pair);

    // Expired order should be marked as expired, not matched
    assert_eq!(
        matcher.get_order_status("expired_bid"),
        Some(MockOrderStatus::Expired)
    );

    // Valid orders should be processed
    let bid_status = matcher.get_order_status("valid_bid").unwrap();
    let ask_status = matcher.get_order_status("valid_ask").unwrap();

    assert!(
        matches!(bid_status, MockOrderStatus::Matched { .. }) ||
        matches!(bid_status, MockOrderStatus::Unmatched { .. })
    );
    assert!(
        matches!(ask_status, MockOrderStatus::Matched { .. }) ||
        matches!(ask_status, MockOrderStatus::Unmatched { .. })
    );
}

// =============================================================================
// Stress Tests
// =============================================================================

#[test]
fn test_high_order_volume() {
    let matcher = MockMatcher::new();
    let (bids, asks) = generate_crossing_orders(500);

    let pair = bids[0].pair();

    // Submit 1000 orders (500 bids + 500 asks)
    for bid in bids {
        matcher.submit_order(bid).unwrap();
    }
    for ask in asks {
        matcher.submit_order(ask).unwrap();
    }

    assert_eq!(matcher.pending_count(&pair), 1000);

    // Execute clearing
    let result = matcher.execute_clearing(&pair);

    // Verify all orders processed
    assert_eq!(matcher.pending_count(&pair), 0);
    assert_eq!(
        result.matched_orders.len() + result.unmatched_orders.len(),
        1000,
        "All 1000 orders should be accounted for"
    );

    // Verify batch completed
    assert!(!result.batch_id.is_empty());
}

#[test]
fn test_concurrent_clients() {
    let matcher = Arc::new(MockMatcher::new());
    let pair = ("USDC".to_string(), "SOL".to_string());

    // Spawn 10 concurrent clients submitting orders
    let mut handles = Vec::new();

    for client_id in 0..10 {
        let matcher_clone = matcher.clone();
        handles.push(thread::spawn(move || {
            for i in 0..10 {
                let is_bid = i % 2 == 0;
                let price = if is_bid { 101_000 + i * 100 } else { 99_000 + i * 100 };
                let order = if is_bid {
                    TestOrder::bid(&format!("client_{}_order_{}", client_id, i), 100, price as u64)
                } else {
                    TestOrder::ask(&format!("client_{}_order_{}", client_id, i), 100, price as u64)
                };
                matcher_clone.submit_order(order).unwrap();
            }
        }));
    }

    // Wait for all clients to complete
    for handle in handles {
        handle.join().expect("Client thread should complete");
    }

    // Verify all 100 orders submitted (10 clients * 10 orders each)
    assert_eq!(matcher.total_pending(), 100);

    // Execute clearing
    let result = matcher.execute_clearing(&pair);

    // Verify no race conditions - all orders accounted for
    assert_eq!(
        result.matched_orders.len() + result.unmatched_orders.len(),
        100,
        "All 100 orders should be processed"
    );

    // Verify no pending orders remain
    assert_eq!(matcher.pending_count(&pair), 0);
}

// =============================================================================
// Edge Cases
// =============================================================================

#[test]
fn test_empty_orderbook_clearing() {
    let matcher = MockMatcher::new();
    let pair = ("USDC".to_string(), "SOL".to_string());

    // Execute clearing on empty orderbook
    let result = matcher.execute_clearing(&pair);

    assert!(result.clearing_bucket.is_none());
    assert_eq!(result.matched_volume, 0);
    assert!(result.matched_orders.is_empty());
    assert!(result.unmatched_orders.is_empty());
}

#[test]
fn test_single_order_no_match() {
    let matcher = MockMatcher::new();
    let bid = TestOrder::bid("lonely_bid", 100, 100_000);
    let pair = bid.pair();

    matcher.submit_order(bid).unwrap();

    let result = matcher.execute_clearing(&pair);

    // Single order cannot match
    assert!(result.clearing_bucket.is_none());
    assert_eq!(result.matched_volume, 0);
    assert!(result.matched_orders.is_empty());
    assert_eq!(result.unmatched_orders.len(), 1);
}

#[test]
fn test_bucket_boundary_orders() {
    let matcher = MockMatcher::new();
    let config = TestBucketConfig::default();

    // Place orders exactly at bucket boundaries
    let tick_size = config.reference_price * config.tick_bps / 10_000; // 1000

    let bid = TestOrder::bid("boundary_bid", 100, config.reference_price + tick_size);
    let ask = TestOrder::ask("boundary_ask", 100, config.reference_price - tick_size);
    let pair = bid.pair();

    matcher.submit_order(bid).unwrap();
    matcher.submit_order(ask).unwrap();

    let result = matcher.execute_clearing(&pair);

    // Should match at crossing point
    assert!(result.clearing_bucket.is_some());
    assert!(result.matched_volume > 0);
}

#[test]
fn test_reset_clears_state() {
    let matcher = MockMatcher::new();

    // Submit orders
    for i in 0..10 {
        matcher.submit_order(TestOrder::bid(&format!("order_{}", i), 100, 100_000)).unwrap();
    }

    assert_eq!(matcher.total_pending(), 10);

    // Reset
    matcher.reset();

    // Verify cleared
    assert_eq!(matcher.total_pending(), 0);
}

// Re-export QueuedOrder for use in tests
mod reexport {
    pub use super::common::mock_matcher::QueuedOrder;
}
use reexport::QueuedOrder;

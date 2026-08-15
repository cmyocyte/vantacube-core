//! Property-Based Tests
//!
//! Uses proptest to verify algorithmic correctness with randomized inputs.
//! These tests generate thousands of random test cases to find edge cases.
//!
//! Run with: cargo test --test property_tests

mod common;

use proptest::prelude::*;
use common::{TestOrder, TestBucketConfig, MockMatcher};

// =============================================================================
// Bucket Configuration Properties
// =============================================================================

proptest! {
    /// Bucket index is always within valid range
    #[test]
    fn prop_bucket_in_range(price in 1u64..10_000_000) {
        let config = TestBucketConfig::default();
        let bucket = config.price_to_bucket(price);
        prop_assert!(bucket < config.num_buckets, "Bucket {} out of range", bucket);
    }

    /// Bucket conversion is monotonic (higher price -> higher or equal bucket)
    #[test]
    fn prop_bucket_monotonic(price1 in 1u64..1_000_000, price2 in 1u64..1_000_000) {
        let config = TestBucketConfig::default();
        let bucket1 = config.price_to_bucket(price1);
        let bucket2 = config.price_to_bucket(price2);

        if price1 < price2 {
            prop_assert!(bucket1 <= bucket2, "Expected bucket1 <= bucket2 for price1 < price2");
        }
    }

    /// Bucket roundtrip is within one tick of original
    #[test]
    fn prop_bucket_roundtrip(price in 50_000u64..150_000) {
        let config = TestBucketConfig::default();
        let tick_size = config.reference_price * config.tick_bps / 10_000;

        let bucket = config.price_to_bucket(price);
        let recovered = config.bucket_to_price(bucket);

        // Recovered price should be within one tick of original
        let diff = (recovered as i64 - price as i64).abs();
        prop_assert!(
            diff as u64 <= tick_size,
            "Price {} -> bucket {} -> {} (diff {} > tick {})",
            price, bucket, recovered, diff, tick_size
        );
    }

    /// Edge bucket prices are valid
    #[test]
    fn prop_edge_buckets_valid(bucket in 0usize..128) {
        let config = TestBucketConfig::default();
        let price = config.bucket_to_price(bucket);

        // Price should be positive
        prop_assert!(price > 0, "Bucket {} gave zero price", bucket);

        // Price should be reasonable (within 2x of reference)
        let min_price = config.reference_price / 2;
        let max_price = config.reference_price * 2;
        // Allow some flexibility for edge buckets
        if bucket >= 32 && bucket <= 96 {
            prop_assert!(
                price >= min_price && price <= max_price,
                "Bucket {} gave unreasonable price {}",
                bucket, price
            );
        }
    }
}

// =============================================================================
// Order Matching Properties
// =============================================================================

proptest! {
    /// Crossing orders always produce a clearing result
    #[test]
    fn prop_crossing_orders_clear(
        bid_price in 100_000u64..120_000,
        ask_price in 80_000u64..100_000
    ) {
        // Bid higher than ask = crossing
        prop_assume!(bid_price > ask_price);

        let matcher = MockMatcher::new();
        let bid = TestOrder::bid("prop_bid", 100, bid_price);
        let ask = TestOrder::ask("prop_ask", 100, ask_price);
        let pair = bid.pair();

        matcher.submit_order(bid).unwrap();
        matcher.submit_order(ask).unwrap();

        let result = matcher.execute_clearing(&pair);

        prop_assert!(result.clearing_bucket.is_some(), "Crossing orders should clear");
        prop_assert!(result.matched_volume > 0, "Should have matched volume");
    }

    /// Non-crossing orders never produce a clearing result
    #[test]
    fn prop_non_crossing_no_clear(
        bid_price in 80_000u64..95_000,
        ask_price in 105_000u64..120_000
    ) {
        // Ask higher than bid = no crossing
        prop_assume!(ask_price > bid_price);

        let matcher = MockMatcher::new();
        let bid = TestOrder::bid("prop_bid", 100, bid_price);
        let ask = TestOrder::ask("prop_ask", 100, ask_price);
        let pair = bid.pair();

        matcher.submit_order(bid).unwrap();
        matcher.submit_order(ask).unwrap();

        let result = matcher.execute_clearing(&pair);

        prop_assert!(result.clearing_bucket.is_none(), "Non-crossing orders should not clear");
        prop_assert_eq!(result.matched_volume, 0, "Should have zero matched volume");
    }

    /// Order cancellation works correctly
    #[test]
    fn prop_cancel_works(order_id in "[a-z]{5,10}") {
        let matcher = MockMatcher::new();
        let order = TestOrder::bid(&order_id, 100, 100_000);

        matcher.submit_order(order).unwrap();
        prop_assert_eq!(matcher.total_pending(), 1);

        matcher.cancel_order(&order_id).unwrap();
        prop_assert_eq!(matcher.total_pending(), 0);
    }

    /// Multiple orders are all accounted for after clearing
    #[test]
    fn prop_all_orders_accounted(
        num_bids in 1usize..20,
        num_asks in 1usize..20
    ) {
        let mut matcher = MockMatcher::new();
        matcher.set_clearing_time(std::time::Duration::from_micros(1));

        // Create crossing orders
        for i in 0..num_bids {
            let bid = TestOrder::bid(&format!("bid_{}", i), 100, 101_000 + i as u64);
            matcher.submit_order(bid).unwrap();
        }
        for i in 0..num_asks {
            let ask = TestOrder::ask(&format!("ask_{}", i), 100, 99_000 + i as u64);
            matcher.submit_order(ask).unwrap();
        }

        let pair = ("USDC".to_string(), "SOL".to_string());
        let result = matcher.execute_clearing(&pair);

        // All orders should be in matched or unmatched
        let total_orders = num_bids + num_asks;
        let accounted = result.matched_orders.len() + result.unmatched_orders.len();
        prop_assert_eq!(accounted, total_orders, "All orders should be accounted for");
    }
}

// =============================================================================
// Volume Conservation Properties
// =============================================================================

proptest! {
    /// Total volume is conserved (input = output)
    #[test]
    fn prop_volume_conservation(
        volumes in prop::collection::vec(1u64..1000, 2..20)
    ) {
        let mut matcher = MockMatcher::new();
        matcher.set_clearing_time(std::time::Duration::from_micros(1));

        let half = volumes.len() / 2;
        let bid_volumes = &volumes[..half];
        let ask_volumes = &volumes[half..];

        // Submit bids at high prices
        for (i, &vol) in bid_volumes.iter().enumerate() {
            let bid = TestOrder::bid(&format!("bid_{}", i), vol, 101_000);
            matcher.submit_order(bid).unwrap();
        }

        // Submit asks at low prices
        for (i, &vol) in ask_volumes.iter().enumerate() {
            let ask = TestOrder::ask(&format!("ask_{}", i), vol, 99_000);
            matcher.submit_order(ask).unwrap();
        }

        let pair = ("USDC".to_string(), "SOL".to_string());
        let result = matcher.execute_clearing(&pair);

        // If clearing happened, matched volume should be bounded by min(total_bids, total_asks)
        if result.clearing_bucket.is_some() {
            let total_bids: u64 = bid_volumes.iter().sum();
            let total_asks: u64 = ask_volumes.iter().sum();
            let max_possible = total_bids.min(total_asks);

            prop_assert!(
                result.matched_volume <= max_possible,
                "Matched volume {} exceeds max possible {}",
                result.matched_volume, max_possible
            );
        }
    }
}

// =============================================================================
// Clearing Price Properties
// =============================================================================

proptest! {
    /// Clearing price is between best bid and best ask
    #[test]
    fn prop_clearing_price_between_bid_ask(
        bid_offset in 1u64..5000,
        ask_offset in 1u64..5000
    ) {
        let mut matcher = MockMatcher::new();
        matcher.set_clearing_time(std::time::Duration::from_micros(1));

        let base_price = 100_000u64;
        let bid_price = base_price + bid_offset;
        let ask_price = base_price - ask_offset;

        // Ensure crossing
        prop_assume!(bid_price > ask_price);

        let bid = TestOrder::bid("bid", 100, bid_price);
        let ask = TestOrder::ask("ask", 100, ask_price);
        let pair = bid.pair();

        matcher.submit_order(bid).unwrap();
        matcher.submit_order(ask).unwrap();

        let result = matcher.execute_clearing(&pair);

        if let Some(clearing_price) = result.clearing_price {
            // Clearing price should be within the crossing range
            prop_assert!(
                clearing_price >= ask_price && clearing_price <= bid_price,
                "Clearing price {} outside range [{}, {}]",
                clearing_price, ask_price, bid_price
            );
        }
    }
}

// =============================================================================
// Order Status Properties
// =============================================================================

proptest! {
    /// Order status transitions are valid
    #[test]
    fn prop_status_transitions_valid(
        action in prop::sample::select(vec!["submit", "cancel", "clear"])
    ) {
        let mut matcher = MockMatcher::new();
        matcher.set_clearing_time(std::time::Duration::from_micros(1));

        let order = TestOrder::bid("status_test", 100, 100_000);
        let pair = order.pair();

        // Submit order
        matcher.submit_order(order).unwrap();
        let status_after_submit = matcher.get_order_status("status_test").unwrap();
        prop_assert!(
            matches!(status_after_submit, common::MockOrderStatus::Pending),
            "Expected Pending after submit"
        );

        if action == "cancel" {
            matcher.cancel_order("status_test").unwrap();
            let status = matcher.get_order_status("status_test").unwrap();
            prop_assert!(
                matches!(status, common::MockOrderStatus::Cancelled),
                "Expected Cancelled after cancel"
            );
        } else if action == "clear" {
            // Add matching order
            let ask = TestOrder::ask("ask", 100, 99_000);
            matcher.submit_order(ask).unwrap();
            matcher.execute_clearing(&pair);

            let status = matcher.get_order_status("status_test").unwrap();
            prop_assert!(
                matches!(status, common::MockOrderStatus::Matched { .. }) ||
                matches!(status, common::MockOrderStatus::Unmatched { .. }),
                "Expected Matched or Unmatched after clear"
            );
        }
    }
}

// =============================================================================
// Concurrency Properties
// =============================================================================

proptest! {
    /// Concurrent submissions don't lose orders
    #[test]
    fn prop_concurrent_no_loss(num_threads in 2usize..5, orders_per_thread in 5usize..20) {
        use std::sync::Arc;
        use std::thread;

        let matcher = Arc::new(MockMatcher::new());
        let expected_total = num_threads * orders_per_thread;

        let handles: Vec<_> = (0..num_threads)
            .map(|t| {
                let m = matcher.clone();
                thread::spawn(move || {
                    for i in 0..orders_per_thread {
                        let order = TestOrder::bid(
                            &format!("t{}_{}", t, i),
                            100,
                            100_000 + (t * 1000 + i) as u64,
                        );
                        m.submit_order(order).unwrap();
                    }
                })
            })
            .collect();

        for h in handles {
            h.join().unwrap();
        }

        prop_assert_eq!(
            matcher.total_pending(),
            expected_total,
            "Lost orders during concurrent submission"
        );
    }
}

// =============================================================================
// Reset Properties
// =============================================================================

proptest! {
    /// Reset clears all state
    #[test]
    fn prop_reset_clears_all(num_orders in 1usize..50) {
        let matcher = MockMatcher::new();

        // Submit orders
        for i in 0..num_orders {
            let order = TestOrder::bid(&format!("order_{}", i), 100, 100_000);
            matcher.submit_order(order).unwrap();
        }

        prop_assert!(matcher.total_pending() > 0);

        matcher.reset();

        prop_assert_eq!(matcher.total_pending(), 0, "Reset should clear all orders");
    }
}

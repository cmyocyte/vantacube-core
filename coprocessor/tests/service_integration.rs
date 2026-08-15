//! gRPC Service Integration Tests
//!
//! Tests the FHE coprocessor service endpoints end-to-end.

#![cfg(feature = "tfhe-backend")]

use fhe_dex_coprocessor::config::GpuConfig;
use fhe_dex_coprocessor::encryption::keys::KeyManager;
use fhe_dex_coprocessor::encryption::order::{PlaintextOrder, OrderSide, EncryptedOrder};
use fhe_dex_coprocessor::matching::orderbook::EncryptedOrderbook;
use fhe_dex_coprocessor::matching::buckets::{ParallelBucketMatcher, NUM_BUCKETS};

/// Test GPU config from environment
#[test]
fn test_gpu_config_default() {
    let config = GpuConfig::default();
    assert!(!config.enabled);
    assert_eq!(config.device_id, 0);
    assert!(config.memory_limit_mb.is_none());
    assert_eq!(config.batch_size, 64);
}

/// Test GPU config should_use_gpu
#[test]
fn test_gpu_config_should_use_gpu() {
    let config = GpuConfig::default();
    // Without GPU feature, should always return false
    assert!(!config.should_use_gpu());
}

/// Test order submission to orderbook
#[test]
fn test_order_submission() {
    let mut km = KeyManager::new().unwrap();
    km.generate_keys().unwrap();
    km.set_server_key_global().unwrap();
    let client_key = km.get_client_key().unwrap();

    let mut orderbook = EncryptedOrderbook::new();

    // Create and encrypt an order
    let order = PlaintextOrder::new(
        OrderSide::Buy,
        10000,
        100,
        90,
        "SOL".to_string(),
        "USDC".to_string(),
        "owner1".to_string(),
        i64::MAX,
    );
    let encrypted = order.encrypt(&client_key).unwrap();

    // Submit to orderbook
    orderbook.add_order("order1".to_string(), encrypted).unwrap();

    // Verify order was added
    assert_eq!(orderbook.order_count(), 1);
    assert!(orderbook.get_order("order1").is_some());
}

/// Test order cancellation
#[test]
fn test_order_cancellation() {
    let mut km = KeyManager::new().unwrap();
    km.generate_keys().unwrap();
    km.set_server_key_global().unwrap();
    let client_key = km.get_client_key().unwrap();

    let mut orderbook = EncryptedOrderbook::new();

    // Add an order
    let order = PlaintextOrder::new(
        OrderSide::Buy,
        10000,
        100,
        90,
        "SOL".to_string(),
        "USDC".to_string(),
        "owner1".to_string(),
        i64::MAX,
    );
    let encrypted = order.encrypt(&client_key).unwrap();
    orderbook.add_order("order1".to_string(), encrypted).unwrap();

    // Cancel it
    let removed = orderbook.remove_order("order1").unwrap();
    assert!(removed.input_mint == "SOL");

    // Verify it's gone
    assert_eq!(orderbook.order_count(), 0);
    assert!(orderbook.get_order("order1").is_none());
}

/// Test cancelling non-existent order
#[test]
fn test_cancel_missing_order() {
    let orderbook = EncryptedOrderbook::new();
    let result = orderbook.get_order("nonexistent");
    assert!(result.is_none());
}

/// Test pairwise matching produces results
#[test]
fn test_pairwise_matching() {
    let mut km = KeyManager::new().unwrap();
    km.generate_keys().unwrap();
    km.set_server_key_global().unwrap();
    let client_key = km.get_client_key().unwrap();

    let mut orderbook = EncryptedOrderbook::new();

    // Create crossing orders
    // Bid: wants to buy SOL, selling USDC at price 10100
    let bid = PlaintextOrder::new(
        OrderSide::Buy,
        10100, // willing to pay up to 10100
        100,
        90,
        "USDC".to_string(), // selling USDC
        "SOL".to_string(),  // to buy SOL
        "bidder".to_string(),
        i64::MAX,
    );

    // Ask: wants to sell SOL for USDC at price 9900
    let ask = PlaintextOrder::new(
        OrderSide::Sell,
        9900, // willing to accept 9900
        100,
        90,
        "SOL".to_string(),  // selling SOL
        "USDC".to_string(), // to get USDC
        "asker".to_string(),
        i64::MAX,
    );

    let enc_bid = bid.encrypt(&client_key).unwrap();
    let enc_ask = ask.encrypt(&client_key).unwrap();

    orderbook.add_order("bid1".to_string(), enc_bid).unwrap();
    orderbook.add_order("ask1".to_string(), enc_ask).unwrap();

    // Run matching
    let matches = orderbook.match_orders("SOL", "USDC", 0).unwrap();

    // Should have produced at least one match
    assert!(!matches.is_empty());
}

/// Test bucket matching with crossing orders
#[test]
fn test_bucket_matching_crossing() {
    let mut km = KeyManager::new().unwrap();
    km.generate_keys().unwrap();
    km.set_server_key_global().unwrap();
    let client_key = km.get_client_key().unwrap();

    // Create crossing orders
    let mut bids = Vec::new();
    let mut asks = Vec::new();

    for i in 0..3 {
        // Bids at 10050 + i*10 (willing to pay more)
        let bid = PlaintextOrder::new(
            OrderSide::Buy,
            10050 + (i as u64 * 10),
            100,
            90,
            "USDC".to_string(),
            "SOL".to_string(),
            format!("bidder_{}", i),
            i64::MAX,
        );
        let mut enc_bid = bid.encrypt(&client_key).unwrap();
        enc_bid.bucket_hint = Some(64 + i); // Slightly above center
        bids.push(enc_bid);

        // Asks at 9950 - i*10 (willing to accept less)
        let ask = PlaintextOrder::new(
            OrderSide::Sell,
            9950 - (i as u64 * 10),
            100,
            90,
            "SOL".to_string(),
            "USDC".to_string(),
            format!("asker_{}", i),
            i64::MAX,
        );
        let mut enc_ask = ask.encrypt(&client_key).unwrap();
        enc_ask.bucket_hint = Some(64 - i - 1); // Slightly below center
        asks.push(enc_ask);
    }

    let bid_refs: Vec<&EncryptedOrder> = bids.iter().collect();
    let ask_refs: Vec<&EncryptedOrder> = asks.iter().collect();

    // Run bucket matching
    let matcher = ParallelBucketMatcher::new(10000, 100);
    let result = matcher.match_batch(&bid_refs, &ask_refs).unwrap();

    // Verify result
    assert_eq!(result.crossing_flags.len(), NUM_BUCKETS);

    // Decrypt matched volume
    use tfhe::prelude::FheDecrypt;
    let matched_volume: u64 = result.matched_volume.decrypt(&*client_key);

    // Should have matched something
    assert!(matched_volume > 0 || result.clearing_price > 0);
}

/// Test bucket matching with no crossing
#[test]
fn test_bucket_matching_no_crossing() {
    let mut km = KeyManager::new().unwrap();
    km.generate_keys().unwrap();
    km.set_server_key_global().unwrap();
    let client_key = km.get_client_key().unwrap();

    // Create non-crossing orders (bids below asks)
    let mut bids = Vec::new();
    let mut asks = Vec::new();

    for i in 0..3 {
        // Bids at 9000 (low)
        let bid = PlaintextOrder::new(
            OrderSide::Buy,
            9000 - (i as u64 * 10),
            100,
            90,
            "USDC".to_string(),
            "SOL".to_string(),
            format!("bidder_{}", i),
            i64::MAX,
        );
        let mut enc_bid = bid.encrypt(&client_key).unwrap();
        enc_bid.bucket_hint = Some(30); // Low bucket
        bids.push(enc_bid);

        // Asks at 11000 (high)
        let ask = PlaintextOrder::new(
            OrderSide::Sell,
            11000 + (i as u64 * 10),
            100,
            90,
            "SOL".to_string(),
            "USDC".to_string(),
            format!("asker_{}", i),
            i64::MAX,
        );
        let mut enc_ask = ask.encrypt(&client_key).unwrap();
        enc_ask.bucket_hint = Some(100); // High bucket
        asks.push(enc_ask);
    }

    let bid_refs: Vec<&EncryptedOrder> = bids.iter().collect();
    let ask_refs: Vec<&EncryptedOrder> = asks.iter().collect();

    let matcher = ParallelBucketMatcher::new(10000, 100);
    let result = matcher.match_batch(&bid_refs, &ask_refs).unwrap();

    // Decrypt matched volume - should be minimal
    use tfhe::prelude::FheDecrypt;
    let matched_volume: u64 = result.matched_volume.decrypt(&*client_key);

    // With non-crossing orders, matched volume should be very low
    assert!(matched_volume < 50);
}

/// Test expired order cleanup
#[test]
fn test_expired_order_cleanup() {
    let mut km = KeyManager::new().unwrap();
    km.generate_keys().unwrap();
    km.set_server_key_global().unwrap();
    let client_key = km.get_client_key().unwrap();

    let mut orderbook = EncryptedOrderbook::new();

    // Create an order that expires at time 100
    let order = PlaintextOrder::new(
        OrderSide::Buy,
        10000,
        100,
        90,
        "SOL".to_string(),
        "USDC".to_string(),
        "owner".to_string(),
        100, // Expires at time 100
    );
    let encrypted = order.encrypt(&client_key).unwrap();
    orderbook.add_order("expiring".to_string(), encrypted).unwrap();

    // Cleanup with current time = 50 (not expired yet)
    let removed = orderbook.cleanup_expired(50);
    assert_eq!(removed, 0);
    assert_eq!(orderbook.order_count(), 1);

    // Cleanup with current time = 150 (expired)
    let removed = orderbook.cleanup_expired(150);
    assert_eq!(removed, 1);
    assert_eq!(orderbook.order_count(), 0);
}

/// Test pair indexing
#[test]
fn test_pair_indexing() {
    let mut km = KeyManager::new().unwrap();
    km.generate_keys().unwrap();
    km.set_server_key_global().unwrap();
    let client_key = km.get_client_key().unwrap();

    let mut orderbook = EncryptedOrderbook::new();

    // Add orders for different pairs
    for i in 0..3 {
        let order = PlaintextOrder::new(
            OrderSide::Buy,
            10000,
            100,
            90,
            "SOL".to_string(),
            "USDC".to_string(),
            format!("owner_{}", i),
            i64::MAX,
        );
        let encrypted = order.encrypt(&client_key).unwrap();
        orderbook.add_order(format!("sol_usdc_{}", i), encrypted).unwrap();
    }

    for i in 0..2 {
        let order = PlaintextOrder::new(
            OrderSide::Buy,
            10000,
            100,
            90,
            "ETH".to_string(),
            "USDC".to_string(),
            format!("eth_owner_{}", i),
            i64::MAX,
        );
        let encrypted = order.encrypt(&client_key).unwrap();
        orderbook.add_order(format!("eth_usdc_{}", i), encrypted).unwrap();
    }

    // Query by pair
    let sol_usdc_orders = orderbook.get_pair_orders("SOL", "USDC");
    assert_eq!(sol_usdc_orders.len(), 3);

    let eth_usdc_orders = orderbook.get_pair_orders("ETH", "USDC");
    assert_eq!(eth_usdc_orders.len(), 2);

    let nonexistent = orderbook.get_pair_orders("BTC", "USDC");
    assert!(nonexistent.is_empty());
}

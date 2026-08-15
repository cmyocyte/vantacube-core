//! Performance Baseline Tests
//!
//! Verifies that critical operations complete within expected time bounds.
//! These tests serve as regression guards against performance degradation.
//!
//! Run with: cargo test --test perf_baseline

mod common;

use std::time::{Duration, Instant};
use common::{
    MockMatcher, TestOrder, TestBucketConfig,
    generate_crossing_orders, generate_non_crossing_orders,
};

// =============================================================================
// Configuration
// =============================================================================

/// Maximum time allowed for order submission (should be instant)
const ORDER_SUBMIT_MAX_MS: u64 = 1;

/// Maximum time allowed for bucket price conversion
const BUCKET_CONVERSION_MAX_US: u64 = 10;

/// Maximum time allowed for clearing 100 orders (mock)
const CLEARING_100_ORDERS_MAX_MS: u64 = 50;

/// Maximum time allowed for clearing 1000 orders (mock)
const CLEARING_1000_ORDERS_MAX_MS: u64 = 200;

/// Maximum time allowed for order cancellation
const CANCEL_ORDER_MAX_MS: u64 = 1;

// =============================================================================
// Order Submission Performance
// =============================================================================

#[test]
fn baseline_order_submission_instant() {
    let matcher = MockMatcher::new();
    let order = TestOrder::bid("perf_test", 100, 100_000);

    let start = Instant::now();
    matcher.submit_order(order).unwrap();
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_millis(ORDER_SUBMIT_MAX_MS),
        "Order submission took {:?}, expected < {}ms",
        elapsed, ORDER_SUBMIT_MAX_MS
    );
}

#[test]
fn baseline_bulk_order_submission_100() {
    let matcher = MockMatcher::new();

    let start = Instant::now();
    for i in 0..100 {
        let order = TestOrder::bid(&format!("bulk_{}", i), 100, 100_000 + i as u64);
        matcher.submit_order(order).unwrap();
    }
    let elapsed = start.elapsed();

    // 100 orders should complete in under 10ms
    assert!(
        elapsed < Duration::from_millis(10),
        "100 order submissions took {:?}, expected < 10ms",
        elapsed
    );

    let per_order = elapsed / 100;
    println!("Average per-order submission: {:?}", per_order);
}

// =============================================================================
// Bucket Configuration Performance
// =============================================================================

#[test]
fn baseline_bucket_conversion_fast() {
    let config = TestBucketConfig::default();

    // Measure price_to_bucket conversion
    let start = Instant::now();
    for price in (90_000..110_000).step_by(100) {
        let _ = config.price_to_bucket(price);
    }
    let elapsed = start.elapsed();

    // 200 conversions should be microseconds
    assert!(
        elapsed < Duration::from_micros(BUCKET_CONVERSION_MAX_US * 200),
        "200 bucket conversions took {:?}, expected < {}us",
        elapsed, BUCKET_CONVERSION_MAX_US * 200
    );
}

#[test]
fn baseline_bucket_roundtrip() {
    let config = TestBucketConfig::default();

    let start = Instant::now();
    for bucket in 0..128 {
        let price = config.bucket_to_price(bucket);
        let back = config.price_to_bucket(price);
        // Verify roundtrip (may have rounding)
        assert!((bucket as i64 - back as i64).abs() <= 1);
    }
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_micros(100),
        "128 bucket roundtrips took {:?}, expected < 100us",
        elapsed
    );
}

// =============================================================================
// Clearing Performance (Mock)
// =============================================================================

#[test]
fn baseline_mock_clearing_100_orders() {
    let mut matcher = MockMatcher::new();
    // Reduce simulated clearing time for perf test
    matcher.set_clearing_time(Duration::from_micros(1));

    let (bids, asks) = generate_crossing_orders(50);
    let pair = bids[0].pair();

    for bid in bids {
        matcher.submit_order(bid).unwrap();
    }
    for ask in asks {
        matcher.submit_order(ask).unwrap();
    }

    let start = Instant::now();
    let result = matcher.execute_clearing(&pair);
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_millis(CLEARING_100_ORDERS_MAX_MS),
        "100 order clearing took {:?}, expected < {}ms",
        elapsed, CLEARING_100_ORDERS_MAX_MS
    );

    assert!(result.clearing_bucket.is_some());
    println!("100 order clearing time: {:?}", elapsed);
}

#[test]
fn baseline_mock_clearing_1000_orders() {
    let mut matcher = MockMatcher::new();
    matcher.set_clearing_time(Duration::from_micros(1));

    let (bids, asks) = generate_crossing_orders(500);
    let pair = bids[0].pair();

    for bid in bids {
        matcher.submit_order(bid).unwrap();
    }
    for ask in asks {
        matcher.submit_order(ask).unwrap();
    }

    let start = Instant::now();
    let result = matcher.execute_clearing(&pair);
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_millis(CLEARING_1000_ORDERS_MAX_MS),
        "1000 order clearing took {:?}, expected < {}ms",
        elapsed, CLEARING_1000_ORDERS_MAX_MS
    );

    assert!(result.clearing_bucket.is_some());
    println!("1000 order clearing time: {:?}", elapsed);
}

#[test]
fn baseline_clearing_no_crossing() {
    let mut matcher = MockMatcher::new();
    matcher.set_clearing_time(Duration::from_micros(1));

    let (bids, asks) = generate_non_crossing_orders(100);
    let pair = bids[0].pair();

    for bid in bids {
        matcher.submit_order(bid).unwrap();
    }
    for ask in asks {
        matcher.submit_order(ask).unwrap();
    }

    let start = Instant::now();
    let result = matcher.execute_clearing(&pair);
    let elapsed = start.elapsed();

    // Non-crossing should be as fast as crossing
    assert!(
        elapsed < Duration::from_millis(CLEARING_100_ORDERS_MAX_MS),
        "Non-crossing clearing took {:?}, expected < {}ms",
        elapsed, CLEARING_100_ORDERS_MAX_MS
    );

    assert!(result.clearing_bucket.is_none());
}

// =============================================================================
// Order Cancellation Performance
// =============================================================================

#[test]
fn baseline_order_cancellation() {
    let matcher = MockMatcher::new();

    // Submit an order
    let order = TestOrder::bid("cancel_perf", 100, 100_000);
    matcher.submit_order(order).unwrap();

    let start = Instant::now();
    matcher.cancel_order("cancel_perf").unwrap();
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_millis(CANCEL_ORDER_MAX_MS),
        "Order cancellation took {:?}, expected < {}ms",
        elapsed, CANCEL_ORDER_MAX_MS
    );
}

#[test]
fn baseline_bulk_cancellation() {
    let matcher = MockMatcher::new();

    // Submit 100 orders
    for i in 0..100 {
        let order = TestOrder::bid(&format!("cancel_{}", i), 100, 100_000);
        matcher.submit_order(order).unwrap();
    }

    let start = Instant::now();
    for i in 0..100 {
        matcher.cancel_order(&format!("cancel_{}", i)).unwrap();
    }
    let elapsed = start.elapsed();

    // 100 cancellations should complete quickly
    assert!(
        elapsed < Duration::from_millis(50),
        "100 cancellations took {:?}, expected < 50ms",
        elapsed
    );
}

// =============================================================================
// Concurrent Operations Performance
// =============================================================================

#[test]
fn baseline_concurrent_submissions() {
    use std::sync::Arc;
    use std::thread;

    let matcher = Arc::new(MockMatcher::new());
    let num_threads = 4;
    let orders_per_thread = 25;

    let start = Instant::now();

    let handles: Vec<_> = (0..num_threads)
        .map(|t| {
            let m = matcher.clone();
            thread::spawn(move || {
                for i in 0..orders_per_thread {
                    let order = TestOrder::bid(
                        &format!("thread_{}_{}", t, i),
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

    let elapsed = start.elapsed();

    assert_eq!(matcher.total_pending(), num_threads * orders_per_thread);
    assert!(
        elapsed < Duration::from_millis(50),
        "100 concurrent submissions took {:?}, expected < 50ms",
        elapsed
    );
}

// =============================================================================
// Memory Estimation Performance
// =============================================================================

#[cfg(feature = "heongpu")]
#[test]
fn baseline_memory_estimation() {
    // Test that memory estimation is fast (no I/O needed)
    use fhe_dex_coprocessor::heongpu::memory::GpuMemoryManager;

    let start = Instant::now();
    for _ in 0..1000 {
        let _ = GpuMemoryManager::estimate_memory("mul", 100, 8192);
        let _ = GpuMemoryManager::estimate_memory("add", 100, 8192);
        let _ = GpuMemoryManager::estimate_memory("compare", 100, 8192);
    }
    let elapsed = start.elapsed();

    // 3000 estimations should be sub-millisecond
    assert!(
        elapsed < Duration::from_millis(1),
        "3000 memory estimations took {:?}, expected < 1ms",
        elapsed
    );
}

// =============================================================================
// Scaling Tests
// =============================================================================

#[test]
fn baseline_clearing_scales_linearly() {
    let mut matcher = MockMatcher::new();
    matcher.set_clearing_time(Duration::from_micros(1));

    let sizes = [10, 50, 100, 200, 500];
    let mut times = Vec::new();

    for &size in &sizes {
        matcher.reset();

        let (bids, asks) = generate_crossing_orders(size / 2);
        let pair = bids[0].pair();

        for bid in bids {
            matcher.submit_order(bid).unwrap();
        }
        for ask in asks {
            matcher.submit_order(ask).unwrap();
        }

        let start = Instant::now();
        let _ = matcher.execute_clearing(&pair);
        times.push((size, start.elapsed()));
    }

    // Print scaling results
    println!("\nClearing time scaling:");
    for (size, time) in &times {
        println!("  {} orders: {:?} ({:.2} us/order)",
            size, time, time.as_micros() as f64 / *size as f64);
    }

    // Verify roughly linear scaling (last should be < 10x of first)
    let first_per_order = times[0].1.as_nanos() / times[0].0 as u128;
    let last_per_order = times.last().unwrap().1.as_nanos() / times.last().unwrap().0 as u128;

    assert!(
        last_per_order < first_per_order * 10,
        "Clearing time did not scale linearly"
    );
}

// =============================================================================
// Throughput Tests
// =============================================================================

#[test]
fn baseline_mock_throughput() {
    let mut matcher = MockMatcher::new();
    matcher.set_clearing_time(Duration::from_micros(1));

    let duration = Duration::from_millis(100);
    let start = Instant::now();
    let mut batches = 0;
    let mut total_orders = 0;

    while start.elapsed() < duration {
        matcher.reset();

        let (bids, asks) = generate_crossing_orders(50);
        let pair = bids[0].pair();

        for bid in bids {
            matcher.submit_order(bid).unwrap();
        }
        for ask in asks {
            matcher.submit_order(ask).unwrap();
        }

        matcher.execute_clearing(&pair);
        batches += 1;
        total_orders += 100;
    }

    let actual_duration = start.elapsed();
    let tps = total_orders as f64 / actual_duration.as_secs_f64();

    println!("\nMock throughput test:");
    println!("  Duration: {:?}", actual_duration);
    println!("  Batches: {}", batches);
    println!("  Total orders: {}", total_orders);
    println!("  TPS: {:.0}", tps);

    // Mock should achieve high TPS
    assert!(tps > 1000.0, "Expected TPS > 1000, got {:.0}", tps);
}

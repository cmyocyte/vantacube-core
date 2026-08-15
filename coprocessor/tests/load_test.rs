//! Load Tests for FHE DEX Coprocessor
//!
//! These tests verify sustained performance under load by making real gRPC
//! calls to a running coprocessor instance.
//!
//! Run with: cargo test --test load_test -- --ignored --nocapture
//!
//! Environment variables:
//! - LOAD_TEST_ENDPOINT: gRPC endpoint (default: http://[::1]:50051)
//! - LOAD_TEST_DURATION_SECS: Test duration in seconds (default: 60)
//! - LOAD_TEST_TPS: Target transactions per second (default: 10)
//! - LOAD_TEST_WORKERS: Number of concurrent workers (default: 4)

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fhe_dex_coprocessor::proto::fhe_coprocessor_client::FheCoprocessorClient;
use fhe_dex_coprocessor::proto::{
    HealthCheckRequest, SubmitBatchOrderRequest, GetBatchMetricsRequest,
    GetBatchOrderStatusRequest,
};
use sha2::{Sha256, Digest};

/// Load test configuration
struct LoadTestConfig {
    /// gRPC endpoint
    endpoint: String,
    /// Test duration
    duration: Duration,
    /// Target TPS (orders per second)
    target_tps: u64,
    /// Number of concurrent workers
    workers: usize,
}

impl Default for LoadTestConfig {
    fn default() -> Self {
        Self {
            endpoint: std::env::var("LOAD_TEST_ENDPOINT")
                .unwrap_or_else(|_| "http://[::1]:50051".to_string()),
            duration: Duration::from_secs(
                std::env::var("LOAD_TEST_DURATION_SECS")
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(60),
            ),
            target_tps: std::env::var("LOAD_TEST_TPS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(10),
            workers: std::env::var("LOAD_TEST_WORKERS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(4),
        }
    }
}

/// Load test metrics
#[derive(Debug, Default)]
struct LoadTestMetrics {
    requests_sent: AtomicU64,
    requests_success: AtomicU64,
    requests_failed: AtomicU64,
    total_latency_us: AtomicU64,
    min_latency_us: AtomicU64,
    max_latency_us: AtomicU64,
}

impl LoadTestMetrics {
    fn new() -> Self {
        Self {
            min_latency_us: AtomicU64::new(u64::MAX),
            ..Default::default()
        }
    }

    fn record_request(&self, success: bool, latency: Duration) {
        self.requests_sent.fetch_add(1, Ordering::Relaxed);

        if success {
            self.requests_success.fetch_add(1, Ordering::Relaxed);
        } else {
            self.requests_failed.fetch_add(1, Ordering::Relaxed);
        }

        let latency_us = latency.as_micros() as u64;
        self.total_latency_us.fetch_add(latency_us, Ordering::Relaxed);

        // Update min (CAS loop)
        loop {
            let current_min = self.min_latency_us.load(Ordering::Relaxed);
            if latency_us >= current_min {
                break;
            }
            if self
                .min_latency_us
                .compare_exchange(current_min, latency_us, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                break;
            }
        }

        // Update max (CAS loop)
        loop {
            let current_max = self.max_latency_us.load(Ordering::Relaxed);
            if latency_us <= current_max {
                break;
            }
            if self
                .max_latency_us
                .compare_exchange(current_max, latency_us, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                break;
            }
        }
    }

    fn summary(&self, duration: Duration) -> LoadTestSummary {
        let sent = self.requests_sent.load(Ordering::Relaxed);
        let success = self.requests_success.load(Ordering::Relaxed);
        let failed = self.requests_failed.load(Ordering::Relaxed);
        let total_latency = self.total_latency_us.load(Ordering::Relaxed);
        let min_latency = self.min_latency_us.load(Ordering::Relaxed);
        let max_latency = self.max_latency_us.load(Ordering::Relaxed);

        LoadTestSummary {
            duration,
            requests_sent: sent,
            requests_success: success,
            requests_failed: failed,
            actual_tps: sent as f64 / duration.as_secs_f64(),
            success_rate: if sent > 0 {
                success as f64 / sent as f64 * 100.0
            } else {
                0.0
            },
            avg_latency_ms: if sent > 0 {
                (total_latency / sent) as f64 / 1000.0
            } else {
                0.0
            },
            min_latency_ms: if min_latency == u64::MAX {
                0.0
            } else {
                min_latency as f64 / 1000.0
            },
            max_latency_ms: max_latency as f64 / 1000.0,
        }
    }
}

/// Load test summary
#[derive(Debug)]
struct LoadTestSummary {
    duration: Duration,
    requests_sent: u64,
    requests_success: u64,
    requests_failed: u64,
    actual_tps: f64,
    success_rate: f64,
    avg_latency_ms: f64,
    min_latency_ms: f64,
    max_latency_ms: f64,
}

impl std::fmt::Display for LoadTestSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "\n=== Load Test Summary ===")?;
        writeln!(f, "Duration: {:?}", self.duration)?;
        writeln!(f, "Requests Sent: {}", self.requests_sent)?;
        writeln!(f, "Requests Success: {}", self.requests_success)?;
        writeln!(f, "Requests Failed: {}", self.requests_failed)?;
        writeln!(f, "Actual TPS: {:.2}", self.actual_tps)?;
        writeln!(f, "Success Rate: {:.2}%", self.success_rate)?;
        writeln!(f, "Latency (avg): {:.2}ms", self.avg_latency_ms)?;
        writeln!(f, "Latency (min): {:.2}ms", self.min_latency_ms)?;
        writeln!(f, "Latency (max): {:.2}ms", self.max_latency_ms)?;
        writeln!(f, "=========================")?;
        Ok(())
    }
}

/// Generate a fake encrypted order (random bytes) and commitment for load testing.
/// Real FHE ciphertexts are ~32KB; we use smaller payloads to test throughput.
fn generate_test_order(worker_id: usize, seq: u64) -> (Vec<u8>, Vec<u8>) {
    // Deterministic "ciphertext" from worker_id + sequence number
    let mut hasher = Sha256::new();
    hasher.update(format!("order-{}-{}", worker_id, seq).as_bytes());
    let seed: [u8; 32] = hasher.finalize().into();

    // Simulate a ~4KB encrypted order payload
    let mut ciphertext = Vec::with_capacity(4096);
    for i in 0..128 {
        let mut h = Sha256::new();
        h.update(&seed);
        h.update(&(i as u32).to_le_bytes());
        ciphertext.extend_from_slice(&h.finalize());
    }

    // Commitment = SHA256(ciphertext)
    let commitment: Vec<u8> = Sha256::digest(&ciphertext).to_vec();

    (ciphertext, commitment)
}

// =============================================================================
// Load Tests
// =============================================================================

#[cfg(test)]
mod load_tests {
    use super::*;

    /// Verify the coprocessor is reachable before running load tests
    async fn check_health(endpoint: &str) -> bool {
        match FheCoprocessorClient::connect(endpoint.to_string()).await {
            Ok(mut client) => {
                match client.health_check(HealthCheckRequest {}).await {
                    Ok(resp) => {
                        let resp = resp.into_inner();
                        println!("[health] healthy={}, ready={}, version={}", resp.healthy, resp.ready, resp.version);
                        resp.healthy && resp.ready
                    }
                    Err(e) => {
                        eprintln!("[health] gRPC call failed: {}", e);
                        false
                    }
                }
            }
            Err(e) => {
                eprintln!("[health] Cannot connect to {}: {}", endpoint, e);
                false
            }
        }
    }

    #[tokio::test]
    #[ignore] // Run with: cargo test --test load_test -- --ignored --nocapture
    async fn test_sustained_load() {
        let config = LoadTestConfig::default();
        let metrics = Arc::new(LoadTestMetrics::new());

        println!("\n=== Starting Sustained Load Test ===");
        println!("Endpoint: {}", config.endpoint);
        println!("Duration: {:?}", config.duration);
        println!("Target TPS: {}", config.target_tps);
        println!("Workers: {}", config.workers);
        println!("====================================\n");

        // Verify coprocessor is reachable
        assert!(
            check_health(&config.endpoint).await,
            "Coprocessor at {} is not healthy. Start it before running load tests.",
            config.endpoint
        );

        let start = Instant::now();
        let delay_per_request = Duration::from_secs_f64(1.0 / config.target_tps as f64);

        let mut handles = Vec::new();

        for worker_id in 0..config.workers {
            let metrics = metrics.clone();
            let endpoint = config.endpoint.clone();
            let duration = config.duration;
            let delay = delay_per_request * config.workers as u32;

            handles.push(tokio::spawn(async move {
                let mut client = FheCoprocessorClient::connect(endpoint)
                    .await
                    .expect("Failed to connect to coprocessor");

                let worker_start = Instant::now();

                // Stagger worker start times
                tokio::time::sleep(delay_per_request * worker_id as u32).await;

                let mut seq: u64 = 0;

                while worker_start.elapsed() < duration {
                    let (ciphertext, commitment) = generate_test_order(worker_id, seq);
                    seq += 1;

                    let request_start = Instant::now();

                    let result = client
                        .submit_batch_order(SubmitBatchOrderRequest {
                            encrypted_order: ciphertext,
                            input_mint: "So11111111111111111111111111111111111111112".to_string(),
                            output_mint: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v".to_string(),
                            owner: format!("LoadTestWorker{:04}", worker_id),
                            commitment,
                            is_bid: seq % 2 == 0, // alternate bid/ask
                            bucket_hint: ((seq % 128) as u32),
                        })
                        .await;

                    let latency = request_start.elapsed();
                    let success = result.is_ok() && result.unwrap().into_inner().success;
                    metrics.record_request(success, latency);

                    // Sleep to maintain target TPS
                    if let Some(remaining) = delay.checked_sub(latency) {
                        tokio::time::sleep(remaining).await;
                    }
                }
            }));
        }

        // Wait for all workers to complete
        for handle in handles {
            let _ = handle.await;
        }

        let total_duration = start.elapsed();
        let summary = metrics.summary(total_duration);

        println!("{}", summary);

        // Acceptance criteria
        assert!(
            summary.success_rate >= 99.0,
            "Success rate {:.2}% below 99% threshold",
            summary.success_rate
        );

        let min_tps = config.target_tps as f64 * 0.8;
        assert!(
            summary.actual_tps >= min_tps,
            "Actual TPS {:.2} below minimum {:.2}",
            summary.actual_tps,
            min_tps
        );
    }

    #[tokio::test]
    #[ignore]
    async fn test_burst_load() {
        let config = LoadTestConfig::default();
        let burst_size: usize = 100;

        println!("\n=== Burst Load Test ===");
        println!("Endpoint: {}", config.endpoint);
        println!("Burst size: {} orders", burst_size);
        println!("=======================\n");

        assert!(
            check_health(&config.endpoint).await,
            "Coprocessor at {} is not healthy",
            config.endpoint
        );

        let mut client = FheCoprocessorClient::connect(config.endpoint)
            .await
            .expect("Failed to connect");

        // Submit all orders as fast as possible (burst)
        let mut handles = Vec::new();
        let metrics = Arc::new(LoadTestMetrics::new());

        let start = Instant::now();

        for i in 0..burst_size {
            let (ciphertext, commitment) = generate_test_order(0, i as u64);
            let metrics = metrics.clone();
            let mut client = client.clone();

            handles.push(tokio::spawn(async move {
                let t = Instant::now();
                let result = client
                    .submit_batch_order(SubmitBatchOrderRequest {
                        encrypted_order: ciphertext,
                        input_mint: "So11111111111111111111111111111111111111112".to_string(),
                        output_mint: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v".to_string(),
                        owner: format!("BurstTest{:04}", i),
                        commitment,
                        is_bid: i % 2 == 0,
                        bucket_hint: (i % 128) as u32,
                    })
                    .await;

                let latency = t.elapsed();
                let success = result.is_ok() && result.unwrap().into_inner().success;
                metrics.record_request(success, latency);
            }));
        }

        for handle in handles {
            let _ = handle.await;
        }

        let total_duration = start.elapsed();
        let summary = metrics.summary(total_duration);

        println!("{}", summary);

        assert_eq!(
            summary.requests_sent, burst_size as u64,
            "Not all burst requests were sent"
        );
        assert!(
            summary.success_rate >= 95.0,
            "Burst success rate {:.2}% below 95% threshold",
            summary.success_rate
        );
    }

    #[tokio::test]
    #[ignore]
    async fn test_metrics_under_load() {
        let config = LoadTestConfig {
            duration: Duration::from_secs(
                std::env::var("LOAD_TEST_DURATION_SECS")
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(30),
            ),
            ..Default::default()
        };

        println!("\n=== Metrics Under Load Test ===");
        println!("Endpoint: {}", config.endpoint);
        println!("Duration: {:?}", config.duration);
        println!("================================\n");

        assert!(
            check_health(&config.endpoint).await,
            "Coprocessor at {} is not healthy",
            config.endpoint
        );

        let mut client = FheCoprocessorClient::connect(config.endpoint.clone())
            .await
            .expect("Failed to connect");

        // Get baseline metrics
        let baseline = client
            .get_batch_metrics(GetBatchMetricsRequest {})
            .await
            .expect("Failed to get baseline metrics")
            .into_inner();

        println!("[baseline] total_orders_queued={}, total_clearings={}", baseline.total_orders_queued, baseline.total_clearings);

        // Submit orders for the configured duration
        let start = Instant::now();
        let mut orders_submitted: u64 = 0;
        let mut order_ids = Vec::new();

        while start.elapsed() < config.duration {
            let (ciphertext, commitment) = generate_test_order(99, orders_submitted);

            let result = client
                .submit_batch_order(SubmitBatchOrderRequest {
                    encrypted_order: ciphertext,
                    input_mint: "So11111111111111111111111111111111111111112".to_string(),
                    output_mint: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v".to_string(),
                    owner: "MetricsTest".to_string(),
                    commitment,
                    is_bid: orders_submitted % 2 == 0,
                    bucket_hint: (orders_submitted % 128) as u32,
                })
                .await;

            if let Ok(resp) = result {
                let inner = resp.into_inner();
                if inner.success {
                    order_ids.push(inner.order_id);
                }
            }

            orders_submitted += 1;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        // Get final metrics
        let final_metrics = client
            .get_batch_metrics(GetBatchMetricsRequest {})
            .await
            .expect("Failed to get final metrics")
            .into_inner();

        println!("[final] total_orders_queued={}, total_clearings={}, pending={}",
            final_metrics.total_orders_queued, final_metrics.total_clearings, final_metrics.pending_orders);

        // Verify metrics reflect the load
        assert!(
            final_metrics.total_orders_queued >= baseline.total_orders_queued + orders_submitted,
            "Metrics should reflect submitted orders: baseline={} + submitted={}, actual={}",
            baseline.total_orders_queued, orders_submitted, final_metrics.total_orders_queued
        );

        // Spot-check order status for a sample of submitted orders
        let sample_size = std::cmp::min(5, order_ids.len());
        for order_id in order_ids.iter().take(sample_size) {
            let status = client
                .get_batch_order_status(GetBatchOrderStatusRequest {
                    order_id: order_id.clone(),
                })
                .await;

            match status {
                Ok(resp) => {
                    let s = resp.into_inner();
                    println!("[status] order={}, status={}", s.order_id, s.status);
                    // Order should be in some valid state
                    assert!(
                        ["pending", "processing", "matched", "unmatched"].contains(&s.status.as_str()),
                        "Unexpected order status: {}",
                        s.status
                    );
                }
                Err(e) => {
                    eprintln!("[status] Failed to query order {}: {}", order_id, e);
                }
            }
        }
    }

    #[tokio::test]
    #[ignore]
    async fn test_clearing_under_load() {
        let config = LoadTestConfig::default();

        println!("\n=== Clearing Under Load Test ===");
        println!("Endpoint: {}", config.endpoint);
        println!("================================\n");

        assert!(
            check_health(&config.endpoint).await,
            "Coprocessor at {} is not healthy",
            config.endpoint
        );

        let mut client = FheCoprocessorClient::connect(config.endpoint)
            .await
            .expect("Failed to connect");

        // Submit a batch of orders (mix of bids and asks for the same pair)
        let batch_size = 20;
        for i in 0..batch_size {
            let (ciphertext, commitment) = generate_test_order(0, i);

            let _ = client
                .submit_batch_order(SubmitBatchOrderRequest {
                    encrypted_order: ciphertext,
                    input_mint: "So11111111111111111111111111111111111111112".to_string(),
                    output_mint: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v".to_string(),
                    owner: format!("ClearingTest{:04}", i),
                    commitment,
                    is_bid: i % 2 == 0,
                    bucket_hint: 64, // same bucket for matching
                })
                .await;
        }

        println!("[clearing] Submitted {} orders, triggering clearing", batch_size);

        // Trigger clearing and measure latency
        let clearing_start = Instant::now();
        let clearing_result = client
            .trigger_clearing(fhe_dex_coprocessor::proto::TriggerClearingRequest {
                base_mint: "So11111111111111111111111111111111111111112".to_string(),
                quote_mint: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v".to_string(),
            })
            .await;
        let clearing_latency = clearing_start.elapsed();

        match clearing_result {
            Ok(resp) => {
                let r = resp.into_inner();
                println!("[clearing] success={}, orders_processed={}, matched={}, unmatched={}, duration_ms={}",
                    r.success, r.orders_processed, r.matched_orders, r.unmatched_orders, r.duration_ms);
                println!("[clearing] E2E latency (including network): {:?}", clearing_latency);

                assert!(r.success, "Clearing should succeed");
                assert!(
                    r.orders_processed > 0,
                    "Clearing should process submitted orders"
                );
            }
            Err(e) => {
                panic!("Clearing failed: {}", e);
            }
        }

        // Verify post-clearing metrics
        let metrics = client
            .get_batch_metrics(GetBatchMetricsRequest {})
            .await
            .expect("Failed to get metrics")
            .into_inner();

        println!("[post-clearing] total_clearings={}, last_clearing_duration_ms={}",
            metrics.total_clearings, metrics.last_clearing_duration_ms);

        assert!(
            metrics.total_clearings > 0,
            "Should have at least one clearing recorded"
        );
    }
}

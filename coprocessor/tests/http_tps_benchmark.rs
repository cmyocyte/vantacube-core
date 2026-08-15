//! HTTP TPS Benchmark
//!
//! Measures the throughput of the axum HTTP server under load.
//! This test requires a running coprocessor server.
//!
//! Configuration (env vars):
//! - `HTTP_BENCHMARK_ENDPOINT` — default `http://localhost:8080`
//! - `HTTP_BENCHMARK_DURATION_SECS` — default `5` per scenario
//!
//! Run with: cargo run --bin http_tps_benchmark --release
//!
//! NOTE: Start the coprocessor first:
//!   cargo run --bin fhe-coprocessor --features heongpu --release

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use reqwest::Client;

// ============================================================
// Configuration
// ============================================================

fn endpoint() -> String {
    std::env::var("HTTP_BENCHMARK_ENDPOINT").unwrap_or_else(|_| "http://localhost:8080".into())
}

fn duration_secs() -> u64 {
    std::env::var("HTTP_BENCHMARK_DURATION_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(5)
}

// ============================================================
// Payload builders
// ============================================================

/// Build a binary POST /order/binary payload.
///
/// Format: [42B input_mint][42B output_mint][42B owner][64B commitment_hex][1B order_type][ciphertext]
fn build_binary_payload(owner_index: u64, ciphertext: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(191 + ciphertext.len());

    // 42B input_mint (0-padded)
    let input_mint = b"0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\0\0";
    body.extend_from_slice(&input_mint[..42]);

    // 42B output_mint (0-padded)
    let output_mint = b"0xBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\0\0";
    body.extend_from_slice(&output_mint[..42]);

    // 42B owner (padded)
    let owner_str = format!("0x{:040x}", owner_index);
    let mut owner_buf = [0u8; 42];
    let bytes = owner_str.as_bytes();
    owner_buf[..bytes.len().min(42)].copy_from_slice(&bytes[..bytes.len().min(42)]);
    body.extend_from_slice(&owner_buf);

    // 64B commitment hex (zeros)
    body.extend_from_slice(&[b'0'; 64]);

    // 1B order_type (0 = Limit)
    body.push(0u8);

    // Ciphertext (dummy)
    body.extend_from_slice(ciphertext);

    body
}

/// Build a JSON POST /order payload.
fn build_json_payload(owner_index: u64, ciphertext_b64: &str) -> serde_json::Value {
    serde_json::json!({
        "ciphertextList": ciphertext_b64,
        "ciphertextSize": 1200000,
        "inputMint": "0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "outputMint": "0xBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
        "owner": format!("0x{:040x}", owner_index),
        "commitment": "0".repeat(64),
        "orderType": 0
    })
}

// ============================================================
// Latency tracker
// ============================================================

struct LatencyTracker {
    latencies: std::sync::Mutex<Vec<f64>>,
    successes: AtomicU64,
    failures: AtomicU64,
}

impl LatencyTracker {
    fn new() -> Self {
        Self {
            latencies: std::sync::Mutex::new(Vec::with_capacity(100_000)),
            successes: AtomicU64::new(0),
            failures: AtomicU64::new(0),
        }
    }

    fn record_success(&self, latency_ms: f64) {
        self.latencies.lock().unwrap().push(latency_ms);
        self.successes.fetch_add(1, Ordering::Relaxed);
    }

    fn record_failure(&self) {
        self.failures.fetch_add(1, Ordering::Relaxed);
    }

    fn report(&self, label: &str, elapsed: Duration) {
        let mut lats = self.latencies.lock().unwrap().clone();
        let successes = self.successes.load(Ordering::Relaxed);
        let failures = self.failures.load(Ordering::Relaxed);
        let tps = successes as f64 / elapsed.as_secs_f64();

        lats.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));

        let p50 = percentile(&lats, 50.0);
        let p95 = percentile(&lats, 95.0);
        let p99 = percentile(&lats, 99.0);

        println!(
            "  {:<30} {:>8} sent  {:>8.0} TPS  p50={:.1}ms  p95={:.1}ms  p99={:.1}ms  fail={}",
            label, successes, tps, p50, p95, p99, failures
        );
    }
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((p / 100.0) * (sorted.len() as f64 - 1.0)).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

// ============================================================
// Main
// ============================================================

#[tokio::main]
async fn main() {
    let base = endpoint();
    let dur = Duration::from_secs(duration_secs());

    println!("=== HTTP TPS Benchmark ===\n");
    println!("  Endpoint: {}", base);
    println!("  Duration: {}s per scenario", dur.as_secs());

    // Check server is reachable
    let client = Client::builder()
        .pool_max_idle_per_host(200)
        .timeout(Duration::from_secs(10))
        .build()
        .expect("HTTP client");

    match client.get(format!("{}/health", base)).send().await {
        Ok(resp) if resp.status().is_success() => {
            println!("  Server: OK (healthy)\n");
        }
        Ok(resp) => {
            eprintln!("  Server returned {}", resp.status());
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("  Cannot reach server at {}: {}", base, e);
            eprintln!("  Start the coprocessor first:");
            eprintln!("    cargo run --bin fhe-coprocessor --features heongpu --release");
            std::process::exit(1);
        }
    }

    // Build dummy ciphertext (~1.2MB, matching real BFV size).
    // Server will reject if < 100 bytes after header, so we need substantial payload.
    // In production the ciphertext is ~1.2MB. For throughput testing we use smaller
    // payloads to separate HTTP overhead from ciphertext processing overhead.
    let small_ct = vec![0xABu8; 1024]; // 1KB — measures HTTP layer only
    let large_ct = vec![0xABu8; 1_200_000]; // 1.2MB — production size

    let small_b64 = BASE64.encode(&small_ct);
    let _large_b64 = BASE64.encode(&large_ct);

    // -----------------------------------------------------------------------
    // Phase 1: Binary POST throughput at varying concurrency
    // -----------------------------------------------------------------------
    println!("=== Phase 1: Binary POST /order/binary (1KB payload) ===\n");

    let concurrencies = [1u64, 10, 50, 100];

    for &conc in &concurrencies {
        let tracker = Arc::new(LatencyTracker::new());
        let start = Instant::now();
        let mut handles = Vec::new();

        for worker_id in 0..conc {
            let client = client.clone();
            let url = format!("{}/order/binary", base);
            let payload = build_binary_payload(worker_id, &small_ct);
            let tracker = tracker.clone();

            handles.push(tokio::spawn(async move {
                let mut seq = 0u64;
                while start.elapsed() < dur {
                    let body = payload.clone();
                    let t = Instant::now();
                    match client
                        .post(&url)
                        .header("content-type", "application/octet-stream")
                        .body(body)
                        .send()
                        .await
                    {
                        Ok(resp) if resp.status().is_success() => {
                            tracker.record_success(t.elapsed().as_secs_f64() * 1000.0);
                        }
                        _ => {
                            tracker.record_failure();
                        }
                    }
                    seq += 1;
                    // Yield to not starve the runtime
                    if seq % 100 == 0 {
                        tokio::task::yield_now().await;
                    }
                }
            }));
        }

        for h in handles {
            let _ = h.await;
        }

        tracker.report(&format!("concurrency={}", conc), start.elapsed());
    }

    // -----------------------------------------------------------------------
    // Phase 2: JSON POST throughput comparison
    // -----------------------------------------------------------------------
    println!("\n=== Phase 2: JSON POST /order (1KB payload) ===\n");

    for &conc in &[1u64, 50] {
        let tracker = Arc::new(LatencyTracker::new());
        let start = Instant::now();
        let mut handles = Vec::new();

        for worker_id in 0..conc {
            let client = client.clone();
            let url = format!("{}/order", base);
            let payload = build_json_payload(worker_id, &small_b64);
            let tracker = tracker.clone();

            handles.push(tokio::spawn(async move {
                let mut seq = 0u64;
                while start.elapsed() < dur {
                    let t = Instant::now();
                    match client
                        .post(&url)
                        .json(&payload)
                        .send()
                        .await
                    {
                        Ok(resp) if resp.status().is_success() => {
                            tracker.record_success(t.elapsed().as_secs_f64() * 1000.0);
                        }
                        _ => {
                            tracker.record_failure();
                        }
                    }
                    seq += 1;
                    if seq % 100 == 0 {
                        tokio::task::yield_now().await;
                    }
                }
            }));
        }

        for h in handles {
            let _ = h.await;
        }

        tracker.report(&format!("JSON concurrency={}", conc), start.elapsed());
    }

    // -----------------------------------------------------------------------
    // Phase 3: Production-size payload (1.2MB binary)
    // -----------------------------------------------------------------------
    println!("\n=== Phase 3: Production-size Payload (1.2MB binary) ===\n");

    for &conc in &[1u64, 10, 50] {
        let tracker = Arc::new(LatencyTracker::new());
        let start = Instant::now();
        let mut handles = Vec::new();

        for worker_id in 0..conc {
            let client = client.clone();
            let url = format!("{}/order/binary", base);
            let payload = build_binary_payload(worker_id, &large_ct);
            let tracker = tracker.clone();

            handles.push(tokio::spawn(async move {
                let mut seq = 0u64;
                while start.elapsed() < dur {
                    let body = payload.clone();
                    let t = Instant::now();
                    match client
                        .post(&url)
                        .header("content-type", "application/octet-stream")
                        .body(body)
                        .send()
                        .await
                    {
                        Ok(resp) if resp.status().is_success() => {
                            tracker.record_success(t.elapsed().as_secs_f64() * 1000.0);
                        }
                        _ => {
                            tracker.record_failure();
                        }
                    }
                    seq += 1;
                    if seq % 50 == 0 {
                        tokio::task::yield_now().await;
                    }
                }
            }));
        }

        for h in handles {
            let _ = h.await;
        }

        tracker.report(&format!("1.2MB concurrency={}", conc), start.elapsed());
    }

    // -----------------------------------------------------------------------
    // Phase 4: Mixed read + write
    // -----------------------------------------------------------------------
    println!("\n=== Phase 4: Mixed Read/Write (50 writers + 10 readers) ===\n");

    {
        let tracker_write = Arc::new(LatencyTracker::new());
        let tracker_read = Arc::new(LatencyTracker::new());
        let start = Instant::now();
        let mut handles = Vec::new();

        // 50 writers
        for worker_id in 0..50u64 {
            let client = client.clone();
            let url = format!("{}/order/binary", base);
            let payload = build_binary_payload(worker_id, &small_ct);
            let tracker = tracker_write.clone();

            handles.push(tokio::spawn(async move {
                let mut seq = 0u64;
                while start.elapsed() < dur {
                    let body = payload.clone();
                    let t = Instant::now();
                    match client
                        .post(&url)
                        .header("content-type", "application/octet-stream")
                        .body(body)
                        .send()
                        .await
                    {
                        Ok(resp) if resp.status().is_success() => {
                            tracker.record_success(t.elapsed().as_secs_f64() * 1000.0);
                        }
                        _ => {
                            tracker.record_failure();
                        }
                    }
                    seq += 1;
                    if seq % 100 == 0 {
                        tokio::task::yield_now().await;
                    }
                }
            }));
        }

        // 10 readers (GET /stats + GET /health)
        for _ in 0..10u64 {
            let client = client.clone();
            let stats_url = format!("{}/stats", base);
            let health_url = format!("{}/health", base);
            let tracker = tracker_read.clone();

            handles.push(tokio::spawn(async move {
                let mut seq = 0u64;
                while start.elapsed() < dur {
                    let url = if seq % 2 == 0 { &stats_url } else { &health_url };
                    let t = Instant::now();
                    match client.get(url).send().await {
                        Ok(resp) if resp.status().is_success() => {
                            tracker.record_success(t.elapsed().as_secs_f64() * 1000.0);
                        }
                        _ => {
                            tracker.record_failure();
                        }
                    }
                    seq += 1;
                    if seq % 100 == 0 {
                        tokio::task::yield_now().await;
                    }
                }
            }));
        }

        for h in handles {
            let _ = h.await;
        }

        tracker_write.report("Writes (50 concurrent)", start.elapsed());
        tracker_read.report("Reads (10 concurrent)", start.elapsed());
    }

    // -----------------------------------------------------------------------
    // Phase 5: Batch metrics snapshot
    // -----------------------------------------------------------------------
    println!("\n=== Phase 5: Server Metrics Snapshot ===\n");

    // Fetch /metrics/batch and /stats
    match client.get(format!("{}/metrics/batch", base)).send().await {
        Ok(resp) if resp.status().is_success() => {
            if let Ok(text) = resp.text().await {
                println!("  /metrics/batch:\n{}", indent(&text, 4));
            }
        }
        _ => println!("  /metrics/batch: not available"),
    }

    match client.get(format!("{}/stats", base)).send().await {
        Ok(resp) if resp.status().is_success() => {
            if let Ok(text) = resp.text().await {
                println!("  /stats:\n{}", indent(&text, 4));
            }
        }
        _ => println!("  /stats: not available"),
    }

    println!("\n=== HTTP TPS Benchmark Complete ===");
}

fn indent(text: &str, n: usize) -> String {
    let prefix = " ".repeat(n);
    text.lines()
        .map(|line| format!("{}{}", prefix, line))
        .collect::<Vec<_>>()
        .join("\n")
}

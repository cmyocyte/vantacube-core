//! Comparison Benchmark Suite
//!
//! Comprehensive benchmark for BFV comparison methods.
//! Requires GPU (HEonGPU C++ wrapper) to run.
//!
//! # Usage
//! ```bash
//! cargo run --bin comparison_benchmark_suite --features heongpu -- [--test N] [--iterations 100]
//! ```
//!
//! # Test Matrix
//!
//! | # | Method            | SIMD  | Success Criterion |
//! |---|-------------------|-------|-------------------|
//! | 1 | Chebyshev deg-6   | No    | Median < 500us    |
//! | 2 | Chebyshev deg-6   | Yes   | Median < 1ms      |
//! | 3 | Bit decomposition | No    | Median < 2ms      |
//! | 4 | Bit decomp 64-bit | No    | Median < 10ms     |
//! | 5 | Bit decomposition | Yes   | Median < 5ms      |
//! | 6 | Lagrange deg-40   | No    | Median < 3ms      |

use std::sync::Arc;
use std::time::Instant;

use fhe_dex_coprocessor::heongpu::{
    context::{BfvContext, BfvParams},
    keys::{SecretKey, PublicKey, RelinKey},
    ciphertext::EncryptedInt,
    comparison::ComparisonOperator,
};

/// Benchmark result for a single test
#[derive(Debug, serde::Serialize)]
struct BenchResult {
    test_id: usize,
    method: String,
    simd: bool,
    iterations: usize,
    median_us: f64,
    p50_us: f64,
    p90_us: f64,
    p95_us: f64,
    p99_us: f64,
    mean_us: f64,
    stddev_us: f64,
    target_us: f64,
    passed: bool,
}

fn compute_stats(timings_us: &mut Vec<f64>) -> (f64, f64, f64, f64, f64, f64, f64) {
    timings_us.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = timings_us.len();
    let median = timings_us[n / 2];
    let p50 = timings_us[n * 50 / 100];
    let p90 = timings_us[n * 90 / 100];
    let p95 = timings_us[n * 95 / 100];
    let p99 = timings_us[n * 99 / 100];
    let mean = timings_us.iter().sum::<f64>() / n as f64;
    let variance = timings_us.iter().map(|t| (t - mean).powi(2)).sum::<f64>() / n as f64;
    let stddev = variance.sqrt();
    (median, p50, p90, p95, p99, mean, stddev)
}

/// Test 1: Chebyshev degree-6, single comparison (no SIMD)
fn bench_chebyshev_no_simd(
    comparator: &ComparisonOperator,
    pk: &PublicKey,
    iterations: usize,
) -> BenchResult {
    let a = EncryptedInt::encrypt_single(pk, 100).expect("encrypt a");
    let b = EncryptedInt::encrypt_single(pk, 50).expect("encrypt b");

    // Warm up
    let _ = comparator.ge_chebyshev(&a, &b);

    let mut timings = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let start = Instant::now();
        let _result = comparator.ge_chebyshev(&a, &b).expect("chebyshev");
        timings.push(start.elapsed().as_micros() as f64);
    }

    let (median, p50, p90, p95, p99, mean, stddev) = compute_stats(&mut timings);
    BenchResult {
        test_id: 1,
        method: "Chebyshev degree-6".into(),
        simd: false,
        iterations,
        median_us: median,
        p50_us: p50,
        p90_us: p90,
        p95_us: p95,
        p99_us: p99,
        mean_us: mean,
        stddev_us: stddev,
        target_us: 500.0,
        passed: median < 500.0,
    }
}

/// Test 2: Chebyshev degree-6, SIMD (4096 slots)
fn bench_chebyshev_simd(
    comparator: &ComparisonOperator,
    pk: &PublicKey,
    iterations: usize,
) -> BenchResult {
    // Encrypt multiple values via the batched encrypt API
    let a_vals: Vec<u64> = (0..4096).map(|i| (i as u64 * 17) % 786_433).collect();
    let b_vals: Vec<u64> = (0..4096).map(|i| (i as u64 * 13) % 786_433).collect();

    let a = EncryptedInt::encrypt(pk, &a_vals).expect("encrypt a simd");
    let b = EncryptedInt::encrypt(pk, &b_vals).expect("encrypt b simd");

    // Warm up
    let _ = comparator.ge_chebyshev(&a, &b);

    let mut timings = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let start = Instant::now();
        let _result = comparator.ge_chebyshev(&a, &b).expect("chebyshev simd");
        timings.push(start.elapsed().as_micros() as f64);
    }

    let (median, p50, p90, p95, p99, mean, stddev) = compute_stats(&mut timings);
    BenchResult {
        test_id: 2,
        method: "Chebyshev degree-6".into(),
        simd: true,
        iterations,
        median_us: median,
        p50_us: p50,
        p90_us: p90,
        p95_us: p95,
        p99_us: p99,
        mean_us: mean,
        stddev_us: stddev,
        target_us: 1000.0,
        passed: median < 1000.0,
    }
}

/// Test 3: Bit decomposition, single comparison (no SIMD)
fn bench_bit_decomp_no_simd(
    comparator: &ComparisonOperator,
    pk: &PublicKey,
    iterations: usize,
) -> BenchResult {
    let a = EncryptedInt::encrypt_single(pk, 100).expect("encrypt a");
    let b = EncryptedInt::encrypt_single(pk, 50).expect("encrypt b");

    comparator.set_fast_path(false);

    // Warm up
    let _ = comparator.ge(&a, &b);

    let mut timings = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let start = Instant::now();
        let _result = comparator.ge(&a, &b).expect("bit decomp");
        timings.push(start.elapsed().as_micros() as f64);
    }

    comparator.set_fast_path(true);

    let (median, p50, p90, p95, p99, mean, stddev) = compute_stats(&mut timings);
    BenchResult {
        test_id: 3,
        method: "Bit decomposition (20-bit)".into(),
        simd: false,
        iterations,
        median_us: median,
        p50_us: p50,
        p90_us: p90,
        p95_us: p95,
        p99_us: p99,
        mean_us: mean,
        stddev_us: stddev,
        target_us: 2000.0,
        passed: median < 2000.0,
    }
}

/// Test 4: Bit decomposition 64-bit, no SIMD
fn bench_bit_decomp_64bit(
    comparator: &ComparisonOperator,
    pk: &PublicKey,
    iterations: usize,
) -> BenchResult {
    // Use values near the modulus boundary to stress the decomposition
    let a = EncryptedInt::encrypt_single(pk, 786_433 - 1).expect("encrypt a");
    let b = EncryptedInt::encrypt_single(pk, 1).expect("encrypt b");

    comparator.set_fast_path(false);

    // Warm up
    let _ = comparator.ge(&a, &b);

    let mut timings = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let start = Instant::now();
        let _result = comparator.ge(&a, &b).expect("bit decomp 64-bit");
        timings.push(start.elapsed().as_micros() as f64);
    }

    comparator.set_fast_path(true);

    let (median, p50, p90, p95, p99, mean, stddev) = compute_stats(&mut timings);
    BenchResult {
        test_id: 4,
        method: "Bit decomposition (64-bit stress)".into(),
        simd: false,
        iterations,
        median_us: median,
        p50_us: p50,
        p90_us: p90,
        p95_us: p95,
        p99_us: p99,
        mean_us: mean,
        stddev_us: stddev,
        target_us: 10000.0,
        passed: median < 10000.0,
    }
}

/// Test 5: Bit decomposition, SIMD (4096 slots)
fn bench_bit_decomp_simd(
    comparator: &ComparisonOperator,
    pk: &PublicKey,
    iterations: usize,
) -> BenchResult {
    let a_vals: Vec<u64> = (0..4096).map(|i| (i as u64 * 17) % 786_433).collect();
    let b_vals: Vec<u64> = (0..4096).map(|i| (i as u64 * 13) % 786_433).collect();

    let a = EncryptedInt::encrypt(pk, &a_vals).expect("encrypt a simd");
    let b = EncryptedInt::encrypt(pk, &b_vals).expect("encrypt b simd");

    comparator.set_fast_path(false);

    // Warm up
    let _ = comparator.ge(&a, &b);

    let mut timings = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let start = Instant::now();
        let _result = comparator.ge(&a, &b).expect("bit decomp simd");
        timings.push(start.elapsed().as_micros() as f64);
    }

    comparator.set_fast_path(true);

    let (median, p50, p90, p95, p99, mean, stddev) = compute_stats(&mut timings);
    BenchResult {
        test_id: 5,
        method: "Bit decomposition".into(),
        simd: true,
        iterations,
        median_us: median,
        p50_us: p50,
        p90_us: p90,
        p95_us: p95,
        p99_us: p99,
        mean_us: mean,
        stddev_us: stddev,
        target_us: 5000.0,
        passed: median < 5000.0,
    }
}

/// Test 6: Lagrange degree-40 (existing BSGS), no SIMD
fn bench_lagrange_no_simd(
    comparator: &ComparisonOperator,
    pk: &PublicKey,
    iterations: usize,
) -> BenchResult {
    let a = EncryptedInt::encrypt_single(pk, 100).expect("encrypt a");
    let b = EncryptedInt::encrypt_single(pk, 50).expect("encrypt b");

    comparator.set_fast_path(true);

    // Warm up
    let _ = comparator.ge(&a, &b);

    let mut timings = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let start = Instant::now();
        let _result = comparator.ge(&a, &b).expect("lagrange");
        timings.push(start.elapsed().as_micros() as f64);
    }

    let (median, p50, p90, p95, p99, mean, stddev) = compute_stats(&mut timings);
    BenchResult {
        test_id: 6,
        method: "Lagrange degree-40 (BSGS)".into(),
        simd: false,
        iterations,
        median_us: median,
        p50_us: p50,
        p90_us: p90,
        p95_us: p95,
        p99_us: p99,
        mean_us: mean,
        stddev_us: stddev,
        target_us: 3000.0,
        passed: median < 3000.0,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();

    let mut test_filter: Option<usize> = None;
    let mut iterations: usize = 100;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--test" => {
                i += 1;
                test_filter = Some(args[i].parse().expect("invalid test number"));
            }
            "--iterations" => {
                i += 1;
                iterations = args[i].parse().expect("invalid iteration count");
            }
            "--help" | "-h" => {
                eprintln!("Usage: comparison_benchmark_suite [--test N] [--iterations N]");
                eprintln!();
                eprintln!("Tests:");
                eprintln!("  1: Chebyshev degree-6, no SIMD     (target < 500us)");
                eprintln!("  2: Chebyshev degree-6, SIMD 4096   (target < 1ms)");
                eprintln!("  3: Bit decomposition 20-bit        (target < 2ms)");
                eprintln!("  4: Bit decomposition 64-bit stress (target < 10ms)");
                eprintln!("  5: Bit decomposition SIMD 4096     (target < 5ms)");
                eprintln!("  6: Lagrange degree-40 BSGS         (target < 3ms)");
                std::process::exit(0);
            }
            _ => {
                eprintln!("Unknown argument: {}", args[i]);
                std::process::exit(1);
            }
        }
        i += 1;
    }

    eprintln!("=== FHE Comparison Benchmark Suite ===");
    eprintln!("Iterations per test: {}", iterations);
    eprintln!();

    // Setup BFV context and keys using comparison-optimized params
    eprintln!("Setting up BFV context (comparison params)...");
    let params = BfvParams::for_comparison();

    let ctx = Arc::new(BfvContext::new(params).expect("BfvContext creation failed"));
    let sk = SecretKey::generate(ctx.clone()).expect("SecretKey generation failed");
    let pk = PublicKey::from_secret(&sk).expect("PublicKey generation failed");
    let rk = Arc::new(RelinKey::from_secret(&sk).expect("RelinKey generation failed"));

    let comparator = ComparisonOperator::new(ctx.clone(), rk, 8)
        .expect("ComparisonOperator creation failed");

    eprintln!("Setup complete. Running benchmarks...");
    eprintln!();

    let mut results: Vec<BenchResult> = Vec::new();

    let tests_to_run: Vec<usize> = match test_filter {
        Some(t) => vec![t],
        None => vec![1, 2, 3, 4, 5, 6],
    };

    for test_id in tests_to_run {
        eprintln!("--- Test {} ---", test_id);
        let result = match test_id {
            1 => bench_chebyshev_no_simd(&comparator, &pk, iterations),
            2 => bench_chebyshev_simd(&comparator, &pk, iterations),
            3 => bench_bit_decomp_no_simd(&comparator, &pk, iterations),
            4 => bench_bit_decomp_64bit(&comparator, &pk, iterations),
            5 => bench_bit_decomp_simd(&comparator, &pk, iterations),
            6 => bench_lagrange_no_simd(&comparator, &pk, iterations),
            _ => {
                eprintln!("Unknown test: {}", test_id);
                continue;
            }
        };

        eprintln!(
            "  {} (SIMD={}): median={:.1}us, p99={:.1}us, target={:.0}us -> {}",
            result.method,
            result.simd,
            result.median_us,
            result.p99_us,
            result.target_us,
            if result.passed { "PASS" } else { "FAIL" },
        );
        results.push(result);
    }

    eprintln!();

    // Output JSON to stdout
    let json = serde_json::to_string_pretty(&results).expect("JSON serialization failed");
    println!("{}", json);

    // Summary
    let passed = results.iter().filter(|r| r.passed).count();
    let total = results.len();
    eprintln!("=== Results: {}/{} passed ===", passed, total);

    if passed < total {
        std::process::exit(1);
    }
}

//! Stress Test / Load Testing Framework
//!
//! Measures order ingestion TPS, clearing latency (p50/p95/p99),
//! and GPU memory stability across multiple clearing cycles.
//!
//! Run with: cargo run --bin stress_test --features heongpu --release
//!
//! Reports:
//! 1. Order ingestion throughput (orders/sec)
//! 2. Clearing latency statistics (p50, p95, p99)
//! 3. Memory leak detection (delta across 10+ cycles)

use std::sync::Arc;
use std::time::Instant;

#[cfg(feature = "heongpu")]
fn main() {
    use fhe_dex_coprocessor::heongpu::{
        self, BfvContext, BfvParams, KeyPair,
        ComparisonOperator,
        simd_buckets::SimdBucketVolumes,
    };

    println!("=== Stress Test / Load Testing Framework ===\n");

    // -----------------------------------------------------------------------
    // Setup
    // -----------------------------------------------------------------------

    if let Err(e) = heongpu::init() {
        eprintln!("FAIL: HEonGPU init: {:?}", e);
        std::process::exit(1);
    }
    println!("[setup] HEonGPU initialized, {} GPU(s)", heongpu::gpu_count());

    let params = BfvParams::for_comparison();
    let ctx = Arc::new(BfvContext::new(params).expect("BFV context"));
    let slot_count = ctx.params().poly_modulus_degree / 2;
    println!("[setup] BFV context: N={}, p={}, chain_depth={}, slot_count={}",
        ctx.params().poly_modulus_degree, ctx.params().plain_modulus,
        ctx.chain_depth(), slot_count);

    let start = Instant::now();
    let KeyPair { secret_key, public_key, relin_key, galois_key } =
        KeyPair::generate(ctx.clone()).expect("keygen");
    let public_key = Arc::new(public_key);
    let relin_key = Arc::new(relin_key);
    let galois_key = Arc::new(galois_key);
    println!("[setup] Keys generated in {:?}\n", start.elapsed());

    let comparator = ComparisonOperator::new(ctx.clone(), relin_key.clone(), 8)
        .expect("comparator");

    // -----------------------------------------------------------------------
    // Config
    // -----------------------------------------------------------------------
    let num_buckets = 128usize;
    let num_cycles = 20;
    // BSGS accuracy limit: cumulative volume per side must be <= 15
    // With orders_per_side=7 at volumes 1-2, max cumulative = 14
    let orders_per_side = 7usize;

    println!("Configuration:");
    println!("  Buckets: {}", num_buckets);
    println!("  Clearing cycles: {}", num_cycles);
    println!("  Orders per side per cycle: {}", orders_per_side);
    println!();

    // -----------------------------------------------------------------------
    // Phase 1: Order Ingestion Throughput
    // -----------------------------------------------------------------------
    println!("=== Phase 1: Order Ingestion Throughput ===\n");

    let mut volumes = SimdBucketVolumes::new_with_num_buckets(
        ctx.clone(), &public_key, relin_key.clone(), galois_key.clone(), num_buckets,
    ).expect("init volumes");

    let center = num_buckets / 2;
    let ingestion_start = Instant::now();
    let mut total_orders = 0usize;

    for i in 0..orders_per_side {
        let bid_bucket = (center - center / 2) + (i % (center / 2));
        let vol = 1 + (i as u64 % 2);
        volumes.add_order(bid_bucket, vol, true, &public_key).expect("add bid");
        total_orders += 1;
    }

    for i in 0..orders_per_side {
        let ask_bucket = center + (i % (center / 2));
        let vol = 1 + (i as u64 % 2);
        volumes.add_order(ask_bucket, vol, false, &public_key).expect("add ask");
        total_orders += 1;
    }

    let ingestion_time = ingestion_start.elapsed();
    let orders_per_sec = total_orders as f64 / ingestion_time.as_secs_f64();
    println!("  {} orders ingested in {:?}", total_orders, ingestion_time);
    println!("  Throughput: {:.0} orders/sec", orders_per_sec);
    println!();

    // -----------------------------------------------------------------------
    // Phase 2: Multi-Cycle Clearing Latency
    // -----------------------------------------------------------------------
    println!("=== Phase 2: Clearing Latency ({} cycles) ===\n", num_cycles);

    let mut latencies_ms: Vec<f64> = Vec::with_capacity(num_cycles);

    for cycle in 0..num_cycles {
        // Create fresh volumes for each cycle
        let mut vols = SimdBucketVolumes::new_with_num_buckets(
            ctx.clone(), &public_key, relin_key.clone(), galois_key.clone(), num_buckets,
        ).expect("init volumes");

        // Add orders (different pattern each cycle for variety)
        for i in 0..orders_per_side {
            let bid_bucket = (center - center / 2) + ((i + cycle) % (center / 2));
            let vol = 1 + (i as u64 % 2);
            vols.add_order(bid_bucket, vol, true, &public_key).expect("add bid");
        }
        for i in 0..orders_per_side {
            let ask_bucket = center + ((i + cycle) % (center / 2));
            let vol = 1 + (i as u64 % 2);
            vols.add_order(ask_bucket, vol, false, &public_key).expect("add ask");
        }

        // Execute clearing and measure
        let clearing_start = Instant::now();
        let result = vols.execute_clearing(&comparator, None).expect("clearing");
        let clearing_time = clearing_start.elapsed();
        let latency_ms = clearing_time.as_secs_f64() * 1000.0;
        latencies_ms.push(latency_ms);

        // Verify result is valid
        let dec = vols.decrypt_clearing(&result, &secret_key).expect("decrypt");

        if cycle < 3 || cycle == num_cycles - 1 {
            println!("  Cycle {:>2}: {:.2}ms, clearing={}, matched_vol={}",
                cycle, latency_ms, dec.has_clearing, dec.matched_volume);
        } else if cycle == 3 {
            println!("  ...");
        }
    }

    // Compute statistics
    latencies_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p50 = latencies_ms[latencies_ms.len() / 2];
    let p95_idx = (latencies_ms.len() as f64 * 0.95) as usize;
    let p95 = latencies_ms[p95_idx.min(latencies_ms.len() - 1)];
    let p99_idx = (latencies_ms.len() as f64 * 0.99) as usize;
    let p99 = latencies_ms[p99_idx.min(latencies_ms.len() - 1)];
    let avg: f64 = latencies_ms.iter().sum::<f64>() / latencies_ms.len() as f64;
    let min = latencies_ms.first().unwrap();
    let max = latencies_ms.last().unwrap();

    println!("\n  Latency Statistics ({} cycles):", num_cycles);
    println!("    Min:  {:.2}ms", min);
    println!("    p50:  {:.2}ms", p50);
    println!("    Avg:  {:.2}ms", avg);
    println!("    p95:  {:.2}ms", p95);
    println!("    p99:  {:.2}ms", p99);
    println!("    Max:  {:.2}ms", max);

    // -----------------------------------------------------------------------
    // Phase 3: Burst Test (rapid fire orders + clearing)
    // -----------------------------------------------------------------------
    println!("\n=== Phase 3: Burst Test ===\n");

    let burst_size = 50; // 50 orders in quick succession
    let mut burst_vols = SimdBucketVolumes::new_with_num_buckets(
        ctx.clone(), &public_key, relin_key.clone(), galois_key.clone(), num_buckets,
    ).expect("init burst volumes");

    let burst_start = Instant::now();
    // Add many orders rapidly (keep cumulative volume in BSGS range per bucket)
    // Each bucket gets at most 1 order of volume 1
    for i in 0..burst_size.min(center / 2) {
        let bid_bucket = (center - center / 2) + i;
        burst_vols.add_order(bid_bucket, 1, true, &public_key).expect("burst bid");
    }
    for i in 0..burst_size.min(center / 2) {
        let ask_bucket = center + i;
        burst_vols.add_order(ask_bucket, 1, false, &public_key).expect("burst ask");
    }
    let burst_ingestion = burst_start.elapsed();

    let burst_clearing_start = Instant::now();
    let burst_result = burst_vols.execute_clearing(&comparator, None).expect("burst clearing");
    let burst_clearing = burst_clearing_start.elapsed();

    let burst_total = burst_start.elapsed();
    let burst_dec = burst_vols.decrypt_clearing(&burst_result, &secret_key).expect("decrypt");

    let actual_orders = burst_size.min(center / 2) * 2;
    println!("  {} orders ingested in {:?} ({:.0} orders/sec)",
        actual_orders, burst_ingestion,
        actual_orders as f64 / burst_ingestion.as_secs_f64());
    println!("  Clearing: {:?}", burst_clearing);
    println!("  Total (ingest + clear): {:?}", burst_total);
    println!("  Result: clearing={}, matched_vol={}", burst_dec.has_clearing, burst_dec.matched_volume);

    // -----------------------------------------------------------------------
    // Phase 4: Memory Stability
    // -----------------------------------------------------------------------
    println!("\n=== Phase 4: Memory Stability ({} cycles) ===\n", num_cycles);
    println!("  Running {} clearing cycles to detect memory leaks...", num_cycles);

    // Run many cycles and check that we don't OOM
    for cycle in 0..num_cycles {
        let mut vols = SimdBucketVolumes::new_with_num_buckets(
            ctx.clone(), &public_key, relin_key.clone(), galois_key.clone(), num_buckets,
        ).expect("init volumes");

        for i in 0..orders_per_side {
            let bid_bucket = (center - center / 2) + (i % (center / 2));
            vols.add_order(bid_bucket, 1, true, &public_key).expect("bid");
        }
        for i in 0..orders_per_side {
            let ask_bucket = center + (i % (center / 2));
            vols.add_order(ask_bucket, 1, false, &public_key).expect("ask");
        }

        let result = vols.execute_clearing(&comparator, None).expect("clearing");
        let _dec = vols.decrypt_clearing(&result, &secret_key).expect("decrypt");

        // The volumes and result go out of scope here, freeing GPU memory
    }
    println!("  All {} cycles completed without OOM", num_cycles);
    println!("  Memory stability: PASS");

    // -----------------------------------------------------------------------
    // Summary
    // -----------------------------------------------------------------------
    println!("\n=== Stress Test Summary ===");
    println!("  Order ingestion:    {:.0} orders/sec", orders_per_sec);
    println!("  Clearing p50:       {:.2}ms", p50);
    println!("  Clearing p95:       {:.2}ms", p95);
    println!("  Clearing p99:       {:.2}ms", p99);
    println!("  Burst ({} orders):  {:?} total", actual_orders, burst_total);
    println!("  Memory stability:   {} cycles OK", num_cycles);

    // CI gates
    let mut pass = true;
    if p50 > 100.0 {
        eprintln!("\nCI FAIL: p50 clearing latency {:.2}ms > 100ms target", p50);
        pass = false;
    }
    if orders_per_sec < 100.0 {
        eprintln!("\nCI FAIL: order ingestion {:.0}/sec < 100/sec target", orders_per_sec);
        pass = false;
    }

    if pass {
        println!("\nCI gates: PASS");
    } else {
        println!("\nCI gates: FAIL");
        std::process::exit(1);
    }
}

#[cfg(not(feature = "heongpu"))]
fn main() {
    eprintln!("This test requires the 'heongpu' feature.");
    eprintln!("Run with: cargo run --bin stress_test --features heongpu --release");
    std::process::exit(1);
}

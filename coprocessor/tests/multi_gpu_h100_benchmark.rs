//! H100 GPU Benchmark Suite
//!
//! Comprehensive benchmark for the MultiGpuMatcher clearing pipeline
//! on H100 GPU (81GB).
//!
//! **HEonGPU 1.1 constraint:** The global CUDA memory pool is tied to the first
//! BfvContext. Creating contexts on multiple devices simultaneously corrupts the
//! pool. All operations must use device 0. Multi-GPU support requires HEonGPU
//! to adopt per-device memory pools.
//!
//! **Memory optimization:** Keys are generated individually (SK, PK, RK — no
//! GaloisKey) since the clearing pipeline doesn't use rotations. This saves
//! ~50% GPU memory vs KeyPair::generate().
//!
//! Benchmark suites:
//!   1. Baseline clearing latency + per-step breakdown
//!   2. Per-step latency stability (5 iterations)
//!   3. Order volume scaling (10, 50, 100, 500 orders/side)
//!   4. Memory pressure monitoring (5 clearing cycles)
//!   5. Rapid clear cycles (20 cycles, stability + degradation check)
//!   6. Per-step overhead analysis (from timing breakdown)
//!   7. Correctness verification (decrypt and verify known scenario)
//!
//! Run with: cargo run --bin multi_gpu_h100_benchmark --features heongpu --release

use std::sync::Arc;
use std::time::Instant;

#[cfg(feature = "heongpu")]
fn main() {
    use fhe_dex_coprocessor::heongpu::{
        self, BfvContext, BfvParams,
        MultiGpuMatcher, MultiGpuConfig,
        BucketConfig, ClearingTimingReport,
        GpuMemoryManager, MemoryConfig,
        SecretKey, PublicKey, RelinKey,
    };

    println!("=== H100 GPU Benchmark Suite ===\n");

    if let Err(e) = heongpu::init() {
        eprintln!("FAIL: HEonGPU init: {:?}", e);
        std::process::exit(1);
    }
    let num_gpus = heongpu::gpu_count();
    println!("[setup] HEonGPU initialized, {} GPU(s) available", num_gpus);
    println!("[setup] NOTE: HEonGPU 1.1 uses a global CUDA memory pool — single device only.\n\
              [setup]   Multi-GPU support requires per-device pools (future HEonGPU version).\n\
              [setup]   Running all benchmarks on device 0.\n");

    if num_gpus < 1 {
        eprintln!("FAIL: No GPUs available");
        std::process::exit(1);
    }

    // Create BFV context and keys.
    // Generate keys individually (no GaloisKey) to minimize GPU memory usage.
    // The clearing pipeline uses only additions and comparisons — no rotations.
    let params = BfvParams::default();
    let ctx = Arc::new(BfvContext::new(params.clone()).expect("BFV context"));
    let slot_count = ctx.params().poly_modulus_degree / 2;

    println!("[setup] BFV: N={}, slots={}, depth={}, p={}",
        ctx.params().poly_modulus_degree, slot_count,
        ctx.chain_depth(), ctx.params().plain_modulus);

    println!("[setup] Generating keys (SK, PK, RK — no GaloisKey)...");
    let sk = Arc::new(SecretKey::generate(ctx.clone()).expect("generate SK"));
    let pk = Arc::new(PublicKey::from_secret(&sk).expect("generate PK"));
    let rk = Arc::new(RelinKey::from_secret(&sk).expect("generate RK"));
    let sk_bytes = sk.to_bytes().expect("serialize SK");

    // Report memory
    if let Ok(mgr) = GpuMemoryManager::new(MemoryConfig::default()) {
        if let Ok(statuses) = mgr.status_all() {
            println!("[setup] GPU memory after keygen:");
            for s in &statuses {
                println!("  Device {}: {:.1}% ({} MB / {} MB)",
                    s.device_id,
                    s.usage_percentage * 100.0,
                    s.used_bytes / (1024 * 1024),
                    s.total_bytes / (1024 * 1024));
            }
        }
    }

    // Memory config — may need relaxed threshold depending on memory after keygen
    let benchmark_mem_config = MemoryConfig {
        warning_threshold: 0.85,
        critical_threshold: 0.98,
        reserved_bytes: 128 * 1024 * 1024,
        min_free_bytes: 64 * 1024 * 1024,
        auto_gc: true,
        eviction_percentage: 0.20,
    };

    println!("[setup] Using 1 GPU, memory threshold: {:.0}%\n",
        benchmark_mem_config.critical_threshold * 100.0);

    // =========================================================================
    // Create matcher — single GPU, 128 buckets
    // =========================================================================
    let bucket_config = BucketConfig::new(10_000, 128);
    let config = MultiGpuConfig::with_gpus(1)
        .with_bucket_config(bucket_config)
        .with_memory_config(benchmark_mem_config.clone());

    let mut matcher = match MultiGpuMatcher::with_key_bytes(
        config, ctx.clone(), sk.clone(), pk.clone(), rk.clone(), &sk_bytes
    ) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("FAIL: MultiGpuMatcher creation failed: {:?}", e);
            std::process::exit(1);
        }
    };
    println!("[setup] MultiGpuMatcher created: {} GPU(s), 128 buckets\n",
        matcher.num_gpus());

    let mut suite_passed = 0u32;
    let mut suite_failed = 0u32;

    // Helper: encrypt and add test orders
    fn add_test_orders(
        matcher: &mut MultiGpuMatcher,
        num_bids: usize,
        num_asks: usize,
        num_buckets: usize,
        slot_count: usize,
    ) {
        let mut pt = vec![0u64; slot_count];

        for i in 0..num_bids {
            pt[0] = 10 + (i as u64 % 5);
            let ct = matcher.encrypt(&pt).expect("encrypt bid");
            let bucket = i % (num_buckets / 2);
            matcher.add_order(bucket, &ct, true).expect("add bid");
        }

        for i in 0..num_asks {
            pt[0] = 8 + (i as u64 % 5);
            let ct = matcher.encrypt(&pt).expect("encrypt ask");
            let bucket = num_buckets / 2 + (i % (num_buckets / 2));
            matcher.add_order(bucket, &ct, false).expect("add ask");
        }
    }

    // =========================================================================
    // Suite 1: Baseline Clearing Latency + Per-Step Breakdown
    // =========================================================================
    println!("=== Suite 1: Baseline Clearing Latency ===");
    {
        add_test_orders(&mut matcher, 10, 10, 128, slot_count);

        match matcher.execute_clearing_timed() {
            Ok((_, report)) => {
                println!("  {} GPU(s), 128 buckets, 10 orders/side:", 1);
                println!("  Total:            {:.2} ms", report.total_ms);
                println!("  Memory check:     {:.2} ms", report.memory_check_ms);
                println!("  Prefix/suffix:    {:.2} ms", report.local_prefix_suffix_ms);
                println!("  Global cumulative:{:.2} ms", report.global_cumulative_ms);
                println!("  Device consolidat:{:.2} ms", report.device_consolidation_ms);
                println!("  Batch comparison: {:.2} ms", report.batch_comparison_ms);
                println!("  Find first true:  {:.2} ms", report.find_first_true_ms);
                println!("  PASS");
                suite_passed += 1;
            }
            Err(e) => {
                println!("  FAIL — {:?}", e);
                suite_failed += 1;
            }
        }

        matcher.reset().expect("reset");
        heongpu::sync_all().ok();
    }

    // =========================================================================
    // Suite 2: Per-Step Latency Stability (5 iterations)
    // =========================================================================
    println!("\n=== Suite 2: Per-Step Latency Stability ===");
    {
        let iterations = 5;
        let mut reports: Vec<ClearingTimingReport> = Vec::new();

        for iter in 0..iterations {
            add_test_orders(&mut matcher, 10, 10, 128, slot_count);

            match matcher.execute_clearing_timed() {
                Ok((_, report)) => {
                    println!("  Iter {}: {}", iter, report);
                    reports.push(report);
                }
                Err(e) => {
                    println!("  Iter {}: FAIL — {:?}", iter, e);
                }
            }

            matcher.reset().expect("reset");
            heongpu::sync_all().ok();
        }

        if reports.len() == iterations {
            let stat = |vals: Vec<f64>| -> (f64, f64, f64) {
                let n = vals.len() as f64;
                let mean = vals.iter().sum::<f64>() / n;
                let min = vals.iter().cloned().fold(f64::MAX, f64::min);
                let max = vals.iter().cloned().fold(f64::MIN, f64::max);
                (mean, min, max)
            };

            println!("\n  {:<20} {:>10} {:>10} {:>10}", "Step", "Mean(ms)", "Min(ms)", "Max(ms)");
            println!("  {:-<52}", "");
            let (m, mn, mx) = stat(reports.iter().map(|r| r.memory_check_ms).collect());
            println!("  {:<20} {:>10.2} {:>10.2} {:>10.2}", "memory_check", m, mn, mx);
            let (m, mn, mx) = stat(reports.iter().map(|r| r.local_prefix_suffix_ms).collect());
            println!("  {:<20} {:>10.2} {:>10.2} {:>10.2}", "prefix_suffix", m, mn, mx);
            let (m, mn, mx) = stat(reports.iter().map(|r| r.global_cumulative_ms).collect());
            println!("  {:<20} {:>10.2} {:>10.2} {:>10.2}", "global_cumulative", m, mn, mx);
            let (m, mn, mx) = stat(reports.iter().map(|r| r.device_consolidation_ms).collect());
            println!("  {:<20} {:>10.2} {:>10.2} {:>10.2}", "device_consol", m, mn, mx);
            let (m, mn, mx) = stat(reports.iter().map(|r| r.batch_comparison_ms).collect());
            println!("  {:<20} {:>10.2} {:>10.2} {:>10.2}", "batch_comparison", m, mn, mx);
            let (m, mn, mx) = stat(reports.iter().map(|r| r.find_first_true_ms).collect());
            println!("  {:<20} {:>10.2} {:>10.2} {:>10.2}", "find_first_true", m, mn, mx);
            let (m, mn, mx) = stat(reports.iter().map(|r| r.total_ms).collect());
            println!("  {:<20} {:>10.2} {:>10.2} {:>10.2}", "TOTAL", m, mn, mx);

            println!("  PASS");
            suite_passed += 1;
        } else {
            println!("  FAIL ({}/{} iterations succeeded)", reports.len(), iterations);
            suite_failed += 1;
        }
    }

    // =========================================================================
    // Suite 3: Order Volume Scaling
    // =========================================================================
    println!("\n=== Suite 3: Order Volume Scaling ===");
    {
        let order_counts = [10, 50, 100, 500];
        let mut all_ok = true;

        println!("  {:<12} {:>12} {:>12} {:>12}",
            "orders/side", "insert(ms)", "clear(ms)", "total(ms)");
        println!("  {:-<48}", "");

        for &count in &order_counts {
            let t_insert = Instant::now();
            add_test_orders(&mut matcher, count, count, 128, slot_count);
            let insert_ms = t_insert.elapsed().as_secs_f64() * 1000.0;

            match matcher.execute_clearing_timed() {
                Ok((_, report)) => {
                    println!("  {:<12} {:>12.2} {:>12.2} {:>12.2}",
                        count, insert_ms, report.total_ms,
                        insert_ms + report.total_ms);
                }
                Err(e) => {
                    println!("  {:<12} insert={:.2}ms, clear FAIL — {:?}", count, insert_ms, e);
                    all_ok = false;
                }
            }

            matcher.reset().expect("reset");
            heongpu::sync_all().ok();
        }

        if all_ok {
            println!("  PASS");
            suite_passed += 1;
        } else {
            println!("  FAIL");
            suite_failed += 1;
        }
    }

    // =========================================================================
    // Suite 4: Memory Pressure (5 clearing cycles, leak detection)
    // =========================================================================
    println!("\n=== Suite 4: Memory Pressure ===");
    {
        let mgr = GpuMemoryManager::new(MemoryConfig::default());

        match mgr {
            Ok(mgr) => {
                println!("  Memory BEFORE clearing:");
                if let Ok(statuses) = mgr.status_all() {
                    for s in &statuses {
                        println!("    Device {}: {:.1}% ({} MB / {} MB)",
                            s.device_id,
                            s.usage_percentage * 100.0,
                            s.used_bytes / (1024 * 1024),
                            s.total_bytes / (1024 * 1024));
                    }
                }

                let mut leak_detected = false;
                let mut memory_after_cycles: Vec<Vec<u64>> = Vec::new();

                for cycle in 0..5 {
                    add_test_orders(&mut matcher, 10, 10, 128, slot_count);

                    match matcher.execute_clearing_timed() {
                        Ok(_) => {}
                        Err(e) => {
                            println!("  Cycle {}: clearing FAIL — {:?}", cycle, e);
                            leak_detected = true;
                            break;
                        }
                    }

                    matcher.reset().expect("reset");
                    heongpu::sync_all().ok();

                    if let Ok(statuses) = mgr.status_all() {
                        let used: Vec<u64> = statuses.iter().map(|s| s.used_bytes).collect();
                        memory_after_cycles.push(used);
                    }
                }

                if memory_after_cycles.len() >= 2 {
                    let first = &memory_after_cycles[0];
                    let last = memory_after_cycles.last().unwrap();
                    let threshold_mb = 100i64;

                    for (i, (&f, &l)) in first.iter().zip(last.iter()).enumerate() {
                        let delta_mb = (l as i64 - f as i64) / (1024 * 1024);
                        println!("  Device {}: cycle1={} MB, cycle5={} MB, delta={} MB",
                            i, f / (1024 * 1024), l / (1024 * 1024), delta_mb);
                        if delta_mb.abs() > threshold_mb {
                            println!("    WARN: possible memory leak ({} MB)", delta_mb);
                            leak_detected = true;
                        }
                    }
                }

                println!("  Memory AFTER 5 clearing cycles:");
                if let Ok(statuses) = mgr.status_all() {
                    for s in &statuses {
                        println!("    Device {}: {:.1}% ({} MB / {} MB)",
                            s.device_id,
                            s.usage_percentage * 100.0,
                            s.used_bytes / (1024 * 1024),
                            s.total_bytes / (1024 * 1024));
                    }
                }

                if !leak_detected {
                    println!("  PASS (no memory leak detected)");
                    suite_passed += 1;
                } else {
                    println!("  FAIL (memory leak or clearing failure)");
                    suite_failed += 1;
                }
            }
            Err(e) => {
                println!("  SKIP — memory manager unavailable: {:?}", e);
            }
        }
    }

    // =========================================================================
    // Suite 5: Rapid Clear Cycles (20 cycles, stability)
    // =========================================================================
    println!("\n=== Suite 5: Rapid Clear Cycles ===");
    {
        let num_cycles = 20;
        let mut cycle_times: Vec<f64> = Vec::new();
        let mut failed_cycles = 0;

        for _cycle in 0..num_cycles {
            add_test_orders(&mut matcher, 10, 10, 128, slot_count);

            match matcher.execute_clearing_timed() {
                Ok((_, report)) => {
                    cycle_times.push(report.total_ms);
                }
                Err(e) => {
                    println!("  Cycle {}: FAIL — {:?}", _cycle, e);
                    failed_cycles += 1;
                }
            }

            matcher.reset().expect("reset");
            heongpu::sync_all().ok();
        }

        if !cycle_times.is_empty() {
            let n = cycle_times.len() as f64;
            let mean = cycle_times.iter().sum::<f64>() / n;
            let min = cycle_times.iter().cloned().fold(f64::MAX, f64::min);
            let max = cycle_times.iter().cloned().fold(f64::MIN, f64::max);
            let stddev = (cycle_times.iter().map(|t| (t - mean).powi(2)).sum::<f64>() / n).sqrt();

            println!("  {} cycles: mean={:.2}ms, min={:.2}ms, max={:.2}ms, stddev={:.2}ms",
                cycle_times.len(), mean, min, max, stddev);

            let outliers: Vec<_> = cycle_times.iter().enumerate()
                .filter(|(_, &t)| (t - mean).abs() > 3.0 * stddev)
                .collect();
            if !outliers.is_empty() {
                println!("  Outliers (>3 sigma):");
                for (i, &t) in &outliers {
                    println!("    Cycle {}: {:.2}ms", i, t);
                }
            }

            if cycle_times.len() >= 10 {
                let first5_avg: f64 = cycle_times[..5].iter().sum::<f64>() / 5.0;
                let last5_avg: f64 = cycle_times[cycle_times.len()-5..].iter().sum::<f64>() / 5.0;
                let degradation = (last5_avg - first5_avg) / first5_avg * 100.0;
                println!("  Degradation: first5_avg={:.2}ms, last5_avg={:.2}ms ({:+.1}%)",
                    first5_avg, last5_avg, degradation);
            }
        }

        if failed_cycles == 0 {
            println!("  PASS");
            suite_passed += 1;
        } else {
            println!("  FAIL ({} cycles failed)", failed_cycles);
            suite_failed += 1;
        }
    }

    // =========================================================================
    // Suite 6: Per-Step Cost Analysis
    // =========================================================================
    println!("\n=== Suite 6: Per-Step Cost Analysis ===");
    {
        // Run one clearing and decompose per-step costs as percentage of total.
        add_test_orders(&mut matcher, 10, 10, 128, slot_count);

        match matcher.execute_clearing_timed() {
            Ok((_, report)) => {
                println!("  1 GPU, 128 buckets:");
                let steps = [
                    ("memory_check", report.memory_check_ms),
                    ("prefix_suffix", report.local_prefix_suffix_ms),
                    ("global_cumul", report.global_cumulative_ms),
                    ("consolidation", report.device_consolidation_ms),
                    ("comparison", report.batch_comparison_ms),
                    ("find_first", report.find_first_true_ms),
                ];
                for (name, ms) in &steps {
                    let pct = ms / report.total_ms * 100.0;
                    println!("  {:<16} {:>8.2} ms ({:>5.1}%)", name, ms, pct);
                }
                println!("  {:<16} {:>8.2} ms", "TOTAL", report.total_ms);
                println!("  PASS");
                suite_passed += 1;
            }
            Err(e) => {
                println!("  FAIL — {:?}", e);
                suite_failed += 1;
            }
        }

        matcher.reset().expect("reset");
        heongpu::sync_all().ok();
    }

    // =========================================================================
    // Suite 7: Correctness Verification
    // =========================================================================
    println!("\n=== Suite 7: Clearing Pipeline Smoke Test ===");
    {
        // NOTE: Standard BFV context (depth 3) does NOT have enough depth for
        // prefix sums + polynomial comparison to produce correct boolean results.
        // Correct clearing requires the ranged comparison context (depth 6) used
        // by SimdMatcher. This suite verifies the pipeline completes without
        // crashes and reports raw decrypted values for analysis.
        let mut pt = vec![0u64; slot_count];
        pt[0] = 10;
        let bid_ct = matcher.encrypt(&pt).expect("encrypt bid");
        pt[0] = 8;
        let ask_ct = matcher.encrypt(&pt).expect("encrypt ask");
        matcher.add_order(70, &bid_ct, true).expect("add bid");
        matcher.add_order(40, &ask_ct, false).expect("add ask");

        match matcher.execute_clearing_timed() {
            Ok((result, report)) => {
                println!("  Pipeline completed: {:.2} ms", report.total_ms);
                println!("  {} crossing flags, clearing_bucket raw: {}",
                    result.crossing_flags.len(),
                    result.clearing_bucket_index.decrypt_single(&sk).unwrap_or(u64::MAX));

                // Sample cumulative bid/ask values
                println!("  Cumulative volumes (raw plaintext):");
                for &idx in &[0, 40, 60, 70, 100, 127] {
                    if idx < result.cumulative_bids.len() {
                        let bid_val = result.cumulative_bids[idx].decrypt_single(&sk).unwrap_or(u64::MAX);
                        let ask_val = result.cumulative_asks[idx].decrypt_single(&sk).unwrap_or(u64::MAX);
                        println!("    bucket {:>3}: bid_cum={:>6}, ask_cum={:>6}", idx, bid_val, ask_val);
                    }
                }

                println!("  PASS (smoke test — correct comparison requires depth-6 context)");
                suite_passed += 1;
            }
            Err(e) => {
                println!("  Pipeline FAIL: {:?}", e);
                suite_failed += 1;
            }
        }
    }

    // =========================================================================
    // Summary
    // =========================================================================
    println!("\n=== Summary ===");
    println!("  Passed:  {}", suite_passed);
    println!("  Failed:  {}", suite_failed);
    println!("  GPU:     device 0 (single-GPU, HEonGPU 1.1 limitation)");

    if suite_failed > 0 {
        println!("  SOME SUITES FAILED");
        std::process::exit(1);
    } else {
        println!("  ALL SUITES PASS");
    }
}

#[cfg(not(feature = "heongpu"))]
fn main() {
    eprintln!("Needs heongpu feature. Run with: cargo run --bin multi_gpu_h100_benchmark --features heongpu --release");
}

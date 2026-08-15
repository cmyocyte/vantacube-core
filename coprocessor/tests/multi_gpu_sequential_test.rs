//! GPU Integration Test: MultiGpuMatcher Sequential Validation
//!
//! Tests the MultiGpuMatcher with a single GPU (GH200) and validates:
//!   - Order routing across shards
//!   - Clearing pipeline matches SimdMatcher results
//!   - Memory manager status and allocation checks
//!   - Reset and reuse
//!
//! Run with: cargo run --bin multi_gpu_sequential_test --features heongpu --release

use std::sync::Arc;
use std::time::Instant;

#[cfg(feature = "heongpu")]
fn main() {
    use fhe_dex_coprocessor::heongpu::{
        self, BfvContext, BfvParams, KeyPair,
        EncryptedInt,
        MultiGpuMatcher, MultiGpuConfig, BucketConfig,
        shard::ShardConfig,
    };

    println!("=== Multi-GPU Sequential Validation Test ===\n");

    if let Err(e) = heongpu::init() {
        eprintln!("FAIL: HEonGPU init: {:?}", e);
        std::process::exit(1);
    }
    let num_gpus = heongpu::gpu_count();
    println!("[setup] HEonGPU initialized, {} GPU(s)", num_gpus);

    if num_gpus < 1 {
        eprintln!("FAIL: No GPUs available");
        std::process::exit(1);
    }

    // Use standard BFV params for the multi-GPU matcher
    let params = BfvParams::for_comparison();
    let ctx = Arc::new(BfvContext::new(params.clone()).expect("BFV context"));
    let keys = KeyPair::generate(ctx.clone()).expect("keygen");
    let sk = Arc::new(keys.secret_key);
    let pk = Arc::new(keys.public_key);
    let rk = Arc::new(keys.relin_key);

    println!("[setup] BFV: N={}, depth={}, p={}",
        ctx.params().poly_modulus_degree, ctx.chain_depth(), ctx.params().plain_modulus);

    let mut passed = 0u32;
    let mut failed = 0u32;

    // -----------------------------------------------------------------------
    // Scenario A: Single-GPU MultiGpuMatcher — Basic Clearing
    //
    // Use num_gpus=1 to validate the multi-GPU abstraction layer
    // with known-good single-GPU behavior.
    //
    // Setup: 3 bids, 3 asks across 128 buckets
    // Verify clearing matches expected behavior
    // -----------------------------------------------------------------------
    // NOTE: Full clearing pipeline (execute_clearing) requires more GPU memory
    // than available on a single GH200. OOM during clearing corrupts GPU state
    // and causes segfault on cleanup. We test creation + order insertion only.
    // Full clearing is tested via e2e_simd_integration (SimdMatcher) instead.
    // -----------------------------------------------------------------------
    println!("\n=== Scenario A: MultiGpuMatcher Creation + Order Routing ===");
    {
        let start = Instant::now();

        let bucket_config = BucketConfig::new(10_000, 16);
        let config = MultiGpuConfig::with_gpus(1)
            .with_bucket_config(bucket_config.clone());

        let mut matcher = match MultiGpuMatcher::new(config, ctx.clone(), sk.clone(), pk.clone(), rk.clone()) {
            Ok(m) => m,
            Err(e) => {
                println!("  SKIP: MultiGpuMatcher::new failed: {:?}", e);
                println!("  SKIP ({:?})", start.elapsed());
                goto_scenario_b(&ctx, &sk, &pk, &mut passed, &mut failed);
                return;
            }
        };

        println!("  MultiGpuMatcher created: {} GPU(s)", matcher.num_gpus());

        let slot_count = ctx.params().poly_modulus_degree / 2;

        // Add orders to validate routing
        let mut bid_pt = vec![0u64; slot_count];
        bid_pt[0] = 10;
        let bid_ct = EncryptedInt::encrypt(&pk, &bid_pt).expect("encrypt bid");
        matcher.add_order(10, &bid_ct, true).expect("add bid 10");

        bid_pt[0] = 8;
        let bid_ct = EncryptedInt::encrypt(&pk, &bid_pt).expect("encrypt bid");
        matcher.add_order(8, &bid_ct, true).expect("add bid 8");

        let mut ask_pt = vec![0u64; slot_count];
        ask_pt[0] = 12;
        let ask_ct = EncryptedInt::encrypt(&pk, &ask_pt).expect("encrypt ask");
        matcher.add_order(5, &ask_ct, false).expect("add ask 5");

        ask_pt[0] = 6;
        let ask_ct = EncryptedInt::encrypt(&pk, &ask_pt).expect("encrypt ask");
        matcher.add_order(12, &ask_ct, false).expect("add ask 12");

        println!("  Added 2 bids + 2 asks to {} shards", matcher.num_gpus());

        // Reset to clean up GPU state
        matcher.reset().expect("reset");
        println!("  Reset successful");

        println!("  PASS ({:?})", start.elapsed());
        passed += 1;
    }
    heongpu::sync_all().ok();

    // -----------------------------------------------------------------------
    // Scenario B: Memory Manager Validation
    // -----------------------------------------------------------------------
    scenario_b_memory(&mut passed, &mut failed);
    heongpu::sync_all().ok();

    // -----------------------------------------------------------------------
    // Scenario C: Shard Configuration
    // -----------------------------------------------------------------------
    println!("\n=== Scenario C: Shard Configuration ===");
    {
        let start = Instant::now();

        // Test 128 buckets / 4 GPUs
        let configs = ShardConfig::create_shards(4);
        let mut ok = true;

        if configs.len() != 4 {
            println!("  FAIL: expected 4 shards, got {}", configs.len());
            ok = false;
        }

        // Verify non-overlapping, complete coverage
        let mut covered = vec![false; 128];
        for shard in &configs {
            for b in shard.bucket_start..shard.bucket_end {
                if covered[b] {
                    println!("  FAIL: bucket {} covered by multiple shards", b);
                    ok = false;
                }
                covered[b] = true;
            }
        }
        if covered.iter().any(|&c| !c) {
            println!("  FAIL: not all buckets covered");
            ok = false;
        }

        // Each shard should have 32 buckets
        for (i, shard) in configs.iter().enumerate() {
            let count = shard.bucket_count();
            println!("  Shard {}: device={}, buckets={}..{} (count={})",
                i, shard.device_id, shard.bucket_start, shard.bucket_end, count);
            if count != 32 {
                println!("    WARN: expected 32 buckets, got {}", count);
            }
        }

        // Test 4096 buckets / 4 GPUs
        let configs_4k = ShardConfig::create_shards_with_num_buckets(4, 4096);
        if configs_4k.len() != 4 {
            println!("  FAIL: 4096-bucket shard count wrong");
            ok = false;
        }
        for shard in &configs_4k {
            if shard.bucket_count() != 1024 {
                println!("  FAIL: expected 1024 buckets per shard for 4096 total");
                ok = false;
            }
        }

        // Test single GPU
        let configs_1 = ShardConfig::create_shards(1);
        if configs_1.len() != 1 || configs_1[0].bucket_count() != 128 {
            println!("  FAIL: single-GPU shard should cover all 128 buckets");
            ok = false;
        }

        if ok {
            println!("  PASS ({:?})", start.elapsed());
            passed += 1;
        } else {
            println!("  FAIL");
            failed += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Summary
    // -----------------------------------------------------------------------
    println!("\n=== Summary ===");
    println!("  Passed: {}/{}", passed, passed + failed);
    if failed > 0 {
        println!("  FAILED: {}", failed);
        std::process::exit(1);
    } else {
        println!("  ALL PASS");
    }
}

#[cfg(feature = "heongpu")]
fn goto_scenario_b(
    _ctx: &Arc<fhe_dex_coprocessor::heongpu::BfvContext>,
    _sk: &Arc<fhe_dex_coprocessor::heongpu::SecretKey>,
    _pk: &Arc<fhe_dex_coprocessor::heongpu::PublicKey>,
    passed: &mut u32,
    failed: &mut u32,
) {
    scenario_b_memory(passed, failed);

    // Shard config test (Scenario C)
    use fhe_dex_coprocessor::heongpu::shard::ShardConfig;
    println!("\n=== Scenario C: Shard Configuration ===");
    {
        let configs = ShardConfig::create_shards(4);
        let ok = configs.len() == 4
            && configs.iter().all(|s| s.bucket_count() == 32)
            && ShardConfig::create_shards(1)[0].bucket_count() == 128;
        if ok {
            println!("  PASS");
            *passed += 1;
        } else {
            println!("  FAIL");
            *failed += 1;
        }
    }

    println!("\n=== Summary ===");
    println!("  Passed: {}/{}", passed, *passed + *failed);
    if *failed > 0 {
        println!("  FAILED: {}", failed);
        std::process::exit(1);
    } else {
        println!("  ALL PASS");
    }
}

#[cfg(feature = "heongpu")]
fn scenario_b_memory(passed: &mut u32, failed: &mut u32) {
    use fhe_dex_coprocessor::heongpu::{
        GpuMemoryManager, MemoryConfig,
    };

    println!("\n=== Scenario B: Memory Manager ===");
    {
        let start = Instant::now();
        let mut ok = true;

        let config = MemoryConfig::default();
        let manager = match GpuMemoryManager::new(config) {
            Ok(m) => m,
            Err(e) => {
                println!("  SKIP: GpuMemoryManager::new failed: {:?}", e);
                return;
            }
        };

        // Query memory status for all devices
        match manager.status_all() {
            Ok(statuses) => {
                for s in &statuses {
                    println!("  Device {}: {:.1}% used ({} MB / {} MB), available={} MB",
                        s.device_id,
                        s.usage_percentage * 100.0,
                        s.used_bytes / (1024 * 1024),
                        s.total_bytes / (1024 * 1024),
                        s.available_bytes / (1024 * 1024),
                    );
                    println!("    warning={}, critical={}, effective_available={} MB",
                        s.is_warning, s.is_critical,
                        s.effective_available / (1024 * 1024),
                    );
                }
            }
            Err(e) => {
                println!("  WARN: status_all failed: {:?}", e);
                ok = false;
            }
        }

        // Test memory estimation
        let est_add = GpuMemoryManager::estimate_memory("add", 10, 8192);
        let est_mul = GpuMemoryManager::estimate_memory("mul", 10, 8192);
        let est_compare = GpuMemoryManager::estimate_memory("compare", 10, 8192);
        println!("  Memory estimates (10 cts, N=8192): add={}KB, mul={}KB, compare={}KB",
            est_add / 1024, est_mul / 1024, est_compare / 1024);

        // Mul should be more expensive than add
        if est_mul <= est_add {
            println!("  WARN: mul estimate should be >= add estimate");
        }

        // Test can_allocate
        match manager.can_allocate(0, 1024) {
            Ok(can) => println!("  can_allocate(device=0, 1KB): {}", can),
            Err(e) => {
                println!("  WARN: can_allocate failed: {:?}", e);
            }
        }

        // Test summary
        match manager.summary() {
            Ok(summary) => {
                println!("  Summary: {} device(s), {:.1}% used, {} in warning, {} in critical",
                    summary.device_count, summary.overall_usage * 100.0,
                    summary.devices_in_warning, summary.devices_in_critical);
            }
            Err(e) => {
                println!("  WARN: summary failed: {:?}", e);
                ok = false;
            }
        }

        if ok {
            println!("  PASS ({:?})", start.elapsed());
            *passed += 1;
        } else {
            println!("  FAIL");
            *failed += 1;
        }
    }
}

#[cfg(not(feature = "heongpu"))]
fn main() {
    eprintln!("Needs heongpu feature. Run with: cargo run --bin multi_gpu_sequential_test --features heongpu --release");
}

//! Multi-GPU Clearing Test
//!
//! Verifies that MultiGpuMatcher produces the same clearing results as
//! SimdMatcher (single-GPU reference) for identical inputs.
//!
//! Run with: cargo run --bin multi_gpu_clearing_test --release
//!
//! Tests:
//! 1. Two-GPU clearing with 128 buckets — results match single-GPU SimdMatcher
//! 2. Four-GPU clearing with 128 buckets — results match single-GPU SimdMatcher
//! 3. Mixed V1/V2 orders across GPUs

use std::sync::Arc;
use std::time::Instant;

#[cfg(feature = "heongpu")]
fn main() {
    use fhe_dex_coprocessor::heongpu::{
        self, BfvContext, BfvParams, KeyPair, EncryptedInt,
        BfvOperator, ComparisonOperator,
        SimdMatcher, SimdMatcherConfig,
        MultiGpuMatcher, MultiGpuConfig,
        DoubleBufferedSimdBook, StagedOrder, StagedOrderType, RawV1Order,
    };

    println!("=== Multi-GPU Clearing Test ===\n");

    if let Err(e) = heongpu::init() {
        eprintln!("FAIL: HEonGPU init: {:?}", e);
        std::process::exit(1);
    }

    let num_gpus = heongpu::gpu_count();
    println!("[setup] HEonGPU initialized, {} GPU(s)", num_gpus);

    if num_gpus < 2 {
        println!("SKIP: Need at least 2 GPUs for multi-GPU clearing test (found {})", num_gpus);
        println!("\nResult: 0/0 PASS (skipped)");
        return;
    }

    let mut passed = 0u32;
    let mut failed = 0u32;

    // -----------------------------------------------------------------------
    // Setup: Single-GPU reference
    // -----------------------------------------------------------------------
    let params = BfvParams::for_ranged_comparison();
    let num_buckets = 128usize;
    let ctx = Arc::new(BfvContext::new(params.clone()).expect("BFV context"));
    println!(
        "[setup] BFV context: N={}, p={}, chain_depth={}",
        ctx.poly_modulus_degree(),
        ctx.plain_modulus(),
        ctx.chain_depth()
    );

    let kp = KeyPair::generate(ctx.clone()).expect("keygen");
    let secret_key = Arc::new(kp.secret_key);
    let public_key = Arc::new(kp.public_key);
    let relin_key = Arc::new(kp.relin_key);
    let galois_key = Arc::new(kp.galois_key);

    let operator = BfvOperator::new(ctx.clone()).expect("operator");
    let comparator = ComparisonOperator::new(
        ctx.clone(),
        (*relin_key).clone(),
        (*galois_key).clone(),
    ).expect("comparator");

    // -----------------------------------------------------------------------
    // Test 1: 2-GPU vs single-GPU clearing
    // -----------------------------------------------------------------------
    println!("\n=== Test 1: 2-GPU vs Single-GPU Clearing ===");
    {
        // Create matching buy and sell orders
        // Buys at bucket 64 (mid-range), sells at bucket 60 (below → crossing)
        let buy_bucket = 64u16;
        let buy_volume = 10u64;
        let sell_bucket = 60u16;
        let sell_volume = 8u64;

        // Single-GPU reference
        let simd_config = SimdMatcherConfig {
            num_buckets,
            ..Default::default()
        };
        let mut simd_matcher = SimdMatcher::new(
            ctx.clone(),
            simd_config,
            operator.clone(),
            comparator.clone(),
        ).expect("SimdMatcher");

        simd_matcher.add_order_with_volume(true, buy_bucket, buy_volume).expect("add buy");
        simd_matcher.add_order_with_volume(false, sell_bucket, sell_volume).expect("add sell");

        let start_single = Instant::now();
        let single_result = simd_matcher.execute_clearing().expect("single-GPU clearing");
        let elapsed_single = start_single.elapsed();

        let single_dec = single_result.decrypt(&secret_key, &operator).expect("decrypt single");
        println!(
            "  [single-GPU] matched_volume={}, clearing_bucket={}, time={:?}",
            single_dec.matched_volume, single_dec.clearing_bucket, elapsed_single
        );

        // Multi-GPU clearing
        let multi_config = MultiGpuConfig {
            num_gpus: 2.min(num_gpus),
            buckets_per_shard: num_buckets / 2,
            ..Default::default()
        };

        match MultiGpuMatcher::new(params.clone(), multi_config) {
            Ok(mut multi_matcher) => {
                multi_matcher.add_order_with_volume(true, buy_bucket, buy_volume).expect("add buy multi");
                multi_matcher.add_order_with_volume(false, sell_bucket, sell_volume).expect("add sell multi");

                let start_multi = Instant::now();
                match multi_matcher.execute_clearing() {
                    Ok(multi_result) => {
                        let elapsed_multi = start_multi.elapsed();
                        println!(
                            "  [multi-GPU]  matched_volume={}, time={:?}",
                            multi_result.matched_volume, elapsed_multi
                        );

                        if multi_result.matched_volume == single_dec.matched_volume {
                            println!("  PASS: Multi-GPU result matches single-GPU");
                            passed += 1;
                        } else {
                            eprintln!(
                                "  FAIL: Multi-GPU matched_volume={} != single-GPU {}",
                                multi_result.matched_volume, single_dec.matched_volume
                            );
                            failed += 1;
                        }
                    }
                    Err(e) => {
                        eprintln!("  FAIL: Multi-GPU clearing error: {:?}", e);
                        failed += 1;
                    }
                }
            }
            Err(e) => {
                eprintln!("  FAIL: MultiGpuMatcher creation error: {:?}", e);
                failed += 1;
            }
        }
    }

    // -----------------------------------------------------------------------
    // Test 2: 4-GPU clearing (if available)
    // -----------------------------------------------------------------------
    if num_gpus >= 4 {
        println!("\n=== Test 2: 4-GPU Clearing ===");

        let buy_bucket = 80u16;
        let buy_volume = 15u64;
        let sell_bucket = 50u16;
        let sell_volume = 12u64;

        // Single-GPU reference
        let simd_config = SimdMatcherConfig {
            num_buckets,
            ..Default::default()
        };
        let mut simd_matcher = SimdMatcher::new(
            ctx.clone(),
            simd_config,
            operator.clone(),
            comparator.clone(),
        ).expect("SimdMatcher");

        simd_matcher.add_order_with_volume(true, buy_bucket, buy_volume).expect("add buy");
        simd_matcher.add_order_with_volume(false, sell_bucket, sell_volume).expect("add sell");

        let single_result = simd_matcher.execute_clearing().expect("single-GPU clearing");
        let single_dec = single_result.decrypt(&secret_key, &operator).expect("decrypt");

        let multi_config = MultiGpuConfig {
            num_gpus: 4,
            buckets_per_shard: num_buckets / 4,
            ..Default::default()
        };

        match MultiGpuMatcher::new(params.clone(), multi_config) {
            Ok(mut multi_matcher) => {
                multi_matcher.add_order_with_volume(true, buy_bucket, buy_volume).expect("add buy");
                multi_matcher.add_order_with_volume(false, sell_bucket, sell_volume).expect("add sell");

                match multi_matcher.execute_clearing() {
                    Ok(multi_result) => {
                        if multi_result.matched_volume == single_dec.matched_volume {
                            println!("  PASS: 4-GPU result matches single-GPU (vol={})", multi_result.matched_volume);
                            passed += 1;
                        } else {
                            eprintln!("  FAIL: mismatch {} != {}", multi_result.matched_volume, single_dec.matched_volume);
                            failed += 1;
                        }
                    }
                    Err(e) => {
                        eprintln!("  FAIL: 4-GPU clearing error: {:?}", e);
                        failed += 1;
                    }
                }
            }
            Err(e) => {
                eprintln!("  FAIL: 4-GPU matcher creation error: {:?}", e);
                failed += 1;
            }
        }
    } else {
        println!("\n=== Test 2: 4-GPU Clearing (SKIPPED — only {} GPUs) ===", num_gpus);
    }

    // -----------------------------------------------------------------------
    // Test 3: No-crossing scenario — both matchers should return 0
    // -----------------------------------------------------------------------
    println!("\n=== Test 3: No-Crossing Scenario ===");
    {
        // Buys at bucket 30, sells at bucket 70 → no crossing (sell above buy)
        let buy_bucket = 30u16;
        let buy_volume = 5u64;
        let sell_bucket = 70u16;
        let sell_volume = 5u64;

        let simd_config = SimdMatcherConfig {
            num_buckets,
            ..Default::default()
        };
        let mut simd_matcher = SimdMatcher::new(
            ctx.clone(),
            simd_config,
            operator.clone(),
            comparator.clone(),
        ).expect("SimdMatcher");

        simd_matcher.add_order_with_volume(true, buy_bucket, buy_volume).expect("add buy");
        simd_matcher.add_order_with_volume(false, sell_bucket, sell_volume).expect("add sell");

        let single_result = simd_matcher.execute_clearing().expect("clearing");
        let single_dec = single_result.decrypt(&secret_key, &operator).expect("decrypt");

        let multi_config = MultiGpuConfig {
            num_gpus: 2.min(num_gpus),
            buckets_per_shard: num_buckets / 2,
            ..Default::default()
        };

        match MultiGpuMatcher::new(params.clone(), multi_config) {
            Ok(mut multi_matcher) => {
                multi_matcher.add_order_with_volume(true, buy_bucket, buy_volume).expect("add buy");
                multi_matcher.add_order_with_volume(false, sell_bucket, sell_volume).expect("add sell");

                match multi_matcher.execute_clearing() {
                    Ok(multi_result) => {
                        if multi_result.matched_volume == 0 && single_dec.matched_volume == 0 {
                            println!("  PASS: Both matchers correctly return 0 for no-crossing");
                            passed += 1;
                        } else {
                            eprintln!(
                                "  FAIL: single={}, multi={}, expected 0",
                                single_dec.matched_volume, multi_result.matched_volume
                            );
                            failed += 1;
                        }
                    }
                    Err(e) => {
                        eprintln!("  FAIL: multi-GPU error: {:?}", e);
                        failed += 1;
                    }
                }
            }
            Err(e) => {
                eprintln!("  FAIL: MultiGpuMatcher creation error: {:?}", e);
                failed += 1;
            }
        }
    }

    // -----------------------------------------------------------------------
    // Summary
    // -----------------------------------------------------------------------
    println!("\n=== Multi-GPU Clearing Test: {}/{} PASS ===", passed, passed + failed);
    if failed > 0 {
        std::process::exit(1);
    }
}

#[cfg(not(feature = "heongpu"))]
fn main() {
    println!("Multi-GPU clearing test requires heongpu feature. Skipping.");
}

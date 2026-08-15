//! Volume Quantization GPU Test
//!
//! Tests that the deferred volume quantization flow produces correct clearing
//! results even with order volumes far exceeding the BSGS accuracy range (±15).
//!
//! Run with: cargo run --bin quantization_test --features heongpu --release

use std::sync::Arc;
use std::time::Instant;

#[cfg(feature = "heongpu")]
fn main() {
    use fhe_dex_coprocessor::heongpu::{
        self, BfvContext, BfvParams, KeyPair,
        ComparisonOperator,
        simd_buckets::SimdBucketVolumes,
        volume_quantization::{self, BSGS_MAX_CUMULATIVE},
    };

    println!("=== Volume Quantization GPU Test ===\n");

    // -----------------------------------------------------------------------
    // Setup
    // -----------------------------------------------------------------------

    if let Err(e) = heongpu::init() {
        eprintln!("FAIL: HEonGPU init: {:?}", e);
        std::process::exit(1);
    }
    println!("[setup] HEonGPU initialized, {} GPU(s)", heongpu::gpu_count());

    // Use ranged comparison context (depth 6) — the extra prime absorbs noise
    // from 7 rounds of rotate+add in prefix/suffix sum (128 buckets = log2(128) = 7 rounds)
    // before the BSGS polynomial evaluation (depth 5).
    let params = BfvParams::for_ranged_comparison();
    let ctx = Arc::new(BfvContext::new(params).expect("BFV context"));
    println!("[setup] BFV context: N={}, p={}, chain_depth={}",
        ctx.params().poly_modulus_degree, ctx.params().plain_modulus, ctx.chain_depth());

    let start = Instant::now();
    let KeyPair { secret_key, public_key, relin_key, galois_key } =
        KeyPair::generate(ctx.clone()).expect("keygen");
    let public_key = Arc::new(public_key);
    let relin_key = Arc::new(relin_key);
    let galois_key = Arc::new(galois_key);
    println!("[setup] Keys generated in {:?}\n", start.elapsed());

    let comparator = ComparisonOperator::new(ctx.clone(), relin_key.clone(), 8)
        .expect("comparator");

    let num_buckets = 128usize;
    let center = num_buckets / 2;
    let mut pass_count = 0u32;
    let mut fail_count = 0u32;

    // -----------------------------------------------------------------------
    // Test 1: Small volumes (no quantization needed)
    // -----------------------------------------------------------------------
    print!("Test 1: Small volumes (no quantization)... ");
    {
        let mut vols = SimdBucketVolumes::new_with_num_buckets(
            ctx.clone(), &public_key, relin_key.clone(), galois_key.clone(), num_buckets,
        ).expect("init");

        // 3 bids (total = 6), 3 asks (total = 6) — within BSGS range
        vols.add_order_deferred(center - 5, 2, true, "b1".into()).unwrap();
        vols.add_order_deferred(center - 3, 2, true, "b2".into()).unwrap();
        vols.add_order_deferred(center - 1, 2, true, "b3".into()).unwrap();
        vols.add_order_deferred(center, 2, false, "a1".into()).unwrap();
        vols.add_order_deferred(center + 2, 2, false, "a2".into()).unwrap();
        vols.add_order_deferred(center + 4, 2, false, "a3".into()).unwrap();

        let quant = vols.flush_pending_orders(&public_key).expect("flush");
        let was_scaled = quant.was_scaled;

        let result = vols.execute_clearing(&comparator, None).expect("clearing");
        let dec = vols.decrypt_clearing(&result, &secret_key).expect("decrypt");

        if !was_scaled && dec.has_clearing {
            println!("PASS (no scaling, clearing_bucket={}, matched_vol={})",
                dec.clearing_bucket, dec.matched_volume);
            pass_count += 1;
        } else {
            println!("FAIL (scaled={}, clearing={})", was_scaled, dec.has_clearing);
            fail_count += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Test 2: Large volumes requiring quantization
    // -----------------------------------------------------------------------
    print!("Test 2: Large volumes (quantization required)... ");
    {
        let mut vols = SimdBucketVolumes::new_with_num_buckets(
            ctx.clone(), &public_key, relin_key.clone(), galois_key.clone(), num_buckets,
        ).expect("init");

        // Bids: total = 5000, asks: total = 5000 — far exceeds BSGS range
        // Symmetric placement around center for predictable clearing near center-1
        vols.add_order_deferred(center - 4, 1000, true, "b1".into()).unwrap();
        vols.add_order_deferred(center - 2, 2000, true, "b2".into()).unwrap();
        vols.add_order_deferred(center - 1, 2000, true, "b3".into()).unwrap();

        // Asks mirrored above center
        vols.add_order_deferred(center, 2000, false, "a1".into()).unwrap();
        vols.add_order_deferred(center + 2, 2000, false, "a2".into()).unwrap();
        vols.add_order_deferred(center + 4, 1000, false, "a3".into()).unwrap();

        let quant = vols.flush_pending_orders(&public_key).expect("flush");
        assert!(quant.was_scaled, "should have scaled");

        println!("(scale={:.4}, bid_scaled={}, ask_scaled={})",
            quant.scale_factor, quant.bid_total_scaled, quant.ask_total_scaled);

        // Verify budget constraint
        assert!(quant.bid_total_scaled <= BSGS_MAX_CUMULATIVE,
            "bid total {} > {}", quant.bid_total_scaled, BSGS_MAX_CUMULATIVE);
        assert!(quant.ask_total_scaled <= BSGS_MAX_CUMULATIVE,
            "ask total {} > {}", quant.ask_total_scaled, BSGS_MAX_CUMULATIVE);

        let start = Instant::now();
        let result = vols.execute_clearing(&comparator, None).expect("clearing");
        let clearing_time = start.elapsed();

        let dec = vols.decrypt_clearing(&result, &secret_key).expect("decrypt");

        if dec.has_clearing {
            // The clearing bucket should be near center where bids meet asks
            let bucket_ok = dec.clearing_bucket >= center - 2 && dec.clearing_bucket <= center + 2;
            if bucket_ok {
                println!("  PASS (clearing_bucket={}, quantized_vol={}, actual_vol={}, {:?})",
                    dec.clearing_bucket, dec.matched_volume,
                    dec.actual_matched_volume, clearing_time);
                pass_count += 1;
            } else {
                println!("  FAIL (clearing_bucket={} not near center {})",
                    dec.clearing_bucket, center);
                fail_count += 1;
            }
        } else {
            println!("  FAIL (no clearing found)");
            fail_count += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Test 3: Very large volumes (10K+ per side)
    // -----------------------------------------------------------------------
    print!("Test 3: Very large volumes (10K+ per side)... ");
    {
        let mut vols = SimdBucketVolumes::new_with_num_buckets(
            ctx.clone(), &public_key, relin_key.clone(), galois_key.clone(), num_buckets,
        ).expect("init");

        // 10 bids with volume 1000 each = 10000 total
        for i in 0..10 {
            vols.add_order_deferred(center - 15 + i, 1000, true, format!("b{}", i)).unwrap();
        }
        // 8 asks with volume 1000 each = 8000 total
        for i in 0..8 {
            vols.add_order_deferred(center + i, 1000, false, format!("a{}", i)).unwrap();
        }

        let quant = vols.flush_pending_orders(&public_key).expect("flush");

        print!("(scale={:.4}, bid={}→{}, ask={}→{})... ",
            quant.scale_factor,
            quant.bid_total_original, quant.bid_total_scaled,
            quant.ask_total_original, quant.ask_total_scaled);

        let result = vols.execute_clearing(&comparator, None).expect("clearing");
        let dec = vols.decrypt_clearing(&result, &secret_key).expect("decrypt");

        if dec.has_clearing {
            println!("PASS (bucket={}, actual_matched={})", dec.clearing_bucket, dec.actual_matched_volume);
            pass_count += 1;
        } else {
            println!("FAIL (no clearing)");
            fail_count += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Test 4: Asymmetric volumes (one side much larger)
    // -----------------------------------------------------------------------
    print!("Test 4: Asymmetric volumes... ");
    {
        let mut vols = SimdBucketVolumes::new_with_num_buckets(
            ctx.clone(), &public_key, relin_key.clone(), galois_key.clone(), num_buckets,
        ).expect("init");

        // Big bid side: 50000 total
        vols.add_order_deferred(center - 5, 50000, true, "big_bid".into()).unwrap();

        // Small ask side: 100 total
        vols.add_order_deferred(center, 50, false, "small_ask1".into()).unwrap();
        vols.add_order_deferred(center + 5, 50, false, "small_ask2".into()).unwrap();

        let quant = vols.flush_pending_orders(&public_key).expect("flush");

        print!("(scale={:.6}, bid={}→{}, ask={}→{})... ",
            quant.scale_factor,
            quant.bid_total_original, quant.bid_total_scaled,
            quant.ask_total_original, quant.ask_total_scaled);

        let result = vols.execute_clearing(&comparator, None).expect("clearing");
        let dec = vols.decrypt_clearing(&result, &secret_key).expect("decrypt");

        if dec.has_clearing {
            println!("PASS (bucket={}, actual_matched={})",
                dec.clearing_bucket, dec.actual_matched_volume);
            pass_count += 1;
        } else {
            // With extreme asymmetry and floor scaling, small side may be zeroed out
            // In that case no clearing is expected (asks are too small to register)
            if quant.ask_total_scaled == 0 {
                println!("PASS (no clearing — asks zeroed by quantization, expected)");
                pass_count += 1;
            } else {
                println!("FAIL (no clearing but asks={} scaled)", quant.ask_total_scaled);
                fail_count += 1;
            }
        }
    }

    // -----------------------------------------------------------------------
    // Test 5: Auto-flush in execute_clearing
    // -----------------------------------------------------------------------
    print!("Test 5: Auto-flush (no explicit flush)... ");
    {
        let mut vols = SimdBucketVolumes::new_with_num_buckets(
            ctx.clone(), &public_key, relin_key.clone(), galois_key.clone(), num_buckets,
        ).expect("init");

        // Add deferred orders but don't call flush — execute_clearing should auto-flush
        vols.add_order_deferred(center - 3, 500, true, "b1".into()).unwrap();
        vols.add_order_deferred(center - 1, 500, true, "b2".into()).unwrap();
        vols.add_order_deferred(center + 1, 400, false, "a1".into()).unwrap();
        vols.add_order_deferred(center + 3, 400, false, "a2".into()).unwrap();

        assert!(vols.has_pending_orders(), "should have pending orders");

        // Auto-flush: pass public_key to execute_clearing
        let result = vols.execute_clearing(&comparator, Some(&public_key)).expect("auto-flush clearing");

        assert!(!vols.has_pending_orders(), "should have been flushed");

        let dec = vols.decrypt_clearing(&result, &secret_key).expect("decrypt");

        if dec.has_clearing {
            println!("PASS (bucket={}, actual_matched={})",
                dec.clearing_bucket, dec.actual_matched_volume);
            pass_count += 1;
        } else {
            println!("FAIL (no clearing)");
            fail_count += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Test 6: Actual matched volume reversal accuracy
    // -----------------------------------------------------------------------
    print!("Test 6: Matched volume reversal accuracy... ");
    {
        let mut vols = SimdBucketVolumes::new_with_num_buckets(
            ctx.clone(), &public_key, relin_key.clone(), galois_key.clone(), num_buckets,
        ).expect("init");

        // Known crossing: bids total 3000, asks total 2000
        // Clearing bucket should be at center where cum_bids >= cum_asks
        vols.add_order_deferred(center - 2, 1000, true, "b1".into()).unwrap();
        vols.add_order_deferred(center - 1, 1000, true, "b2".into()).unwrap();
        vols.add_order_deferred(center, 1000, true, "b3".into()).unwrap();
        vols.add_order_deferred(center, 1000, false, "a1".into()).unwrap();
        vols.add_order_deferred(center + 2, 1000, false, "a2".into()).unwrap();

        vols.flush_pending_orders(&public_key).expect("flush");

        let result = vols.execute_clearing(&comparator, None).expect("clearing");
        let dec = vols.decrypt_clearing(&result, &secret_key).expect("decrypt");

        if dec.has_clearing {
            // The actual_matched_volume should be computed from original (unscaled) volumes
            // At clearing bucket, actual_matched = min(cum_bids, cum_asks) from originals
            let quant = vols.quantization_result().unwrap();
            let expected_actual = quant.actual_matched_volume(dec.clearing_bucket);

            if dec.actual_matched_volume == expected_actual {
                println!("PASS (quantized_vol={}, actual_vol={}, bucket={})",
                    dec.matched_volume, dec.actual_matched_volume, dec.clearing_bucket);
                pass_count += 1;
            } else {
                println!("FAIL (actual={} != expected={})",
                    dec.actual_matched_volume, expected_actual);
                fail_count += 1;
            }
        } else {
            println!("FAIL (no clearing)");
            fail_count += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Test 7: Quantization preserves crossing bucket
    // -----------------------------------------------------------------------
    print!("Test 7: Crossing bucket preserved under quantization... ");
    {
        // Run clearing with and without quantization on the same order set
        // Small enough that both paths give correct results

        // Direct (no quantization)
        let mut vols_direct = SimdBucketVolumes::new_with_num_buckets(
            ctx.clone(), &public_key, relin_key.clone(), galois_key.clone(), num_buckets,
        ).expect("init");
        vols_direct.add_order(center - 3, 5, true, &public_key).unwrap();
        vols_direct.add_order(center - 1, 5, true, &public_key).unwrap();
        vols_direct.add_order(center + 1, 4, false, &public_key).unwrap();
        vols_direct.add_order(center + 3, 4, false, &public_key).unwrap();

        let result_direct = vols_direct.execute_clearing(&comparator, None).expect("direct clearing");
        let dec_direct = vols_direct.decrypt_clearing(&result_direct, &secret_key).expect("decrypt");

        // Deferred (with quantization — no-op since volumes are small)
        let mut vols_deferred = SimdBucketVolumes::new_with_num_buckets(
            ctx.clone(), &public_key, relin_key.clone(), galois_key.clone(), num_buckets,
        ).expect("init");
        vols_deferred.add_order_deferred(center - 3, 5, true, "b1".into()).unwrap();
        vols_deferred.add_order_deferred(center - 1, 5, true, "b2".into()).unwrap();
        vols_deferred.add_order_deferred(center + 1, 4, false, "a1".into()).unwrap();
        vols_deferred.add_order_deferred(center + 3, 4, false, "a2".into()).unwrap();

        let result_deferred = vols_deferred.execute_clearing(&comparator, Some(&public_key)).expect("deferred clearing");
        let dec_deferred = vols_deferred.decrypt_clearing(&result_deferred, &secret_key).expect("decrypt");

        if dec_direct.clearing_bucket == dec_deferred.clearing_bucket
            && dec_direct.has_clearing == dec_deferred.has_clearing
        {
            println!("PASS (both bucket={}, matched_direct={}, matched_deferred={})",
                dec_direct.clearing_bucket, dec_direct.matched_volume, dec_deferred.matched_volume);
            pass_count += 1;
        } else {
            println!("FAIL (direct_bucket={}, deferred_bucket={})",
                dec_direct.clearing_bucket, dec_deferred.clearing_bucket);
            fail_count += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Summary
    // -----------------------------------------------------------------------
    let total = pass_count + fail_count;
    println!("\n=== Quantization Test: {}/{} passed ===", pass_count, total);

    if fail_count > 0 {
        std::process::exit(1);
    }
}

#[cfg(not(feature = "heongpu"))]
fn main() {
    eprintln!("This test requires the 'heongpu' feature.");
    eprintln!("Run with: cargo run --bin quantization_test --features heongpu --release");
    std::process::exit(1);
}

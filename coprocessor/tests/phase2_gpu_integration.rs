//! Phase 2 GPU Integration Test
//!
//! End-to-end correctness test for the encrypted resting book pipeline.
//! Encrypts plaintext test data, runs encrypted operations, decrypts results,
//! and verifies they match plaintext reference implementations.
//!
//! Run with: cargo run --bin phase2_gpu_integration --release
//!
//! Tests:
//! 1. EncryptedOps: ge, le, min, select, sub, and, zero
//! 2. SIMD broadcast: replicate value to all slots
//! 3. SIMD crossing lookup: find matching levels
//! 4. Full oblivious match: encrypt → match → decrypt → verify

use std::sync::Arc;
use std::time::Instant;

#[cfg(feature = "heongpu")]
fn main() {
    use fhe_dex_coprocessor::heongpu::{
        self, BfvContext, BfvParams, KeyPair,
        EncryptedInt, EncryptedBool,
        EncryptedOps, EncryptedLevelLookup, ObliviousOps,
        PlaintextLevelLookup, PlaintextObliviousMatch, PlaintextOps,
        BroadcastPipeline, EncryptedObliviousMatch,
    };
    use fhe_dex_coprocessor::heongpu::resting_book::{
        PlaintextPriceLevel, RestingBookConfig,
    };

    println!("=== Phase 2 GPU Integration Test ===\n");

    // -----------------------------------------------------------------------
    // Setup
    // -----------------------------------------------------------------------

    if let Err(e) = heongpu::init() {
        eprintln!("FAIL: HEonGPU init: {:?}", e);
        eprintln!("Make sure libheongpu_bfv_wrapper.so is installed.");
        std::process::exit(1);
    }
    println!("[setup] HEonGPU initialized, {} GPU(s)", heongpu::gpu_count());

    // Use comparison context (N=16384, depth 5) to leave room for post-comparison
    // ops like select/min (Chebyshev uses depth 3, leaving 2 for follow-up MULs).
    let params = BfvParams::for_comparison();
    let poly_degree = params.poly_modulus_degree;
    let plain_mod = params.plain_modulus;
    let ctx = Arc::new(BfvContext::new(params).expect("BFV context"));
    println!("[setup] BFV context: N={}, p={}, chain_depth={}", poly_degree, plain_mod, ctx.chain_depth());

    let start = Instant::now();
    let KeyPair { secret_key, public_key, relin_key, galois_key } =
        KeyPair::generate(ctx.clone()).expect("keygen");
    println!("[setup] Keys generated in {:?}", start.elapsed());

    let relin_key = Arc::new(relin_key);
    let galois_key = Arc::new(galois_key);
    let num_streams = 8;

    let config = RestingBookConfig {
        max_levels: 16,
        max_depth: 8,
        ..Default::default()
    };

    let mut passed = 0u32;
    let mut failed = 0u32;

    // -----------------------------------------------------------------------
    // Test 0: SIMD encode/decode round-trip
    // -----------------------------------------------------------------------
    println!("\n=== Test 0: SIMD Encode/Decode Round-Trip ===");
    {
        let values = vec![10u64, 11, 12, 13, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let enc = EncryptedInt::encrypt(&public_key, &values).expect("encrypt SIMD");
        let dec = enc.decrypt(&secret_key).expect("decrypt SIMD");

        let ok = dec.len() >= 4 && dec[0] == 10 && dec[1] == 11 && dec[2] == 12 && dec[3] == 13;
        if ok {
            println!("  PASS: encrypt([10,11,12,13,...]) → decrypt = [{},{},{},{},...]",
                dec[0], dec[1], dec[2], dec[3]);
            passed += 1;
        } else {
            println!("  FAIL: encrypt([10,11,12,13,...]) → decrypt = {:?}", &dec[..dec.len().min(8)]);
            failed += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Test 1: EncryptedOps — comparison operations
    // -----------------------------------------------------------------------
    println!("\n=== Test 1: EncryptedOps (ge, le, min, select, sub, and) ===");
    {
        let ops = EncryptedOps::new(
            ctx.clone(), relin_key.clone(), galois_key.clone(), &public_key, num_streams,
        ).expect("EncryptedOps");

        // Test with differences ≤ 3 (within Chebyshev degree-6 exact range).
        // The polynomial is exact at interpolation points: f(d)=1 for d∈{0,1,2,3},
        // f(d)=0 for d∈{p-3,p-2,p-1}. Larger differences may oscillate.
        let test_pairs: Vec<(u64, u64, &str)> = vec![
            (5, 3, "5 vs 3 (diff=2)"),
            (3, 5, "3 vs 5 (diff=2, reversed)"),
            (10, 10, "10 vs 10 (equal)"),
            (1, 0, "1 vs 0 (diff=1)"),
            (0, 0, "0 vs 0 (both zero)"),
            (100, 97, "100 vs 97 (diff=3)"),
            (97, 100, "97 vs 100 (diff=3, reversed)"),
        ];

        for (a_val, b_val, desc) in &test_pairs {
            let a = EncryptedInt::encrypt_single(&public_key, *a_val).expect("encrypt a");
            let b = EncryptedInt::encrypt_single(&public_key, *b_val).expect("encrypt b");
            let start = Instant::now();

            // ge
            let ge_result = ops.ge(&a, &b).expect("ge");
            let ge_dec = ge_result.as_int().decrypt(&secret_key).expect("decrypt ge")[0];
            let ge_expected = if a_val >= b_val { 1 } else { 0 };

            // le
            let le_result = ops.le(&a, &b).expect("le");
            let le_dec = le_result.as_int().decrypt(&secret_key).expect("decrypt le")[0];
            let le_expected = if a_val <= b_val { 1 } else { 0 };

            // min
            let min_result = ops.min(&a, &b).expect("min");
            let min_dec = min_result.decrypt(&secret_key).expect("decrypt min")[0];
            let min_expected = (*a_val).min(*b_val);

            // sub
            let sub_result = ops.sub(&a, &b).expect("sub");
            let sub_dec = sub_result.decrypt(&secret_key).expect("decrypt sub")[0];
            let sub_expected = if *a_val >= *b_val {
                a_val - b_val
            } else {
                // Modular: a - b + p
                plain_mod - (b_val - a_val)
            };

            let elapsed = start.elapsed();
            let ok = ge_dec == ge_expected && le_dec == le_expected
                && min_dec == min_expected && sub_dec == sub_expected;

            if ok {
                println!("  PASS: {} ({:?})", desc, elapsed);
                passed += 1;
            } else {
                println!("  FAIL: {} ({:?})", desc, elapsed);
                println!("    ge: got={} expected={}", ge_dec, ge_expected);
                println!("    le: got={} expected={}", le_dec, le_expected);
                println!("    min: got={} expected={}", min_dec, min_expected);
                println!("    sub: got={} expected={}", sub_dec, sub_expected);
                failed += 1;
            }
        }

        // Test boolean AND
        println!("\n  -- Boolean AND --");
        let enc_true = EncryptedBool::from_encrypted_int(
            EncryptedInt::encrypt_single(&public_key, 1).expect("enc 1")
        );
        let enc_false = EncryptedBool::from_encrypted_int(
            EncryptedInt::encrypt_single(&public_key, 0).expect("enc 0")
        );

        let and_tt = ops.and(&enc_true, &enc_true).expect("and T,T");
        let and_tf = ops.and(&enc_true, &enc_false).expect("and T,F");
        let and_ff = ops.and(&enc_false, &enc_false).expect("and F,F");

        let and_tt_dec = and_tt.as_int().decrypt(&secret_key).expect("dec")[0];
        let and_tf_dec = and_tf.as_int().decrypt(&secret_key).expect("dec")[0];
        let and_ff_dec = and_ff.as_int().decrypt(&secret_key).expect("dec")[0];

        if and_tt_dec == 1 && and_tf_dec == 0 && and_ff_dec == 0 {
            println!("  PASS: AND truth table correct");
            passed += 1;
        } else {
            println!("  FAIL: AND truth table: T&T={} T&F={} F&F={}", and_tt_dec, and_tf_dec, and_ff_dec);
            failed += 1;
        }

        // Test zero
        let zero = ops.zero().expect("zero");
        let zero_dec = zero.decrypt(&secret_key).expect("dec zero")[0];
        if zero_dec == 0 {
            println!("  PASS: zero() = 0");
            passed += 1;
        } else {
            println!("  FAIL: zero() = {} (expected 0)", zero_dec);
            failed += 1;
        }

        // Test select
        println!("\n  -- Select --");
        let val_a = EncryptedInt::encrypt_single(&public_key, 42).expect("enc 42");
        let val_b = EncryptedInt::encrypt_single(&public_key, 99).expect("enc 99");

        let sel_true = ops.select(&enc_true, &val_a, &val_b).expect("select true");
        let sel_false = ops.select(&enc_false, &val_a, &val_b).expect("select false");

        let sel_true_dec = sel_true.decrypt(&secret_key).expect("dec")[0];
        let sel_false_dec = sel_false.decrypt(&secret_key).expect("dec")[0];

        if sel_true_dec == 42 && sel_false_dec == 99 {
            println!("  PASS: select(T, 42, 99) = 42, select(F, 42, 99) = 99");
            passed += 1;
        } else {
            println!("  FAIL: select(T)={} select(F)={}", sel_true_dec, sel_false_dec);
            failed += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Test 2: SIMD Broadcast
    // -----------------------------------------------------------------------
    println!("\n=== Test 2: SIMD Broadcast ===");
    {
        let lookup = EncryptedLevelLookup::new(
            ctx.clone(), relin_key.clone(), galois_key.clone(), config.clone(), num_streams,
        ).expect("EncryptedLevelLookup");

        // Encrypt value 42 in slot 0
        let value = EncryptedInt::encrypt_single(&public_key, 42).expect("encrypt 42");

        let start = Instant::now();
        let broadcast = lookup.broadcast(&value).expect("broadcast");
        let elapsed = start.elapsed();

        let decrypted = broadcast.decrypt(&secret_key).expect("decrypt broadcast");
        let rounds = lookup.broadcast_pipeline().num_rounds();

        println!("  [diag] broadcast slot_count={}, decrypted.len()={}", broadcast.slot_count(), decrypted.len());
        println!("  [diag] first 16 slots: {:?}", &decrypted[..decrypted.len().min(16)]);

        // Check first num_levels slots all contain 42
        // broadcast() now returns with slot_count = num_levels, so decrypt returns enough values
        let check_count = config.max_levels.min(decrypted.len());
        let all_42 = decrypted.iter().take(check_count).all(|&v| v == 42);
        if all_42 && check_count == config.max_levels {
            println!("  PASS: broadcast(42) → {} slots all 42 ({} rounds, {:?})",
                config.max_levels, rounds, elapsed);
            passed += 1;
        } else {
            let mismatches: Vec<_> = decrypted.iter().take(check_count)
                .enumerate()
                .filter(|(_, &v)| v != 42)
                .collect();
            println!("  FAIL: checked {} slots, {} mismatched: {:?}",
                check_count, mismatches.len(), &mismatches[..5.min(mismatches.len())]);
            failed += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Test 3: SIMD Crossing Lookup
    // -----------------------------------------------------------------------
    println!("\n=== Test 3: SIMD Crossing Lookup ===");
    {
        let lookup = EncryptedLevelLookup::new(
            ctx.clone(), relin_key.clone(), galois_key.clone(), config.clone(), num_streams,
        ).expect("EncryptedLevelLookup");

        // Use prices with small differences (≤ 3) for Chebyshev accuracy.
        // Asks at 10, 11, 12, 13 — buy @ 12 should cross 10, 11, 12 (diff ≤ 2).
        let levels = vec![
            PlaintextPriceLevel { price: 10, bid_volume: 0, ask_volume: 50, is_active: true },
            PlaintextPriceLevel { price: 11, bid_volume: 0, ask_volume: 30, is_active: true },
            PlaintextPriceLevel { price: 12, bid_volume: 0, ask_volume: 80, is_active: true },
            PlaintextPriceLevel { price: 13, bid_volume: 0, ask_volume: 40, is_active: true },
        ];

        // Pack prices and active flags into SIMD slots
        let max_slots = config.max_levels;
        let mut prices_plain = vec![0u64; max_slots];
        let mut active_plain = vec![0u64; max_slots];
        for (i, level) in levels.iter().enumerate() {
            prices_plain[i] = level.price;
            active_plain[i] = if level.is_active { 1 } else { 0 };
        }

        let prices_enc = EncryptedInt::encrypt(&public_key, &prices_plain).expect("encrypt prices");
        let active_enc = EncryptedInt::encrypt(&public_key, &active_plain).expect("encrypt active");

        // Buy @ 12: should cross 10, 11, 12 (diffs: 2, 1, 0 — all ≤ 3)
        // Should NOT cross 13 (diff = -1, i.e. p-1 in modular, which maps to 0)
        let target = EncryptedInt::encrypt_single(&public_key, 12).expect("encrypt target");

        let start = Instant::now();
        let crossing = lookup.lookup_crossing(&prices_enc, &active_enc, &target, true)
            .expect("lookup_crossing");
        let elapsed = start.elapsed();

        let crossing_dec = crossing.as_int().decrypt(&secret_key).expect("decrypt crossing");
        println!("  [diag] crossing slot_count={}, raw values: {:?}",
            crossing.as_int().slot_count(),
            &crossing_dec[..crossing_dec.len().min(8)]);

        let flags: Vec<bool> = crossing_dec.iter().take(levels.len())
            .map(|&v| v == 1)
            .collect();

        // Plaintext reference
        let pt_lookup = PlaintextLevelLookup::new(config.clone());
        let pt_result = pt_lookup.lookup_crossing(&levels, 12, true);

        let match_count = flags.iter().filter(|&&f| f).count();
        let expected_count = pt_result.match_flags.iter().take(levels.len()).filter(|&&f| f).count();

        if match_count == expected_count {
            println!("  PASS: buy@12 → {} crossings (expected {}) {:?}",
                match_count, expected_count, elapsed);
            passed += 1;
        } else {
            println!("  FAIL: buy@12 → {} crossings (expected {}) {:?}",
                match_count, expected_count, elapsed);
            println!("    encrypted: {:?}", flags);
            println!("    plaintext: {:?}", &pt_result.match_flags[..levels.len()]);
            failed += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Test 4: BSGS Wide-Range Comparison
    // -----------------------------------------------------------------------
    println!("\n=== Test 4: BSGS Wide-Range Comparison (|diff| ≤ 15) ===");
    {
        let comparator = fhe_dex_coprocessor::heongpu::ComparisonOperator::new(
            ctx.clone(), relin_key.clone(), num_streams,
        ).expect("ComparisonOperator for BSGS");

        // Test BSGS with differences up to 15 (the exact range for degree-30, k=16)
        let bsgs_pairs: Vec<(u64, u64, bool, &str)> = vec![
            (50, 35,  true,  "50 >= 35 (diff=15, at boundary)"),
            (35, 50,  false, "35 >= 50 (diff=15, reversed)"),
            (100, 88, true,  "100 >= 88 (diff=12)"),
            (88, 100, false, "88 >= 100 (diff=12, reversed)"),
            (42, 42,  true,  "42 >= 42 (equal)"),
            (10, 0,   true,  "10 >= 0 (diff=10)"),
            (0, 10,   false, "0 >= 10 (diff=10, reversed)"),
            (55, 50,  true,  "55 >= 50 (diff=5)"),
            (50, 55,  false, "50 >= 55 (diff=5, reversed)"),
        ];

        let mut bsgs_passed = 0u32;
        for (a_val, b_val, expected, desc) in &bsgs_pairs {
            let a = EncryptedInt::encrypt_single(&public_key, *a_val).expect("encrypt a");
            let b = EncryptedInt::encrypt_single(&public_key, *b_val).expect("encrypt b");

            let start = Instant::now();
            let result = comparator.ge_bsgs(&a, &b).expect("ge_bsgs");
            let elapsed = start.elapsed();

            let dec = result.as_int().decrypt(&secret_key).expect("decrypt")[0];
            let expected_val = if *expected { 1u64 } else { 0u64 };

            if dec == expected_val {
                println!("  PASS: {} ({:?})", desc, elapsed);
                bsgs_passed += 1;
            } else {
                println!("  FAIL: {} — got {}, expected {} ({:?})", desc, dec, expected_val, elapsed);
            }
        }

        if bsgs_passed == bsgs_pairs.len() as u32 {
            println!("  All {} BSGS tests passed!", bsgs_pairs.len());
            passed += 1;
        } else {
            println!("  {}/{} BSGS tests passed", bsgs_passed, bsgs_pairs.len());
            failed += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Test 5: Full E2E Oblivious Match
    // -----------------------------------------------------------------------
    println!("\n=== Test 5: Full E2E Oblivious Match ===");
    {
        let match_config = RestingBookConfig {
            max_levels: 16,
            max_depth: 8,
            ..Default::default()
        };

        let matcher = EncryptedObliviousMatch::new(
            ctx.clone(), relin_key.clone(), galois_key.clone(),
            match_config.clone(), num_streams,
        ).expect("EncryptedObliviousMatch");

        // Build a resting book: 4 ask levels sorted by price
        // Prices use small differences (≤ 3) for Chebyshev accuracy in crossing lookup
        let levels = vec![
            PlaintextPriceLevel { price: 10, bid_volume: 0, ask_volume: 50, is_active: true },
            PlaintextPriceLevel { price: 11, bid_volume: 0, ask_volume: 30, is_active: true },
            PlaintextPriceLevel { price: 12, bid_volume: 0, ask_volume: 80, is_active: true },
            PlaintextPriceLevel { price: 13, bid_volume: 0, ask_volume: 40, is_active: true },
        ];

        let max_slots = match_config.max_levels;
        let mut prices_plain = vec![0u64; max_slots];
        let mut volumes_plain = vec![0u64; max_slots];
        let mut active_plain = vec![0u64; max_slots];
        for (i, level) in levels.iter().enumerate() {
            prices_plain[i] = level.price;
            volumes_plain[i] = level.ask_volume;
            active_plain[i] = if level.is_active { 1 } else { 0 };
        }

        let prices_enc = EncryptedInt::encrypt(&public_key, &prices_plain).expect("encrypt prices");
        let volumes_enc = EncryptedInt::encrypt(&public_key, &volumes_plain).expect("encrypt volumes");
        let active_enc = EncryptedInt::encrypt(&public_key, &active_plain).expect("encrypt active");

        // Incoming buy @ 12 with volume 200
        let incoming_price = EncryptedInt::encrypt_single(&public_key, 12).expect("encrypt price");

        let start = Instant::now();
        let result = matcher.match_incoming(
            &prices_enc, &volumes_enc, &active_enc, &incoming_price, true,
        ).expect("match_incoming");
        let elapsed = start.elapsed();

        // Decrypt results
        let crossing_dec = result.crossing_flags.as_int().decrypt(&secret_key).expect("decrypt flags");
        let volumes_dec = result.eligible_volumes.decrypt(&secret_key).expect("decrypt volumes");
        let total_dec = result.total_crossing_volume.decrypt(&secret_key).expect("decrypt total");

        println!("  [diag] crossing flags: {:?}", &crossing_dec[..crossing_dec.len().min(8)]);
        println!("  [diag] eligible vols:  {:?}", &volumes_dec[..volumes_dec.len().min(8)]);
        println!("  [diag] total crossing: {}", total_dec[0]);
        println!("  [diag] elapsed:        {:?}", elapsed);

        // Plaintext reference: buy @ 12 crosses levels at 10, 11, 12 → volumes 50+30+80 = 160
        let pt_lookup = PlaintextLevelLookup::new(match_config.clone());
        let pt_result = pt_lookup.lookup_crossing(&levels, 12, true);
        let expected_flags: Vec<bool> = pt_result.match_flags.iter().take(levels.len()).copied().collect();
        let expected_total: u64 = levels.iter().enumerate()
            .filter(|(i, _)| expected_flags.get(*i).copied().unwrap_or(false))
            .map(|(_, l)| l.ask_volume)
            .sum();

        let actual_flags: Vec<bool> = crossing_dec.iter().take(levels.len()).map(|&v| v == 1).collect();
        let flags_ok = actual_flags == expected_flags;
        let total_ok = total_dec[0] == expected_total;

        if flags_ok && total_ok {
            println!("  PASS: buy@12 → flags={:?}, total={} (expected {}) {:?}",
                actual_flags, total_dec[0], expected_total, elapsed);
            passed += 1;
        } else {
            println!("  FAIL: buy@12");
            println!("    flags:    got {:?}, expected {:?}", actual_flags, expected_flags);
            println!("    total:    got {}, expected {}", total_dec[0], expected_total);
            failed += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Test 6: Multi-Order Pipeline (encrypt → match → decrypt → update → re-encrypt)
    // -----------------------------------------------------------------------
    println!("\n=== Test 6: Multi-Order Pipeline ===");
    {
        let match_config = RestingBookConfig {
            max_levels: 16,
            max_depth: 8,
            ..Default::default()
        };
        let max_slots = match_config.max_levels;

        let matcher = EncryptedObliviousMatch::new(
            ctx.clone(), relin_key.clone(), galois_key.clone(),
            match_config.clone(), num_streams,
        ).expect("EncryptedObliviousMatch");

        // Initial resting book state (ask side)
        let mut prices  = vec![0u64; max_slots];
        let mut volumes = vec![0u64; max_slots];
        let mut active  = vec![0u64; max_slots];
        prices[0] = 10; volumes[0] = 50; active[0] = 1;
        prices[1] = 11; volumes[1] = 30; active[1] = 1;
        prices[2] = 12; volumes[2] = 80; active[2] = 1;
        prices[3] = 13; volumes[3] = 40; active[3] = 1;

        let mut all_ok = true;

        // --- Order 1: buy @ 11, vol 60 ---
        // Crosses levels 0 (price 10) and 1 (price 11) → eligible 50 + 30 = 80
        println!("  Order 1: buy@11 vol=60");
        {
            let prices_enc = EncryptedInt::encrypt(&public_key, &prices).expect("enc");
            let volumes_enc = EncryptedInt::encrypt(&public_key, &volumes).expect("enc");
            let active_enc = EncryptedInt::encrypt(&public_key, &active).expect("enc");
            let incoming = EncryptedInt::encrypt_single(&public_key, 11).expect("enc");

            let result = matcher.match_incoming(
                &prices_enc, &volumes_enc, &active_enc, &incoming, true,
            ).expect("match");

            let flags_dec = result.crossing_flags.as_int().decrypt(&secret_key).expect("dec");
            let vols_dec = result.eligible_volumes.decrypt(&secret_key).expect("dec");
            let total_dec = result.total_crossing_volume.decrypt(&secret_key).expect("dec")[0];

            println!("    flags: {:?}, eligible: {:?}, total: {}",
                &flags_dec[..4], &vols_dec[..4], total_dec);

            // Coprocessor allocates fills: order_vol=60, total_available=80
            // Fill level 0: min(50, 60) = 50, remaining = 10
            // Fill level 1: min(30, 10) = 10
            let order_vol: u64 = 60;
            let mut remaining = order_vol;
            for i in 0..4 {
                if flags_dec[i] == 1 && remaining > 0 {
                    let fill = volumes[i].min(remaining);
                    volumes[i] -= fill;
                    remaining -= fill;
                    if volumes[i] == 0 { active[i] = 0; }
                    println!("    fill level {}: {} (remaining: {})", i, fill, remaining);
                }
            }

            let filled = order_vol - remaining;
            println!("    total filled: {}, remaining: {}", filled, remaining);
            if filled != 60 { all_ok = false; println!("    FAIL: expected fill=60"); }
        }

        // --- Order 2: buy @ 12, vol 100 ---
        // After order 1: volumes = [0, 20, 80, 40], active = [0, 1, 1, 1]
        // Crosses levels 1 (price 11), 2 (price 12) → eligible 20 + 80 = 100
        println!("  Order 2: buy@12 vol=100");
        {
            let prices_enc = EncryptedInt::encrypt(&public_key, &prices).expect("enc");
            let volumes_enc = EncryptedInt::encrypt(&public_key, &volumes).expect("enc");
            let active_enc = EncryptedInt::encrypt(&public_key, &active).expect("enc");
            let incoming = EncryptedInt::encrypt_single(&public_key, 12).expect("enc");

            let result = matcher.match_incoming(
                &prices_enc, &volumes_enc, &active_enc, &incoming, true,
            ).expect("match");

            let flags_dec = result.crossing_flags.as_int().decrypt(&secret_key).expect("dec");
            let vols_dec = result.eligible_volumes.decrypt(&secret_key).expect("dec");
            let total_dec = result.total_crossing_volume.decrypt(&secret_key).expect("dec")[0];

            println!("    flags: {:?}, eligible: {:?}, total: {}",
                &flags_dec[..4], &vols_dec[..4], total_dec);

            let order_vol: u64 = 100;
            let mut remaining = order_vol;
            for i in 0..4 {
                if flags_dec[i] == 1 && remaining > 0 {
                    let fill = volumes[i].min(remaining);
                    volumes[i] -= fill;
                    remaining -= fill;
                    if volumes[i] == 0 { active[i] = 0; }
                    println!("    fill level {}: {} (remaining: {})", i, fill, remaining);
                }
            }

            let filled = order_vol - remaining;
            println!("    total filled: {}, remaining: {}", filled, remaining);
            if filled != 100 { all_ok = false; println!("    FAIL: expected fill=100"); }
        }

        // --- Order 3: buy @ 13, vol 50 ---
        // After orders 1+2: volumes = [0, 0, 0, 40], active = [0, 0, 0, 1]
        // Crosses level 3 (price 13) → eligible 40
        println!("  Order 3: buy@13 vol=50");
        {
            let prices_enc = EncryptedInt::encrypt(&public_key, &prices).expect("enc");
            let volumes_enc = EncryptedInt::encrypt(&public_key, &volumes).expect("enc");
            let active_enc = EncryptedInt::encrypt(&public_key, &active).expect("enc");
            let incoming = EncryptedInt::encrypt_single(&public_key, 13).expect("enc");

            let result = matcher.match_incoming(
                &prices_enc, &volumes_enc, &active_enc, &incoming, true,
            ).expect("match");

            let flags_dec = result.crossing_flags.as_int().decrypt(&secret_key).expect("dec");
            let vols_dec = result.eligible_volumes.decrypt(&secret_key).expect("dec");
            let total_dec = result.total_crossing_volume.decrypt(&secret_key).expect("dec")[0];

            println!("    flags: {:?}, eligible: {:?}, total: {}",
                &flags_dec[..4], &vols_dec[..4], total_dec);

            let order_vol: u64 = 50;
            let mut remaining = order_vol;
            for i in 0..4 {
                if flags_dec[i] == 1 && remaining > 0 {
                    let fill = volumes[i].min(remaining);
                    volumes[i] -= fill;
                    remaining -= fill;
                    if volumes[i] == 0 { active[i] = 0; }
                    println!("    fill level {}: {} (remaining: {})", i, fill, remaining);
                }
            }

            let filled = order_vol - remaining;
            println!("    total filled: {}, remaining: {}", filled, remaining);
            // Only 40 available, so partial fill
            if filled != 40 { all_ok = false; println!("    FAIL: expected fill=40"); }
        }

        // Final book state: all volumes depleted
        println!("  Final book: prices={:?}, volumes={:?}, active={:?}",
            &prices[..4], &volumes[..4], &active[..4]);

        if all_ok && volumes[..4] == [0, 0, 0, 0] {
            println!("  PASS: 3-order pipeline correctly depleted book");
            passed += 1;
        } else {
            println!("  FAIL: unexpected final state");
            failed += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Tests 7-9: EncryptedBookManager (requires separate key pair since keys don't impl Clone)
    // -----------------------------------------------------------------------
    println!("\n--- Generating keys for EncryptedBookManager tests ---");
    let mgr_keys = KeyPair::generate(ctx.clone()).expect("keygen for mgr tests");
    let mgr_pk = Arc::new(mgr_keys.public_key);
    let mgr_sk = Arc::new(mgr_keys.secret_key);
    let mgr_relin = Arc::new(mgr_keys.relin_key);
    let mgr_galois = Arc::new(mgr_keys.galois_key);

    // -----------------------------------------------------------------------
    // Test 7: EncryptedBookManager — Match + Apply Round-Trip
    // -----------------------------------------------------------------------
    println!("\n=== Test 7: EncryptedBookManager Match + Apply ===");
    {
        use fhe_dex_coprocessor::heongpu::EncryptedBookManager;

        let mgr_config = RestingBookConfig {
            max_levels: 16,
            max_depth: 8,
            ..Default::default()
        };

        let mut mgr = EncryptedBookManager::new(
            ctx.clone(),
            mgr_pk.clone(),
            mgr_sk.clone(),
            mgr_relin.clone(),
            mgr_galois.clone(),
            mgr_config,
            num_streams,
        ).expect("EncryptedBookManager");

        // Insert 4 ask levels (small price diffs for Chebyshev accuracy)
        mgr.insert(10, 50, false).expect("insert");  // ask @ 10, vol 50
        mgr.insert(11, 30, false).expect("insert");  // ask @ 11, vol 30
        mgr.insert(12, 80, false).expect("insert");  // ask @ 12, vol 80
        mgr.insert(13, 40, false).expect("insert");  // ask @ 13, vol 40

        assert_eq!(mgr.num_active(), 4, "Should have 4 active levels");

        // Buy @ 12: should cross 10, 11, 12 → eligible 50+30+80=160
        let incoming = EncryptedInt::encrypt_single(&mgr_pk, 12).expect("encrypt");

        let start = Instant::now();
        let result = mgr.match_incoming(&incoming, true).expect("match_incoming");
        let elapsed_match = start.elapsed();

        let start = Instant::now();
        let fill_result = mgr.apply_match_result(&result, 100, true).expect("apply");
        let elapsed_apply = start.elapsed();

        println!("  fills: {:?}", fill_result.fills);
        println!("  total_filled={}, remaining={}, crossing={}",
            fill_result.total_filled, fill_result.remaining, fill_result.num_crossing);
        println!("  match: {:?}, apply: {:?}", elapsed_match, elapsed_apply);

        // With 100 volume, should fill: level 0 (50), level 1 (30), level 2 (20)
        let ok = fill_result.total_filled == 100
            && fill_result.remaining == 0
            && fill_result.num_crossing == 3;

        if ok {
            println!("  PASS: EncryptedBookManager match + apply round-trip");
            passed += 1;
        } else {
            println!("  FAIL: unexpected fill_result");
            failed += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Test 8: EncryptedBookManager — Insert-Match-Insert Cycle
    // -----------------------------------------------------------------------
    println!("\n=== Test 8: Insert-Match-Insert Cycle ===");
    {
        use fhe_dex_coprocessor::heongpu::EncryptedBookManager;

        let mgr_config = RestingBookConfig {
            max_levels: 16,
            max_depth: 8,
            ..Default::default()
        };

        let mut mgr = EncryptedBookManager::new(
            ctx.clone(),
            mgr_pk.clone(),
            mgr_sk.clone(),
            mgr_relin.clone(),
            mgr_galois.clone(),
            mgr_config,
            num_streams,
        ).expect("EncryptedBookManager");

        // Cycle 1: insert asks, match, apply
        mgr.insert(10, 50, false).expect("insert");
        mgr.insert(11, 50, false).expect("insert");
        assert_eq!(mgr.num_active(), 2);

        let incoming1 = EncryptedInt::encrypt_single(&mgr_pk, 11).expect("enc");
        let result1 = mgr.match_incoming(&incoming1, true).expect("match");
        let fill1 = mgr.apply_match_result(&result1, 60, true).expect("apply");

        println!("  Cycle 1: filled={}, remaining={}", fill1.total_filled, fill1.remaining);

        // Cycle 2: insert more volume, match again (tests repack after apply)
        mgr.insert(11, 100, false).expect("insert after match");
        mgr.insert(12, 70, false).expect("insert new level");

        let stats = mgr.stats();
        println!("  After cycle 2 inserts: {} active levels", stats.num_active_levels);

        let incoming2 = EncryptedInt::encrypt_single(&mgr_pk, 12).expect("enc");
        let result2 = mgr.match_incoming(&incoming2, true).expect("match");
        let fill2 = mgr.apply_match_result(&result2, 200, true).expect("apply");

        println!("  Cycle 2: filled={}, remaining={}", fill2.total_filled, fill2.remaining);

        // Cycle 1: buy 60 from asks 50@10 + 50@11 → fills: 50@10 + 10@11, remaining=0
        // Cycle 2: after inserts and repack, asks: 10(0), 11(40+100=140), 12(70)
        // buy@12: crosses 11(140), 12(70) → eligible 140+70=210, fill 200
        let ok = fill1.total_filled == 60
            && fill2.total_filled >= 100; // at least 100 fills

        if ok {
            println!("  PASS: multi-cycle insert-match-insert");
            passed += 1;
        } else {
            println!("  FAIL: unexpected fills");
            failed += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Test 9: EncryptedBookManager vs Plaintext Reference
    // -----------------------------------------------------------------------
    println!("\n=== Test 9: Encrypted vs Plaintext Reference ===");
    {
        use fhe_dex_coprocessor::heongpu::EncryptedBookManager;

        let mgr_config = RestingBookConfig {
            max_levels: 16,
            max_depth: 8,
            ..Default::default()
        };

        let mut mgr = EncryptedBookManager::new(
            ctx.clone(),
            mgr_pk.clone(),
            mgr_sk.clone(),
            mgr_relin.clone(),
            mgr_galois.clone(),
            mgr_config.clone(),
            num_streams,
        ).expect("EncryptedBookManager");

        // Insert into encrypted manager
        mgr.insert(10, 50, false).expect("insert");
        mgr.insert(11, 30, false).expect("insert");
        mgr.insert(12, 80, false).expect("insert");

        // Match buy@12 with vol 70
        let incoming = EncryptedInt::encrypt_single(&mgr_pk, 12).expect("enc");
        let enc_result = mgr.match_incoming(&incoming, true).expect("match");
        let enc_fill = mgr.apply_match_result(&enc_result, 70, true).expect("apply");

        println!("  Encrypted: filled={}, remaining={}, fills={:?}",
            enc_fill.total_filled, enc_fill.remaining, enc_fill.fills);

        // Plaintext reference: buy@12 crosses 10,11,12
        // Greedy fill: 50@10, 20@11 → total=70, remaining=0
        let expected_total = 70u64;

        let ok = enc_fill.total_filled == expected_total && enc_fill.remaining == 0;

        if ok {
            println!("  PASS: encrypted matches expected fill ({})", enc_fill.total_filled);
            passed += 1;
        } else {
            println!("  FAIL: encrypted={}, expected={}", enc_fill.total_filled, expected_total);
            failed += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Summary
    // -----------------------------------------------------------------------
    println!("\n=== Results ===");
    println!("  Passed: {}", passed);
    println!("  Failed: {}", failed);
    println!("  Total:  {}", passed + failed);

    if failed > 0 {
        std::process::exit(1);
    }
    println!("\nAll tests passed!");
}

#[cfg(not(feature = "heongpu"))]
fn main() {
    eprintln!("This test requires the 'heongpu' feature.");
    eprintln!("Run with: cargo run --bin phase2_gpu_integration --features heongpu --release");
    std::process::exit(1);
}

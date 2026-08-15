//! Debug test: verify prefix/suffix sum and rotation behavior
//!
//! Run with: cargo run --bin debug_prefix_sum --features heongpu --release

use std::sync::Arc;

#[cfg(feature = "heongpu")]
fn main() {
    use fhe_dex_coprocessor::heongpu::{
        self, BfvContext, BfvParams, KeyPair,
        ComparisonOperator, EncryptedInt,
        simd_buckets::SimdBucketVolumes,
        operators::BfvOperator,
    };

    println!("=== Debug Prefix/Suffix Sum ===\n");

    if let Err(e) = heongpu::init() {
        eprintln!("FAIL: init: {:?}", e);
        std::process::exit(1);
    }

    let params = BfvParams::for_comparison();
    let ctx = Arc::new(BfvContext::new(params).expect("ctx"));
    let slot_count = ctx.params().poly_modulus_degree / 2;
    println!("slot_count={}, chain_depth={}", slot_count, ctx.chain_depth());

    let KeyPair { secret_key, public_key, relin_key, galois_key } =
        KeyPair::generate(ctx.clone()).expect("keygen");
    let public_key = Arc::new(public_key);
    let relin_key = Arc::new(relin_key);
    let galois_key = Arc::new(galois_key);

    let comparator = ComparisonOperator::new(ctx.clone(), relin_key.clone(), 8)
        .expect("comparator");

    let num_buckets = 16usize; // small for easy debugging
    let center = num_buckets / 2; // = 8

    // Test with simple known values
    let mut vols = SimdBucketVolumes::new_with_num_buckets(
        ctx.clone(), &public_key, relin_key.clone(), galois_key.clone(), num_buckets,
    ).expect("init");

    // Add bids at buckets 5, 6, 7 (vol 2 each)
    vols.add_order(5, 2, true, &public_key).unwrap();
    vols.add_order(6, 2, true, &public_key).unwrap();
    vols.add_order(7, 2, true, &public_key).unwrap();

    // Add asks at buckets 8, 9, 10 (vol 2 each)
    vols.add_order(8, 2, false, &public_key).unwrap();
    vols.add_order(9, 2, false, &public_key).unwrap();
    vols.add_order(10, 2, false, &public_key).unwrap();

    // Decrypt raw volumes
    let raw_bids = vols.bid_volumes.decrypt(&secret_key).unwrap();
    let raw_asks = vols.ask_volumes.decrypt(&secret_key).unwrap();

    println!("Raw bid volumes (slots 0..{}):", num_buckets);
    for i in 0..num_buckets {
        if raw_bids[i] != 0 {
            print!("  [{}]={}", i, raw_bids[i]);
        }
    }
    println!();

    println!("Raw ask volumes (slots 0..{}):", num_buckets);
    for i in 0..num_buckets {
        if raw_asks[i] != 0 {
            print!("  [{}]={}", i, raw_asks[i]);
        }
    }
    println!();

    // Test prefix sum
    let prefix = vols.simd_prefix_sum(&vols.bid_volumes).unwrap();
    let prefix_vals = prefix.decrypt(&secret_key).unwrap();

    println!("\nPrefix sum of bids (should be: slot[i] = sum(bids[0..=i])):");
    println!("  Expected: [5]=2, [6]=4, [7]=6, [8..15]=6");
    print!("  Actual:  ");
    for i in 0..num_buckets {
        print!(" [{}]={}", i, prefix_vals[i]);
    }
    println!();

    // Test suffix sum
    let suffix = vols.simd_suffix_sum(&vols.ask_volumes).unwrap();
    let suffix_vals = suffix.decrypt(&secret_key).unwrap();

    println!("\nSuffix sum of asks (should be: slot[i] = sum(asks[i..])):");
    println!("  Expected: [0..8]=6, [9]=4, [10]=2, [11..15]=0");
    print!("  Actual:  ");
    for i in 0..num_buckets {
        print!(" [{}]={}", i, suffix_vals[i]);
    }
    println!();

    // Test comparison
    let crossing = comparator.ge(&prefix, &suffix).unwrap();
    let crossing_vals = crossing.as_int().decrypt(&secret_key).unwrap();

    println!("\nCrossing (prefix_bids >= suffix_asks):");
    println!("  Expected: [0..6]=F, [7]=T(6>=6), [8..10]=T, [11..15]=T(6>=0)");
    print!("  Actual:  ");
    for i in 0..num_buckets {
        let val = crossing_vals[i];
        let flag = val == 1 || (val != 0 && val < 786433 / 2);
        print!(" [{}]={}{}", i, val, if flag { "T" } else { "F" });
    }
    println!();

    // Execute full clearing
    let result = vols.execute_clearing(&comparator, None).expect("clearing");
    let dec = vols.decrypt_clearing(&result, &secret_key).expect("decrypt");

    println!("\nClearing result:");
    println!("  clearing_bucket={}, has_clearing={}, matched_vol={}",
        dec.clearing_bucket, dec.has_clearing, dec.matched_volume);
    println!("  Expected: clearing_bucket=7 (where prefix_bids=6 >= suffix_asks=6)");

    // Test comparison on fresh ciphertexts (no prior mul_plain)
    println!("\n--- Fresh comparison test ---");
    {
        // Encrypt the expected prefix/suffix values directly (no mul_plain history)
        let mut fresh_prefix = vec![0u64; slot_count];
        fresh_prefix[5] = 2; fresh_prefix[6] = 4; fresh_prefix[7] = 6;
        for i in 8..16 { fresh_prefix[i] = 6; }

        let mut fresh_suffix = vec![0u64; slot_count];
        for i in 0..9 { fresh_suffix[i] = 6; }
        fresh_suffix[9] = 4; fresh_suffix[10] = 2;

        let fp_ct = EncryptedInt::encrypt(&public_key, &fresh_prefix).unwrap();
        let fs_ct = EncryptedInt::encrypt(&public_key, &fresh_suffix).unwrap();

        let fresh_crossing = comparator.ge(&fp_ct, &fs_ct).unwrap();
        let fresh_vals = fresh_crossing.as_int().decrypt(&secret_key).unwrap();

        print!("  Fresh ge(Cheb):  ");
        for i in 0..16 {
            let val = fresh_vals[i];
            let flag = val == 1 || (val != 0 && val < 786433 / 2);
            print!(" [{}]={}{}", i, val, if flag { "T" } else { "F" });
        }
        println!();

        // BSGS on fresh ciphertexts
        let fresh_bsgs = comparator.ge_bsgs(&fp_ct, &fs_ct).unwrap();
        let bsgs_vals = fresh_bsgs.as_int().decrypt(&secret_key).unwrap();

        print!("  Fresh ge(BSGS): ");
        for i in 0..16 {
            let val = bsgs_vals[i];
            let flag = val == 1 || (val != 0 && val < 786433 / 2);
            print!(" [{}]={}{}", i, val, if flag { "T" } else { "F" });
        }
        println!();

        // BSGS on prefix/suffix sum outputs (the real test!)
        let bsgs_ps = comparator.ge_bsgs(&prefix, &suffix).unwrap();
        let bsgs_ps_vals = bsgs_ps.as_int().decrypt(&secret_key).unwrap();

        print!("  PrefSum ge(BSGS):");
        for i in 0..16 {
            let val = bsgs_ps_vals[i];
            let flag = val == 1 || (val != 0 && val < 786433 / 2);
            print!(" [{}]={}{}", i, val, if flag { "T" } else { "F" });
        }
        println!();

        println!("  Expected: [0..6]=F, [7]=T(6>=6), [8..]=T");
    }

    // ===================================================================
    // 128-bucket test with RANGED context (depth 6 for noise headroom)
    // ===================================================================
    println!("\n--- 128-bucket test (ranged context, depth 6) ---");
    {
        // Use ranged context (depth 6) to give extra noise headroom for
        // 7 rounds of rotate+add in prefix/suffix sum before BSGS (depth 5)
        let ranged_params = BfvParams::for_ranged_comparison();
        let ranged_ctx = Arc::new(BfvContext::new(ranged_params).expect("ranged ctx"));
        println!("  Ranged context: N={}, depth={}", ranged_ctx.params().poly_modulus_degree, ranged_ctx.chain_depth());

        let ranged_keys = KeyPair::generate(ranged_ctx.clone()).expect("keygen");
        let rpk = Arc::new(ranged_keys.public_key);
        let rrk = Arc::new(ranged_keys.relin_key);
        let rgk = Arc::new(ranged_keys.galois_key);

        let ranged_comparator = ComparisonOperator::new(ranged_ctx.clone(), rrk.clone(), 8)
            .expect("comparator");

        let nb128 = 128usize;
        let c128 = nb128 / 2; // = 64

        let mut vols128 = SimdBucketVolumes::new_with_num_buckets(
            ranged_ctx.clone(), &rpk, rrk.clone(), rgk.clone(), nb128,
        ).expect("init");

        // Same data as quantization Test 2 (after quantization: scale=0.003)
        // Bids: 60→3, 62→6, 63→6 (total=15)
        // Asks: 64→6, 66→6, 68→3 (total=15)
        vols128.add_order(c128 - 4, 3, true, &rpk).unwrap();
        vols128.add_order(c128 - 2, 6, true, &rpk).unwrap();
        vols128.add_order(c128 - 1, 6, true, &rpk).unwrap();
        vols128.add_order(c128, 6, false, &rpk).unwrap();
        vols128.add_order(c128 + 2, 6, false, &rpk).unwrap();
        vols128.add_order(c128 + 4, 3, false, &rpk).unwrap();

        // Check raw volumes
        let rb = vols128.bid_volumes.decrypt(&ranged_keys.secret_key).unwrap();
        let ra = vols128.ask_volumes.decrypt(&ranged_keys.secret_key).unwrap();
        print!("  Raw bids:");
        for i in 55..70 { if rb[i] != 0 { print!(" [{}]={}", i, rb[i]); } }
        println!();
        print!("  Raw asks:");
        for i in 55..75 { if ra[i] != 0 { print!(" [{}]={}", i, ra[i]); } }
        println!();

        // Prefix sum
        let ps128 = vols128.simd_prefix_sum(&vols128.bid_volumes).unwrap();
        let ps_dec = ps128.decrypt(&ranged_keys.secret_key).unwrap();
        println!("  Prefix sum (bids) around center:");
        for i in [0, 1, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 126, 127].iter() {
            let i = *i;
            if i < nb128 {
                print!("  [{}]={}", i, ps_dec[i]);
            }
        }
        println!();
        println!("  Expected: [0..59]=0, [60]=3, [61]=3, [62]=9, [63]=15, [64..127]=15");

        // Suffix sum
        let ss128 = vols128.simd_suffix_sum(&vols128.ask_volumes).unwrap();
        let ss_dec = ss128.decrypt(&ranged_keys.secret_key).unwrap();
        println!("  Suffix sum (asks) around center:");
        for i in [0, 1, 62, 63, 64, 65, 66, 67, 68, 69, 70, 126, 127].iter() {
            let i = *i;
            if i < nb128 {
                print!("  [{}]={}", i, ss_dec[i]);
            }
        }
        println!();
        println!("  Expected: [0..64]=15, [65]=9, [66]=9, [67]=3, [68]=3, [69..127]=0");

        // BSGS comparison on prefix/suffix outputs
        let crossing128 = ranged_comparator.ge_bsgs(&ps128, &ss128).unwrap();
        let cr_vals = crossing128.as_int().decrypt(&ranged_keys.secret_key).unwrap();
        println!("  Crossing (ge_bsgs) around center:");
        for i in [0, 1, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 126, 127].iter() {
            let i = *i;
            if i < nb128 {
                let val = cr_vals[i];
                let flag = val == 1 || (val != 0 && val < 786433 / 2);
                print!("  [{}]={}{}", i, val, if flag { "T" } else { "F" });
            }
        }
        println!();
        println!("  Expected: [0..62]=F, [63]=T(15>=15), [64]=T(15>=15), [65..]=T(15>=9)");

        // Also test fresh comparison for diff=-15 (the boundary case)
        let ranged_sc = ranged_ctx.params().poly_modulus_degree / 2;
        println!("  --- Boundary test: ge(0, 15) with BSGS ---");
        let zeros = vec![0u64; ranged_sc];
        let fifteens = vec![15u64; ranged_sc];
        let z_ct = EncryptedInt::encrypt(&rpk, &zeros).unwrap();
        let f_ct = EncryptedInt::encrypt(&rpk, &fifteens).unwrap();
        let boundary = ranged_comparator.ge_bsgs(&z_ct, &f_ct).unwrap();
        let b_vals = boundary.as_int().decrypt(&ranged_keys.secret_key).unwrap();
        println!("    ge_bsgs(0, 15) = {} (expect 0/FALSE)", b_vals[0]);

        // Test ge(15, 15)
        let boundary2 = ranged_comparator.ge_bsgs(&f_ct, &f_ct).unwrap();
        let b2_vals = boundary2.as_int().decrypt(&ranged_keys.secret_key).unwrap();
        println!("    ge_bsgs(15, 15) = {} (expect 1/TRUE)", b2_vals[0]);

        // Full clearing
        let result128 = vols128.execute_clearing(&ranged_comparator, None).expect("clearing");
        let dec128 = vols128.decrypt_clearing(&result128, &ranged_keys.secret_key).expect("decrypt");
        println!("  Clearing: bucket={}, has_clearing={}, matched_vol={}",
            dec128.clearing_bucket, dec128.has_clearing, dec128.matched_volume);
        println!("  Expected: clearing_bucket=63 (where cum_bids=15 >= cum_asks=15)");
    }

    // Also test a simple rotation
    println!("\n--- Rotation test ---");

    let op = BfvOperator::with_keys(ctx.clone(), relin_key.clone(), galois_key.clone());
    let test_vals: Vec<u64> = (0..slot_count).map(|i| if i < 8 { i as u64 + 1 } else { 0 }).collect();
    // test_vals = [1, 2, 3, 4, 5, 6, 7, 8, 0, 0, ...]
    let test_ct = EncryptedInt::encrypt(&public_key, &test_vals).unwrap();

    let rotl1 = op.rotate_left(&test_ct, 1).unwrap();
    let rotl1_dec = rotl1.decrypt(&secret_key).unwrap();
    print!("  rotate_left(1) of [1,2,3,4,5,6,7,8,0...]: ");
    for i in 0..10 {
        print!("{} ", rotl1_dec[i]);
    }
    println!();

    let rotr1 = op.rotate_right(&test_ct, 1).unwrap();
    let rotr1_dec = rotr1.decrypt(&secret_key).unwrap();
    print!("  rotate_right(1) of [1,2,3,4,5,6,7,8,0...]: ");
    for i in 0..10 {
        print!("{} ", rotr1_dec[i]);
    }
    println!();

    let rotl3 = op.rotate_left(&test_ct, 3).unwrap();
    let rotl3_dec = rotl3.decrypt(&secret_key).unwrap();
    print!("  rotate_left(3) of [1,2,3,4,5,6,7,8,0...]: ");
    for i in 0..10 {
        print!("{} ", rotl3_dec[i]);
    }
    println!();
}

#[cfg(not(feature = "heongpu"))]
fn main() {
    eprintln!("Needs heongpu feature");
}

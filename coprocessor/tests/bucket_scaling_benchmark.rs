//! Bucket Scaling Benchmark
//!
//! Measures the SIMD clearing pipeline at different bucket counts:
//! 128, 256, 512, 1024, 4096.
//!
//! Reports: prefix sum time, suffix sum time, comparison time, total clearing
//! latency, and GPU memory (via operator stats).
//!
//! Expected scaling:
//!   - Prefix/suffix sum: O(log2(num_buckets)) rounds
//!   - Comparison: Single SIMD op (constant regardless of bucket count)
//!
//! Run with: cargo run --bin bucket_scaling_benchmark --features heongpu --release

use std::sync::Arc;
use std::time::Instant;

#[cfg(feature = "heongpu")]
fn main() {
    use fhe_dex_coprocessor::heongpu::{
        self, BfvContext, BfvParams, KeyPair, EncryptedInt,
        ComparisonOperator,
        simd_buckets::SimdBucketVolumes,
    };

    println!("=== Bucket Scaling Benchmark (SIMD Pipeline) ===\n");

    // Initialize HEonGPU
    if let Err(e) = heongpu::init() {
        eprintln!("FAIL: HEonGPU init: {:?}", e);
        eprintln!("Make sure libheongpu_bfv_wrapper.so is installed.");
        std::process::exit(1);
    }
    println!("[setup] HEonGPU initialized, {} GPU(s)", heongpu::gpu_count());

    // Use comparison context (N=16384, depth 5) — required for clearing comparisons.
    // N=16384 gives 8192 SIMD slots, enough for up to 4096 buckets.
    let params = BfvParams::for_comparison();
    let ctx = Arc::new(BfvContext::new(params).expect("BFV context"));
    let slot_count = ctx.params().poly_modulus_degree / 2;
    println!("[setup] BFV context: N={}, slot_count={}, chain_depth={}",
        ctx.params().poly_modulus_degree, slot_count, ctx.chain_depth());

    // Generate keys
    println!("[setup] Generating keys...");
    let start = Instant::now();
    let KeyPair { secret_key, public_key, relin_key, galois_key } =
        KeyPair::generate(ctx.clone()).expect("keygen");
    let public_key = Arc::new(public_key);
    let relin_key = Arc::new(relin_key);
    let galois_key = Arc::new(galois_key);
    println!("[setup] Keys generated in {:?}\n", start.elapsed());

    // Create comparator
    let num_streams = 8;
    let comparator = ComparisonOperator::new(ctx.clone(), relin_key.clone(), num_streams)
        .expect("comparator");

    // Bucket counts to benchmark
    let bucket_counts: &[usize] = &[128, 256, 512, 1024, 4096];

    // Number of orders per side.
    // CRITICAL: Total cumulative volume per side must stay <= 15 (BSGS accuracy limit).
    // With 7 orders at volumes 1-2, max total = 7*2 = 14 <= 15.
    let orders_per_side = 7;

    println!("{:<10} {:>7} {:>12} {:>12} {:>12} {:>12} {:>12}",
        "Buckets", "Rounds", "Init", "Prefix", "Suffix", "Compare", "Total");
    println!("{}", "-".repeat(82));

    for &num_buckets in bucket_counts {
        let prefix_rounds = (num_buckets as f64).log2() as usize;

        if num_buckets > slot_count {
            println!("{:<10} SKIP (num_buckets {} > slot_count {})",
                num_buckets, num_buckets, slot_count);
            continue;
        }

        // Create SIMD volumes with this bucket count
        let init_start = Instant::now();
        let mut volumes = match SimdBucketVolumes::new_with_num_buckets(
            ctx.clone(),
            &public_key,
            relin_key.clone(),
            galois_key.clone(),
            num_buckets,
        ) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("{:<10} FAIL: init: {:?}", num_buckets, e);
                continue;
            }
        };
        let init_time = init_start.elapsed();

        // Add synthetic orders: bids in lower half, asks in upper half.
        // Spread orders across buckets in their respective halves.
        let center = num_buckets / 2;
        let bid_range = center / 2; // bids in [center/2 .. center)
        let ask_range = center / 2; // asks in [center .. center + center/2)

        for i in 0..orders_per_side {
            let bid_bucket = (center - bid_range) + (i % bid_range);
            let vol = 1 + (i as u64 % 2); // volumes 1-2, cumulative stays <= 14
            if let Err(e) = volumes.add_order(bid_bucket, vol, true, &public_key) {
                eprintln!("  FAIL: add bid order {}: {:?}", i, e);
                continue;
            }
        }

        for i in 0..orders_per_side {
            let ask_bucket = center + (i % ask_range);
            let vol = 1 + (i as u64 % 3);
            if let Err(e) = volumes.add_order(ask_bucket, vol, false, &public_key) {
                eprintln!("  FAIL: add ask order {}: {:?}", i, e);
                continue;
            }
        }

        // Benchmark prefix/suffix sum individually (optional — may fail if deep_clone unavailable)
        let prefix_time;
        let suffix_time;

        match volumes.bid_volumes.deep_clone() {
            Ok(cloned_bids) => {
                let prefix_start = Instant::now();
                let _cum_bids = volumes.simd_prefix_sum(&cloned_bids).expect("prefix sum");
                prefix_time = prefix_start.elapsed();
            }
            Err(e) => {
                eprintln!("  Note: deep_clone failed for prefix benchmark: {:?}", e);
                prefix_time = std::time::Duration::ZERO;
            }
        }

        match volumes.ask_volumes.deep_clone() {
            Ok(cloned_asks) => {
                let suffix_start = Instant::now();
                let _cum_asks = volumes.simd_suffix_sum(&cloned_asks).expect("suffix sum");
                suffix_time = suffix_start.elapsed();
            }
            Err(e) => {
                eprintln!("  Note: deep_clone failed for suffix benchmark: {:?}", e);
                suffix_time = std::time::Duration::ZERO;
            }
        }

        // Benchmark full clearing (prefix + suffix + comparison)
        let clearing_start = Instant::now();
        let clearing_result = match volumes.execute_clearing(&comparator, None) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("{:<10} FAIL: clearing: {:?}", num_buckets, e);
                continue;
            }
        };
        let clearing_time = clearing_start.elapsed();

        // Compare time = total clearing - prefix - suffix (approximate)
        let compare_time = clearing_time.saturating_sub(prefix_time + suffix_time);

        println!("{:<10} {:>7} {:>12?} {:>12?} {:>12?} {:>12?} {:>12?}",
            num_buckets, prefix_rounds, init_time, prefix_time, suffix_time,
            compare_time, clearing_time);

        // Verify clearing produces valid results
        let decrypted = volumes.decrypt_clearing(&clearing_result, &secret_key)
            .expect("decrypt clearing");

        let crossing_count = decrypted.crossing_flags.iter().filter(|&&f| f).count();
        println!("           Crossing flags: {}/{}, clearing_bucket: {}, has_clearing: {}, matched_vol: {}",
            crossing_count, num_buckets,
            decrypted.clearing_bucket,
            decrypted.has_clearing,
            decrypted.matched_volume);
        println!();
    }

    // Summary: expected scaling
    println!("\n=== Scaling Analysis ===");
    println!("Prefix/suffix sum rounds scale as log2(num_buckets):");
    for &n in bucket_counts {
        if n <= slot_count {
            println!("  {} buckets → {} rounds", n, (n as f64).log2() as usize);
        }
    }
    println!("Comparison: single SIMD ge() regardless of bucket count (constant time).");
    println!("\n=== Benchmark Complete ===");
}

#[cfg(not(feature = "heongpu"))]
fn main() {
    println!("This benchmark requires the 'heongpu' feature.");
    println!("Run with: cargo run --bin bucket_scaling_benchmark --features heongpu --release");
}

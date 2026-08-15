//! GPU Benchmark: Resting Book Operations
//!
//! Benchmarks the core EncryptedBookManager operations on real GPU:
//!   - pack_shadow() latency (encryption of SIMD ciphertexts)
//!   - match_incoming() latency (SIMD comparison pipeline)
//!   - apply_match_result() latency (decryption + fill allocation)
//!   - apply_targeted_insert() latency (add_plain fast path)
//!   - Scaling: max_levels = 32, 64, 128, 256
//!
//! Run with: cargo run --bin resting_book_benchmark --features heongpu --release

use std::sync::Arc;
use std::time::Instant;

#[cfg(feature = "heongpu")]
fn main() {
    use fhe_dex_coprocessor::heongpu::{
        self, BfvContext, BfvParams, KeyPair,
        EncryptedInt,
        EncryptedBookManager, HEonGpuRestingBookConfig, FallbackMode,
    };
    use std::time::Duration;

    println!("=== Resting Book Benchmark ===\n");

    if let Err(e) = heongpu::init() {
        eprintln!("FAIL: HEonGPU init: {:?}", e);
        std::process::exit(1);
    }
    println!("[setup] HEonGPU initialized, {} GPU(s)", heongpu::gpu_count());

    let params = BfvParams::for_comparison();
    let ctx = Arc::new(BfvContext::new(params).expect("BFV context"));
    let keys = KeyPair::generate(ctx.clone()).expect("keygen");
    let sk = Arc::new(keys.secret_key);
    let pk = Arc::new(keys.public_key);
    let rk = Arc::new(keys.relin_key);
    let gk = Arc::new(keys.galois_key);
    let slot_count = ctx.params().poly_modulus_degree / 2;

    println!("[setup] BFV: N={}, slots={}, depth={}, p={}",
        ctx.params().poly_modulus_degree, slot_count, ctx.chain_depth(), ctx.params().plain_modulus);

    let num_streams = 8;
    let level_sizes = [32, 64, 128, 256];

    println!("\n{:<12} {:>12} {:>12} {:>12} {:>12} {:>12}",
        "max_levels", "insert(ms)", "repack(ms)", "match(ms)", "apply(ms)", "total(ms)");
    println!("{:-<72}", "");

    for &max_levels in &level_sizes {
        let config = HEonGpuRestingBookConfig {
            max_levels,
            max_depth: 8,
            max_match_latency_ms: 1000,
            max_insert_latency_ms: 200,
            fallback_mode: FallbackMode::PassiveStorage,
            max_idle: Duration::from_secs(3600),
            max_clearings: 100,
            ..Default::default()
        };

        // Warmup: create manager (includes initial pack_shadow)
        let t_create = Instant::now();
        let mut manager = EncryptedBookManager::new(
            ctx.clone(), pk.clone(), sk.clone(), rk.clone(), gk.clone(),
            config.clone(), num_streams,
        ).expect("create manager");
        let _ = t_create.elapsed(); // don't report, includes keygen overhead

        // --- Benchmark: Insertion (targeted add_plain) ---
        // Insert half the levels as asks, half as bids
        let half = max_levels / 2;
        let t_insert = Instant::now();
        for i in 0..half {
            let price = 1000 + i as u64;
            manager.insert(price, 5, false).expect("insert ask");
        }
        for i in 0..half {
            let price = 800 + i as u64;
            manager.insert(price, 5, true).expect("insert bid");
        }
        let insert_ms = t_insert.elapsed().as_secs_f64() * 1000.0;

        // --- Benchmark: Repack ---
        // Force a repack to measure encryption cost
        let t_repack = Instant::now();
        manager.repack().expect("repack");
        let repack_ms = t_repack.elapsed().as_secs_f64() * 1000.0;

        // --- Benchmark: Match Incoming ---
        let mut price_pt = vec![0u64; slot_count];
        price_pt[0] = 1000 + (half / 2) as u64; // mid-range price
        let incoming_price = EncryptedInt::encrypt(&pk, &price_pt).expect("encrypt price");

        let t_match = Instant::now();
        let match_result = manager.match_incoming(&incoming_price, true)
            .expect("match_incoming");
        let match_ms = t_match.elapsed().as_secs_f64() * 1000.0;

        // --- Benchmark: Apply Match Result ---
        let t_apply = Instant::now();
        let _fill = manager.apply_match_result(&match_result, 100, true)
            .expect("apply_match_result");
        let apply_ms = t_apply.elapsed().as_secs_f64() * 1000.0;

        let total_ms = insert_ms + repack_ms + match_ms + apply_ms;

        println!("{:<12} {:>12.2} {:>12.2} {:>12.2} {:>12.2} {:>12.2}",
            max_levels, insert_ms, repack_ms, match_ms, apply_ms, total_ms);

        // Sync before next iteration
        heongpu::sync_all().ok();
    }

    // -----------------------------------------------------------------------
    // Detailed Breakdown: Single Operation Timing (32 levels, 5 iterations)
    // -----------------------------------------------------------------------
    println!("\n--- Detailed Timing (max_levels=32, 5 iterations) ---\n");

    let config = HEonGpuRestingBookConfig {
        max_levels: 32,
        max_depth: 8,
        ..Default::default()
    };

    let mut insert_times = Vec::new();
    let mut repack_times = Vec::new();
    let mut match_times = Vec::new();
    let mut apply_times = Vec::new();

    for iter in 0..5 {
        let mut manager = EncryptedBookManager::new(
            ctx.clone(), pk.clone(), sk.clone(), rk.clone(), gk.clone(),
            config.clone(), num_streams,
        ).expect("create manager");

        // Insert
        let t = Instant::now();
        for i in 0..16 {
            manager.insert(100 + i as u64, 5, false).expect("insert ask");
            manager.insert(50 + i as u64, 5, true).expect("insert bid");
        }
        let ins = t.elapsed().as_secs_f64() * 1000.0;
        insert_times.push(ins);

        // Repack
        let t = Instant::now();
        manager.repack().expect("repack");
        let rep = t.elapsed().as_secs_f64() * 1000.0;
        repack_times.push(rep);

        // Match
        let mut price_pt = vec![0u64; slot_count];
        price_pt[0] = 108;
        let incoming_price = EncryptedInt::encrypt(&pk, &price_pt).expect("encrypt price");

        let t = Instant::now();
        let match_result = manager.match_incoming(&incoming_price, true)
            .expect("match_incoming");
        let mat = t.elapsed().as_secs_f64() * 1000.0;
        match_times.push(mat);

        // Apply
        let t = Instant::now();
        let _ = manager.apply_match_result(&match_result, 50, true)
            .expect("apply_match_result");
        let app = t.elapsed().as_secs_f64() * 1000.0;
        apply_times.push(app);

        heongpu::sync_all().ok();

        println!("  Iter {}: insert={:.2}ms, repack={:.2}ms, match={:.2}ms, apply={:.2}ms",
            iter, ins, rep, mat, app);
    }

    // Statistics
    let stats = |times: &[f64]| -> (f64, f64, f64) {
        let n = times.len() as f64;
        let mean = times.iter().sum::<f64>() / n;
        let min = times.iter().cloned().fold(f64::MAX, f64::min);
        let max = times.iter().cloned().fold(f64::MIN, f64::max);
        (mean, min, max)
    };

    println!();
    println!("  {:<12} {:>10} {:>10} {:>10}", "Operation", "Mean(ms)", "Min(ms)", "Max(ms)");
    println!("  {:-<44}", "");

    let (m, mn, mx) = stats(&insert_times);
    println!("  {:<12} {:>10.2} {:>10.2} {:>10.2}", "insert", m, mn, mx);
    let (m, mn, mx) = stats(&repack_times);
    println!("  {:<12} {:>10.2} {:>10.2} {:>10.2}", "repack", m, mn, mx);
    let (m, mn, mx) = stats(&match_times);
    println!("  {:<12} {:>10.2} {:>10.2} {:>10.2}", "match", m, mn, mx);
    let (m, mn, mx) = stats(&apply_times);
    println!("  {:<12} {:>10.2} {:>10.2} {:>10.2}", "apply", m, mn, mx);

    println!("\n=== Benchmark Complete ===");
}

#[cfg(not(feature = "heongpu"))]
fn main() {
    eprintln!("Needs heongpu feature. Run with: cargo run --bin resting_book_benchmark --features heongpu --release");
}

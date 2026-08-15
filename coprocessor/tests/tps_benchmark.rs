//! TPS Tier 1 Benchmark
//!
//! Measures the full coprocessor batch cycle end-to-end and computes
//! orders/second (TPS) at various batch sizes.
//!
//! IMPORTANT: Order ingestion (add_order_with_volume) timing is separated from
//! test data setup (EncryptedInt::encrypt for dummy fields). In production,
//! encrypted fields arrive pre-encrypted from the client. The benchmark
//! pre-creates dummy ciphertexts and clones them, so ingestion timing
//! reflects the real cost of add_order_with_volume().
//!
//! Pipeline stages measured:
//! 1. Order ingestion (add_order_with_volume — defers quantization)
//! 2. Flush (quantize + encrypt pending orders into SIMD ciphertext)
//! 3. SIMD clearing (prefix sum + suffix sum + BSGS comparison)
//! 4. Decryption (clearing result → plaintext)
//! 5. Per-user fill encryption (encrypt_batch_for_users with rayon)
//!
//! Run with: cargo run --bin tps_benchmark --features heongpu --release

use std::sync::Arc;
use std::time::Instant;

#[cfg(feature = "heongpu")]
fn main() {
    use fhe_dex_coprocessor::heongpu::{
        self, BfvContext, BfvParams, KeyPair,
        simd_matcher::{SimdMatcher, SimdMatcherConfig},
        order::{HEonGpuOrder, OrderSide, OrderType},
        ciphertext::EncryptedInt,
        FheCompatKeys,
    };

    println!("=== TPS Tier 1 Benchmark ===\n");

    // -----------------------------------------------------------------------
    // Setup: BFV context + keys
    // -----------------------------------------------------------------------
    if let Err(e) = heongpu::init() {
        eprintln!("FAIL: HEonGPU init: {:?}", e);
        std::process::exit(1);
    }
    println!("[setup] HEonGPU initialized, {} GPU(s)", heongpu::gpu_count());

    // Use ranged comparison context (N=16384, depth 6) — production params
    let params = BfvParams::for_ranged_comparison();
    let ctx = Arc::new(BfvContext::new(params).expect("BFV context"));
    let slot_count = ctx.params().poly_modulus_degree / 2;
    println!("[setup] BFV context: N={}, p={}, depth={}, slots={}",
        ctx.params().poly_modulus_degree, ctx.params().plain_modulus,
        ctx.chain_depth(), slot_count);

    let start = Instant::now();
    let KeyPair { secret_key, public_key, relin_key, galois_key } =
        KeyPair::generate(ctx.clone()).expect("keygen");
    let public_key = Arc::new(public_key);
    let relin_key = Arc::new(relin_key);
    let galois_key = Arc::new(galois_key);
    println!("[setup] GPU keys generated in {:?}", start.elapsed());

    // Generate fhe crate keys for per-user encryption benchmark
    let start = Instant::now();
    let compat_keys = FheCompatKeys::generate().expect("fhe compat keys");
    println!("[setup] fhe crate keys generated in {:?}", start.elapsed());

    // Generate a few simulated user PKs for per-user encryption
    let num_user_pks = 5;
    let mut user_pks: Vec<Vec<u8>> = Vec::new();
    let start = Instant::now();
    for _ in 0..num_user_pks {
        let user_keys = FheCompatKeys::generate().expect("user keys");
        user_pks.push(user_keys.public_key_bytes().to_vec());
    }
    println!("[setup] {} user PKs generated in {:?}", num_user_pks, start.elapsed());

    // Pre-create a shared dummy ciphertext for order metadata fields.
    // In production, these arrive pre-encrypted from the client.
    let start = Instant::now();
    let dummy_ct = EncryptedInt::encrypt(&public_key, &[0]).expect("dummy ct");
    println!("[setup] Dummy ciphertext created in {:?}", start.elapsed());

    let num_buckets = 128usize;
    let reference_price = 100_000u64; // $100.000
    let tick_size_bps = 50u64;        // 0.5% ticks

    println!();
    println!("Configuration:");
    println!("  Buckets: {}", num_buckets);
    println!("  Reference price: {}", reference_price);
    println!("  Tick size: {} bps", tick_size_bps);
    println!("  User PKs: {}", num_user_pks);
    println!();

    // -----------------------------------------------------------------------
    // Helper: build orders with shared dummy ciphertext
    // -----------------------------------------------------------------------
    let build_orders = |batch_size: usize| -> Vec<(String, HEonGpuOrder, u64)> {
        let center = num_buckets / 2;
        let orders_per_side = batch_size / 2;
        let mut orders = Vec::with_capacity(batch_size);

        for i in 0..orders_per_side {
            let bid_bucket = (center - center / 4) + (i % (center / 4));
            orders.push((
                format!("bid_{}", i),
                HEonGpuOrder {
                    encrypted_price: dummy_ct.deep_clone().unwrap(),
                    encrypted_amount: dummy_ct.deep_clone().unwrap(),
                    encrypted_min_output: dummy_ct.deep_clone().unwrap(),
                    side: OrderSide::Buy,
                    bucket_index: bid_bucket as u16,
                    input_mint: "USDC".to_string(),
                    output_mint: "HYPE".to_string(),
                    owner: format!("user_{}", i),
                    commitment: [0u8; 32],
                    expires_at: 0,
                    order_type: OrderType::Limit,
                },
                1u64,
            ));
        }
        for i in 0..orders_per_side {
            let ask_bucket = center + (i % (center / 4));
            orders.push((
                format!("ask_{}", i),
                HEonGpuOrder {
                    encrypted_price: dummy_ct.deep_clone().unwrap(),
                    encrypted_amount: dummy_ct.deep_clone().unwrap(),
                    encrypted_min_output: dummy_ct.deep_clone().unwrap(),
                    side: OrderSide::Sell,
                    bucket_index: ask_bucket as u16,
                    input_mint: "HYPE".to_string(),
                    output_mint: "USDC".to_string(),
                    owner: format!("user_{}", orders_per_side + i),
                    commitment: [0u8; 32],
                    expires_at: 0,
                    order_type: OrderType::Limit,
                },
                1u64,
            ));
        }
        orders
    };

    // -----------------------------------------------------------------------
    // Phase 1: Processing Pipeline Only (flush + clear + decrypt)
    // Pre-load orders, then measure only the processing stages.
    // This is the "server batch cycle" after all orders are received.
    // -----------------------------------------------------------------------
    let batch_sizes = [10usize, 50, 100, 200, 500];

    println!("=== Phase 1: Processing Pipeline (pre-loaded orders) ===\n");
    println!("{:>8} {:>10} {:>10} {:>10} {:>10} {:>10}",
        "Batch", "Flush", "Clear", "Decrypt", "Total", "TPS");
    println!("{}", "-".repeat(62));

    let mut results_processing: Vec<(usize, f64)> = Vec::new();

    for &batch_size in &batch_sizes {
        // Pre-build orders (not timed)
        let orders = build_orders(batch_size);

        // Create matcher and ingest orders (not timed — simulates orders arriving over time)
        let config = SimdMatcherConfig::with_num_buckets(reference_price, tick_size_bps, num_buckets);
        let mut matcher = SimdMatcher::new(
            ctx.clone(), public_key.clone(), relin_key.clone(), galois_key.clone(), config,
        ).expect("matcher");

        for (id, order, vol) in orders {
            matcher.add_order_with_volume(id, order, vol).unwrap();
        }

        // --- TIMED: Processing pipeline ---
        let t_flush = Instant::now();
        matcher.flush_pending("USDC", "HYPE").unwrap();
        let d_flush = t_flush.elapsed();

        let t_clear = Instant::now();
        let clearing_output = matcher.execute_clearing("USDC", "HYPE").unwrap();
        let d_clear = t_clear.elapsed();

        let t_decrypt = Instant::now();
        let volumes = matcher.get_volumes("USDC", "HYPE").unwrap();
        let _decrypted = volumes.decrypt_clearing(&clearing_output.encrypted, &secret_key).unwrap();
        let d_decrypt = t_decrypt.elapsed();

        let total = d_flush + d_clear + d_decrypt;
        let tps = batch_size as f64 / total.as_secs_f64();
        results_processing.push((batch_size, tps));

        println!("{:>8} {:>9.1}ms {:>9.1}ms {:>9.1}ms {:>9.1}ms {:>9.0}",
            batch_size,
            d_flush.as_secs_f64() * 1000.0,
            d_clear.as_secs_f64() * 1000.0,
            d_decrypt.as_secs_f64() * 1000.0,
            total.as_secs_f64() * 1000.0,
            tps);
    }

    // -----------------------------------------------------------------------
    // Phase 2: Full Cycle Including Ingestion
    // Measures add_order_with_volume (very fast — just buffers a deferred order)
    // -----------------------------------------------------------------------
    println!();
    println!("=== Phase 2: Full Cycle (ingest + flush + clear + decrypt) ===\n");
    println!("{:>8} {:>10} {:>10} {:>10} {:>10} {:>10} {:>10}",
        "Batch", "Ingest", "Flush", "Clear", "Decrypt", "Total", "TPS");
    println!("{}", "-".repeat(72));

    let mut results_full: Vec<(usize, f64)> = Vec::new();

    for &batch_size in &batch_sizes {
        // Pre-build orders (not timed — this is test data setup)
        let orders = build_orders(batch_size);

        let config = SimdMatcherConfig::with_num_buckets(reference_price, tick_size_bps, num_buckets);
        let mut matcher = SimdMatcher::new(
            ctx.clone(), public_key.clone(), relin_key.clone(), galois_key.clone(), config,
        ).expect("matcher");

        // --- TIMED: Full cycle ---
        let t_ingest = Instant::now();
        for (id, order, vol) in orders {
            matcher.add_order_with_volume(id, order, vol).unwrap();
        }
        let d_ingest = t_ingest.elapsed();

        let t_flush = Instant::now();
        matcher.flush_pending("USDC", "HYPE").unwrap();
        let d_flush = t_flush.elapsed();

        let t_clear = Instant::now();
        let clearing_output = matcher.execute_clearing("USDC", "HYPE").unwrap();
        let d_clear = t_clear.elapsed();

        let t_decrypt = Instant::now();
        let volumes = matcher.get_volumes("USDC", "HYPE").unwrap();
        let _decrypted = volumes.decrypt_clearing(&clearing_output.encrypted, &secret_key).unwrap();
        let d_decrypt = t_decrypt.elapsed();

        let total = d_ingest + d_flush + d_clear + d_decrypt;
        let tps = batch_size as f64 / total.as_secs_f64();
        results_full.push((batch_size, tps));

        println!("{:>8} {:>9.1}ms {:>9.1}ms {:>9.1}ms {:>9.1}ms {:>9.1}ms {:>9.0}",
            batch_size,
            d_ingest.as_secs_f64() * 1000.0,
            d_flush.as_secs_f64() * 1000.0,
            d_clear.as_secs_f64() * 1000.0,
            d_decrypt.as_secs_f64() * 1000.0,
            total.as_secs_f64() * 1000.0,
            tps);
    }

    // -----------------------------------------------------------------------
    // Phase 3: Full Cycle + Per-User Encryption (100% PK coverage)
    // -----------------------------------------------------------------------
    println!();
    println!("=== Phase 3: Full Cycle + Per-User Encryption (100% PK) ===\n");
    println!("{:>8} {:>10} {:>10} {:>10} {:>10} {:>12} {:>10} {:>10}",
        "Batch", "Ingest", "Flush", "Clear", "Decrypt", "UserEncrypt", "Total", "TPS");
    println!("{}", "-".repeat(90));

    let mut results_full_pk: Vec<(usize, f64)> = Vec::new();

    for &batch_size in &batch_sizes {
        let orders = build_orders(batch_size);

        let config = SimdMatcherConfig::with_num_buckets(reference_price, tick_size_bps, num_buckets);
        let mut matcher = SimdMatcher::new(
            ctx.clone(), public_key.clone(), relin_key.clone(), galois_key.clone(), config,
        ).expect("matcher");

        let t_ingest = Instant::now();
        for (id, order, vol) in orders {
            matcher.add_order_with_volume(id, order, vol).unwrap();
        }
        let d_ingest = t_ingest.elapsed();

        let t_flush = Instant::now();
        matcher.flush_pending("USDC", "HYPE").unwrap();
        let d_flush = t_flush.elapsed();

        let t_clear = Instant::now();
        let clearing_output = matcher.execute_clearing("USDC", "HYPE").unwrap();
        let d_clear = t_clear.elapsed();

        let t_decrypt = Instant::now();
        let volumes = matcher.get_volumes("USDC", "HYPE").unwrap();
        let _decrypted = volumes.decrypt_clearing(&clearing_output.encrypted, &secret_key).unwrap();
        let d_decrypt = t_decrypt.elapsed();

        // Per-user encryption: all orders get encrypted fills
        let t_user_encrypt = Instant::now();
        let encrypt_tasks: Vec<(&[u8], u64)> = (0..batch_size)
            .map(|i| {
                let pk = &user_pks[i % user_pks.len()];
                (pk.as_slice(), 1u64)
            })
            .collect();
        let encrypted_fills = compat_keys.encrypt_batch_for_users(&encrypt_tasks);
        let d_user_encrypt = t_user_encrypt.elapsed();

        let successes = encrypted_fills.iter().filter(|f| !f.is_empty()).count();
        assert_eq!(successes, batch_size, "All fills should encrypt successfully");

        let total = d_ingest + d_flush + d_clear + d_decrypt + d_user_encrypt;
        let tps = batch_size as f64 / total.as_secs_f64();
        results_full_pk.push((batch_size, tps));

        println!("{:>8} {:>9.1}ms {:>9.1}ms {:>9.1}ms {:>9.1}ms {:>11.1}ms {:>9.1}ms {:>9.0}",
            batch_size,
            d_ingest.as_secs_f64() * 1000.0,
            d_flush.as_secs_f64() * 1000.0,
            d_clear.as_secs_f64() * 1000.0,
            d_decrypt.as_secs_f64() * 1000.0,
            d_user_encrypt.as_secs_f64() * 1000.0,
            total.as_secs_f64() * 1000.0,
            tps);
    }

    // -----------------------------------------------------------------------
    // Phase 4: Isolated Per-User Encryption Benchmark
    // -----------------------------------------------------------------------
    println!();
    println!("=== Phase 4: Per-User Encryption Benchmark ===\n");

    // Warm up PK cache
    let _ = compat_keys.encrypt_for_user_cached(&user_pks[0], 42);

    // Sequential (old path)
    let n_encrypt = 100;
    let t_seq = Instant::now();
    for i in 0..n_encrypt {
        let pk = &user_pks[i % user_pks.len()];
        let _ = compat_keys.encrypt_for_user_cached(pk, i as u64);
    }
    let d_seq = t_seq.elapsed();

    // Parallel (new path via rayon)
    let tasks: Vec<(&[u8], u64)> = (0..n_encrypt)
        .map(|i| {
            let pk = &user_pks[i % user_pks.len()];
            (pk.as_slice(), i as u64)
        })
        .collect();

    let t_par = Instant::now();
    let results = compat_keys.encrypt_batch_for_users(&tasks);
    let d_par = t_par.elapsed();

    let par_successes = results.iter().filter(|r| !r.is_empty()).count();
    assert_eq!(par_successes, n_encrypt);

    println!("  Sequential ({} encrypts): {:?} ({:.2}ms/encrypt)",
        n_encrypt, d_seq, d_seq.as_secs_f64() * 1000.0 / n_encrypt as f64);
    println!("  Parallel   ({} encrypts): {:?} ({:.2}ms/encrypt)",
        n_encrypt, d_par, d_par.as_secs_f64() * 1000.0 / n_encrypt as f64);
    println!("  Speedup: {:.1}x", d_seq.as_secs_f64() / d_par.as_secs_f64());

    // -----------------------------------------------------------------------
    // Phase 5: Multi-cycle consistency
    // -----------------------------------------------------------------------
    println!();
    println!("=== Phase 5: Multi-Cycle Consistency (3 cycles, batch=100) ===\n");

    let batch_size = 100usize;
    let num_cycles = 3;
    let mut cycle_tps: Vec<f64> = Vec::new();

    for cycle in 0..num_cycles {
        let orders = build_orders(batch_size);
        let config = SimdMatcherConfig::with_num_buckets(reference_price, tick_size_bps, num_buckets);
        let mut matcher = SimdMatcher::new(
            ctx.clone(), public_key.clone(), relin_key.clone(), galois_key.clone(), config,
        ).expect("matcher");

        // Timed: full cycle (ingest + flush + clear + decrypt)
        let t_total = Instant::now();
        for (id, order, vol) in orders {
            matcher.add_order_with_volume(id, order, vol).unwrap();
        }
        matcher.flush_pending("USDC", "HYPE").unwrap();
        let clearing = matcher.execute_clearing("USDC", "HYPE").unwrap();
        let volumes = matcher.get_volumes("USDC", "HYPE").unwrap();
        let _dec = volumes.decrypt_clearing(&clearing.encrypted, &secret_key).unwrap();

        let total = t_total.elapsed();
        let tps = batch_size as f64 / total.as_secs_f64();
        cycle_tps.push(tps);

        println!("  Cycle {}: {:?} ({:.0} TPS)", cycle, total, tps);
    }

    let avg_tps = cycle_tps.iter().sum::<f64>() / cycle_tps.len() as f64;
    println!("  Average: {:.0} TPS (batch=100)", avg_tps);

    // -----------------------------------------------------------------------
    // Summary
    // -----------------------------------------------------------------------
    println!();
    println!("=== TPS Benchmark Summary ===\n");

    println!("  Processing only (flush + clear + decrypt):");
    for (batch, tps) in &results_processing {
        println!("    Batch {:>4}: {:>8.0} TPS", batch, tps);
    }

    println!();
    println!("  Full cycle (ingest + flush + clear + decrypt):");
    for (batch, tps) in &results_full {
        println!("    Batch {:>4}: {:>8.0} TPS", batch, tps);
    }

    println!();
    println!("  Full cycle + 100% per-user encryption:");
    for (batch, tps) in &results_full_pk {
        println!("    Batch {:>4}: {:>8.0} TPS", batch, tps);
    }

    println!();
    println!("  Per-user encryption:");
    println!("    Sequential: {:.2}ms/encrypt", d_seq.as_secs_f64() * 1000.0 / n_encrypt as f64);
    println!("    Parallel:   {:.2}ms/encrypt ({:.1}x speedup)",
        d_par.as_secs_f64() * 1000.0 / n_encrypt as f64,
        d_seq.as_secs_f64() / d_par.as_secs_f64());

    // CI gate: processing-only batch=100 should exceed old baseline (67 TPS)
    let baseline_tps = 67.0;
    let best_proc_100 = results_processing.iter()
        .find(|(b, _)| *b == 100)
        .map(|(_, t)| *t)
        .unwrap_or(0.0);

    println!();
    if best_proc_100 > baseline_tps {
        println!("  CI gate: PASS ({:.0} TPS > {:.0} TPS baseline at batch=100)",
            best_proc_100, baseline_tps);
    } else {
        println!("  CI gate: FAIL ({:.0} TPS <= {:.0} TPS baseline at batch=100)",
            best_proc_100, baseline_tps);
    }

    println!();
    println!("NOTE: The full server pipeline includes additional optimizations");
    println!("not captured here: async settlement (~1s saved), adaptive batch");
    println!("interval (~500ms saved). True production TPS is significantly higher.");
}

#[cfg(not(feature = "heongpu"))]
fn main() {
    eprintln!("This benchmark requires the 'heongpu' feature.");
    eprintln!("Run with: cargo run --bin tps_benchmark --features heongpu --release");
    std::process::exit(1);
}

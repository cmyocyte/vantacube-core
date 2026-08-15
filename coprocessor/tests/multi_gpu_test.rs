//! Multi-GPU Matcher Tests
//!
//! Tests the multi-GPU clearing pipeline with sharded bucket distribution.
//! Requires multiple GPUs and the heongpu feature.
//!
//! Run with: cargo run --features heongpu --release --bin multi_gpu_test

use std::sync::Arc;
use std::time::Instant;

#[cfg(feature = "heongpu")]
fn main() {
    use fhe_dex_coprocessor::heongpu::{
        self, BfvContext, BfvParams, KeyPair, EncryptedInt,
        MultiGpuMatcher, MultiGpuConfig,
        matcher::BucketConfig,
        shard::NUM_BUCKETS,
    };

    println!("=== Multi-GPU Matcher Test ===\n");

    // Initialize HEonGPU
    if let Err(e) = heongpu::init() {
        eprintln!("Failed to initialize HEonGPU: {:?}", e);
        eprintln!("Make sure libheongpu_bfv_wrapper.so is installed.");
        return;
    }

    let gpu_count = heongpu::gpu_count();
    println!("✓ HEonGPU initialized");
    println!("  GPUs available: {}\n", gpu_count);

    if gpu_count < 2 {
        println!("⚠ Multi-GPU test requires at least 2 GPUs.");
        println!("  Running single-GPU fallback test...\n");
    }

    // Determine number of GPUs to use
    let num_gpus = gpu_count.min(4).max(1);
    println!("Using {} GPU(s) for multi-GPU test\n", num_gpus);

    // Create BFV context
    let params = BfvParams::default();
    let ctx = match BfvContext::new(params.clone()) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            eprintln!("Failed to create context: {:?}", e);
            return;
        }
    };
    println!("✓ BFV context created");
    println!("  Polynomial degree: {}", params.poly_modulus_degree);

    // Generate keys
    println!("Generating keys...");
    let start = Instant::now();
    let KeyPair { secret_key, public_key, relin_key, galois_key: _ } = match KeyPair::generate(ctx.clone()) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("Failed to generate keys: {:?}", e);
            return;
        }
    };
    let secret_key = Arc::new(secret_key);
    let public_key = Arc::new(public_key);
    let relin_key = Arc::new(relin_key);
    println!("✓ Keys generated in {:?}\n", start.elapsed());

    // Create multi-GPU configuration
    let config = MultiGpuConfig {
        num_gpus,
        streams_per_gpu: 8,
        bucket_config: BucketConfig::new(100_000, 100), // Reference price 100k, 1% tick
        bfv_params: params,
        memory_config: None,
    };

    println!("Creating MultiGpuMatcher...");
    println!("  GPUs: {}", config.num_gpus);
    println!("  Streams per GPU: {}", config.streams_per_gpu);
    println!("  Buckets: {}", NUM_BUCKETS);
    println!("  Buckets per shard: ~{}", NUM_BUCKETS / num_gpus);

    let start = Instant::now();
    let mut matcher = match MultiGpuMatcher::new(config.clone(), ctx.clone(), secret_key.clone(), public_key.clone(), relin_key.clone()) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("Failed to create MultiGpuMatcher: {:?}", e);
            return;
        }
    };
    println!("✓ MultiGpuMatcher created in {:?}\n", start.elapsed());

    // Report initial memory status
    if let Some(summary) = matcher.memory_summary() {
        println!("Initial GPU Memory Status:");
        for status in &summary.per_device {
            println!("  GPU {}: {} MB / {} MB ({:.1}%)",
                status.device_id,
                status.used_bytes / (1024 * 1024),
                status.total_bytes / (1024 * 1024),
                status.usage_percentage * 100.0
            );
        }
        println!();
    }

    // Test with different order counts
    let order_counts = [10, 50, 100, 200];

    for order_count in order_counts {
        println!("=== Test: {} orders across {} GPUs ===", order_count, num_gpus);

        // Reset matcher for fresh test
        if let Err(e) = matcher.reset() {
            eprintln!("Failed to reset matcher: {:?}", e);
            continue;
        }

        let center_bucket = NUM_BUCKETS / 2;
        let half = order_count / 2;
        let mut encrypt_time = std::time::Duration::ZERO;
        let mut add_time = std::time::Duration::ZERO;

        // Add bid orders (distribute across lower buckets)
        println!("  Adding {} bid orders...", half);
        for i in 0..half {
            // Distribute bids across buckets 32-64 (below center)
            let bucket_idx = center_bucket - 32 + (i % 32);
            let volume = 100 + (i as u64 * 10);

            let start = Instant::now();
            let enc_volume = match EncryptedInt::encrypt(&public_key, &[volume]) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("  ✗ Failed to encrypt bid: {:?}", e);
                    continue;
                }
            };
            encrypt_time += start.elapsed();

            let start = Instant::now();
            if let Err(e) = matcher.add_order(bucket_idx, &enc_volume, true) {
                eprintln!("  ✗ Failed to add bid order: {:?}", e);
                continue;
            }
            add_time += start.elapsed();
        }

        // Add ask orders (distribute across higher buckets)
        println!("  Adding {} ask orders...", half);
        for i in 0..half {
            // Distribute asks across buckets 64-96 (at and above center)
            let bucket_idx = center_bucket + (i % 32);
            let volume = 100 + (i as u64 * 10);

            let start = Instant::now();
            let enc_volume = match EncryptedInt::encrypt(&public_key, &[volume]) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("  ✗ Failed to encrypt ask: {:?}", e);
                    continue;
                }
            };
            encrypt_time += start.elapsed();

            let start = Instant::now();
            if let Err(e) = matcher.add_order(bucket_idx, &enc_volume, false) {
                eprintln!("  ✗ Failed to add ask order: {:?}", e);
                continue;
            }
            add_time += start.elapsed();
        }

        println!("  ✓ Orders encrypted: {:?}", encrypt_time);
        println!("  ✓ Orders added to shards: {:?}", add_time);

        // Check memory before clearing
        if let Err(e) = matcher.check_memory_for_clearing() {
            eprintln!("  ✗ Memory check failed: {:?}", e);
            continue;
        }
        println!("  ✓ Memory check passed");

        // Execute multi-GPU clearing
        println!("  Executing multi-GPU clearing...");
        let start = Instant::now();
        let result = match matcher.execute_clearing() {
            Ok(r) => r,
            Err(e) => {
                eprintln!("  ✗ Clearing failed: {:?}", e);
                continue;
            }
        };
        let clearing_time = start.elapsed();
        println!("  ✓ Clearing completed in {:?}", clearing_time);

        // Decrypt results
        println!("  Decrypting results...");
        let start = Instant::now();

        // Decrypt clearing bucket index
        let clearing_bucket = match result.clearing_bucket_index.decrypt(&secret_key) {
            Ok(vals) => vals[0],
            Err(e) => {
                eprintln!("  ✗ Failed to decrypt clearing bucket: {:?}", e);
                continue;
            }
        };

        // Decrypt has_clearing flag
        let has_clearing = match result.has_clearing.as_int().decrypt(&secret_key) {
            Ok(vals) => {
                let p = 786433u64;
                vals[0] < p / 2 // Interpret as boolean (1 = true, 0 = false)
            },
            Err(e) => {
                eprintln!("  ✗ Failed to decrypt has_clearing: {:?}", e);
                continue;
            }
        };

        let decrypt_time = start.elapsed();
        println!("  ✓ Decrypted in {:?}", decrypt_time);

        // Calculate totals
        let total_time = encrypt_time + add_time + clearing_time + decrypt_time;
        let tps = order_count as f64 / total_time.as_secs_f64();

        // Report results
        println!("\n  Results:");
        println!("    Clearing found: {}", has_clearing);
        println!("    Clearing bucket: {}", clearing_bucket);
        println!("    Clearing price: {} (bucket {} * tick)",
            result.config.bucket_to_price(clearing_bucket as usize),
            clearing_bucket
        );

        println!("\n  Timing:");
        println!("    Encrypt:  {:?}", encrypt_time);
        println!("    Add:      {:?}", add_time);
        println!("    Clear:    {:?}", clearing_time);
        println!("    Decrypt:  {:?}", decrypt_time);
        println!("    ────────────────");
        println!("    TOTAL:    {:?}", total_time);
        println!("    TPS:      {:.2}", tps);

        // Count crossing flags
        let mut crossing_count = 0;
        for flag in &result.crossing_flags {
            if let Ok(vals) = flag.as_int().decrypt(&secret_key) {
                let p = 786433u64;
                if vals[0] < p / 2 {
                    crossing_count += 1;
                }
            }
        }
        println!("\n  Crossing flags: {}/{}", crossing_count, NUM_BUCKETS);

        // Memory after clearing
        if let Some(summary) = matcher.memory_summary() {
            println!("\n  Memory after clearing:");
            for status in &summary.per_device {
                println!("    GPU {}: {} MB used ({:.1}%)",
                    status.device_id,
                    status.used_bytes / (1024 * 1024),
                    status.usage_percentage * 100.0
                );
            }
        }

        println!();
    }

    // Test memory manager functionality
    println!("=== Memory Manager Test ===\n");

    if let Some(mgr) = matcher.memory_manager() {
        // Get summary
        match mgr.summary() {
            Ok(summary) => {
                println!("{}", summary);
            }
            Err(e) => {
                eprintln!("Failed to get memory summary: {:?}", e);
            }
        }

        // Test memory estimation
        let poly_degree = 8192;
        let ciphertext_count = 100;

        let operations = ["add", "mul", "compare", "batch_add", "batch_mul", "batch_compare"];
        println!("Memory estimates for {} ciphertexts (poly_degree={}):", ciphertext_count, poly_degree);
        for op in &operations {
            let estimate = fhe_dex_coprocessor::heongpu::GpuMemoryManager::estimate_memory(
                op, ciphertext_count, poly_degree
            );
            println!("  {}: {} MB", op, estimate / (1024 * 1024));
        }
    }

    // Stress test: rapid clearing cycles
    println!("\n=== Stress Test: Rapid Clearing Cycles ===\n");

    let num_cycles = 5;
    let orders_per_cycle = 50;
    let mut cycle_times = Vec::new();

    for cycle in 0..num_cycles {
        // Reset
        if let Err(e) = matcher.reset() {
            eprintln!("Cycle {}: Reset failed: {:?}", cycle, e);
            continue;
        }

        // Add orders quickly
        let center = NUM_BUCKETS / 2;
        for i in 0..(orders_per_cycle / 2) {
            let bid_bucket = center - 16 + (i % 16);
            let ask_bucket = center + (i % 16);
            let volume = (100 + i * 5) as u64;

            let enc_vol = match EncryptedInt::encrypt(&public_key, &[volume]) {
                Ok(v) => v,
                Err(_) => continue,
            };

            let _ = matcher.add_order(bid_bucket, &enc_vol, true);
            let _ = matcher.add_order(ask_bucket, &enc_vol, false);
        }

        // Time the clearing
        let start = Instant::now();
        match matcher.execute_clearing() {
            Ok(_) => {
                let elapsed = start.elapsed();
                cycle_times.push(elapsed);
                println!("  Cycle {}: {:?}", cycle, elapsed);
            }
            Err(e) => {
                eprintln!("  Cycle {}: Failed: {:?}", cycle, e);
            }
        }
    }

    if !cycle_times.is_empty() {
        let total: std::time::Duration = cycle_times.iter().sum();
        let avg = total / cycle_times.len() as u32;
        let min = cycle_times.iter().min().unwrap();
        let max = cycle_times.iter().max().unwrap();

        println!("\n  Summary ({} cycles):", cycle_times.len());
        println!("    Average: {:?}", avg);
        println!("    Min:     {:?}", min);
        println!("    Max:     {:?}", max);
        println!("    Total:   {:?}", total);
    }

    println!("\n=== Multi-GPU Test Complete ===");
}

#[cfg(not(feature = "heongpu"))]
fn main() {
    println!("This test requires the 'heongpu' feature.");
    println!("Run with: cargo run --features heongpu --release --bin multi_gpu_test");
}

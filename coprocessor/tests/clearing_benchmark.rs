//! End-to-End Clearing Benchmark
//!
//! Measures the full clearing pipeline performance using HEonGPU.
//! Run with: cargo run --features heongpu --release --bin clearing_benchmark

use std::sync::Arc;
use std::time::Instant;

#[cfg(feature = "heongpu")]
fn main() {
    use fhe_dex_coprocessor::heongpu::{
        self, BfvContext, BfvParams, KeyPair, EncryptedInt, EncryptedBool,
        ComparisonOperator, BatchedOperator,
        matcher::{HEonGpuBucketVolumes, BucketConfig, DEFAULT_NUM_BUCKETS},
    };

    println!("=== HEonGPU End-to-End Clearing Benchmark ===\n");

    // Initialize HEonGPU
    if let Err(e) = heongpu::init() {
        eprintln!("Failed to initialize HEonGPU: {:?}", e);
        eprintln!("Make sure libheongpu_bfv_wrapper.so is installed.");
        return;
    }

    println!("✓ HEonGPU initialized");
    println!("  GPUs available: {}\n", heongpu::gpu_count());

    // Create BFV context
    let params = BfvParams::default();
    let ctx = match BfvContext::new(params) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            eprintln!("Failed to create context: {:?}", e);
            return;
        }
    };
    println!("✓ BFV context created");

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
    let public_key = Arc::new(public_key);
    let relin_key = Arc::new(relin_key);
    println!("✓ Keys generated in {:?}\n", start.elapsed());

    // Create operators
    let num_streams = 8;
    let operator = match BatchedOperator::with_relin_key(ctx.clone(), relin_key.clone(), num_streams) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("Failed to create operator: {:?}", e);
            return;
        }
    };

    let comparator = match ComparisonOperator::new(ctx.clone(), relin_key.clone(), num_streams) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed to create comparator: {:?}", e);
            return;
        }
    };
    println!("✓ Operators created ({} CUDA streams)\n", num_streams);

    // Test different batch sizes
    let batch_sizes = [10, 50, 100, 200, 500, 1000];

    for batch_size in batch_sizes {
        println!("=== Batch Size: {} orders ===", batch_size);

        // Create bucket configuration
        let config = BucketConfig::new(100_000, 100); // Reference price 100k, 1% tick

        // Create bucket volumes
        let mut volumes = match HEonGpuBucketVolumes::new(ctx.clone(), &public_key, config.clone()) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("Failed to create bucket volumes: {:?}", e);
                continue;
            }
        };

        // Generate synthetic orders
        // Half bids at lower buckets, half asks at higher buckets
        // This should create a clearing point around the center
        println!("  Generating {} synthetic orders...", batch_size);

        let half = batch_size / 2;
        let mut order_encrypt_time = std::time::Duration::ZERO;
        let mut add_volume_time = std::time::Duration::ZERO;

        let center_bucket = config.center_bucket();

        // Add bid orders (lower buckets - below center)
        for i in 0..half {
            // Bids at buckets 32-64 (below center)
            let bucket_idx = center_bucket - 32 + (i % 32);
            let volume = 100 + (i as u64 * 10); // Varying volumes

            // Encrypt volume
            let start = Instant::now();
            let enc_volume = match EncryptedInt::encrypt(&public_key, &[volume]) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Failed to encrypt bid volume: {:?}", e);
                    continue;
                }
            };
            order_encrypt_time += start.elapsed();

            // Add to bucket
            let start = Instant::now();
            if let Err(e) = volumes.add_bid_volume(bucket_idx, &enc_volume, &operator) {
                eprintln!("Failed to add bid volume: {:?}", e);
                continue;
            }
            add_volume_time += start.elapsed();
        }

        // Add ask orders (higher buckets - at and above center)
        for i in 0..half {
            // Asks at buckets 64-96 (at and above center)
            let bucket_idx = center_bucket + (i % 32);
            let volume = 100 + (i as u64 * 10); // Varying volumes

            // Encrypt volume
            let start = Instant::now();
            let enc_volume = match EncryptedInt::encrypt(&public_key, &[volume]) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Failed to encrypt ask volume: {:?}", e);
                    continue;
                }
            };
            order_encrypt_time += start.elapsed();

            // Add to bucket
            let start = Instant::now();
            if let Err(e) = volumes.add_ask_volume(bucket_idx, &enc_volume, &operator) {
                eprintln!("Failed to add ask volume: {:?}", e);
                continue;
            }
            add_volume_time += start.elapsed();
        }

        println!("  ✓ Orders encrypted in {:?}", order_encrypt_time);
        println!("  ✓ Volumes added in {:?}", add_volume_time);

        // Execute clearing
        println!("  Executing clearing...");
        let start = Instant::now();
        let clearing_result = match volumes.find_clearing_bucket(&operator, &comparator) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("  ✗ Clearing failed: {:?}", e);
                continue;
            }
        };
        let clearing_time = start.elapsed();
        println!("  ✓ Clearing executed in {:?}", clearing_time);

        // Decrypt results
        println!("  Decrypting results...");
        let start = Instant::now();
        let decrypted = match clearing_result.decrypt(&secret_key) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("  ✗ Decryption failed: {:?}", e);
                continue;
            }
        };
        let decrypt_time = start.elapsed();
        println!("  ✓ Results decrypted in {:?}", decrypt_time);

        // Report results
        let total_time = order_encrypt_time + add_volume_time + clearing_time + decrypt_time;
        let tps = batch_size as f64 / total_time.as_secs_f64();

        println!("\n  Results:");
        println!("    Clearing bucket: {}", decrypted.clearing_bucket);
        println!("    Clearing price: {}", decrypted.clearing_price);
        println!("    Matched volume: {}", decrypted.matched_volume);
        println!("    Is valid: {}", decrypted.is_valid);

        println!("\n  Timing breakdown:");
        println!("    Encrypt orders: {:?}", order_encrypt_time);
        println!("    Add to buckets: {:?}", add_volume_time);
        println!("    Execute clearing: {:?}", clearing_time);
        println!("    Decrypt results: {:?}", decrypt_time);
        println!("    ─────────────────");
        println!("    TOTAL: {:?}", total_time);
        println!("    TPS: {:.2}", tps);

        // Count crossing flags for debugging
        let crossing_count = decrypted.crossing_flags.iter().filter(|&&f| f).count();
        println!("\n  Debug info:");
        println!("    Crossing flags (true count): {}/{}", crossing_count, DEFAULT_NUM_BUCKETS);

        println!();
    }

    // Benchmark comparison operations alone
    println!("=== Isolated Comparison Benchmark ===\n");

    let num_comparisons = 128;
    println!("Benchmarking {} comparisons...", num_comparisons);

    // Create pairs of encrypted values
    let mut pairs: Vec<(EncryptedInt, EncryptedInt)> = Vec::new();
    for i in 0..num_comparisons {
        let a = (i * 1000 + 500) as u64;
        let b = (i * 700 + 300) as u64;
        let enc_a = EncryptedInt::encrypt(&public_key, &[a]).unwrap();
        let enc_b = EncryptedInt::encrypt(&public_key, &[b]).unwrap();
        pairs.push((enc_a, enc_b));
    }
    println!("  ✓ Created {} encrypted pairs", pairs.len());

    // Benchmark ge_batch
    let pair_refs: Vec<_> = pairs.iter().map(|(a, b)| (a, b)).collect();
    let start = Instant::now();
    let results = comparator.ge_batch(&pair_refs).unwrap();
    let ge_batch_time = start.elapsed();
    println!("  ge_batch ({} comparisons): {:?}", num_comparisons, ge_batch_time);
    println!("    Per comparison: {:.2} µs", ge_batch_time.as_micros() as f64 / num_comparisons as f64);

    // Benchmark find_first_true
    println!("\nBenchmarking find_first_true on {} flags...", results.len());
    let start = Instant::now();
    let (index, any_true) = comparator.find_first_true(&results).unwrap();
    let find_first_time = start.elapsed();
    println!("  find_first_true: {:?}", find_first_time);

    // Decrypt to verify
    let index_val = index.decrypt(&secret_key).unwrap()[0];
    let any_true_val = any_true.as_int().decrypt(&secret_key).unwrap()[0];
    let p = 786433u64;
    let any_true_bool = any_true_val < p / 2;
    println!("  First true index: {}, any_true: {}", index_val, any_true_bool);

    // Benchmark parallel_prefix_or
    println!("\nBenchmarking parallel_prefix_or on {} flags...", results.len());
    let start = Instant::now();
    let _prefix = comparator.parallel_prefix_or(&results).unwrap();
    let prefix_or_time = start.elapsed();
    println!("  parallel_prefix_or: {:?}", prefix_or_time);

    println!("\n=== Benchmark Complete ===");
}

#[cfg(not(feature = "heongpu"))]
fn main() {
    println!("This benchmark requires the 'heongpu' feature.");
    println!("Run with: cargo run --features heongpu --release --bin clearing_benchmark");
}

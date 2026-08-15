//! Comparison Operator Verification Tests
//!
//! Tests the hybrid comparison implementation on GPU.
//! Run with: cargo run --features heongpu --release --bin comparison_test

use std::sync::Arc;
use std::time::Instant;

#[cfg(feature = "heongpu")]
fn main() {
    use fhe_dex_coprocessor::heongpu::{
        self, BfvContext, BfvParams, KeyPair, ComparisonOperator, EncryptedInt, EncryptedBool,
        SAFE_RANGE_UPPER, COMPARISON_POLY_N,
    };

    println!("=== HEonGPU Comparison Operator Test ===\n");

    // Initialize HEonGPU
    if let Err(e) = heongpu::init() {
        eprintln!("Failed to initialize HEonGPU: {:?}", e);
        eprintln!("Make sure libheongpu_bfv_wrapper.so is installed.");
        return;
    }

    println!("✓ HEonGPU initialized");
    println!("  GPUs available: {}", heongpu::gpu_count());

    // Create BFV context
    let params = BfvParams::default();
    let p = params.plain_modulus;
    println!("  Plain modulus: {}", p);
    println!("  Half modulus: {}", p / 2);
    println!("  Safe range: [0, {}]", SAFE_RANGE_UPPER);
    println!("  Polynomial exact range: [0, {}] ∪ [{}, {}]",
        COMPARISON_POLY_N, p - COMPARISON_POLY_N as u64, p - 1);

    let ctx = match BfvContext::new(params) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            eprintln!("Failed to create context: {:?}", e);
            return;
        }
    };
    println!("✓ BFV context created\n");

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
    println!("✓ Keys generated in {:?}\n", start.elapsed());

    let relin_key = Arc::new(relin_key);

    // Create comparison operator
    let num_streams = 8;
    let comparator = match ComparisonOperator::new(ctx.clone(), relin_key, num_streams) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed to create comparator: {:?}", e);
            return;
        }
    };
    println!("✓ Comparison operator created ({} streams)\n", num_streams);

    // Test cases - focus on values within the polynomial's exact range
    // For exact results, differences should be ≤ COMPARISON_POLY_N (20)
    let test_cases: Vec<(u64, u64, bool, &str)> = vec![
        // (a, b, expected_ge, description)
        // EXACT CASES: difference ≤ 20
        (20, 0, true, "Exact: 20 >= 0 (diff=20)"),
        (0, 20, false, "Exact: 0 >= 20 (diff=p-20)"),
        (10, 5, true, "Exact: 10 >= 5 (diff=5)"),
        (5, 10, false, "Exact: 5 >= 10 (diff=p-5)"),
        (100, 100, true, "Exact: 100 >= 100 (diff=0)"),
        (0, 0, true, "Exact: 0 >= 0 (diff=0)"),
        (1, 0, true, "Exact: 1 >= 0 (diff=1)"),
        (0, 1, false, "Exact: 0 >= 1 (diff=p-1)"),
        (15, 0, true, "Exact: 15 >= 0 (diff=15)"),
        (0, 15, false, "Exact: 0 >= 15 (diff=p-15)"),

        // BOUNDARY CASES: difference = 20 (edge of exact range)
        (25, 5, true, "Boundary: 25 >= 5 (diff=20)"),
        (5, 25, false, "Boundary: 5 >= 25 (diff=p-20)"),

        // APPROXIMATE CASES: difference > 20 (polynomial may not be exact)
        // These test the polynomial's behavior outside the exact range
        (100, 50, true, "Approx: 100 >= 50 (diff=50)"),
        (50, 100, false, "Approx: 50 >= 100 (diff=p-50)"),
    ];

    println!("=== Fast Path (Polynomial) Tests ===");
    comparator.set_fast_path(true);
    println!("Mode: Fast path (polynomial approximation)\n");

    let mut passed = 0;
    let mut failed = 0;
    let mut total_time = std::time::Duration::ZERO;

    for (a, b, expected, desc) in &test_cases {
        // Encrypt values using EncryptedInt static method
        let enc_a = match EncryptedInt::encrypt(&public_key, &[*a]) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("  ✗ Failed to encrypt a={}: {:?}", a, e);
                failed += 1;
                continue;
            }
        };

        let enc_b = match EncryptedInt::encrypt(&public_key, &[*b]) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("  ✗ Failed to encrypt b={}: {:?}", b, e);
                failed += 1;
                continue;
            }
        };

        // Perform comparison
        let start = Instant::now();
        let result = match comparator.ge(&enc_a, &enc_b) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("  ✗ {}: comparison failed: {:?}", desc, e);
                failed += 1;
                continue;
            }
        };
        let elapsed = start.elapsed();
        total_time += elapsed;

        // Decrypt result using method on EncryptedInt
        let decrypted = match result.as_int().decrypt(&secret_key) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("  ✗ {}: decryption failed: {:?}", desc, e);
                failed += 1;
                continue;
            }
        };

        let raw_value = decrypted.first().copied().unwrap_or(0);
        let p = 786433u64;
        let half_p = p / 2;
        // Threshold interpretation: d < p/2 means a >= b (true)
        let result_bool = raw_value < half_p;

        // Note: Current implementation is a placeholder, so results may not match
        // This test structure is for when the polynomial is properly implemented
        if result_bool == *expected {
            println!("  ✓ {} = {} [{:?}]", desc, result_bool, elapsed);
            passed += 1;
        } else {
            // For now, mark as "expected mismatch" since implementation is placeholder
            println!("  ⚠ {} = {} (expected {}) [{:?}]", desc, result_bool, expected, elapsed);
            println!("    Note: Placeholder implementation - mismatch expected");
            failed += 1;
        }
    }

    println!("\n=== Summary ===");
    println!("Passed: {}/{}", passed, test_cases.len());
    println!("Failed: {}/{}", failed, test_cases.len());
    println!("Total comparison time: {:?}", total_time);
    if !test_cases.is_empty() {
        println!("Average per comparison: {:?}", total_time / test_cases.len() as u32);
    }

    // Test select operation
    println!("\n=== Select Operation Test ===");

    let a_val = 100u64;
    let b_val = 50u64;

    let enc_a = EncryptedInt::encrypt(&public_key, &[a_val]).unwrap();
    let enc_b = EncryptedInt::encrypt(&public_key, &[b_val]).unwrap();

    // Test min
    println!("\nTesting min({}, {})...", a_val, b_val);
    let start = Instant::now();
    match comparator.min(&enc_a, &enc_b) {
        Ok(min_result) => {
            let elapsed = start.elapsed();
            match min_result.decrypt(&secret_key) {
                Ok(dec) => {
                    let min_val = dec.first().copied().unwrap_or(0);
                    println!("  Result: {} [{:?}]", min_val, elapsed);
                    println!("  Expected: {}", std::cmp::min(a_val, b_val));
                }
                Err(e) => println!("  Decryption failed: {:?}", e),
            }
        }
        Err(e) => println!("  min() failed: {:?}", e),
    }

    // Test max
    println!("\nTesting max({}, {})...", a_val, b_val);
    let start = Instant::now();
    match comparator.max(&enc_a, &enc_b) {
        Ok(max_result) => {
            let elapsed = start.elapsed();
            match max_result.decrypt(&secret_key) {
                Ok(dec) => {
                    let max_val = dec.first().copied().unwrap_or(0);
                    println!("  Result: {} [{:?}]", max_val, elapsed);
                    println!("  Expected: {}", std::cmp::max(a_val, b_val));
                }
                Err(e) => println!("  Decryption failed: {:?}", e),
            }
        }
        Err(e) => println!("  max() failed: {:?}", e),
    }

    // Benchmark batch comparison
    println!("\n=== Batch Comparison Benchmark ===");
    let batch_sizes = [10, 50, 100];

    for batch_size in batch_sizes {
        println!("\nBatch size: {}", batch_size);

        // Create batch of random-ish pairs
        let mut pairs = Vec::with_capacity(batch_size);
        for i in 0..batch_size {
            let a = ((i * 1000 + 500) % 50000) as u64;
            let b = ((i * 700 + 300) % 50000) as u64;
            let enc_a = EncryptedInt::encrypt(&public_key, &[a]).unwrap();
            let enc_b = EncryptedInt::encrypt(&public_key, &[b]).unwrap();
            pairs.push((enc_a, enc_b));
        }

        let pair_refs: Vec<_> = pairs.iter().map(|(a, b)| (a, b)).collect();

        let start = Instant::now();
        match comparator.ge_batch(&pair_refs) {
            Ok(results) => {
                let elapsed = start.elapsed();
                println!("  Batch ge: {:?} ({:.2} µs/op)",
                    elapsed,
                    elapsed.as_micros() as f64 / batch_size as f64
                );
                println!("  Results count: {}", results.len());
            }
            Err(e) => {
                println!("  Batch ge failed: {:?}", e);
            }
        }
    }

    // Test parallel prefix OR
    println!("\n=== Parallel Prefix OR Test ===");

    // Create test flags: [false, false, true, true, false, true]
    // Prefix OR should be: [false, false, true, true, true, true]
    let test_flags_plain = [false, false, true, true, false, true];
    let mut test_flags: Vec<_> = Vec::new();

    for &flag in &test_flags_plain {
        let val = if flag { 1u64 } else { 0u64 };
        let enc = EncryptedInt::encrypt(&public_key, &[val]).unwrap();
        test_flags.push(EncryptedBool::from_encrypted_int(enc));
    }

    println!("Input flags: {:?}", test_flags_plain);

    let start = Instant::now();
    match comparator.parallel_prefix_or(&test_flags) {
        Ok(prefix) => {
            let elapsed = start.elapsed();
            let mut prefix_plain = Vec::new();
            for flag in &prefix {
                let val = flag.as_int().decrypt(&secret_key).unwrap()[0];
                let p = 786433u64;
                let half_p = p / 2;
                prefix_plain.push(val < half_p);
            }
            println!("Prefix OR result: {:?} [{:?}]", prefix_plain, elapsed);
            println!("Expected:         [false, false, true, true, true, true]");
        }
        Err(e) => println!("Prefix OR failed: {:?}", e),
    }

    // Test find_first_true
    println!("\n=== Find First True Test ===");

    let start = Instant::now();
    match comparator.find_first_true(&test_flags) {
        Ok((index, any_true)) => {
            let elapsed = start.elapsed();
            let index_val = index.decrypt(&secret_key).unwrap()[0];
            let any_true_val = any_true.as_int().decrypt(&secret_key).unwrap()[0];
            let p = 786433u64;
            let half_p = p / 2;
            let any_true_bool = any_true_val < half_p;

            println!("First true index: {} [{:?}]", index_val, elapsed);
            println!("Any true flag: {} (raw: {})", any_true_bool, any_true_val);
            println!("Expected: index=2, any_true=true");
        }
        Err(e) => println!("Find first true failed: {:?}", e),
    }

    // Test with all false flags
    println!("\n=== Find First True (all false) Test ===");

    let all_false_plain = [false, false, false, false];
    let mut all_false_flags: Vec<_> = Vec::new();

    for &flag in &all_false_plain {
        let val = if flag { 1u64 } else { 0u64 };
        let enc = EncryptedInt::encrypt(&public_key, &[val]).unwrap();
        all_false_flags.push(EncryptedBool::from_encrypted_int(enc));
    }

    let start = Instant::now();
    match comparator.find_first_true(&all_false_flags) {
        Ok((index, any_true)) => {
            let elapsed = start.elapsed();
            let index_val = index.decrypt(&secret_key).unwrap()[0];
            let any_true_val = any_true.as_int().decrypt(&secret_key).unwrap()[0];
            let p = 786433u64;
            let half_p = p / 2;
            let any_true_bool = any_true_val < half_p;

            println!("First true index: {} [{:?}]", index_val, elapsed);
            println!("Any true flag: {} (raw: {})", any_true_bool, any_true_val);
            println!("Expected: any_true=false (index undefined when no true)");
        }
        Err(e) => println!("Find first true (all false) failed: {:?}", e),
    }

    // Test with first element true
    println!("\n=== Find First True (first=true) Test ===");

    let first_true_plain = [true, false, false, false];
    let mut first_true_flags: Vec<_> = Vec::new();

    for &flag in &first_true_plain {
        let val = if flag { 1u64 } else { 0u64 };
        let enc = EncryptedInt::encrypt(&public_key, &[val]).unwrap();
        first_true_flags.push(EncryptedBool::from_encrypted_int(enc));
    }

    let start = Instant::now();
    match comparator.find_first_true(&first_true_flags) {
        Ok((index, any_true)) => {
            let elapsed = start.elapsed();
            let index_val = index.decrypt(&secret_key).unwrap()[0];
            let any_true_val = any_true.as_int().decrypt(&secret_key).unwrap()[0];
            let p = 786433u64;
            let half_p = p / 2;
            let any_true_bool = any_true_val < half_p;

            println!("First true index: {} [{:?}]", index_val, elapsed);
            println!("Any true flag: {} (raw: {})", any_true_bool, any_true_val);
            println!("Expected: index=0, any_true=true");
        }
        Err(e) => println!("Find first true (first=true) failed: {:?}", e),
    }

    println!("\n=== Test Complete ===");
}

#[cfg(not(feature = "heongpu"))]
fn main() {
    println!("This test requires the 'heongpu' feature.");
    println!("Run with: cargo run --features heongpu --release --bin comparison_test");
}

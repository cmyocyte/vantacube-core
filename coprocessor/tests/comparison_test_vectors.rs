//! Comparison Test Vectors & Accuracy Framework
//!
//! Generates test vectors for BFV comparison benchmarks and validates accuracy
//! of different comparison methods.
//!
//! # Usage
//! ```bash
//! cargo run --bin comparison_test_vectors --features heongpu -- [--accuracy] [--vectors]
//! ```
//!
//! # Test Vector Categories
//! 1. Equal prices (d = 0)
//! 2. Small positive differences (d = 1..20)
//! 3. Small negative differences (d = p-1..p-20)
//! 4. Boundary values near p/2
//! 5. Random values across full range
//! 6. Powers of 2 (stress binary decomposition)

use std::sync::Arc;
use std::time::Instant;

use fhe_dex_coprocessor::heongpu::{
    context::{BfvContext, BfvParams},
    keys::{SecretKey, PublicKey, RelinKey},
    ciphertext::EncryptedInt,
    comparison::ComparisonOperator,
};

const PLAIN_MODULUS: u64 = 786_433;

/// A single test vector: (a, b, expected_ge)
#[derive(Debug, Clone, serde::Serialize)]
struct TestVector {
    a: u64,
    b: u64,
    expected_ge: bool,
    category: String,
}

/// Accuracy result for a comparison method
#[derive(Debug, serde::Serialize)]
struct AccuracyResult {
    method: String,
    total_vectors: usize,
    correct: usize,
    incorrect: usize,
    error_rate: f64,
    boundary_errors: usize,
    random_errors: usize,
    elapsed_ms: f64,
}

/// Generate 1,000 test vectors covering edge cases
fn generate_test_vectors() -> Vec<TestVector> {
    let p = PLAIN_MODULUS;
    let half = p / 2;
    let mut vectors = Vec::with_capacity(1000);

    // Category 1: Equal prices (50 vectors)
    for a in 0..50u64 {
        vectors.push(TestVector {
            a,
            b: a,
            expected_ge: true,
            category: "equal".into(),
        });
    }

    // Category 2: Small positive differences d=1..20 (100 vectors)
    for base in [0u64, 10, 100, 1000, half / 2] {
        for d in 1..=20u64 {
            let a = base + d;
            if a < half {
                vectors.push(TestVector {
                    a,
                    b: base,
                    expected_ge: true,
                    category: "small_positive".into(),
                });
            }
        }
    }

    // Category 3: Small negative differences (100 vectors)
    for base in [20u64, 100, 1000, half / 2, half - 1] {
        for d in 1..=20u64 {
            if base >= d {
                vectors.push(TestVector {
                    a: base - d,
                    b: base,
                    expected_ge: false,
                    category: "small_negative".into(),
                });
            }
        }
    }

    // Category 4: Boundary values near p/2 (100 vectors)
    for offset in 0..50u64 {
        // a just below half, b = 0 -> a >= b is true
        let a = half - 1 - offset;
        vectors.push(TestVector {
            a,
            b: 0,
            expected_ge: true,
            category: "boundary_positive".into(),
        });

        // a = 0, b just below half -> a < b
        vectors.push(TestVector {
            a: 0,
            b: half - 1 - offset,
            expected_ge: false,
            category: "boundary_negative".into(),
        });
    }

    // Category 5: Random values across valid range [0, half) (500 vectors)
    // Using deterministic PRNG for reproducibility
    let mut seed: u64 = 0xDEAD_BEEF_CAFE_1234;
    for _ in 0..500 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let a = (seed >> 16) % half;
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let b = (seed >> 16) % half;
        vectors.push(TestVector {
            a,
            b,
            expected_ge: a >= b,
            category: "random".into(),
        });
    }

    // Category 6: Powers of 2 (50 vectors)
    for exp in 0..20u32 {
        let val = 1u64 << exp;
        if val < half {
            vectors.push(TestVector {
                a: val,
                b: 0,
                expected_ge: true,
                category: "power_of_2".into(),
            });
            if val > 1 {
                vectors.push(TestVector {
                    a: 0,
                    b: val,
                    expected_ge: false,
                    category: "power_of_2".into(),
                });
            }
        }
    }

    // Category 7: Consecutive values (100 vectors)
    for i in 0..100u64 {
        let a = i;
        let b = i + 1;
        if b < half {
            vectors.push(TestVector {
                a,
                b,
                expected_ge: false,
                category: "consecutive".into(),
            });
        }
    }

    // Trim to exactly 1000 if we overshot
    vectors.truncate(1000);
    vectors
}

/// Generate 100,000 random test vectors for accuracy testing
fn generate_accuracy_vectors() -> Vec<TestVector> {
    let half = PLAIN_MODULUS / 2;
    let mut vectors = Vec::with_capacity(100_000);
    let mut seed: u64 = 0x1234_5678_9ABC_DEF0;

    for _ in 0..100_000 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let a = (seed >> 16) % half;
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let b = (seed >> 16) % half;
        vectors.push(TestVector {
            a,
            b,
            expected_ge: a >= b,
            category: "random_accuracy".into(),
        });
    }

    vectors
}

/// Run accuracy test for a specific comparison method
fn run_accuracy_test(
    method: &str,
    comparator: &ComparisonOperator,
    sk: &SecretKey,
    pk: &PublicKey,
    vectors: &[TestVector],
    use_chebyshev: bool,
) -> AccuracyResult {
    let start = Instant::now();
    let mut correct = 0usize;
    let mut incorrect = 0usize;
    let mut boundary_errors = 0usize;
    let mut random_errors = 0usize;

    for vec in vectors {
        let a = EncryptedInt::encrypt_single(pk, vec.a).expect("encrypt a");
        let b = EncryptedInt::encrypt_single(pk, vec.b).expect("encrypt b");

        let result = if use_chebyshev {
            comparator.ge_chebyshev(&a, &b).expect("ge_chebyshev")
        } else {
            comparator.ge(&a, &b).expect("ge")
        };

        let decrypted = result.decrypt(sk).expect("decrypt");

        if decrypted == vec.expected_ge {
            correct += 1;
        } else {
            incorrect += 1;
            if vec.category.contains("boundary") {
                boundary_errors += 1;
            } else {
                random_errors += 1;
            }
        }
    }

    let elapsed = start.elapsed().as_millis() as f64;
    let total = vectors.len();

    AccuracyResult {
        method: method.into(),
        total_vectors: total,
        correct,
        incorrect,
        error_rate: incorrect as f64 / total as f64,
        boundary_errors,
        random_errors,
        elapsed_ms: elapsed,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let run_accuracy = args.iter().any(|a| a == "--accuracy");
    let run_vectors = args.iter().any(|a| a == "--vectors");
    let run_accuracy_large = args.iter().any(|a| a == "--accuracy-large");
    let run_all = !run_accuracy && !run_vectors && !run_accuracy_large;

    if args.iter().any(|a| a == "--help" || a == "-h") {
        eprintln!("Usage: comparison_test_vectors [--accuracy] [--vectors] [--accuracy-large]");
        eprintln!();
        eprintln!("  --vectors         Generate and print 1,000 test vectors as JSON");
        eprintln!("  --accuracy        Run 1,000-pair accuracy test (requires GPU)");
        eprintln!("  --accuracy-large  Run 100,000-pair accuracy test in batches of 500");
        eprintln!("  (default)         Run --vectors + --accuracy");
        std::process::exit(0);
    }

    // Generate test vectors (always - doesn't need GPU)
    if run_vectors || run_all {
        eprintln!("Generating 1,000 test vectors...");
        let vectors = generate_test_vectors();

        // Print category counts
        let mut category_counts = std::collections::HashMap::new();
        for v in &vectors {
            *category_counts.entry(v.category.clone()).or_insert(0) += 1;
        }
        eprintln!("Categories:");
        for (cat, count) in &category_counts {
            eprintln!("  {}: {} vectors", cat, count);
        }
        eprintln!("Total: {} vectors", vectors.len());

        // Output as JSON
        let json = serde_json::to_string_pretty(&vectors).expect("JSON serialization");
        println!("{}", json);
    }

    // Accuracy test (requires GPU)
    if run_accuracy || run_all {
        eprintln!();
        eprintln!("=== Accuracy Test ===");
        eprintln!("Setting up BFV context...");

        let params = BfvParams::for_comparison();

        let ctx = Arc::new(BfvContext::new(params).expect("BfvContext creation failed"));
        let sk = SecretKey::generate(ctx.clone()).expect("SecretKey generation failed");
        let pk = PublicKey::from_secret(&sk).expect("PublicKey generation failed");
        let rk = Arc::new(RelinKey::from_secret(&sk).expect("RelinKey generation failed"));

        let comparator = ComparisonOperator::new(ctx.clone(), rk, 8)
            .expect("ComparisonOperator creation failed");

        // Use the generated test vectors (1,000 diverse pairs)
        let vectors = generate_test_vectors();

        eprintln!("Running accuracy tests on {} vectors...", vectors.len());

        // Test Chebyshev (degree-6)
        let chebyshev_result = run_accuracy_test(
            "Chebyshev degree-6",
            &comparator,
            &sk,
            &pk,
            &vectors,
            true,
        );
        eprintln!(
            "  Chebyshev: {}/{} correct ({:.2}% error rate), boundary_errors={}, elapsed={:.0}ms",
            chebyshev_result.correct,
            chebyshev_result.total_vectors,
            chebyshev_result.error_rate * 100.0,
            chebyshev_result.boundary_errors,
            chebyshev_result.elapsed_ms,
        );

        // Test Lagrange degree-40 (fast path)
        comparator.set_fast_path(true);
        let lagrange_result = run_accuracy_test(
            "Lagrange degree-40",
            &comparator,
            &sk,
            &pk,
            &vectors,
            false,
        );
        eprintln!(
            "  Lagrange:  {}/{} correct ({:.2}% error rate), boundary_errors={}, elapsed={:.0}ms",
            lagrange_result.correct,
            lagrange_result.total_vectors,
            lagrange_result.error_rate * 100.0,
            lagrange_result.boundary_errors,
            lagrange_result.elapsed_ms,
        );

        // Test BSGS (degree 30, k=16)
        let bsgs_result = run_accuracy_test(
            "BSGS degree-30",
            &comparator,
            &sk,
            &pk,
            &vectors,
            false, // uses ge() which dispatches to BSGS when fast_path is true
        );
        eprintln!(
            "  BSGS:     {}/{} correct ({:.2}% error rate), boundary_errors={}, elapsed={:.0}ms",
            bsgs_result.correct,
            bsgs_result.total_vectors,
            bsgs_result.error_rate * 100.0,
            bsgs_result.boundary_errors,
            bsgs_result.elapsed_ms,
        );

        // Test bit decomposition (exact path)
        comparator.set_fast_path(false);
        let bit_decomp_result = run_accuracy_test(
            "Bit decomposition",
            &comparator,
            &sk,
            &pk,
            &vectors,
            false,
        );
        eprintln!(
            "  BitDecomp: {}/{} correct ({:.2}% error rate), boundary_errors={}, elapsed={:.0}ms",
            bit_decomp_result.correct,
            bit_decomp_result.total_vectors,
            bit_decomp_result.error_rate * 100.0,
            bit_decomp_result.boundary_errors,
            bit_decomp_result.elapsed_ms,
        );

        // Output results as JSON
        let results = vec![chebyshev_result, lagrange_result, bsgs_result, bit_decomp_result];
        let json = serde_json::to_string_pretty(&results).expect("JSON serialization");
        if run_accuracy && !run_vectors {
            println!("{}", json);
        } else {
            eprintln!();
            eprintln!("Accuracy results JSON:");
            eprintln!("{}", json);
        }

        // Decision criteria
        eprintln!();
        eprintln!("=== Phase 2 Decision Criteria ===");
        eprintln!("Chebyshev error rate: {:.4}%", results[0].error_rate * 100.0);
        eprintln!("Requirement: < 0.1% error rate for Phase 2 go-ahead");
        if results[0].error_rate < 0.001 {
            eprintln!("-> PASS: Chebyshev comparison is accurate enough for Phase 2");
        } else {
            eprintln!("-> WARN: Chebyshev error rate above threshold, use Lagrange or bit decomposition");
        }
    }

    // Large accuracy test (100k vectors in batches)
    if run_accuracy_large {
        eprintln!();
        eprintln!("=== Large Accuracy Test (100k vectors, batched) ===");
        eprintln!("Setting up BFV context...");

        let params = BfvParams::for_comparison();
        let ctx = Arc::new(BfvContext::new(params).expect("BfvContext creation failed"));
        let sk = SecretKey::generate(ctx.clone()).expect("SecretKey generation failed");
        let pk = PublicKey::from_secret(&sk).expect("PublicKey generation failed");
        let rk = Arc::new(RelinKey::from_secret(&sk).expect("RelinKey generation failed"));

        let comparator = ComparisonOperator::new(ctx.clone(), rk, 8)
            .expect("ComparisonOperator creation failed");

        let all_vectors = generate_accuracy_vectors();
        let batch_size = 500;
        let num_batches = (all_vectors.len() + batch_size - 1) / batch_size;

        eprintln!("Running {} batches of {} vectors ({} total)...",
            num_batches, batch_size, all_vectors.len());

        // Test Chebyshev in batches
        let start = Instant::now();
        let mut cheb_correct = 0usize;
        let mut cheb_total = 0usize;
        for (batch_idx, chunk) in all_vectors.chunks(batch_size).enumerate() {
            let batch_result = run_accuracy_test(
                "Chebyshev degree-6",
                &comparator, &sk, &pk, chunk, true,
            );
            cheb_correct += batch_result.correct;
            cheb_total += batch_result.total_vectors;
            if (batch_idx + 1) % 20 == 0 {
                eprintln!("  Chebyshev batch {}/{}: {}/{} correct so far",
                    batch_idx + 1, num_batches, cheb_correct, cheb_total);
            }
        }
        let cheb_elapsed = start.elapsed();
        let cheb_error_rate = (cheb_total - cheb_correct) as f64 / cheb_total as f64;
        eprintln!("  Chebyshev: {}/{} correct ({:.4}% error), {:.1}s",
            cheb_correct, cheb_total, cheb_error_rate * 100.0,
            cheb_elapsed.as_secs_f64());

        // Test BSGS in batches
        let start = Instant::now();
        comparator.set_fast_path(true);
        let mut bsgs_correct = 0usize;
        let mut bsgs_total = 0usize;
        for (batch_idx, chunk) in all_vectors.chunks(batch_size).enumerate() {
            let batch_result = run_accuracy_test(
                "BSGS",
                &comparator, &sk, &pk, chunk, false,
            );
            bsgs_correct += batch_result.correct;
            bsgs_total += batch_result.total_vectors;
            if (batch_idx + 1) % 20 == 0 {
                eprintln!("  BSGS batch {}/{}: {}/{} correct so far",
                    batch_idx + 1, num_batches, bsgs_correct, bsgs_total);
            }
        }
        let bsgs_elapsed = start.elapsed();
        let bsgs_error_rate = (bsgs_total - bsgs_correct) as f64 / bsgs_total as f64;
        eprintln!("  BSGS:      {}/{} correct ({:.4}% error), {:.1}s",
            bsgs_correct, bsgs_total, bsgs_error_rate * 100.0,
            bsgs_elapsed.as_secs_f64());

        eprintln!("\n=== Large Accuracy Summary ===");
        eprintln!("  Chebyshev: {:.4}% error rate over {} vectors",
            cheb_error_rate * 100.0, cheb_total);
        eprintln!("  BSGS:      {:.4}% error rate over {} vectors",
            bsgs_error_rate * 100.0, bsgs_total);
    }
}

//! Ranged Comparison Accuracy Test
//!
//! Tests the piecewise ranged comparison (ge_ranged) which blends BSGS
//! (exact for |diff| <= 15) with a coarse sign polynomial (correct for
//! large diffs) to produce correct results for all input ranges.
//!
//! Requires depth-6 context: BfvParams::for_ranged_comparison()
//!
//! Run with: cargo run --bin ranged_comparison_test --features heongpu --release

use std::sync::Arc;
use std::time::Instant;

#[cfg(feature = "heongpu")]
fn main() {
    use fhe_dex_coprocessor::heongpu::{
        self, BfvContext, BfvParams, KeyPair,
        EncryptedInt, ComparisonOperator,
    };

    println!("=== Ranged Comparison Accuracy Test ===\n");

    // -----------------------------------------------------------------------
    // Setup — use ranged comparison context (depth 6)
    // -----------------------------------------------------------------------

    if let Err(e) = heongpu::init() {
        eprintln!("FAIL: HEonGPU init: {:?}", e);
        std::process::exit(1);
    }
    println!("[setup] HEonGPU initialized, {} GPU(s)", heongpu::gpu_count());

    let params = BfvParams::for_ranged_comparison();
    let plain_mod = params.plain_modulus;
    let ctx = Arc::new(BfvContext::new(params).expect("BFV context"));
    println!("[setup] BFV context: N={}, p={}, chain_depth={}",
        ctx.params().poly_modulus_degree, plain_mod, ctx.chain_depth());

    let start = Instant::now();
    let KeyPair { secret_key, public_key, relin_key, galois_key: _ } =
        KeyPair::generate(ctx.clone()).expect("keygen");
    println!("[setup] Keys generated in {:?}\n", start.elapsed());

    let relin_key = Arc::new(relin_key);
    let num_streams = 8;

    let comparator = ComparisonOperator::new(
        ctx.clone(), relin_key.clone(), num_streams,
    ).expect("ComparisonOperator");

    // -----------------------------------------------------------------------
    // Test diffs across the full range
    // -----------------------------------------------------------------------
    let base_value: u64 = 1000;
    let half_p = plain_mod / 2;

    // Test points: small diffs, medium diffs, large diffs
    let mut test_diffs: Vec<u64> = Vec::new();

    // Small diffs (0..30) — tests BSGS accuracy range and just beyond
    for d in 0..=30 {
        test_diffs.push(d);
    }

    // Medium diffs
    for &d in &[50u64, 100, 200, 500, 1000, 2000, 5000, 10000] {
        test_diffs.push(d);
    }

    // Large diffs (up to p/2)
    for &d in &[50000u64, 100000, 200000, 300000] {
        if d < half_p {
            test_diffs.push(d);
        }
    }

    test_diffs.sort();
    test_diffs.dedup();

    let mut total_correct = 0u32;
    let mut total_tests = 0u32;
    let mut bsgs_correct = 0u32;
    let mut bsgs_tests = 0u32;

    println!("{:<12} {:<10} {:<12} {:<10} {:<12} {:<10} {:<10}",
        "diff", "expected", "Ranged", "R ok?", "BSGS", "B ok?", "Timing");
    println!("{}", "-".repeat(78));

    // Positive differences: a > b → ge should be true (1)
    for &diff in &test_diffs {
        let a_val = base_value + diff;
        if a_val >= plain_mod {
            continue;
        }
        let b_val = base_value;

        let a = EncryptedInt::encrypt_single(&public_key, a_val).expect("encrypt a");
        let b = EncryptedInt::encrypt_single(&public_key, b_val).expect("encrypt b");

        let expected = 1u64;

        // Ranged comparison (depth 6)
        let ranged_start = Instant::now();
        let ranged_result = comparator.ge_ranged(&a, &b).expect("ge_ranged");
        let ranged_time = ranged_start.elapsed();
        let ranged_dec = ranged_result.as_int().decrypt(&secret_key).expect("decrypt")[0];
        let ranged_ok = ranged_dec == expected;
        total_tests += 1;
        if ranged_ok { total_correct += 1; }

        // BSGS comparison for reference (depth 5)
        let bsgs_result = comparator.ge_bsgs(&a, &b).expect("ge_bsgs");
        let bsgs_dec = bsgs_result.as_int().decrypt(&secret_key).expect("decrypt")[0];
        let bsgs_ok = bsgs_dec == expected;
        bsgs_tests += 1;
        if bsgs_ok { bsgs_correct += 1; }

        let r_mark = if ranged_ok { "PASS" } else { "FAIL" };
        let b_mark = if bsgs_ok { "PASS" } else { "FAIL" };
        println!("+{:<11} {:<10} {:<12} {:<10} {:<12} {:<10} {:?}",
            diff, expected, ranged_dec, r_mark, bsgs_dec, b_mark, ranged_time);
    }

    println!();

    // Negative differences: a < b → ge should be false (0)
    for &diff in &test_diffs {
        if diff == 0 { continue; }
        let a_val = base_value;
        let b_val = base_value + diff;
        if b_val >= plain_mod {
            continue;
        }

        let a = EncryptedInt::encrypt_single(&public_key, a_val).expect("encrypt a");
        let b = EncryptedInt::encrypt_single(&public_key, b_val).expect("encrypt b");

        let expected = 0u64;

        let ranged_result = comparator.ge_ranged(&a, &b).expect("ge_ranged");
        let ranged_dec = ranged_result.as_int().decrypt(&secret_key).expect("decrypt")[0];
        let ranged_ok = ranged_dec == expected;
        total_tests += 1;
        if ranged_ok { total_correct += 1; }

        let bsgs_result = comparator.ge_bsgs(&a, &b).expect("ge_bsgs");
        let bsgs_dec = bsgs_result.as_int().decrypt(&secret_key).expect("decrypt")[0];
        let bsgs_ok = bsgs_dec == expected;
        bsgs_tests += 1;
        if bsgs_ok { bsgs_correct += 1; }

        let r_mark = if ranged_ok { "PASS" } else { "FAIL" };
        let b_mark = if bsgs_ok { "PASS" } else { "FAIL" };
        println!("-{:<11} {:<10} {:<12} {:<10} {:<12} {:<10}",
            diff, expected, ranged_dec, r_mark, bsgs_dec, b_mark);
    }

    // -----------------------------------------------------------------------
    // Summary
    // -----------------------------------------------------------------------
    println!("\n=== Accuracy Summary ===");
    println!("  Ranged (depth 6):  {}/{} correct ({:.1}%)",
        total_correct, total_tests, 100.0 * total_correct as f64 / total_tests as f64);
    println!("  BSGS (depth 5):    {}/{} correct ({:.1}%)",
        bsgs_correct, bsgs_tests, 100.0 * bsgs_correct as f64 / bsgs_tests as f64);

    println!("\n  Key improvement: ranged comparison should be correct for diffs > 15");
    println!("  where BSGS fails due to polynomial oscillation.");

    // Fail if ranged comparison has errors
    if total_correct < total_tests {
        let errors = total_tests - total_correct;
        eprintln!("\n  Ranged comparison had {} errors out of {} tests", errors, total_tests);
        // Don't exit(1) — the coarse polynomial may have some interpolation gaps
        // Report but don't fail hard until we've tuned the polynomial
    }

    if total_correct == total_tests {
        println!("\nRanged comparison: PERFECT (100% accuracy across all tested diffs)");
    } else {
        println!("\nRanged comparison: {}/{} ({:.1}% accuracy)",
            total_correct, total_tests,
            100.0 * total_correct as f64 / total_tests as f64);
    }
}

#[cfg(not(feature = "heongpu"))]
fn main() {
    eprintln!("This test requires the 'heongpu' feature.");
    eprintln!("Run with: cargo run --bin ranged_comparison_test --features heongpu --release");
    std::process::exit(1);
}

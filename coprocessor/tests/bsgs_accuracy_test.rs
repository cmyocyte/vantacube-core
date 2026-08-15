//! BSGS Accuracy Report
//!
//! Tests BSGS and Chebyshev polynomial comparison accuracy across a wide range
//! of input differences and generates a statistical report + CSV output.
//!
//! Run with: cargo run --bin bsgs_accuracy_test --features heongpu --release
//!
//! Outputs:
//! 1. Detailed table for small differences (|diff| 0..50)
//! 2. Wide-range sampling (50, 100, 500, 1000, ... up to p/2)
//! 3. Error-rate histogram binned by |diff| range
//! 4. CSV at results/bsgs_accuracy_report.csv
//! 5. CI gate: 100% accurate for |diff| <= 15

use std::sync::Arc;
use std::time::Instant;

#[cfg(feature = "heongpu")]
fn main() {
    use fhe_dex_coprocessor::heongpu::{
        self, BfvContext, BfvParams, KeyPair,
        EncryptedInt, ComparisonOperator,
    };

    println!("=== BSGS Accuracy Report ===\n");

    // -----------------------------------------------------------------------
    // Setup
    // -----------------------------------------------------------------------

    if let Err(e) = heongpu::init() {
        eprintln!("FAIL: HEonGPU init: {:?}", e);
        std::process::exit(1);
    }
    println!("[setup] HEonGPU initialized, {} GPU(s)", heongpu::gpu_count());

    let params = BfvParams::for_comparison();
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

    // CSV accumulator: (diff_signed, expected, bsgs_raw, bsgs_correct, cheb_raw, cheb_correct)
    let mut csv_rows: Vec<(i64, u64, u64, bool, u64, bool)> = Vec::new();

    // -----------------------------------------------------------------------
    // Phase 1: Detailed accuracy table for small differences (0..50)
    // -----------------------------------------------------------------------
    let max_small_diff: u64 = 50;
    let base_value: u64 = 100;

    let mut bsgs_correct = 0u32;
    let mut bsgs_total = 0u32;
    let mut cheb_correct = 0u32;
    let mut cheb_total = 0u32;

    println!("=== Phase 1: Small Differences (0..{}) ===\n", max_small_diff);
    println!("{:<12} {:<10} {:<12} {:<10} {:<12} {:<10}",
        "diff", "expected", "BSGS raw", "BSGS ok?", "Cheb raw", "Cheb ok?");
    println!("{}", "-".repeat(66));

    // Positive differences: a >= b should be TRUE (1)
    for diff in 0..=max_small_diff {
        let a_val = base_value + diff;
        let b_val = base_value;

        let a = EncryptedInt::encrypt_single(&public_key, a_val).expect("encrypt a");
        let b = EncryptedInt::encrypt_single(&public_key, b_val).expect("encrypt b");

        let expected = 1u64;

        let bsgs_result = comparator.ge_bsgs(&a, &b).expect("ge_bsgs");
        let bsgs_dec = bsgs_result.as_int().decrypt(&secret_key).expect("decrypt")[0];
        let bsgs_ok = bsgs_dec == expected;
        bsgs_total += 1;
        if bsgs_ok { bsgs_correct += 1; }

        let cheb_result = comparator.ge_chebyshev(&a, &b).expect("ge_chebyshev");
        let cheb_dec = cheb_result.as_int().decrypt(&secret_key).expect("decrypt")[0];
        let cheb_ok = cheb_dec == expected;
        cheb_total += 1;
        if cheb_ok { cheb_correct += 1; }

        let bsgs_mark = if bsgs_ok { "PASS" } else { "FAIL" };
        let cheb_mark = if cheb_ok { "PASS" } else { "FAIL" };
        println!("+{:<11} {:<10} {:<12} {:<10} {:<12} {:<10}",
            diff, expected, bsgs_dec, bsgs_mark, cheb_dec, cheb_mark);

        csv_rows.push((diff as i64, expected, bsgs_dec, bsgs_ok, cheb_dec, cheb_ok));
    }

    println!();

    // Negative differences: a < b should be FALSE (0)
    for diff in 1..=max_small_diff {
        let a_val = base_value;
        let b_val = base_value + diff;

        let a = EncryptedInt::encrypt_single(&public_key, a_val).expect("encrypt a");
        let b = EncryptedInt::encrypt_single(&public_key, b_val).expect("encrypt b");

        let expected = 0u64;

        let bsgs_result = comparator.ge_bsgs(&a, &b).expect("ge_bsgs");
        let bsgs_dec = bsgs_result.as_int().decrypt(&secret_key).expect("decrypt")[0];
        let bsgs_ok = bsgs_dec == expected;
        bsgs_total += 1;
        if bsgs_ok { bsgs_correct += 1; }

        let cheb_result = comparator.ge_chebyshev(&a, &b).expect("ge_chebyshev");
        let cheb_dec = cheb_result.as_int().decrypt(&secret_key).expect("decrypt")[0];
        let cheb_ok = cheb_dec == expected;
        cheb_total += 1;
        if cheb_ok { cheb_correct += 1; }

        let bsgs_mark = if bsgs_ok { "PASS" } else { "FAIL" };
        let cheb_mark = if cheb_ok { "PASS" } else { "FAIL" };
        println!("-{:<11} {:<10} {:<12} {:<10} {:<12} {:<10}",
            diff, expected, bsgs_dec, bsgs_mark, cheb_dec, cheb_mark);

        csv_rows.push((-(diff as i64), expected, bsgs_dec, bsgs_ok, cheb_dec, cheb_ok));
    }

    // -----------------------------------------------------------------------
    // Phase 2: Wide-range sampling
    // -----------------------------------------------------------------------
    println!("\n=== Phase 2: Wide-Range Sampling ===\n");

    let half_p = plain_mod / 2;
    let mut wide_bsgs_correct = 0u32;
    let mut wide_bsgs_total = 0u32;

    println!("{:<12} {:<10} {:<12} {:<10}",
        "diff", "expected", "BSGS raw", "BSGS ok?");
    println!("{}", "-".repeat(44));

    // Build sample points: specific important values + every 1000th
    let mut large_diffs: Vec<u64> = vec![
        50, 100, 200, 500, 1000, 2000, 5000, 10000, 50000, 100000, 200000, 300000,
    ];
    let mut d = 1000u64;
    while d <= half_p {
        large_diffs.push(d);
        d += 10000; // every 10,000th for the wide range
    }
    large_diffs.sort();
    large_diffs.dedup();
    // Remove values already covered in phase 1
    large_diffs.retain(|&v| v > max_small_diff);

    for &diff in &large_diffs {
        // Positive: a = base + diff, b = base -> expected ge = true (1)
        let a_val = base_value + diff;
        if a_val >= plain_mod {
            continue;
        }
        let b_val = base_value;

        let a = EncryptedInt::encrypt_single(&public_key, a_val).expect("encrypt a");
        let b = EncryptedInt::encrypt_single(&public_key, b_val).expect("encrypt b");

        let expected = 1u64;

        let bsgs_result = comparator.ge_bsgs(&a, &b).expect("ge_bsgs");
        let bsgs_dec = bsgs_result.as_int().decrypt(&secret_key).expect("decrypt")[0];
        let bsgs_ok = bsgs_dec == expected;
        wide_bsgs_total += 1;
        if bsgs_ok { wide_bsgs_correct += 1; }

        let mark = if bsgs_ok { "PASS" } else { "FAIL" };
        println!("+{:<11} {:<10} {:<12} {:<10}", diff, expected, bsgs_dec, mark);

        csv_rows.push((diff as i64, expected, bsgs_dec, bsgs_ok, 0, false));
    }

    for &diff in &large_diffs {
        // Negative: a = base, b = base + diff -> expected ge = false (0)
        let a_val = base_value;
        let b_val = base_value + diff;
        if b_val >= plain_mod {
            continue;
        }

        let a = EncryptedInt::encrypt_single(&public_key, a_val).expect("encrypt a");
        let b = EncryptedInt::encrypt_single(&public_key, b_val).expect("encrypt b");

        let expected = 0u64;

        let bsgs_result = comparator.ge_bsgs(&a, &b).expect("ge_bsgs");
        let bsgs_dec = bsgs_result.as_int().decrypt(&secret_key).expect("decrypt")[0];
        let bsgs_ok = bsgs_dec == expected;
        wide_bsgs_total += 1;
        if bsgs_ok { wide_bsgs_correct += 1; }

        let mark = if bsgs_ok { "PASS" } else { "FAIL" };
        println!("-{:<11} {:<10} {:<12} {:<10}", diff, expected, bsgs_dec, mark);

        csv_rows.push((-(diff as i64), expected, bsgs_dec, bsgs_ok, 0, false));
    }

    // -----------------------------------------------------------------------
    // Phase 3: Error-rate histogram binned by |diff| range
    // -----------------------------------------------------------------------
    println!("\n=== Phase 3: Error Rate by |diff| Range ===\n");

    let bins: &[(u64, u64, &str)] = &[
        (0, 3, "|diff| 0-3 (Chebyshev exact)"),
        (4, 15, "|diff| 4-15 (BSGS exact)"),
        (16, 50, "|diff| 16-50"),
        (51, 200, "|diff| 51-200"),
        (201, 1000, "|diff| 201-1000"),
        (1001, 10000, "|diff| 1001-10000"),
        (10001, 100000, "|diff| 10001-100000"),
        (100001, half_p, "|diff| 100001+"),
    ];

    println!("{:<35} {:>8} {:>8} {:>10}",
        "Range", "Correct", "Total", "Accuracy");
    println!("{}", "-".repeat(65));

    for &(lo, hi, label) in bins {
        let mut correct = 0u32;
        let mut total = 0u32;
        for &(diff_signed, _, _, bsgs_ok, _, _) in &csv_rows {
            let abs_diff = diff_signed.unsigned_abs();
            if abs_diff >= lo && abs_diff <= hi {
                total += 1;
                if bsgs_ok { correct += 1; }
            }
        }
        if total > 0 {
            println!("{:<35} {:>8} {:>8} {:>9.1}%",
                label, correct, total, 100.0 * correct as f64 / total as f64);
        } else {
            println!("{:<35} {:>8} {:>8} {:>10}", label, "-", "-", "n/a");
        }
    }

    // -----------------------------------------------------------------------
    // Summary
    // -----------------------------------------------------------------------
    println!("\n=== Accuracy Summary ===");
    println!("  Small range (|diff| <= {}):", max_small_diff);
    println!("    BSGS:      {}/{} correct ({:.1}%)",
        bsgs_correct, bsgs_total, 100.0 * bsgs_correct as f64 / bsgs_total as f64);
    println!("    Chebyshev: {}/{} correct ({:.1}%)",
        cheb_correct, cheb_total, 100.0 * cheb_correct as f64 / cheb_total as f64);
    println!("  Wide range (sampled):");
    println!("    BSGS:      {}/{} correct ({:.1}%)",
        wide_bsgs_correct, wide_bsgs_total,
        if wide_bsgs_total > 0 { 100.0 * wide_bsgs_correct as f64 / wide_bsgs_total as f64 } else { 0.0 });

    println!("\n  Claimed exact ranges:");
    println!("    BSGS:      |diff| <= 15 (31 interpolation points)");
    println!("    Chebyshev: |diff| <= 3  (7 interpolation points)");

    // -----------------------------------------------------------------------
    // CSV output
    // -----------------------------------------------------------------------
    let csv_dir = std::path::Path::new("results");
    match std::fs::create_dir_all(csv_dir) {
        Ok(_) => {
            let csv_path = csv_dir.join("bsgs_accuracy_report.csv");
            let mut csv = String::from("diff_signed,expected,bsgs_raw,bsgs_correct,cheb_raw,cheb_correct\n");
            for &(ds, exp, br, bok, cr, cok) in &csv_rows {
                csv.push_str(&format!("{},{},{},{},{},{}\n",
                    ds, exp, br, if bok { 1 } else { 0 }, cr, if cok { 1 } else { 0 }));
            }
            match std::fs::write(&csv_path, &csv) {
                Ok(_) => println!("\n  CSV written to: {}", csv_path.display()),
                Err(e) => eprintln!("\n  Failed to write CSV: {}", e),
            }
        }
        Err(e) => eprintln!("\n  Failed to create results dir: {}", e),
    }

    // -----------------------------------------------------------------------
    // CI gate: 100% accurate for |diff| <= 15
    // -----------------------------------------------------------------------
    let mut ci_pass = true;
    for &(ds, _, _, bok, _, _) in &csv_rows {
        if ds.unsigned_abs() <= 15 && !bok {
            ci_pass = false;
            eprintln!("  CI FAIL: BSGS incorrect for diff={}", ds);
        }
    }

    if ci_pass {
        println!("\nCI gate: BSGS 100% accurate for |diff| <= 15: PASS");
    } else {
        println!("\nCI gate: BSGS 100% accurate for |diff| <= 15: FAIL");
        std::process::exit(1);
    }
}

#[cfg(not(feature = "heongpu"))]
fn main() {
    eprintln!("This test requires the 'heongpu' feature.");
    eprintln!("Run with: cargo run --bin bsgs_accuracy_test --features heongpu --release");
    std::process::exit(1);
}

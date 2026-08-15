//! Phase 1.0: Cross-Library NTT Prime Verification
//!
//! Verifies that the `fhe` Rust crate and HEonGPU generate identical NTT primes
//! for the SIMD BFV parameters (N=16384, p=786433, moduli=[60,40,40,40,40,40,60]).
//!
//! If the primes match, the cross-library ciphertext bridge (Phase 1.3) is a
//! pure byte re-arrangement with no decryption needed. If they differ, the fhe
//! crate must be forced to use HEonGPU's exact primes via `set_moduli()`.
//!
//! Run on GH200:
//!   cargo test --release --test prime_verification -- --nocapture

use fhe_dex_coprocessor::heongpu::{
    self, BfvContext, BfvParams,
    get_fhe_crate_primes_for_params,
    BFV_SIMD_POLY_DEGREE, BFV_SIMD_PLAIN_MODULUS, BFV_SIMD_MODULI_SIZES,
};

/// Test 1: Extract fhe crate primes for SIMD parameters (CPU-only, no GPU needed)
#[test]
fn test_fhe_crate_simd_primes() {
    let primes = get_fhe_crate_primes_for_params(
        BFV_SIMD_POLY_DEGREE,
        BFV_SIMD_PLAIN_MODULUS,
        &BFV_SIMD_MODULI_SIZES,
    ).expect("Failed to get fhe crate primes");

    println!("[fhe crate] SIMD primes (N={}, p={}):", BFV_SIMD_POLY_DEGREE, BFV_SIMD_PLAIN_MODULUS);
    for (i, p) in primes.iter().enumerate() {
        let bits = 64 - p.leading_zeros();
        println!("  modulus[{}] = {} ({} bits)", i, p, bits);
    }

    assert_eq!(primes.len(), BFV_SIMD_MODULI_SIZES.len(),
        "fhe crate should generate {} primes, got {}", BFV_SIMD_MODULI_SIZES.len(), primes.len());

    // Verify each prime's bit size matches the requested size
    for (i, (prime, &expected_bits)) in primes.iter().zip(BFV_SIMD_MODULI_SIZES.iter()).enumerate() {
        let actual_bits = 64 - prime.leading_zeros();
        assert_eq!(actual_bits as usize, expected_bits,
            "Prime {} has {} bits, expected {}", i, actual_bits, expected_bits);
    }

    // Verify each prime is NTT-friendly: p ≡ 1 (mod 2*N)
    let two_n = 2 * BFV_SIMD_POLY_DEGREE as u64;
    for (i, prime) in primes.iter().enumerate() {
        assert_eq!(prime % two_n, 1,
            "Prime {} ({}) is not NTT-friendly: {} mod {} = {} (expected 1)",
            i, prime, prime, two_n, prime % two_n);
    }

    println!("[PASS] fhe crate SIMD primes: {} primes, all NTT-friendly", primes.len());
}

/// Test 2: Extract fhe crate primes for client parameters (CPU-only)
#[test]
fn test_fhe_crate_client_primes() {
    let client_moduli_sizes: [usize; 4] = [60, 40, 40, 60];
    let primes = get_fhe_crate_primes_for_params(
        8192,
        786433,
        &client_moduli_sizes,
    ).expect("Failed to get fhe crate client primes");

    println!("[fhe crate] Client primes (N=8192, p=786433):");
    for (i, p) in primes.iter().enumerate() {
        let bits = 64 - p.leading_zeros();
        println!("  modulus[{}] = {} ({} bits)", i, p, bits);
    }

    assert_eq!(primes.len(), 4);
    println!("[PASS] fhe crate client primes: {} primes", primes.len());
}

/// Test 3: Extract HEonGPU primes for SIMD parameters (requires GPU)
#[test]
fn test_heongpu_simd_primes() {
    heongpu::init().expect("HEonGPU init failed — GPU required");

    let params = BfvParams::for_ranged_comparison();
    let ctx = BfvContext::new(params).expect("Failed to create SIMD context");

    let (q_primes, p_primes) = ctx.get_moduli()
        .expect("Failed to extract HEonGPU moduli");

    println!("[HEonGPU] SIMD Q primes (computation):");
    for (i, p) in q_primes.iter().enumerate() {
        let bits = 64 - p.leading_zeros();
        println!("  Q[{}] = {} ({} bits)", i, p, bits);
    }
    println!("[HEonGPU] SIMD P primes (key-switching):");
    for (i, p) in p_primes.iter().enumerate() {
        let bits = 64 - p.leading_zeros();
        println!("  P[{}] = {} ({} bits)", i, p, bits);
    }

    // SIMD params: [60,40,40,40,40,40,60]
    // Convention: first 6 = Q, last 1 = P
    assert_eq!(q_primes.len(), 6, "Expected 6 Q primes, got {}", q_primes.len());
    assert_eq!(p_primes.len(), 1, "Expected 1 P prime, got {}", p_primes.len());

    // Verify NTT-friendly
    let two_n = 2 * BFV_SIMD_POLY_DEGREE as u64;
    for (i, prime) in q_primes.iter().chain(p_primes.iter()).enumerate() {
        assert_eq!(prime % two_n, 1,
            "HEonGPU prime {} ({}) is not NTT-friendly", i, prime);
    }

    println!("[PASS] HEonGPU SIMD primes: {} Q + {} P, all NTT-friendly",
        q_primes.len(), p_primes.len());
}

/// Test 4: Compare fhe crate and HEonGPU primes (requires GPU)
///
/// This is the critical test — if all primes match, the cross-library
/// ciphertext bridge is just byte re-arrangement. If they differ, we
/// need to use set_moduli() to force the fhe crate to use HEonGPU's primes.
#[test]
fn test_prime_compatibility() {
    heongpu::init().expect("HEonGPU init failed — GPU required");

    // Get HEonGPU primes
    let params = BfvParams::for_ranged_comparison();
    let ctx = BfvContext::new(params).expect("Failed to create SIMD context");
    let (q_primes, p_primes) = ctx.get_moduli()
        .expect("Failed to extract HEonGPU moduli");

    // All HEonGPU primes (Q + P) in order
    let heongpu_all: Vec<u64> = q_primes.iter().chain(p_primes.iter()).copied().collect();

    // Get fhe crate primes for same parameters
    let fhe_primes = get_fhe_crate_primes_for_params(
        BFV_SIMD_POLY_DEGREE,
        BFV_SIMD_PLAIN_MODULUS,
        &BFV_SIMD_MODULI_SIZES,
    ).expect("Failed to get fhe crate primes");

    println!("\n=== Cross-Library Prime Comparison ===");
    println!("Parameters: N={}, p={}, moduli_bits={:?}",
        BFV_SIMD_POLY_DEGREE, BFV_SIMD_PLAIN_MODULUS, BFV_SIMD_MODULI_SIZES);
    println!();

    let mut all_match = true;
    let max_len = heongpu_all.len().max(fhe_primes.len());
    for i in 0..max_len {
        let h = heongpu_all.get(i);
        let f = fhe_primes.get(i);
        let matches = h == f;
        if !matches { all_match = false; }
        println!("  [{}] HEonGPU={:<22} fhe={:<22} {}",
            i,
            h.map_or("---".to_string(), |v| v.to_string()),
            f.map_or("---".to_string(), |v| v.to_string()),
            if matches { "MATCH" } else { "DIFFER" }
        );
    }

    println!();
    if all_match && heongpu_all.len() == fhe_primes.len() {
        println!("[PASS] ALL PRIMES MATCH — direct byte-level ciphertext bridge is possible!");
        println!("       No set_moduli() override needed.");
    } else {
        println!("[INFO] Primes differ — will need to use set_moduli() on the fhe crate");
        println!("       to force it to use HEonGPU's exact primes.");
        println!();
        println!("HEonGPU primes to use with set_moduli():");
        println!("  &[{}]", heongpu_all.iter()
            .map(|p| format!("0x{:X}", p))
            .collect::<Vec<_>>()
            .join(", "));

        // This is not a failure — it just means Phase 1.1 needs set_moduli()
        // instead of set_moduli_sizes()
    }
}

/// Test 5: Verify client context primes also match (requires GPU)
#[test]
fn test_client_prime_compatibility() {
    heongpu::init().expect("HEonGPU init failed — GPU required");

    // Get HEonGPU client primes
    let params = BfvParams::for_uint64();
    let ctx = BfvContext::new(params).expect("Failed to create client context");
    let (q_primes, p_primes) = ctx.get_moduli()
        .expect("Failed to extract HEonGPU client moduli");

    let heongpu_all: Vec<u64> = q_primes.iter().chain(p_primes.iter()).copied().collect();

    // Get fhe crate primes for client params
    let fhe_primes = get_fhe_crate_primes_for_params(
        8192, 1032193, &[60, 40, 40, 60],
    ).expect("Failed to get fhe crate client primes");

    println!("\n=== Client Context Prime Comparison ===");
    println!("Parameters: N=8192, p=1032193, moduli_bits=[60,40,40,60]");
    println!();

    let mut all_match = true;
    for i in 0..heongpu_all.len().max(fhe_primes.len()) {
        let h = heongpu_all.get(i);
        let f = fhe_primes.get(i);
        let matches = h == f;
        if !matches { all_match = false; }
        println!("  [{}] HEonGPU={:<22} fhe={:<22} {}",
            i,
            h.map_or("---".to_string(), |v| v.to_string()),
            f.map_or("---".to_string(), |v| v.to_string()),
            if matches { "MATCH" } else { "DIFFER" }
        );
    }

    println!();
    if all_match && heongpu_all.len() == fhe_primes.len() {
        println!("[PASS] Client primes match");
    } else {
        println!("[INFO] Client primes differ (expected — different libraries may pick different NTT primes)");
        println!("       The existing decrypt+re-encrypt flow handles this correctly.");
    }
}

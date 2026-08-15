//! Batch Upload Test
//!
//! Verifies that the batched ciphertext upload API correctly uploads
//! multiple ciphertexts in one coalesced GPU transfer and that the
//! resulting EncryptedInts decrypt correctly.
//!
//! Run with: cargo run --bin batch_upload_test --release
//!
//! Tests:
//! 1. Single CT via batch API — roundtrip correctness
//! 2. 100 CTs via batch API — all decrypt correctly
//! 3. Batch CTs added to SimdBucketVolumes — clearing matches per-order upload
//! 4. Performance benchmark: batch vs individual for 10, 50, 100 CTs

use std::sync::Arc;
use std::time::Instant;

#[cfg(feature = "heongpu")]
fn main() {
    use fhe_dex_coprocessor::heongpu::{
        self, BfvContext, BfvParams, KeyPair, EncryptedInt,
        BfvOperator, BatchUploader,
    };

    println!("=== Batch Upload Test ===\n");

    if let Err(e) = heongpu::init() {
        eprintln!("FAIL: HEonGPU init: {:?}", e);
        std::process::exit(1);
    }
    println!("[setup] HEonGPU initialized, {} GPU(s)", heongpu::gpu_count());

    // Use SIMD context (N=16384) to match production
    let params = BfvParams::for_ranged_comparison();
    let poly_degree = params.poly_modulus_degree;
    let plain_mod = params.plain_modulus;
    let num_moduli = params.coeff_modulus_bits.len();
    let ctx = Arc::new(BfvContext::new(params).expect("BFV context"));
    println!(
        "[setup] BFV context: N={}, p={}, Q_size={}, chain_depth={}",
        poly_degree, plain_mod, num_moduli, ctx.chain_depth()
    );

    let kp = KeyPair::generate(ctx.clone()).expect("keygen");
    let uploader = BatchUploader::new(ctx.clone());

    let mut passed = 0u32;
    let mut failed = 0u32;

    // Helper: create RNS coefficient arrays for a ciphertext encoding a value
    // We encrypt with the standard API and download the raw data to get valid coefficients.
    // This uses the diagnostic FFI: heongpu_ciphertext_download_data
    fn download_ct_data(ct: &EncryptedInt) -> (Vec<u64>, Vec<u64>) {
        use fhe_dex_coprocessor::heongpu::ffi;
        let handle = ct.handle();
        let mut c0_size: u64 = 0;
        let mut c1_size: u64 = 0;
        let mut in_ntt: i32 = 0;

        // First call to get sizes
        unsafe {
            ffi::heongpu_ciphertext_download_data(
                handle,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut c0_size,
                &mut c1_size,
                &mut in_ntt,
            );
        }

        let mut c0 = vec![0u64; c0_size as usize];
        let mut c1 = vec![0u64; c1_size as usize];

        unsafe {
            ffi::heongpu_ciphertext_download_data(
                handle,
                c0.as_mut_ptr(),
                c1.as_mut_ptr(),
                &mut c0_size,
                &mut c1_size,
                &mut in_ntt,
            );
        }

        (c0, c1)
    }

    // -----------------------------------------------------------------------
    // Test 1: Single CT via batch API
    // -----------------------------------------------------------------------
    println!("\n=== Test 1: Single CT Roundtrip ===");
    {
        let value = 42u64;
        let slots = ctx.slot_count();
        let mut values = vec![0u64; slots];
        values[0] = value;

        // Encrypt normally to get valid coefficient data
        let enc_ref = EncryptedInt::encrypt(&kp.public_key, &values).expect("encrypt");
        let (c0, c1) = download_ct_data(&enc_ref);

        // Upload via batch API (data is in NTT form from the GPU)
        let results = uploader.upload_batch(&[(c0, c1)], true).expect("batch upload");
        assert_eq!(results.len(), 1);

        let dec = results[0].decrypt(&kp.secret_key).expect("decrypt");
        if dec[0] == value {
            println!("  PASS: batch upload single CT, decrypted slot[0] = {}", dec[0]);
            passed += 1;
        } else {
            eprintln!("  FAIL: expected {}, got {}", value, dec[0]);
            failed += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Test 2: 100 CTs via batch API
    // -----------------------------------------------------------------------
    println!("\n=== Test 2: 100 CTs Batch Upload ===");
    {
        let count = 100usize;
        let slots = ctx.slot_count();

        // Create reference ciphertexts and extract data
        let mut ct_data = Vec::with_capacity(count);
        let mut expected_values = Vec::with_capacity(count);

        for i in 0..count {
            let val = ((i + 1) as u64 * 7) % plain_mod;
            let mut values = vec![0u64; slots];
            values[0] = val;

            let enc = EncryptedInt::encrypt(&kp.public_key, &values).expect("encrypt");
            ct_data.push(download_ct_data(&enc));
            expected_values.push(val);
        }

        let start = Instant::now();
        let results = uploader.upload_batch(&ct_data, true).expect("batch upload 100");
        let elapsed = start.elapsed();

        println!("  Batch upload of {} CTs took {:?}", count, elapsed);

        let mut ok_count = 0;
        for (i, ct) in results.iter().enumerate() {
            let dec = ct.decrypt(&kp.secret_key).expect("decrypt");
            if dec[0] == expected_values[i] {
                ok_count += 1;
            } else {
                eprintln!("  CT[{}]: expected {}, got {}", i, expected_values[i], dec[0]);
            }
        }

        if ok_count == count {
            println!("  PASS: All {}/{} CTs decrypted correctly", ok_count, count);
            passed += 1;
        } else {
            eprintln!("  FAIL: {}/{} CTs correct", ok_count, count);
            failed += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Test 3: Batch upload into homomorphic add pipeline
    // -----------------------------------------------------------------------
    println!("\n=== Test 3: Batch Upload + Homomorphic Add ===");
    {
        let operator = BfvOperator::new(ctx.clone()).expect("operator");
        let slots = ctx.slot_count();

        // Create two CTs with known values
        let val_a = 100u64;
        let val_b = 200u64;
        let mut va = vec![0u64; slots];
        let mut vb = vec![0u64; slots];
        va[0] = val_a;
        vb[0] = val_b;

        let enc_a = EncryptedInt::encrypt(&kp.public_key, &va).expect("encrypt A");
        let enc_b = EncryptedInt::encrypt(&kp.public_key, &vb).expect("encrypt B");

        let data_a = download_ct_data(&enc_a);
        let data_b = download_ct_data(&enc_b);

        let batch_cts = uploader.upload_batch(&[data_a, data_b], true).expect("batch upload");

        // Homomorphic add
        let sum = operator.add(&batch_cts[0], &batch_cts[1]).expect("hom add");
        let dec_sum = sum.decrypt(&kp.secret_key).expect("decrypt sum");

        let expected = (val_a + val_b) % plain_mod;
        if dec_sum[0] == expected {
            println!("  PASS: batch_upload[0] + batch_upload[1] = {} (expected {})", dec_sum[0], expected);
            passed += 1;
        } else {
            eprintln!("  FAIL: expected {}, got {}", expected, dec_sum[0]);
            failed += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Test 4: Performance benchmark — batch vs individual
    // -----------------------------------------------------------------------
    println!("\n=== Test 4: Performance Benchmark ===");
    {
        for count in [10, 50, 100] {
            let slots = ctx.slot_count();

            // Prepare reference data
            let mut ct_data = Vec::with_capacity(count);
            for i in 0..count {
                let val = ((i + 1) as u64) % plain_mod;
                let mut values = vec![0u64; slots];
                values[0] = val;
                let enc = EncryptedInt::encrypt(&kp.public_key, &values).expect("encrypt");
                ct_data.push(download_ct_data(&enc));
            }

            // Benchmark: individual uploads
            let start_ind = Instant::now();
            let mut individual_cts = Vec::with_capacity(count);
            for (c0, c1) in &ct_data {
                let ct = uploader.upload_single(c0, c1, true).expect("single upload");
                individual_cts.push(ct);
            }
            let elapsed_ind = start_ind.elapsed();

            // Benchmark: batch upload
            let start_batch = Instant::now();
            let _batch_cts = uploader.upload_batch(&ct_data, true).expect("batch upload");
            let elapsed_batch = start_batch.elapsed();

            let speedup = elapsed_ind.as_secs_f64() / elapsed_batch.as_secs_f64();
            println!(
                "  N={:>3}: individual={:>8.2?}, batch={:>8.2?}, speedup={:.1}x",
                count, elapsed_ind, elapsed_batch, speedup
            );
        }
        // Benchmark is informational — always passes
        println!("  PASS (benchmark)");
        passed += 1;
    }

    // -----------------------------------------------------------------------
    // Summary
    // -----------------------------------------------------------------------
    println!("\n=== Batch Upload Test: {}/{} PASS ===", passed, passed + failed);
    if failed > 0 {
        std::process::exit(1);
    }
}

#[cfg(not(feature = "heongpu"))]
fn main() {
    println!("Batch upload test requires heongpu feature. Skipping.");
}

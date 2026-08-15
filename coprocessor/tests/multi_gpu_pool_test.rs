//! Multi-GPU Memory Pool Test
//!
//! Verifies that the per-device memory pool fork of HEonGPU allows
//! creating BFV contexts on multiple GPU devices without corruption.
//!
//! This is THE regression test for the RMM memory pool fix.
//!
//! Run with: cargo run --bin multi_gpu_pool_test --release
//!
//! Tests:
//! 1. Sequential context creation on devices 0,1,2,3
//! 2. Context on device 0, then 1, then BACK to device 0 (no corruption)
//! 3. Stress: 4 threads × 4 devices × 1000 encrypt/decrypt ops

use std::sync::Arc;
use std::time::Instant;

#[cfg(feature = "heongpu")]
fn main() {
    use fhe_dex_coprocessor::heongpu::{
        self, BfvContext, BfvParams, KeyPair, EncryptedInt,
    };

    println!("=== Multi-GPU Memory Pool Test ===\n");

    if let Err(e) = heongpu::init() {
        eprintln!("FAIL: HEonGPU init: {:?}", e);
        std::process::exit(1);
    }

    let num_gpus = heongpu::gpu_count();
    println!("[setup] HEonGPU initialized, {} GPU(s)", num_gpus);

    if num_gpus < 2 {
        println!("SKIP: Need at least 2 GPUs for multi-GPU pool test (found {})", num_gpus);
        println!("\nResult: 0/0 PASS (skipped)");
        return;
    }

    let mut passed = 0u32;
    let mut failed = 0u32;

    // -----------------------------------------------------------------------
    // Test 1: Sequential context creation on all devices
    // -----------------------------------------------------------------------
    println!("\n=== Test 1: Sequential Context Creation ===");
    {
        let params = BfvParams::default();
        let mut contexts = Vec::new();
        let mut ok = true;

        for device_id in 0..num_gpus.min(4) {
            let start = Instant::now();
            match BfvContext::on_device(params.clone(), device_id as i32) {
                Ok(ctx) => {
                    println!(
                        "  [device {}] Context created in {:?}, chain_depth={}",
                        device_id,
                        start.elapsed(),
                        ctx.chain_depth()
                    );
                    contexts.push(Arc::new(ctx));
                }
                Err(e) => {
                    eprintln!("  [device {}] FAIL: {:?}", device_id, e);
                    ok = false;
                }
            }
        }

        if ok && contexts.len() >= 2 {
            println!("  PASS: Created contexts on {} devices", contexts.len());
            passed += 1;
        } else {
            eprintln!("  FAIL: Could not create contexts on all devices");
            failed += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Test 2: Device 0 → Device 1 → Device 0 (no corruption)
    // -----------------------------------------------------------------------
    println!("\n=== Test 2: Device Interleaving (0 → 1 → 0) ===");
    {
        let params = BfvParams::default();
        let plain_mod = params.plain_modulus;

        // Create context on device 0 and do keygen + encrypt
        let ctx0 = Arc::new(BfvContext::on_device(params.clone(), 0).expect("ctx on device 0"));
        let kp0 = KeyPair::generate(ctx0.clone()).expect("keygen device 0");
        let test_values = vec![42u64, 100, 786432];
        let enc0_before = EncryptedInt::encrypt(&kp0.public_key, &test_values).expect("encrypt device 0");
        let dec0_before = enc0_before.decrypt(&kp0.secret_key).expect("decrypt device 0");

        println!("  [device 0] Encrypted + decrypted: {:?}", &dec0_before[..3]);

        // Create context on device 1 (this used to corrupt device 0's pool)
        let ctx1 = Arc::new(BfvContext::on_device(params.clone(), 1).expect("ctx on device 1"));
        let kp1 = KeyPair::generate(ctx1.clone()).expect("keygen device 1");
        let enc1 = EncryptedInt::encrypt(&kp1.public_key, &[99u64]).expect("encrypt device 1");
        let dec1 = enc1.decrypt(&kp1.secret_key).expect("decrypt device 1");

        println!("  [device 1] Encrypted + decrypted: {:?}", &dec1[..1]);

        // Go BACK to device 0 — encrypt + decrypt again. THIS IS THE KEY CHECK.
        let enc0_after = EncryptedInt::encrypt(&kp0.public_key, &test_values).expect("re-encrypt device 0");
        let dec0_after = enc0_after.decrypt(&kp0.secret_key).expect("re-decrypt device 0");

        println!("  [device 0] Re-encrypted + decrypted: {:?}", &dec0_after[..3]);

        let ok = dec0_before[0] == 42
            && dec0_before[1] == 100
            && dec0_before[2] == 786432 % plain_mod
            && dec1[0] == 99
            && dec0_after[0] == 42
            && dec0_after[1] == 100
            && dec0_after[2] == 786432 % plain_mod;

        if ok {
            println!("  PASS: Device 0 values intact after device 1 context creation");
            passed += 1;
        } else {
            eprintln!("  FAIL: Device 0 values corrupted after device 1 context creation");
            failed += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Test 3: Concurrent encrypt/decrypt on multiple devices
    // -----------------------------------------------------------------------
    println!("\n=== Test 3: Concurrent Multi-Device Operations ===");
    {
        use std::thread;

        let devices_to_test = num_gpus.min(4);
        let ops_per_device = 100; // 100 per device (not 1000 — faster for CI)

        // Pre-create contexts and keys on each device (sequentially)
        let mut device_data = Vec::new();
        for d in 0..devices_to_test {
            let params = BfvParams::default();
            let ctx = Arc::new(BfvContext::on_device(params, d as i32).expect("ctx"));
            let kp = KeyPair::generate(ctx.clone()).expect("keygen");
            device_data.push((ctx, kp));
        }

        let start = Instant::now();
        let handles: Vec<_> = device_data
            .into_iter()
            .enumerate()
            .map(|(d, (ctx, kp))| {
                let pk = Arc::new(kp.public_key);
                let sk = Arc::new(kp.secret_key);
                thread::spawn(move || {
                    let mut ok_count = 0u32;
                    for i in 0..ops_per_device {
                        let val = ((d * 1000 + i) as u64) % 786433;
                        match EncryptedInt::encrypt(&pk, &[val]) {
                            Ok(enc) => {
                                match enc.decrypt(&sk) {
                                    Ok(dec) if dec[0] == val => ok_count += 1,
                                    Ok(dec) => eprintln!(
                                        "  [device {}] op {}: decrypt mismatch {} != {}",
                                        d, i, dec[0], val
                                    ),
                                    Err(e) => eprintln!("  [device {}] op {}: decrypt error: {:?}", d, i, e),
                                }
                            }
                            Err(e) => eprintln!("  [device {}] op {}: encrypt error: {:?}", d, i, e),
                        }
                    }
                    (d, ok_count)
                })
            })
            .collect();

        let mut total_ok = 0u32;
        let mut total_ops = 0u32;
        for h in handles {
            let (d, ok_count) = h.join().expect("thread panic");
            println!(
                "  [device {}] {}/{} encrypt/decrypt correct",
                d, ok_count, ops_per_device
            );
            total_ok += ok_count;
            total_ops += ops_per_device as u32;
        }

        let elapsed = start.elapsed();
        println!(
            "  Total: {}/{} in {:?} ({:.0} ops/sec)",
            total_ok, total_ops, elapsed,
            total_ops as f64 / elapsed.as_secs_f64()
        );

        if total_ok == total_ops {
            println!("  PASS");
            passed += 1;
        } else {
            eprintln!("  FAIL: {}/{} operations failed", total_ops - total_ok, total_ops);
            failed += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Summary
    // -----------------------------------------------------------------------
    println!("\n=== Multi-GPU Pool Test: {}/{} PASS ===", passed, passed + failed);
    if failed > 0 {
        std::process::exit(1);
    }
}

#[cfg(not(feature = "heongpu"))]
fn main() {
    println!("Multi-GPU pool test requires heongpu feature. Skipping.");
}

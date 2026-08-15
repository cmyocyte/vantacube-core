//! Debug test for FHE operations
use std::sync::Arc;

#[cfg(feature = "heongpu")]
fn main() {
    use fhe_dex_coprocessor::heongpu::{
        self, BfvContext, BfvParams, KeyPair, EncryptedInt, BfvOperator,
    };

    println!("=== FHE Operations Debug ===\n");

    if let Err(e) = heongpu::init() {
        eprintln!("Init failed: {:?}", e);
        return;
    }

    let params = BfvParams::default();
    let ctx = Arc::new(BfvContext::new(params).unwrap());
    let KeyPair { secret_key, public_key, relin_key, galois_key: _ } = KeyPair::generate(ctx.clone()).unwrap();
    let relin_key = Arc::new(relin_key);
    let op = BfvOperator::with_relin_key(ctx.clone(), relin_key);

    // Test simple encryption/decryption
    println!("Test 1: Encrypt/Decrypt roundtrip");
    let enc = EncryptedInt::encrypt(&public_key, &[42]).unwrap();
    let dec = enc.decrypt(&secret_key).unwrap();
    println!("  Encrypted 42, got back: {:?}", dec[0]);

    // Test subtraction (the core of comparison)
    println!("\nTest 2: Subtraction a - b");
    let a = EncryptedInt::encrypt(&public_key, &[100]).unwrap();
    let b = EncryptedInt::encrypt(&public_key, &[50]).unwrap();

    let diff = op.sub(&a, &b).unwrap();
    let diff_val = diff.decrypt(&secret_key).unwrap()[0];
    println!("  100 - 50 = {:?}", diff_val);

    let diff2 = op.sub(&b, &a).unwrap();
    let diff2_val = diff2.decrypt(&secret_key).unwrap()[0];
    println!("  50 - 100 = {:?} (should be p - 50 = {})", diff2_val, 786433 - 50);

    // Test multiplication
    println!("\nTest 3: Multiplication");
    let prod = op.mul(&a, &b).unwrap();
    let prod_val = prod.decrypt(&secret_key).unwrap()[0];
    println!("  100 * 50 = {:?} (should be 5000)", prod_val);

    // Test mul_plain
    println!("\nTest 4: Multiply by plaintext");
    let c = op.mul_plain(&a, &[3]).unwrap();
    let c_val = c.decrypt(&secret_key).unwrap()[0];
    println!("  100 * 3 = {:?} (should be 300)", c_val);

    // Test add_plain
    println!("\nTest 5: Add plaintext");
    let d = op.add_plain(&a, &[7]).unwrap();
    let d_val = d.decrypt(&secret_key).unwrap()[0];
    println!("  100 + 7 = {:?} (should be 107)", d_val);

    // Test polynomial evaluation for d=0
    println!("\nTest 6: Simple Horner evaluation for d=0");
    let zero = EncryptedInt::encrypt(&public_key, &[0]).unwrap();
    let zero_dec = zero.decrypt(&secret_key).unwrap()[0];
    println!("  Encrypted 0, decrypts to: {}", zero_dec);

    // Manually compute Horner for d=0 with first few coeffs
    // f(x) = 1 + 251733*x + 330864*x^2 + ...
    // f(0) = 1
    let c0: u64 = 1;
    let c1: u64 = 251733;
    let result_init = op.add_plain(&op.mul_plain(&zero, &[0]).unwrap(), &[c1]).unwrap();
    let result_step = op.mul(&result_init, &zero).unwrap();
    let result_final = op.add_plain(&result_step, &[c0]).unwrap();
    let result_dec = result_final.decrypt(&secret_key).unwrap()[0];
    println!("  Horner(0) with c0=1, c1=251733: {} (expected 1)", result_dec);

    println!("\n=== Debug Complete ===");
}

#[cfg(not(feature = "heongpu"))]
fn main() {
    println!("Needs heongpu feature");
}

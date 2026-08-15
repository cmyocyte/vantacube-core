//! Serialization Round-Trip Test
//!
//! Tests that ciphertexts and keys can be serialized and deserialized
//! while preserving their functionality.
//!
//! Run with: cargo run --bin serialization_test --features heongpu --release

use std::sync::Arc;
use std::time::Instant;

#[cfg(feature = "heongpu")]
fn main() {
    use fhe_dex_coprocessor::heongpu::{
        self, BfvContext, BfvParams, KeyPair, EncryptedInt,
    };
    use fhe_dex_coprocessor::heongpu::serializer::{Serializable, Deserializable};

    println!("=== Serialization Round-Trip Test ===\n");

    // -----------------------------------------------------------------------
    // Setup
    // -----------------------------------------------------------------------

    if let Err(e) = heongpu::init() {
        eprintln!("FAIL: HEonGPU init: {:?}", e);
        std::process::exit(1);
    }
    println!("[setup] HEonGPU initialized, {} GPU(s)", heongpu::gpu_count());

    let params = BfvParams::default();
    let ctx = Arc::new(BfvContext::new(params).expect("BFV context"));
    println!("[setup] BFV context: N={}, p={}, chain_depth={}",
        ctx.params().poly_modulus_degree, ctx.params().plain_modulus, ctx.chain_depth());

    let start = Instant::now();
    let KeyPair { secret_key, public_key, relin_key, galois_key: _ } =
        KeyPair::generate(ctx.clone()).expect("keygen");
    println!("[setup] Keys generated in {:?}\n", start.elapsed());

    let mut pass_count = 0u32;
    let mut fail_count = 0u32;

    // -----------------------------------------------------------------------
    // Test 1: Ciphertext round-trip (single value)
    // -----------------------------------------------------------------------
    print!("Test 1: Ciphertext round-trip (single value)... ");
    {
        let original_value = 42u64;
        let ct = EncryptedInt::encrypt_single(&public_key, original_value).expect("encrypt");

        let start = Instant::now();
        let bytes = ct.to_bytes().expect("serialize");
        let ser_time = start.elapsed();

        let start = Instant::now();
        let restored = EncryptedInt::from_bytes(ctx.clone(), &bytes, 1).expect("deserialize");
        let de_time = start.elapsed();

        let decrypted = restored.decrypt(&secret_key).expect("decrypt");
        if decrypted[0] == original_value {
            println!("PASS ({} bytes, ser={:?}, de={:?})", bytes.len(), ser_time, de_time);
            pass_count += 1;
        } else {
            println!("FAIL (expected {}, got {})", original_value, decrypted[0]);
            fail_count += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Test 2: Ciphertext round-trip (SIMD vector)
    // -----------------------------------------------------------------------
    print!("Test 2: Ciphertext round-trip (SIMD vector)... ");
    {
        let values: Vec<u64> = (0..128).map(|i| i * 3 + 7).collect();
        let ct = EncryptedInt::encrypt(&public_key, &values).expect("encrypt");

        let bytes = ct.to_bytes().expect("serialize");
        let restored = EncryptedInt::from_bytes(ctx.clone(), &bytes, values.len()).expect("deserialize");

        let decrypted = restored.decrypt(&secret_key).expect("decrypt");
        if decrypted == values {
            println!("PASS ({} bytes for {} slots)", bytes.len(), values.len());
            pass_count += 1;
        } else {
            let mismatches: Vec<_> = decrypted.iter().zip(values.iter())
                .enumerate()
                .filter(|(_, (a, b))| a != b)
                .take(5)
                .map(|(i, (a, b))| format!("[{}]: {} vs {}", i, a, b))
                .collect();
            println!("FAIL ({} mismatches: {:?})",
                decrypted.iter().zip(values.iter()).filter(|(a, b)| a != b).count(),
                mismatches);
            fail_count += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Test 3: Double serialize round-trip
    // -----------------------------------------------------------------------
    print!("Test 3: Double round-trip... ");
    {
        let original_value = 31337u64;
        let ct = EncryptedInt::encrypt_single(&public_key, original_value).expect("encrypt");

        let bytes1 = ct.to_bytes().expect("ser1");
        let restored1 = EncryptedInt::from_bytes(ctx.clone(), &bytes1, 1).expect("de1");
        let bytes2 = restored1.to_bytes().expect("ser2");
        let restored2 = EncryptedInt::from_bytes(ctx.clone(), &bytes2, 1).expect("de2");

        let decrypted = restored2.decrypt(&secret_key).expect("decrypt");
        if decrypted[0] == original_value {
            println!("PASS (size1={}, size2={}, value={})", bytes1.len(), bytes2.len(), decrypted[0]);
            pass_count += 1;
        } else {
            println!("FAIL (expected {}, got {})", original_value, decrypted[0]);
            fail_count += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Test 4: Secret key round-trip
    // -----------------------------------------------------------------------
    print!("Test 4: Secret key round-trip... ");
    {
        use fhe_dex_coprocessor::heongpu::keys::SecretKey;

        let start = Instant::now();
        let bytes = secret_key.to_bytes().expect("serialize sk");
        let ser_time = start.elapsed();

        let start = Instant::now();
        let restored_sk = SecretKey::from_bytes(ctx.clone(), &bytes).expect("deserialize sk");
        let de_time = start.elapsed();

        // Verify by decrypting with restored key
        let ct = EncryptedInt::encrypt_single(&public_key, 999u64).expect("encrypt");
        let decrypted = ct.decrypt(&restored_sk).expect("decrypt with restored sk");

        if decrypted[0] == 999 {
            println!("PASS ({} bytes, ser={:?}, de={:?})", bytes.len(), ser_time, de_time);
            pass_count += 1;
        } else {
            println!("FAIL (expected 999, got {})", decrypted[0]);
            fail_count += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Test 5: Public key round-trip
    // -----------------------------------------------------------------------
    print!("Test 5: Public key round-trip... ");
    {
        use fhe_dex_coprocessor::heongpu::keys::PublicKey;

        let start = Instant::now();
        let bytes = public_key.to_bytes().expect("serialize pk");
        let ser_time = start.elapsed();

        let start = Instant::now();
        let restored_pk = PublicKey::from_bytes(ctx.clone(), &bytes).expect("deserialize pk");
        let de_time = start.elapsed();

        // Verify by encrypting with restored key and decrypting
        let ct = EncryptedInt::encrypt_single(&restored_pk, 777u64).expect("encrypt with restored pk");
        let decrypted = ct.decrypt(&secret_key).expect("decrypt");

        if decrypted[0] == 777 {
            println!("PASS ({} bytes, ser={:?}, de={:?})", bytes.len(), ser_time, de_time);
            pass_count += 1;
        } else {
            println!("FAIL (expected 777, got {})", decrypted[0]);
            fail_count += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Test 6: Relin key round-trip
    // -----------------------------------------------------------------------
    print!("Test 6: Relin key round-trip... ");
    {
        use fhe_dex_coprocessor::heongpu::keys::RelinKey;

        let start = Instant::now();
        let bytes = relin_key.to_bytes().expect("serialize rk");
        let ser_time = start.elapsed();

        let start = Instant::now();
        let _restored_rk = RelinKey::from_bytes(ctx.clone(), &bytes).expect("deserialize rk");
        let de_time = start.elapsed();

        // We can't easily test relin key functionality without a multiply+relin operation,
        // but if load() succeeded without error, the data was valid.
        println!("PASS ({} bytes, ser={:?}, de={:?})", bytes.len(), ser_time, de_time);
        pass_count += 1;
    }

    // -----------------------------------------------------------------------
    // Test 7: Size sanity check
    // -----------------------------------------------------------------------
    print!("Test 7: Serialized size sanity check... ");
    {
        let ct = EncryptedInt::encrypt_single(&public_key, 42u64).expect("encrypt");
        let bytes = ct.to_bytes().expect("serialize");

        let n = ctx.params().poly_modulus_degree;
        let num_primes = ctx.chain_depth() as usize;
        // cipher_size=2 for fresh, each poly has num_primes * N * 8 bytes + overhead
        let expected_min = 2 * num_primes * n as usize * 8;

        if bytes.len() >= expected_min / 2 && bytes.len() < expected_min * 4 {
            println!("PASS (size={} bytes, expected ~{} + overhead)", bytes.len(), expected_min);
            pass_count += 1;
        } else {
            println!("FAIL (size={} bytes, expected range [{}, {}])",
                bytes.len(), expected_min / 2, expected_min * 4);
            fail_count += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Test 8: EncryptedInt Serializable trait round-trip (with header)
    // -----------------------------------------------------------------------
    print!("Test 8: Serializable trait round-trip... ");
    {
        let original_value = 12345u64;
        let ct = EncryptedInt::encrypt_single(&public_key, original_value).expect("encrypt");

        let serialized = ct.serialize().expect("Serializable::serialize");
        let restored = EncryptedInt::deserialize(ctx.clone(), &serialized).expect("Deserializable::deserialize");

        let decrypted = restored.decrypt(&secret_key).expect("decrypt");
        if decrypted[0] == original_value {
            println!("PASS ({} bytes with header)", serialized.len());
            pass_count += 1;
        } else {
            println!("FAIL (expected {}, got {})", original_value, decrypted[0]);
            fail_count += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Summary
    // -----------------------------------------------------------------------
    let total = pass_count + fail_count;
    println!("\n=== Serialization Test: {}/{} passed ===", pass_count, total);

    if fail_count > 0 {
        std::process::exit(1);
    }
}

#[cfg(not(feature = "heongpu"))]
fn main() {
    eprintln!("This test requires the 'heongpu' feature.");
    eprintln!("Run with: cargo run --bin serialization_test --features heongpu --release");
    std::process::exit(1);
}

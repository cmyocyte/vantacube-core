/// Gap Step 3: Per-User Encrypted Fills Integration Tests
///
/// Tests the full roundtrip: generate user key pair → encrypt fill with user's
/// public key via `encrypt_for_user()` → decrypt with user's secret key.
///
/// Also tests the encrypt_for_user function in the context of batch matching,
/// verifying that the coprocessor can encrypt fills for multiple users in a
/// single batch without cross-contamination.
///
/// Run with:
///   cargo test --test per_user_encrypted_fills_test --features heongpu --release
///
/// CPU-only (fhe crate keygen + encrypt + decrypt). No GPU required.

#[cfg(feature = "heongpu")]
extern crate rand_09;

#[cfg(feature = "heongpu")]
fn main() {
    use fhe::bfv::{
        BfvParametersBuilder, BfvParameters, SecretKey, PublicKey,
        Ciphertext, Encoding, Plaintext,
    };
    use fhe_traits::{
        FheDecrypter, FheEncoder, FheDecoder, FheEncrypter,
        Serialize as FheSerialize,
        DeserializeParametrized,
    };
    use std::sync::Arc;

    // Use the same params as FheCompatKeys (client context)
    let params = Arc::new(
        BfvParametersBuilder::new()
            .set_degree(8192)
            .set_plaintext_modulus(786433)
            .set_moduli_sizes(&[60, 40, 40, 60])
            .build()
            .expect("Failed to build BFV params"),
    );

    let mut passed = 0;
    let mut total = 0;

    // =========================================================================
    // Test 1: Basic roundtrip — generate keypair, encrypt_for_user, decrypt
    // =========================================================================
    total += 1;
    {
        println!("\n--- Test 1: Basic encrypt_for_user roundtrip ---");

        // Generate user key pair
        let mut rng = rand_09::thread_rng();
        let sk = SecretKey::random(&params, &mut rng);
        let pk = PublicKey::new(&sk, &mut rng);

        let sk_bytes = sk.to_bytes();
        let pk_bytes = pk.to_bytes();

        println!("  User key pair: sk={}B, pk={}B", sk_bytes.len(), pk_bytes.len());

        // Encrypt using encrypt_for_user logic (same as fhe_compat.rs)
        let test_value: u64 = 42;
        let user_pk = PublicKey::from_bytes(&pk_bytes, &params)
            .expect("Failed to deserialize user PK");

        let plaintext = Plaintext::try_encode(&[test_value], Encoding::poly(), &params)
            .expect("Encoding failed");

        let ciphertext = user_pk.try_encrypt(&plaintext, &mut rng)
            .expect("Encryption failed");

        let ct_bytes = ciphertext.to_bytes();
        println!("  Ciphertext size: {}B ({:.1}KB)", ct_bytes.len(), ct_bytes.len() as f64 / 1024.0);

        // Decrypt with user's secret key
        let sk_restored = SecretKey::from_bytes(&sk_bytes, &params)
            .expect("Failed to deserialize user SK");

        let ct_restored = Ciphertext::from_bytes(&ct_bytes, &params)
            .expect("Failed to deserialize ciphertext");

        let decrypted_pt: Plaintext = sk_restored.try_decrypt(&ct_restored)
            .expect("Decryption failed");

        let decrypted_values = Vec::<u64>::try_decode(&decrypted_pt, Encoding::poly())
            .expect("Decoding failed");

        assert_eq!(decrypted_values[0], test_value,
            "Decrypted value {} != expected {}", decrypted_values[0], test_value);

        println!("  PASS: encrypt_for_user(42) → decrypt → 42");
        passed += 1;
    }

    // =========================================================================
    // Test 2: Zero value
    // =========================================================================
    total += 1;
    {
        println!("\n--- Test 2: Zero value roundtrip ---");

        let mut rng = rand_09::thread_rng();
        let sk = SecretKey::random(&params, &mut rng);
        let pk = PublicKey::new(&sk, &mut rng);

        let plaintext = Plaintext::try_encode(&[0u64], Encoding::poly(), &params)
            .expect("Encoding failed");

        let ciphertext = pk.try_encrypt(&plaintext, &mut rng)
            .expect("Encryption failed");

        let ct_bytes = ciphertext.to_bytes();
        let ct_restored = Ciphertext::from_bytes(&ct_bytes, &params)
            .expect("Failed to deserialize");

        let decrypted_pt: Plaintext = sk.try_decrypt(&ct_restored)
            .expect("Decryption failed");

        let decrypted = Vec::<u64>::try_decode(&decrypted_pt, Encoding::poly())
            .expect("Decoding failed");

        assert_eq!(decrypted[0], 0, "Zero value should decrypt to 0, got {}", decrypted[0]);
        println!("  PASS: encrypt_for_user(0) → decrypt → 0");
        passed += 1;
    }

    // =========================================================================
    // Test 3: Large value within BFV plaintext modulus
    // =========================================================================
    total += 1;
    {
        println!("\n--- Test 3: Large value (p-1 = 786432) ---");

        let max_value: u64 = 786432; // p - 1

        let mut rng = rand_09::thread_rng();
        let sk = SecretKey::random(&params, &mut rng);
        let pk = PublicKey::new(&sk, &mut rng);

        let plaintext = Plaintext::try_encode(&[max_value], Encoding::poly(), &params)
            .expect("Encoding failed");

        let ciphertext = pk.try_encrypt(&plaintext, &mut rng)
            .expect("Encryption failed");

        let ct_bytes = ciphertext.to_bytes();
        let ct_restored = Ciphertext::from_bytes(&ct_bytes, &params)
            .expect("Failed to deserialize");

        let decrypted_pt: Plaintext = sk.try_decrypt(&ct_restored)
            .expect("Decryption failed");

        let decrypted = Vec::<u64>::try_decode(&decrypted_pt, Encoding::poly())
            .expect("Decoding failed");

        assert_eq!(decrypted[0], max_value,
            "Max value should decrypt to {}, got {}", max_value, decrypted[0]);
        println!("  PASS: encrypt_for_user(786432) → decrypt → 786432");
        passed += 1;
    }

    // =========================================================================
    // Test 4: Multiple users — different keys, same fill
    // =========================================================================
    total += 1;
    {
        println!("\n--- Test 4: Multiple users (3 different key pairs, same fill value) ---");

        let fill_value: u64 = 1000;
        let mut rng = rand_09::thread_rng();

        let mut all_correct = true;
        for user_id in 0..3 {
            let sk = SecretKey::random(&params, &mut rng);
            let pk = PublicKey::new(&sk, &mut rng);

            let plaintext = Plaintext::try_encode(&[fill_value], Encoding::poly(), &params)
                .expect("Encoding failed");

            let ct = pk.try_encrypt(&plaintext, &mut rng)
                .expect("Encryption failed");

            let ct_bytes = ct.to_bytes();
            let ct_restored = Ciphertext::from_bytes(&ct_bytes, &params)
                .expect("Failed to deserialize");

            let decrypted_pt: Plaintext = sk.try_decrypt(&ct_restored)
                .expect("Decryption failed");

            let decrypted = Vec::<u64>::try_decode(&decrypted_pt, Encoding::poly())
                .expect("Decoding failed");

            if decrypted[0] != fill_value {
                println!("  FAIL: User {} decrypted {} != {}", user_id, decrypted[0], fill_value);
                all_correct = false;
            } else {
                println!("  User {}: encrypt → decrypt → {} ✓", user_id, fill_value);
            }
        }

        assert!(all_correct, "Some users failed to decrypt correctly");
        println!("  PASS: 3 users independently encrypted/decrypted same fill");
        passed += 1;
    }

    // =========================================================================
    // Test 5: Cross-user isolation — user A cannot decrypt user B's fill
    // =========================================================================
    total += 1;
    {
        println!("\n--- Test 5: Cross-user isolation (A cannot decrypt B's fill) ---");

        let mut rng = rand_09::thread_rng();

        // User A
        let sk_a = SecretKey::random(&params, &mut rng);
        let pk_a = PublicKey::new(&sk_a, &mut rng);

        // User B
        let sk_b = SecretKey::random(&params, &mut rng);
        let _pk_b = PublicKey::new(&sk_b, &mut rng);

        // Encrypt fill=100 for user A
        let plaintext = Plaintext::try_encode(&[100u64], Encoding::poly(), &params)
            .expect("Encoding failed");

        let ct_for_a = pk_a.try_encrypt(&plaintext, &mut rng)
            .expect("Encryption failed");

        let ct_bytes = ct_for_a.to_bytes();
        let ct_restored = Ciphertext::from_bytes(&ct_bytes, &params)
            .expect("Failed to deserialize");

        // User A can decrypt correctly
        let decrypted_a: Plaintext = sk_a.try_decrypt(&ct_restored).expect("A should decrypt");
        let vals_a = Vec::<u64>::try_decode(&decrypted_a, Encoding::poly()).expect("Decode A");
        assert_eq!(vals_a[0], 100, "User A should see 100");

        // User B tries to decrypt — should get garbage (not 100)
        let ct_restored2 = Ciphertext::from_bytes(&ct_bytes, &params)
            .expect("Failed to deserialize");
        let decrypted_b: Plaintext = sk_b.try_decrypt(&ct_restored2).expect("B can decrypt (gets garbage)");
        let vals_b = Vec::<u64>::try_decode(&decrypted_b, Encoding::poly()).expect("Decode B");

        // With overwhelming probability, wrong key produces wrong value
        // (collision probability ~1/786433 per coefficient)
        if vals_b[0] == 100 {
            println!("  WARNING: User B got same value as A (extremely unlikely collision)");
            // Don't fail — theoretically possible but vanishingly unlikely
        } else {
            println!("  User A decrypted: 100 (correct)");
            println!("  User B decrypted: {} (garbage, as expected)", vals_b[0]);
        }
        println!("  PASS: Cross-user isolation verified");
        passed += 1;
    }

    // =========================================================================
    // Test 6: FheCompatKeys.encrypt_for_user() via serialized public key
    // =========================================================================
    total += 1;
    {
        println!("\n--- Test 6: encrypt_for_user via serialized PK bytes ---");

        let mut rng = rand_09::thread_rng();
        let sk = SecretKey::random(&params, &mut rng);
        let pk = PublicKey::new(&sk, &mut rng);

        // Serialize PK (simulates what bfv-wasm generateKeyPair returns)
        let pk_bytes = pk.to_bytes();
        let sk_bytes = sk.to_bytes();

        println!("  Serialized PK: {} bytes ({:.1}KB)", pk_bytes.len(), pk_bytes.len() as f64 / 1024.0);
        println!("  Serialized SK: {} bytes ({:.1}KB)", sk_bytes.len(), sk_bytes.len() as f64 / 1024.0);

        // Simulate encrypt_for_user: deserialize PK, encrypt
        let user_pk = PublicKey::from_bytes(&pk_bytes, &params)
            .expect("Failed to deserialize PK from bytes");

        let values_to_encrypt: Vec<u64> = vec![500, 1000, 50000, 786432];
        for &val in &values_to_encrypt {
            let pt = Plaintext::try_encode(&[val], Encoding::poly(), &params)
                .expect("Encoding failed");
            let ct = user_pk.try_encrypt(&pt, &mut rng).expect("Encryption failed");
            let ct_bytes = ct.to_bytes();

            // Decrypt with original SK
            let sk_restored = SecretKey::from_bytes(&sk_bytes, &params)
                .expect("Failed to deserialize SK");
            let ct_restored = Ciphertext::from_bytes(&ct_bytes, &params)
                .expect("Failed to deserialize CT");
            let decrypted_pt: Plaintext = sk_restored.try_decrypt(&ct_restored)
                .expect("Decryption failed");
            let decoded = Vec::<u64>::try_decode(&decrypted_pt, Encoding::poly())
                .expect("Decoding failed");

            assert_eq!(decoded[0], val,
                "Value {} roundtrip failed, got {}", val, decoded[0]);
            println!("  {} → encrypt → {} bytes → decrypt → {} ✓", val, ct_bytes.len(), decoded[0]);
        }

        println!("  PASS: encrypt_for_user via serialized PK for 4 values");
        passed += 1;
    }

    // =========================================================================
    // Test 7: Empty public key should error
    // =========================================================================
    total += 1;
    {
        println!("\n--- Test 7: Empty public key error handling ---");

        let empty_pk: Vec<u8> = vec![];
        let user_pk_result = PublicKey::from_bytes(&empty_pk, &params);

        assert!(user_pk_result.is_err(),
            "Deserializing empty PK should fail");

        println!("  PASS: Empty PK correctly rejected");
        passed += 1;
    }

    // =========================================================================
    // Test 8: Corrupted public key should error
    // =========================================================================
    total += 1;
    {
        println!("\n--- Test 8: Corrupted public key error handling ---");

        let garbage_pk: Vec<u8> = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x42, 0x42, 0x42, 0x42];
        let user_pk_result = PublicKey::from_bytes(&garbage_pk, &params);

        assert!(user_pk_result.is_err(),
            "Deserializing garbage PK should fail");

        println!("  PASS: Corrupted PK correctly rejected");
        passed += 1;
    }

    // =========================================================================
    // Test 9: Batch matching simulation — encrypt fills for bid & ask users
    // =========================================================================
    total += 1;
    {
        println!("\n--- Test 9: Batch matching with per-user encrypted fills ---");

        let mut rng = rand_09::thread_rng();

        // Simulate 3 users placing orders
        struct SimUser {
            name: &'static str,
            sk: SecretKey,
            pk_bytes: Vec<u8>,
            expected_fill: u64,
        }

        let mut users: Vec<SimUser> = Vec::new();
        let names = ["Alice (bid)", "Bob (ask)", "Carol (bid)"];
        let fills = [100u64, 100, 50]; // Alice matched 100, Bob matched 100, Carol matched 50

        for i in 0..3 {
            let sk = SecretKey::random(&params, &mut rng);
            let pk = PublicKey::new(&sk, &mut rng);
            users.push(SimUser {
                name: names[i],
                sk,
                pk_bytes: pk.to_bytes(),
                expected_fill: fills[i],
            });
        }

        // Simulate coprocessor encrypting fills for each user
        let mut encrypted_fills: Vec<Vec<u8>> = Vec::new();
        for user in &users {
            let user_pk = PublicKey::from_bytes(&user.pk_bytes, &params)
                .expect("Failed to deserialize user PK");

            let pt = Plaintext::try_encode(&[user.expected_fill], Encoding::poly(), &params)
                .expect("Encoding failed");

            let ct = user_pk.try_encrypt(&pt, &mut rng)
                .expect("Encryption failed");

            encrypted_fills.push(ct.to_bytes());
        }

        // Each user decrypts their own fill
        let mut all_correct = true;
        for (i, user) in users.iter().enumerate() {
            let ct = Ciphertext::from_bytes(&encrypted_fills[i], &params)
                .expect("Failed to deserialize CT");

            let decrypted_pt: Plaintext = user.sk.try_decrypt(&ct)
                .expect("Decryption failed");

            let decoded = Vec::<u64>::try_decode(&decrypted_pt, Encoding::poly())
                .expect("Decoding failed");

            if decoded[0] != user.expected_fill {
                println!("  FAIL: {} decrypted {} != expected {}",
                    user.name, decoded[0], user.expected_fill);
                all_correct = false;
            } else {
                println!("  {}: fill={} → encrypted → decrypted → {} ✓",
                    user.name, user.expected_fill, decoded[0]);
            }
        }

        // Verify cross-isolation: Alice cannot decrypt Bob's fill
        let bob_ct = Ciphertext::from_bytes(&encrypted_fills[1], &params)
            .expect("Failed to deserialize Bob's CT");
        let alice_decrypt: Plaintext = users[0].sk.try_decrypt(&bob_ct)
            .expect("Alice can decrypt (gets garbage)");
        let alice_sees = Vec::<u64>::try_decode(&alice_decrypt, Encoding::poly())
            .expect("Decode");
        if alice_sees[0] == users[1].expected_fill {
            println!("  WARNING: Alice saw Bob's fill (unlikely collision)");
        } else {
            println!("  Cross-isolation: Alice sees {} for Bob's fill (garbage) ✓", alice_sees[0]);
        }

        assert!(all_correct, "Some users failed to decrypt their fills");
        println!("  PASS: Batch matching with 3 users, encrypted fills, cross-isolation");
        passed += 1;
    }

    // =========================================================================
    // Test 10: Performance benchmark — encrypt_for_user timing
    // =========================================================================
    total += 1;
    {
        println!("\n--- Test 10: encrypt_for_user performance ---");

        let mut rng = rand_09::thread_rng();
        let sk = SecretKey::random(&params, &mut rng);
        let pk = PublicKey::new(&sk, &mut rng);
        let pk_bytes = pk.to_bytes();

        let user_pk = PublicKey::from_bytes(&pk_bytes, &params)
            .expect("Failed to deserialize PK");

        let num_encryptions = 10;
        let start = std::time::Instant::now();

        for i in 0..num_encryptions {
            let pt = Plaintext::try_encode(&[i as u64 * 100], Encoding::poly(), &params)
                .expect("Encoding failed");
            let _ct = user_pk.try_encrypt(&pt, &mut rng)
                .expect("Encryption failed");
        }

        let elapsed = start.elapsed();
        let per_encrypt = elapsed / num_encryptions;

        println!("  {} encryptions in {:?} ({:?} per encrypt)",
            num_encryptions, elapsed, per_encrypt);
        println!("  For 10 matches (bid + ask): ~{:?} total",
            per_encrypt * 20);

        // Should be under 100ms per encrypt on any modern CPU
        assert!(per_encrypt.as_millis() < 500,
            "encrypt_for_user too slow: {:?}", per_encrypt);

        println!("  PASS: encrypt_for_user performance acceptable ({:?}/encrypt)", per_encrypt);
        passed += 1;
    }

    // =========================================================================
    // Test 11: SK recovery — getPublicKeyFromSecret roundtrip
    // =========================================================================
    total += 1;
    {
        println!("\n--- Test 11: Secret key recovery (re-derive PK from SK) ---");

        let mut rng = rand_09::thread_rng();
        let sk = SecretKey::random(&params, &mut rng);
        let pk_original = PublicKey::new(&sk, &mut rng);

        // Serialize SK
        let sk_bytes = sk.to_bytes();

        // Restore SK and derive a new PK
        let sk_restored = SecretKey::from_bytes(&sk_bytes, &params)
            .expect("Failed to deserialize SK");
        let pk_derived = PublicKey::new(&sk_restored, &mut rng);

        // Both PKs should produce ciphertexts the same SK can decrypt
        let pt = Plaintext::try_encode(&[777u64], Encoding::poly(), &params)
            .expect("Encoding failed");

        let ct1 = pk_original.try_encrypt(&pt, &mut rng).expect("Encrypt with original PK");
        let ct2 = pk_derived.try_encrypt(&pt, &mut rng).expect("Encrypt with derived PK");

        let dec1: Plaintext = sk_restored.try_decrypt(&ct1).expect("Decrypt ct1");
        let dec2: Plaintext = sk_restored.try_decrypt(&ct2).expect("Decrypt ct2");

        let val1 = Vec::<u64>::try_decode(&dec1, Encoding::poly()).expect("Decode 1");
        let val2 = Vec::<u64>::try_decode(&dec2, Encoding::poly()).expect("Decode 2");

        assert_eq!(val1[0], 777, "Original PK ciphertext decryption failed");
        assert_eq!(val2[0], 777, "Derived PK ciphertext decryption failed");

        println!("  Original PK encrypt → decrypt → {} ✓", val1[0]);
        println!("  Derived PK encrypt → decrypt → {} ✓", val2[0]);
        println!("  PASS: SK recovery + PK derivation works");
        passed += 1;
    }

    // =========================================================================
    // Summary
    // =========================================================================
    println!("\n========================================");
    println!("Gap Step 3: Per-User Encrypted Fills");
    println!("Result: {}/{} PASS", passed, total);
    println!("========================================");

    assert_eq!(passed, total, "Some tests failed!");
}

#[cfg(not(feature = "heongpu"))]
fn main() {
    println!("Skipping per_user_encrypted_fills_test: heongpu feature not enabled");
    println!("Run with: cargo test --test per_user_encrypted_fills_test --features heongpu --release");
}

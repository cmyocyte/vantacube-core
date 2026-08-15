//! Groth16 Integration Tests
//!
//! Tests the full proof generation and verification flow using the
//! FheMatchCircuit and development keys.

use fhe_dex_coprocessor::proofs::{
    ProofGenerator, ProofVerifier, KeyGenerator, DEV_SEED,
    setup::VERIFICATION_KEY_FILE,
};
use fhe_dex_crypto::groth16::{OrderPlaintext, Groth16Proof, VerificationKey};
use std::path::Path;
use tempfile::tempdir;

/// Test key generation with dev seed is deterministic
#[test]
fn test_dev_key_generation_deterministic() {
    let (pk1, vk1) = KeyGenerator::generate_with_seed(DEV_SEED)
        .expect("First key generation failed");
    let (pk2, vk2) = KeyGenerator::generate_with_seed(DEV_SEED)
        .expect("Second key generation failed");

    assert_eq!(
        pk1.to_bytes(),
        pk2.to_bytes(),
        "Proving keys should be deterministic with same seed"
    );
    assert_eq!(
        vk1.to_bytes(),
        vk2.to_bytes(),
        "Verification keys should be deterministic with same seed"
    );
}

/// Test key save and load roundtrip
#[test]
fn test_key_persistence() {
    let dir = tempdir().expect("Failed to create temp dir");

    // Generate and save
    let paths = KeyGenerator::generate_and_save(dir.path(), Some(DEV_SEED))
        .expect("Failed to save keys");

    // Verify files exist
    assert!(Path::new(&paths.proving_key).exists(), "Proving key file should exist");
    assert!(Path::new(&paths.verification_key).exists(), "Verification key file should exist");

    // Load keys
    let pk = KeyGenerator::load_proving_key(Path::new(&paths.proving_key))
        .expect("Failed to load proving key");
    let vk = KeyGenerator::load_verification_key(Path::new(&paths.verification_key))
        .expect("Failed to load verification key");

    // Verify loaded keys match original
    let (original_pk, original_vk) = KeyGenerator::generate_with_seed(DEV_SEED)
        .expect("Failed to regenerate keys");

    assert_eq!(
        pk.to_bytes(),
        original_pk.to_bytes(),
        "Loaded proving key should match original"
    );
    assert_eq!(
        vk.to_bytes(),
        original_vk.to_bytes(),
        "Loaded verification key should match original"
    );
}

/// Test full proof generation flow
#[test]
fn test_proof_generation() {
    // Generate keys
    let mut generator = ProofGenerator::new();
    let vk_bytes = generator.generate_keys_with_seed(DEV_SEED)
        .expect("Key generation failed");

    // Verify VK is reasonable size (should be ~584 bytes with 4 public inputs)
    assert!(
        vk_bytes.len() > 500,
        "Verification key should be at least 500 bytes, got {} bytes",
        vk_bytes.len()
    );

    // Create valid match scenario:
    // Bid: price=100, amount=50, min_output=40
    // Ask: price=95, amount=60, min_output=45
    // Expected: amount=50 (min of 50,60), price=97 ((100+95)/2)
    let bid_plaintext = OrderPlaintext {
        is_buy: true,
        price: 100,
        amount: 50,
        min_output: 40,
        nonce: [1u8; 32],
    };
    let ask_plaintext = OrderPlaintext {
        is_buy: false,
        price: 95,
        amount: 60,
        min_output: 45,
        nonce: [2u8; 32],
    };

    // Generate proof
    let proof = generator.generate_match_proof(
        [0u8; 32], // bid commitment (placeholder)
        [0u8; 32], // ask commitment (placeholder)
        bid_plaintext,
        ask_plaintext,
        50,  // decrypted_amount = min(50, 60)
        97,  // decrypted_price = (100 + 95) / 2
    ).expect("Proof generation failed");

    // Verify proof structure
    assert_eq!(
        proof.proof_data.len(),
        192,
        "Groth16 proof should be 192 bytes"
    );
    assert!(!proof.proof_data.iter().all(|&b| b == 0), "Proof should not be all zeros");
    assert_eq!(proof.public_inputs.len(), 4, "Should have 4 public inputs");
}

/// Test proof can be serialized and deserialized
#[test]
fn test_proof_serialization() {
    // Generate keys and proof
    let mut generator = ProofGenerator::new();
    generator.generate_keys_with_seed(DEV_SEED).expect("Key generation failed");

    let bid_plaintext = OrderPlaintext {
        is_buy: true,
        price: 100,
        amount: 50,
        min_output: 40,
        nonce: [1u8; 32],
    };
    let ask_plaintext = OrderPlaintext {
        is_buy: false,
        price: 95,
        amount: 60,
        min_output: 45,
        nonce: [2u8; 32],
    };

    let proof = generator.generate_match_proof(
        [0u8; 32],
        [0u8; 32],
        bid_plaintext,
        ask_plaintext,
        50,
        97,
    ).expect("Proof generation failed");

    // Convert proof_data to Groth16Proof and back
    let mut proof_bytes = [0u8; 192];
    proof_bytes.copy_from_slice(&proof.proof_data);

    let groth16_proof = Groth16Proof::from_bytes(&proof_bytes)
        .expect("Proof deserialization failed");

    let reserialized = groth16_proof.to_bytes();
    assert_eq!(
        &proof_bytes[..],
        &reserialized[..],
        "Proof serialization roundtrip should be lossless"
    );
}

/// Test ProofVerifier with loaded VK
#[test]
fn test_proof_verifier_setup() {
    // Generate keys
    let (_pk, vk) = KeyGenerator::generate_with_seed(DEV_SEED)
        .expect("Key generation failed");

    let vk_bytes = vk.to_bytes();

    // Create verifier and load VK
    let mut verifier = ProofVerifier::new();
    assert!(!verifier.has_verification_key(), "Should not have VK initially");

    verifier.load_verification_key(&vk_bytes)
        .expect("VK load failed");

    assert!(verifier.has_verification_key(), "Should have VK after loading");
}

/// Test verification key can be loaded from disk
#[test]
fn test_vk_file_loading() {
    let dir = tempdir().expect("Failed to create temp dir");
    let vk_path = dir.path().join(VERIFICATION_KEY_FILE);

    // Generate and save VK
    let (_pk, vk) = KeyGenerator::generate_with_seed(DEV_SEED)
        .expect("Key generation failed");
    std::fs::write(&vk_path, vk.to_bytes())
        .expect("Failed to write VK file");

    // Load VK from file
    let vk_bytes = std::fs::read(&vk_path)
        .expect("Failed to read VK file");

    let loaded_vk = VerificationKey::from_bytes(&vk_bytes)
        .expect("Failed to parse VK");

    // Verify it matches original
    assert_eq!(
        loaded_vk.to_bytes(),
        vk.to_bytes(),
        "Loaded VK should match original"
    );
}

/// Test VK size is suitable for on-chain storage
#[test]
fn test_vk_size_for_onchain() {
    let (_, vk) = KeyGenerator::generate_with_seed(DEV_SEED)
        .expect("Key generation failed");

    let vk_bytes = vk.to_bytes();

    // With 4 public inputs, VK should be ~584 bytes
    // This is well under Solana's limits and very efficient
    assert!(
        vk_bytes.len() <= 1_000,
        "VK should be <=1KB for on-chain storage, got {} bytes",
        vk_bytes.len()
    );

    // Verify we have exactly 4 public inputs
    assert_eq!(
        vk.num_public_inputs(),
        4,
        "Circuit should have exactly 4 public inputs"
    );

    // Print size for reference
    println!("Verification key size: {} bytes", vk_bytes.len());
    println!("Number of public inputs: {}", vk.num_public_inputs());
}

/// Test that ProofGenerator key loading works
#[test]
fn test_proof_generator_key_loading() {
    let dir = tempdir().expect("Failed to create temp dir");

    // Generate and save keys
    let paths = KeyGenerator::generate_and_save(dir.path(), Some(DEV_SEED))
        .expect("Failed to save keys");

    // Create fresh generator and load PK
    let mut generator = ProofGenerator::new();
    assert!(!generator.has_proving_key(), "Should not have PK initially");

    generator.load_proving_key(&paths.proving_key)
        .expect("PK load failed");

    assert!(generator.has_proving_key(), "Should have PK after loading");

    // Should be able to generate proofs now
    let bid_plaintext = OrderPlaintext {
        is_buy: true,
        price: 100,
        amount: 50,
        min_output: 40,
        nonce: [1u8; 32],
    };
    let ask_plaintext = OrderPlaintext {
        is_buy: false,
        price: 95,
        amount: 60,
        min_output: 45,
        nonce: [2u8; 32],
    };

    let proof = generator.generate_match_proof(
        [0u8; 32],
        [0u8; 32],
        bid_plaintext,
        ask_plaintext,
        50,
        97,
    ).expect("Proof generation should work with loaded PK");

    assert_eq!(proof.proof_data.len(), 192);
}

/// Test invalid order parameters produce proof that fails verification
/// arkworks doesn't panic but produces an invalid proof
#[test]
fn test_invalid_order_constraints() {
    let mut generator = ProofGenerator::new();
    let vk_bytes = generator.generate_keys_with_seed(DEV_SEED).expect("Key generation failed");

    // Create invalid scenario: bid is_buy=false (should be true)
    let bid_plaintext = OrderPlaintext {
        is_buy: false, // INVALID: bid should have is_buy=true
        price: 100,
        amount: 50,
        min_output: 40,
        nonce: [1u8; 32],
    };
    let ask_plaintext = OrderPlaintext {
        is_buy: false,
        price: 95,
        amount: 60,
        min_output: 45,
        nonce: [2u8; 32],
    };

    // Proof generation may succeed, but verification should fail
    let result = generator.generate_match_proof(
        [0u8; 32],
        [0u8; 32],
        bid_plaintext,
        ask_plaintext,
        50,
        97,
    );

    // The result could be either:
    // 1. Err - proof generation failed due to constraint violation
    // 2. Ok but verification fails
    match result {
        Err(_) => {
            // This is expected - proof generation failed
        }
        Ok(proof) => {
            // Proof generated, but should fail verification
            let mut verifier = ProofVerifier::new();
            verifier.load_verification_key(&vk_bytes).expect("VK load failed");
            let is_valid = verifier.verify(&proof).unwrap_or(false);
            assert!(!is_valid, "Invalid proof should not verify");
        }
    }
}

/// Test that price crossing constraint produces invalid proof
/// arkworks doesn't panic but produces a proof that fails verification
#[test]
fn test_price_not_crossing() {
    let mut generator = ProofGenerator::new();
    let vk_bytes = generator.generate_keys_with_seed(DEV_SEED).expect("Key generation failed");

    // Create scenario where prices don't cross: bid=90 < ask=100
    let bid_plaintext = OrderPlaintext {
        is_buy: true,
        price: 90,  // Bid price LOWER than ask
        amount: 50,
        min_output: 40,
        nonce: [1u8; 32],
    };
    let ask_plaintext = OrderPlaintext {
        is_buy: false,
        price: 100, // Ask price HIGHER than bid - no crossing!
        amount: 60,
        min_output: 45,
        nonce: [2u8; 32],
    };

    // Proof generation may succeed, but verification should fail
    let result = generator.generate_match_proof(
        [0u8; 32],
        [0u8; 32],
        bid_plaintext,
        ask_plaintext,
        50,
        95, // (90 + 100) / 2
    );

    // The result could be either:
    // 1. Err - proof generation failed due to constraint violation
    // 2. Ok but verification fails
    match result {
        Err(_) => {
            // This is expected - proof generation failed
        }
        Ok(proof) => {
            // Proof generated, but should fail verification
            let mut verifier = ProofVerifier::new();
            verifier.load_verification_key(&vk_bytes).expect("VK load failed");
            let is_valid = verifier.verify(&proof).unwrap_or(false);
            assert!(!is_valid, "Invalid proof (prices not crossing) should not verify");
        }
    }
}

/// Benchmark key generation time
#[test]
#[ignore] // Skip by default as this is slow
fn bench_key_generation() {
    use std::time::Instant;

    let start = Instant::now();
    let (pk, vk) = KeyGenerator::generate_with_seed(DEV_SEED)
        .expect("Key generation failed");
    let duration = start.elapsed();

    println!("Key generation time: {:?}", duration);
    println!("Proving key size: {} bytes", pk.to_bytes().len());
    println!("Verification key size: {} bytes", vk.to_bytes().len());
}

/// Benchmark proof generation time
#[test]
#[ignore] // Skip by default as this is slow
fn bench_proof_generation() {
    use std::time::Instant;

    // Setup
    let mut generator = ProofGenerator::new();
    generator.generate_keys_with_seed(DEV_SEED).expect("Key generation failed");

    let bid_plaintext = OrderPlaintext {
        is_buy: true,
        price: 100,
        amount: 50,
        min_output: 40,
        nonce: [1u8; 32],
    };
    let ask_plaintext = OrderPlaintext {
        is_buy: false,
        price: 95,
        amount: 60,
        min_output: 45,
        nonce: [2u8; 32],
    };

    // Benchmark proof generation
    let start = Instant::now();
    let proof = generator.generate_match_proof(
        [0u8; 32],
        [0u8; 32],
        bid_plaintext,
        ask_plaintext,
        50,
        97,
    ).expect("Proof generation failed");
    let duration = start.elapsed();

    println!("Proof generation time: {:?}", duration);
    println!("Proof size: {} bytes", proof.proof_data.len());
}

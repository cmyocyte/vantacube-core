///! Frontier 2B: Threshold Peek Integration Tests
///!
///! Tests the full BfvThresholdDecryptor flow end-to-end:
///! - Key share generation (Shamir sharing of BFV secret key)
///! - Partial decryption shares (c1 · s_i mod Q)
///! - Lagrange combination → message polynomial → PeekResult
///! - Crossing flag interpretation
///! - Consistency with single-node peek
///!
///! These tests use small parameters (N=16, 2 moduli) and run on CPU only.

use fhe_dex_coprocessor::threshold::bfv_peek::{
    BfvCiphertextForPeek, BfvThresholdDecryptor,
    compute_peek_share, peek_single_node, interpret_crossing_flags,
    generate_bfv_key_shares, combine_bfv_shares,
};

// Small test parameters matching bfv_peek.rs unit tests
const TEST_N: usize = 16;
const TEST_MODULI: [u64; 2] = [40961, 65537];
const TEST_P: u64 = 17;

/// Helper: generate synthetic secret key (deterministic for reproducibility)
fn make_test_secret_key() -> Vec<u64> {
    let n = TEST_N;
    let num_moduli = TEST_MODULI.len();
    let mut sk = Vec::with_capacity(n * num_moduli);
    for k in 0..num_moduli {
        let q = TEST_MODULI[k];
        for j in 0..n {
            sk.push(((j as u64 * 7 + k as u64 * 13 + 3) * 997) % q);
        }
    }
    sk
}

/// Helper: generate synthetic ciphertext where c0 = -(c1·sk) + encode(message) mod q
fn make_test_ciphertext(message_slots: &[u64], secret_key: &[u64]) -> BfvCiphertextForPeek {
    let n = TEST_N;
    let num_moduli = TEST_MODULI.len();
    let moduli = TEST_MODULI.to_vec();

    // Generate deterministic c1
    let mut c1 = Vec::with_capacity(n * num_moduli);
    for k in 0..num_moduli {
        let q = moduli[k];
        for j in 0..n {
            c1.push(((j as u64 * 11 + k as u64 * 23 + 5) * 991) % q);
        }
    }

    // c0 = -(c1 · sk) + floor(q/p) * m  (mod q)
    let mut c0 = Vec::with_capacity(n * num_moduli);
    for k in 0..num_moduli {
        let q = moduli[k];
        let delta = q / TEST_P;
        for j in 0..n {
            let idx = k * n + j;
            let c1_sk = ((c1[idx] as u128) * (secret_key[idx] as u128) % (q as u128)) as u64;
            let neg_c1_sk = if c1_sk == 0 { 0 } else { q - c1_sk };
            let msg = if j < message_slots.len() { message_slots[j] % TEST_P } else { 0 };
            c0.push((neg_c1_sk + delta * msg) % q);
        }
    }

    BfvCiphertextForPeek {
        c0,
        c1,
        poly_degree: n,
        num_moduli,
        moduli,
        plain_modulus: TEST_P,
    }
}

// ============================================================
// Threshold peek with combine_bfv_shares
// ============================================================

#[test]
fn threshold_peek_3_of_5_all_crossing() {
    let sk = make_test_secret_key();
    let message = vec![0u64; TEST_N]; // 0 = crossing
    let ct = make_test_ciphertext(&message, &sk);

    let shares = generate_bfv_key_shares(
        &sk, TEST_N, TEST_MODULI.len(), &TEST_MODULI.to_vec(), 3, 5,
    ).expect("Key share generation should succeed");
    assert_eq!(shares.len(), 5);

    // Use first 3 shares (threshold = 3)
    let peek_shares: Vec<_> = shares[..3].iter()
        .map(|s| compute_peek_share(s, &ct).expect("Peek share should succeed"))
        .collect();

    let result = combine_bfv_shares(&peek_shares, &ct, 3)
        .expect("Combine should succeed");

    assert_eq!(result.crossing_flags.len(), TEST_N / 2); // N/2 = 8 active slots
    for (i, &flag) in result.crossing_flags.iter().enumerate() {
        assert!(flag, "Slot {} should be crossing (message=0)", i);
    }
}

#[test]
fn threshold_peek_3_of_5_no_crossing() {
    let sk = make_test_secret_key();
    let message = vec![TEST_P - 1; TEST_N]; // p-1 = not crossing
    let ct = make_test_ciphertext(&message, &sk);

    let shares = generate_bfv_key_shares(
        &sk, TEST_N, TEST_MODULI.len(), &TEST_MODULI.to_vec(), 3, 5,
    ).unwrap();

    let peek_shares: Vec<_> = shares[..3].iter()
        .map(|s| compute_peek_share(s, &ct).unwrap())
        .collect();

    let result = combine_bfv_shares(&peek_shares, &ct, 3).unwrap();
    for (i, &flag) in result.crossing_flags.iter().enumerate() {
        assert!(!flag, "Slot {} should NOT be crossing (message=p-1)", i);
    }
}

#[test]
fn threshold_peek_3_of_5_mixed_pattern() {
    let sk = make_test_secret_key();
    let mut message = vec![0u64; TEST_N];
    for i in 0..TEST_N {
        message[i] = if i % 2 == 0 { 0 } else { TEST_P - 1 };
    }
    let ct = make_test_ciphertext(&message, &sk);

    let shares = generate_bfv_key_shares(
        &sk, TEST_N, TEST_MODULI.len(), &TEST_MODULI.to_vec(), 3, 5,
    ).unwrap();

    // Use non-consecutive nodes: 0, 2, 4
    let peek_shares: Vec<_> = [0usize, 2, 4].iter()
        .map(|&idx| compute_peek_share(&shares[idx], &ct).unwrap())
        .collect();

    let result = combine_bfv_shares(&peek_shares, &ct, 3).unwrap();
    for i in 0..result.crossing_flags.len().min(8) {
        if i % 2 == 0 {
            assert!(result.crossing_flags[i], "Even slot {} should be crossing", i);
        } else {
            assert!(!result.crossing_flags[i], "Odd slot {} should NOT be crossing", i);
        }
    }
}

#[test]
fn threshold_peek_different_subsets_agree() {
    let sk = make_test_secret_key();
    let mut message = vec![0u64; TEST_N];
    for i in TEST_N / 2..TEST_N {
        message[i] = TEST_P - 1;
    }
    let ct = make_test_ciphertext(&message, &sk);

    let shares = generate_bfv_key_shares(
        &sk, TEST_N, TEST_MODULI.len(), &TEST_MODULI.to_vec(), 3, 5,
    ).unwrap();

    // Subset A: nodes 0, 1, 2
    let peek_a: Vec<_> = shares[..3].iter()
        .map(|s| compute_peek_share(s, &ct).unwrap())
        .collect();
    let result_a = combine_bfv_shares(&peek_a, &ct, 3).unwrap();

    // Subset B: nodes 2, 3, 4
    let peek_b: Vec<_> = shares[2..5].iter()
        .map(|s| compute_peek_share(s, &ct).unwrap())
        .collect();
    let result_b = combine_bfv_shares(&peek_b, &ct, 3).unwrap();

    assert_eq!(
        result_a.crossing_flags, result_b.crossing_flags,
        "Different 3-of-5 subsets should produce same flags"
    );
}

// ============================================================
// Threshold vs single-node consistency
// ============================================================

#[test]
fn threshold_peek_matches_single_node() {
    let sk = make_test_secret_key();
    let mut message = vec![0u64; TEST_N];
    message[1] = TEST_P - 1; // slot 1 not crossing
    message[3] = TEST_P / 2; // slot 3 not crossing (p/2 = 8 >= 8)
    let ct = make_test_ciphertext(&message, &sk);
    let num_buckets = 8;

    // Single-node peek
    let single_result = peek_single_node(&sk, &ct, num_buckets).unwrap();

    // Threshold peek (3-of-5)
    let shares = generate_bfv_key_shares(
        &sk, TEST_N, TEST_MODULI.len(), &TEST_MODULI.to_vec(), 3, 5,
    ).unwrap();
    let peek_shares: Vec<_> = shares[..3].iter()
        .map(|s| compute_peek_share(s, &ct).unwrap())
        .collect();
    let threshold_result = combine_bfv_shares(&peek_shares, &ct, 3).unwrap();

    assert_eq!(
        single_result.crossing_flags, threshold_result.crossing_flags,
        "Threshold peek must match single-node peek"
    );
}

// ============================================================
// BfvThresholdDecryptor (stateful flow)
// ============================================================

#[test]
fn threshold_decryptor_full_flow() {
    let sk = make_test_secret_key();
    let mut message = vec![0u64; TEST_N];
    message[1] = TEST_P - 1;
    message[3] = TEST_P - 1;
    message[6] = TEST_P - 1;
    let ct = make_test_ciphertext(&message, &sk);
    let peek_id = "test-peek-001";

    let shares = generate_bfv_key_shares(
        &sk, TEST_N, TEST_MODULI.len(), &TEST_MODULI.to_vec(), 3, 5,
    ).unwrap();

    let mut decryptor = BfvThresholdDecryptor::new(3, 5);
    decryptor.register_ciphertext(peek_id, ct.clone()).unwrap();

    // Submit shares one by one — should auto-combine on 3rd
    for (i, share) in shares[..3].iter().enumerate() {
        let peek_share = compute_peek_share(share, &ct).unwrap();
        let result = decryptor.add_share(peek_id, peek_share).unwrap();

        if i < 2 {
            assert!(result.is_none(), "Should not combine with only {} shares", i + 1);
        } else {
            assert!(result.is_some(), "Should auto-combine on 3rd share");
            let pr = result.unwrap();
            // Expected: [true, false, true, false, true, true, false, true]
            assert!(pr.crossing_flags[0], "Slot 0 should be crossing");
            assert!(!pr.crossing_flags[1], "Slot 1 should not be crossing");
            assert!(pr.crossing_flags[2], "Slot 2 should be crossing");
            assert!(!pr.crossing_flags[3], "Slot 3 should not be crossing");
        }
    }
}

// ============================================================
// 2-of-3 threshold
// ============================================================

#[test]
fn threshold_peek_2_of_3() {
    let sk = make_test_secret_key();
    let message = vec![0u64; TEST_N];
    let ct = make_test_ciphertext(&message, &sk);

    let shares = generate_bfv_key_shares(
        &sk, TEST_N, TEST_MODULI.len(), &TEST_MODULI.to_vec(), 2, 3,
    ).unwrap();

    let peek_shares: Vec<_> = shares[..2].iter()
        .map(|s| compute_peek_share(s, &ct).unwrap())
        .collect();
    let result = combine_bfv_shares(&peek_shares, &ct, 2).unwrap();

    for &flag in &result.crossing_flags {
        assert!(flag, "All slots should be crossing");
    }
}

// ============================================================
// interpret_crossing_flags standalone
// ============================================================

#[test]
fn interpret_flags_boundary_values() {
    // p = 17, p/2 = 8
    // val < 8 → crossing, val >= 8 → not crossing
    let slot_values = vec![0u64, 7, 8, 16, 1, 15, 4, 12];
    let result = interpret_crossing_flags(&slot_values, TEST_P, 8);

    assert!(result.crossing_flags[0], "0 < 8 → crossing");
    assert!(result.crossing_flags[1], "7 < 8 → crossing");
    assert!(!result.crossing_flags[2], "8 >= 8 → NOT crossing");
    assert!(!result.crossing_flags[3], "16 >= 8 → NOT crossing");
    assert!(result.crossing_flags[4], "1 < 8 → crossing");
    assert!(!result.crossing_flags[5], "15 >= 8 → NOT crossing");
    assert!(result.crossing_flags[6], "4 < 8 → crossing");
    assert!(!result.crossing_flags[7], "12 >= 8 → NOT crossing");
}

#[test]
fn interpret_flags_first_crossing_detection() {
    // First crossing at slot 2
    let slot_values = vec![10u64, 15, 0, 5, 0, 12, 3, 14];
    let result = interpret_crossing_flags(&slot_values, TEST_P, 8);

    assert_eq!(result.first_crossing, Some(2), "First crossing should be at slot 2");
}

#[test]
fn interpret_flags_no_crossing() {
    // All values >= p/2 → no crossing
    let slot_values = vec![10u64, 15, 8, 16, 9, 12, 11, 14];
    let result = interpret_crossing_flags(&slot_values, TEST_P, 8);

    assert_eq!(result.first_crossing, None, "No crossing should be detected");
    assert_eq!(result.num_buckets, 8);
}

// ============================================================
// Error handling
// ============================================================

#[test]
fn threshold_peek_insufficient_shares_error() {
    let sk = make_test_secret_key();
    let message = vec![0u64; TEST_N];
    let ct = make_test_ciphertext(&message, &sk);

    let shares = generate_bfv_key_shares(
        &sk, TEST_N, TEST_MODULI.len(), &TEST_MODULI.to_vec(), 3, 5,
    ).unwrap();

    // Only 2 shares for threshold=3 → should error
    let peek_shares: Vec<_> = shares[..2].iter()
        .map(|s| compute_peek_share(s, &ct).unwrap())
        .collect();
    let result = combine_bfv_shares(&peek_shares, &ct, 3);
    assert!(result.is_err(), "Should fail with 2 shares for threshold 3");
}

#[test]
fn generate_key_shares_validates_dimensions() {
    let bad_key = vec![0u64; 5]; // Wrong size (should be N * num_moduli = 32)
    let result = generate_bfv_key_shares(
        &bad_key, TEST_N, TEST_MODULI.len(), &TEST_MODULI.to_vec(), 3, 5,
    );
    assert!(result.is_err(), "Should reject wrong key dimensions");
}

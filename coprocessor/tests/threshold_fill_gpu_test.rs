//! Threshold Fill Decryption — GPU Integration Test
//!
//! Tests the threshold fill decryption pipeline at production scale.
//!
//! **Architecture**: GPU clearing produces real fill values. We then construct
//! synthetic `BfvCiphertextForPeek` objects at production parameters (N=16384,
//! 7 RNS moduli, real HEonGPU primes) encoding those fill values, and verify
//! that threshold decryption recovers them correctly.
//!
//! This bridges:
//! - CPU-only unit tests in `bfv_peek.rs` (N=16, 2 moduli, synthetic)
//! - GPU encrypted fill tests in `encrypted_fill_allocation_test.rs` (single-node)
//!
//! **What this tests at production scale (N=16384, 7 moduli)**:
//! - Lagrange interpolation with 60-bit primes (vs 16-bit test primes)
//! - `FillDecryptResult` slot value decoding with p=786,433
//! - `BfvThresholdFillDecryptor` stateful flow
//! - Fill values from real GPU clearing (not synthetic)
//!
//! **What requires multi-node setup (deferred)**:
//! - Extracting c0/c1 from HEonGPU GPU memory in NTT domain
//! - SK export in HEonGPU's NTT/RNS form (no FFI yet)
//! - gRPC share transport between nodes
//!
//! Run on GH200:
//!   cargo run --bin threshold_fill_gpu_test --features heongpu --release
//!
//! Tests:
//! 1. Single-node fill decryption at production scale
//! 2. 3-of-5 threshold fill decryption matches single-node
//! 3. 2-of-3 threshold with multiple crossing orders
//! 4. Non-crossing — all zeros
//! 5. BfvThresholdFillDecryptor stateful flow
//! 6. Different share subsets produce same result (consistency)

use std::sync::Arc;
use std::time::Instant;

#[cfg(feature = "heongpu")]
fn main() {
    use fhe_dex_coprocessor::heongpu::{
        self, BfvContext, BfvParams, KeyPair,
        SecretKey, PublicKey, RelinKey, GaloisKey,
        SimdMatcher, SimdMatcherConfig,
        FheCompatKeysSIMD,
        ciphertext_bridge,
        OrderSide,
    };
    use fhe_dex_coprocessor::heongpu::matcher::OrderFillStatus;
    use fhe_dex_coprocessor::threshold::bfv_peek::{
        BfvCiphertextForPeek,
        generate_bfv_key_shares, compute_bfv_peek_share,
        peek_fill_values_single_node, combine_bfv_shares_values,
        BfvThresholdFillDecryptor,
    };

    println!("=== Threshold Fill Decryption GPU Integration Test ===\n");

    if let Err(e) = heongpu::init() {
        eprintln!("FAIL: HEonGPU init: {:?}", e);
        std::process::exit(1);
    }
    println!("[setup] HEonGPU initialized, {} GPU(s)", heongpu::gpu_count());

    let mut passed = 0u32;
    let mut failed = 0u32;

    // -----------------------------------------------------------------------
    // GPU Setup: Create SIMD context + keys for clearing
    // -----------------------------------------------------------------------
    let params = BfvParams::for_ranged_comparison();
    let num_buckets = 128usize;
    let ctx = Arc::new(BfvContext::new(params).expect("BFV context"));
    let poly_degree = ctx.poly_modulus_degree();
    let plain_modulus = ctx.plain_modulus();

    println!(
        "[setup] BFV context: N={}, p={}, depth={}",
        poly_degree, plain_modulus, ctx.chain_depth()
    );

    let (q_primes, _) = ctx.get_moduli().expect("get moduli");
    let num_moduli = q_primes.len();
    println!("[setup] RNS moduli: {} primes ({}-bit each)", num_moduli,
        q_primes.iter().map(|p| 64 - p.leading_zeros()).max().unwrap_or(0));

    let simd_compat_keys = FheCompatKeysSIMD::generate_with_moduli(&q_primes)
        .expect("SIMD compat keys");
    let sk_poly = simd_compat_keys.export_secret_key_poly().expect("export SK");
    let keys = KeyPair::from_secret_poly(ctx.clone(), &sk_poly).expect("import keys");

    let secret_key = Arc::new(keys.secret_key);
    let public_key = Arc::new(keys.public_key);
    let relin_key = Arc::new(keys.relin_key);
    let galois_key = Arc::new(keys.galois_key);

    let modulus_bit_widths: Vec<usize> = q_primes.iter()
        .map(|&p| (64 - p.leading_zeros()) as usize)
        .collect();

    // -----------------------------------------------------------------------
    // Threshold Setup: Synthetic SK in NTT/RNS domain for production params
    // -----------------------------------------------------------------------
    // For threshold tests, we create a deterministic SK in NTT/RNS domain
    // at production scale (N=16384, 7 moduli). This SK is unrelated to the
    // GPU SK — we use it to construct ciphertexts encoding GPU-derived fill
    // values, then verify threshold decryption recovers those values.
    let make_production_sk = || -> Vec<u64> {
        let mut sk = Vec::with_capacity(poly_degree * num_moduli);
        for k in 0..num_moduli {
            let q = q_primes[k];
            for j in 0..poly_degree {
                // Deterministic: hash-like mixing of indices
                let v = ((j as u128 * 997 + k as u128 * 1009 + 7) * 104729) % (q as u128);
                sk.push(v as u64);
            }
        }
        sk
    };

    /// Construct a BFV ciphertext encoding `message_slots` in coefficient domain.
    /// c0 = -(c1 · sk) + floor(q_k/p) * m  (mod q_k)
    /// c1 = deterministic pseudo-random values
    fn make_production_ciphertext(
        message_slots: &[u64],
        secret_key: &[u64],
        poly_degree: usize,
        num_moduli: usize,
        moduli: &[u64],
        plain_modulus: u64,
    ) -> BfvCiphertextForPeek {
        let mut c1 = Vec::with_capacity(poly_degree * num_moduli);
        for k in 0..num_moduli {
            let q = moduli[k];
            for j in 0..poly_degree {
                let v = ((j as u128 * 1013 + k as u128 * 2003 + 5) * 100003) % (q as u128);
                c1.push(v as u64);
            }
        }

        let mut c0 = Vec::with_capacity(poly_degree * num_moduli);
        for k in 0..num_moduli {
            let q = moduli[k];
            let delta = q / plain_modulus;
            for j in 0..poly_degree {
                let idx = k * poly_degree + j;
                let c1_sk = ((c1[idx] as u128) * (secret_key[idx] as u128)) % (q as u128);
                let neg_c1_sk = if c1_sk == 0 { 0 } else { q - c1_sk as u64 };
                let msg = if j < message_slots.len() {
                    message_slots[j] % plain_modulus
                } else {
                    0
                };
                c0.push((neg_c1_sk as u128 + delta as u128 * msg as u128) as u64 % q);
            }
        }

        BfvCiphertextForPeek {
            c0, c1,
            poly_degree,
            num_moduli,
            moduli: moduli.to_vec(),
            plain_modulus,
        }
    }

    // Helper: encrypt a V2 oblivious order
    let encrypt_v2_order = |is_buy: bool, volume: u64, bucket: u16| -> Vec<u8> {
        use fhe::bfv::{Plaintext, Encoding};
        use fhe_traits::{FheEncoder, FheEncrypter, Serialize as FheSerialize};

        let params = simd_compat_keys.params();
        let sc = params.degree() / 2;
        let mut slots = vec![0u64; sc];
        let simd_slot = num_buckets - 1 - bucket as usize;
        slots[simd_slot] = volume;

        let coeffs = ciphertext_bridge::encode_slots_for_heongpu(
            &slots, 786433, params.degree(),
        ).expect("encode slots");

        let pt = Plaintext::try_encode(&coeffs, Encoding::poly(), params).expect("encode");
        let mut rng = rand_09::rng();
        let pk_bytes = simd_compat_keys.public_key_bytes();
        let pk = fhe::bfv::PublicKey::from_bytes(pk_bytes, params).expect("PK");
        let ct = pk.try_encrypt(&pt, &mut rng).expect("encrypt");
        let ct_bytes = ct.to_bytes();

        let side_byte: u8 = if is_buy { 0 } else { 1 };
        let pd = params.degree() as u32;
        let nm = params.moduli().len() as u32;
        let sub_header_len = 4 + 4 + 4 + 4 + 1 + 2;
        let payload_len = sub_header_len + ct_bytes.len();
        let mut wire = Vec::with_capacity(8 + payload_len);
        wire.extend_from_slice(&(payload_len as u64).to_le_bytes());
        wire.extend_from_slice(b"BFV2");
        wire.extend_from_slice(&pd.to_le_bytes());
        wire.extend_from_slice(&nm.to_le_bytes());
        wire.extend_from_slice(&2u32.to_le_bytes());
        wire.push(side_byte);
        wire.extend_from_slice(&(num_buckets as u16).to_le_bytes());
        wire.extend_from_slice(&ct_bytes);
        wire
    };

    // Helper: run GPU clearing and get fill values
    let run_gpu_clearing = |orders: &[(&str, bool, u64, u16)]| -> Vec<(String, bool, u64)> {
        let config = SimdMatcherConfig::with_num_buckets(100_000_000, 100, num_buckets);
        let mut matcher = SimdMatcher::new(
            ctx.clone(), public_key.clone(), relin_key.clone(), galois_key.clone(), config,
        ).expect("matcher");

        for (id, is_buy, vol, bucket) in orders {
            let wire = encrypt_v2_order(*is_buy, *vol, *bucket);
            matcher.add_order_from_wire_v2(
                id.to_string(), &wire, &modulus_bit_widths,
                "HYPE".to_string(), "USDC".to_string(),
            ).expect("add order");
        }

        let output = matcher.execute_clearing("HYPE", "USDC").expect("clearing");
        let volumes = matcher.get_volumes("HYPE", "USDC").expect("volumes");
        let decrypted = output.decrypt(volumes, &secret_key).expect("decrypt");

        let fills = matcher.compute_per_order_fill_status_encrypted(
            &decrypted, None, &secret_key,
        ).expect("fill computation");

        fills.iter()
            .map(|fs| (fs.order_id.clone(), fs.side == OrderSide::Bid, fs.fill_amount))
            .collect()
    };

    let production_sk = make_production_sk();

    // -----------------------------------------------------------------------
    // Test 1: Single-node fill decryption at production scale
    // -----------------------------------------------------------------------
    println!("\n=== Test 1: Single-node fill decryption at production scale ===");
    {
        let start = Instant::now();

        // Run GPU clearing to get real fill values
        let gpu_fills = run_gpu_clearing(&[
            ("bid_1", true,  2, 80),
            ("bid_2", true,  3, 85),
            ("ask_1", false, 2, 30),
            ("ask_2", false, 1, 40),
        ]);

        println!("  GPU fill values:");
        for (id, is_bid, fill) in &gpu_fills {
            println!("    {}: is_bid={}, fill={}", id, is_bid, fill);
        }

        // For each non-zero fill, create a production-scale ciphertext and verify
        let mut all_match = true;
        for (order_id, _, fill_value) in &gpu_fills {
            if *fill_value == 0 { continue; }

            // Encode fill value at slot 0 (simplified — one slot)
            let message = vec![*fill_value];
            let ct = make_production_ciphertext(
                &message, &production_sk, poly_degree, num_moduli, &q_primes, plain_modulus,
            );

            let result = peek_fill_values_single_node(&production_sk, &ct, 1)
                .expect("single-node fill");

            let recovered = result.slot_values[0];
            println!("    {} threshold-decrypt: recovered={}, expected={}", order_id, recovered, fill_value);

            if recovered != *fill_value {
                eprintln!("    FAIL: {} != {}", recovered, fill_value);
                all_match = false;
            }
        }

        if all_match {
            println!("  PASS: Single-node production-scale fill decryption ({:?})", start.elapsed());
            passed += 1;
        } else {
            failed += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Test 2: 3-of-5 threshold fill decryption matches single-node
    // -----------------------------------------------------------------------
    println!("\n=== Test 2: 3-of-5 threshold fill decryption ===");
    {
        let start = Instant::now();

        let gpu_fills = run_gpu_clearing(&[
            ("bid_t2", true,  3, 90),
            ("ask_t2", false, 2, 20),
        ]);

        // Generate 5 key shares with threshold 3
        let shares = generate_bfv_key_shares(
            &production_sk, poly_degree, num_moduli, &q_primes, 3, 5,
        ).expect("generate 5 shares");

        let mut all_match = true;
        for (order_id, _, fill_value) in &gpu_fills {
            if *fill_value == 0 { continue; }

            let message = vec![*fill_value];
            let ct = make_production_ciphertext(
                &message, &production_sk, poly_degree, num_moduli, &q_primes, plain_modulus,
            );

            // Single-node reference
            let single_result = peek_fill_values_single_node(&production_sk, &ct, 1)
                .expect("single-node");

            // Threshold: nodes 1, 3, 5
            let peek_shares: Vec<_> = [0usize, 2, 4].iter()
                .map(|&i| compute_bfv_peek_share(&shares[i], &ct).expect("share"))
                .collect();

            let threshold_result = combine_bfv_shares_values(&peek_shares, &ct, 3, 1)
                .expect("threshold combine");

            let single_val = single_result.slot_values[0];
            let threshold_val = threshold_result.slot_values[0];

            println!("  {}: single={}, threshold={}, expected={}",
                order_id, single_val, threshold_val, fill_value);

            if single_val != threshold_val {
                eprintln!("    FAIL: single ({}) != threshold ({})", single_val, threshold_val);
                all_match = false;
            }
            if threshold_val != *fill_value {
                eprintln!("    FAIL: threshold ({}) != expected ({})", threshold_val, fill_value);
                all_match = false;
            }
        }

        if all_match {
            println!("  PASS: 3-of-5 threshold matches single-node ({:?})", start.elapsed());
            passed += 1;
        } else {
            failed += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Test 3: 2-of-3 threshold with multiple crossing orders
    // -----------------------------------------------------------------------
    println!("\n=== Test 3: 2-of-3 threshold, multiple orders ===");
    {
        let start = Instant::now();

        let gpu_fills = run_gpu_clearing(&[
            ("bid_a", true,  1, 70),
            ("bid_b", true,  2, 75),
            ("bid_c", true,  3, 80),
            ("ask_a", false, 1, 25),
            ("ask_b", false, 2, 35),
            ("ask_c", false, 3, 45),
        ]);

        let shares = generate_bfv_key_shares(
            &production_sk, poly_degree, num_moduli, &q_primes, 2, 3,
        ).expect("generate 3 shares");

        let mut all_match = true;
        let mut tested = 0;
        for (order_id, _, fill_value) in &gpu_fills {
            if *fill_value == 0 { continue; }
            tested += 1;

            let message = vec![*fill_value];
            let ct = make_production_ciphertext(
                &message, &production_sk, poly_degree, num_moduli, &q_primes, plain_modulus,
            );

            // Use nodes 2 and 3
            let peek_shares: Vec<_> = [1usize, 2].iter()
                .map(|&i| compute_bfv_peek_share(&shares[i], &ct).expect("share"))
                .collect();

            let result = combine_bfv_shares_values(&peek_shares, &ct, 2, 1)
                .expect("threshold");

            let recovered = result.slot_values[0];
            println!("  {}: fill={}, recovered={}", order_id, fill_value, recovered);

            if recovered != *fill_value {
                eprintln!("    FAIL: {} != {}", recovered, fill_value);
                all_match = false;
            }
        }

        if all_match && tested > 0 {
            println!("  PASS: 2-of-3 threshold correct for {} orders ({:?})", tested, start.elapsed());
            passed += 1;
        } else if tested == 0 {
            eprintln!("  FAIL: No crossing fills to test");
            failed += 1;
        } else {
            failed += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Test 4: Non-crossing — threshold decryption of zero fills
    // -----------------------------------------------------------------------
    println!("\n=== Test 4: Non-crossing threshold (zeros) ===");
    {
        let start = Instant::now();

        // Buys at 30, sells at 70 → no crossing
        let gpu_fills = run_gpu_clearing(&[
            ("bid_nc", true,  2, 30),
            ("ask_nc", false, 2, 70),
        ]);

        // All fills should be 0
        let all_zero = gpu_fills.iter().all(|(_, _, fill)| *fill == 0);

        // Threshold-decrypt a zero message
        let message = vec![0u64];
        let ct = make_production_ciphertext(
            &message, &production_sk, poly_degree, num_moduli, &q_primes, plain_modulus,
        );

        let shares = generate_bfv_key_shares(
            &production_sk, poly_degree, num_moduli, &q_primes, 2, 3,
        ).expect("shares");

        let peek_shares: Vec<_> = [0usize, 1].iter()
            .map(|&i| compute_bfv_peek_share(&shares[i], &ct).expect("share"))
            .collect();

        let result = combine_bfv_shares_values(&peek_shares, &ct, 2, 1)
            .expect("threshold");

        let recovered = result.slot_values[0];

        if all_zero && recovered == 0 {
            println!("  GPU fills all zero: true. Threshold recovered: 0");
            println!("  PASS: Non-crossing correctly yields zero ({:?})", start.elapsed());
            passed += 1;
        } else {
            eprintln!("  FAIL: all_zero={}, threshold_recovered={}", all_zero, recovered);
            failed += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Test 5: BfvThresholdFillDecryptor stateful flow
    // -----------------------------------------------------------------------
    println!("\n=== Test 5: BfvThresholdFillDecryptor stateful flow ===");
    {
        let start = Instant::now();

        let gpu_fills = run_gpu_clearing(&[
            ("bid_sf", true,  2, 85),
            ("ask_sf", false, 1, 25),
        ]);

        let shares = generate_bfv_key_shares(
            &production_sk, poly_degree, num_moduli, &q_primes, 2, 3,
        ).expect("shares");

        let mut decryptor = BfvThresholdFillDecryptor::new(2, 3);
        let mut all_match = true;
        let mut tested = 0;

        for (order_id, _, fill_value) in &gpu_fills {
            if *fill_value == 0 { continue; }
            tested += 1;

            let message = vec![*fill_value];
            let ct = make_production_ciphertext(
                &message, &production_sk, poly_degree, num_moduli, &q_primes, plain_modulus,
            );

            decryptor.register_fill(order_id, ct.clone(), 1).expect("register");

            // Share from node 1 — should not trigger
            let share1 = compute_bfv_peek_share(&shares[0], &ct).expect("share1");
            let r1 = decryptor.add_share(order_id, share1).expect("add 1");
            assert!(r1.is_none(), "Should not trigger after 1 share");
            assert_eq!(decryptor.shares_received(order_id), 1);

            // Share from node 2 — should trigger
            let share2 = compute_bfv_peek_share(&shares[1], &ct).expect("share2");
            let r2 = decryptor.add_share(order_id, share2).expect("add 2");

            match r2 {
                Some(result) => {
                    let recovered = result.slot_values[0];
                    println!("  {}: fill={}, recovered={}, contributors={:?}",
                        order_id, fill_value, recovered, result.contributors);

                    if recovered != *fill_value {
                        eprintln!("    FAIL: {} != {}", recovered, fill_value);
                        all_match = false;
                    }
                }
                None => {
                    eprintln!("  FAIL: threshold not triggered for {}", order_id);
                    all_match = false;
                }
            }
        }

        if all_match && tested > 0 {
            println!("  PASS: Stateful flow correct for {} fills ({:?})", tested, start.elapsed());
            passed += 1;
        } else if tested == 0 {
            eprintln!("  FAIL: No fills to test");
            failed += 1;
        } else {
            failed += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Test 6: Different share subsets produce same result
    // -----------------------------------------------------------------------
    println!("\n=== Test 6: Different share subsets agree ===");
    {
        let start = Instant::now();

        let gpu_fills = run_gpu_clearing(&[
            ("bid_ss", true,  3, 88),
            ("ask_ss", false, 2, 22),
        ]);

        let shares = generate_bfv_key_shares(
            &production_sk, poly_degree, num_moduli, &q_primes, 3, 5,
        ).expect("shares");

        let mut all_match = true;

        for (order_id, _, fill_value) in &gpu_fills {
            if *fill_value == 0 { continue; }

            let message = vec![*fill_value];
            let ct = make_production_ciphertext(
                &message, &production_sk, poly_degree, num_moduli, &q_primes, plain_modulus,
            );

            // Subset A: nodes 1, 2, 3
            let shares_a: Vec<_> = [0usize, 1, 2].iter()
                .map(|&i| compute_bfv_peek_share(&shares[i], &ct).expect("share"))
                .collect();
            let result_a = combine_bfv_shares_values(&shares_a, &ct, 3, 1).expect("A");

            // Subset B: nodes 2, 4, 5
            let shares_b: Vec<_> = [1usize, 3, 4].iter()
                .map(|&i| compute_bfv_peek_share(&shares[i], &ct).expect("share"))
                .collect();
            let result_b = combine_bfv_shares_values(&shares_b, &ct, 3, 1).expect("B");

            // Subset C: nodes 1, 3, 5
            let shares_c: Vec<_> = [0usize, 2, 4].iter()
                .map(|&i| compute_bfv_peek_share(&shares[i], &ct).expect("share"))
                .collect();
            let result_c = combine_bfv_shares_values(&shares_c, &ct, 3, 1).expect("C");

            let va = result_a.slot_values[0];
            let vb = result_b.slot_values[0];
            let vc = result_c.slot_values[0];

            println!("  {}: A={}, B={}, C={}, expected={}", order_id, va, vb, vc, fill_value);

            if va != vb || vb != vc || vc != *fill_value {
                eprintln!("    FAIL: subsets disagree or wrong value");
                all_match = false;
            }
        }

        if all_match {
            println!("  PASS: All 3 subsets agree ({:?})", start.elapsed());
            passed += 1;
        } else {
            failed += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Summary
    // -----------------------------------------------------------------------
    println!("\n=== Threshold Fill GPU Test: {}/{} PASS ===", passed, passed + failed);
    if failed > 0 {
        std::process::exit(1);
    }
}

extern crate rand_09;
use fhe_traits::DeserializeParametrized;

#[cfg(not(feature = "heongpu"))]
fn main() {
    println!("Threshold fill GPU test requires heongpu feature. Skipping.");
}

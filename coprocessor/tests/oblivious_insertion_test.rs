//! Phase 1.6: Oblivious Insertion E2E Tests
//!
//! Tests the complete oblivious insertion pipeline:
//!   fhe crate encrypt (SIMD one-hot) → ciphertext bridge → HEonGPU add → clearing → verify
//!
//! Run on GH200:
//!   cargo test --release --test oblivious_insertion_test -- --nocapture

use std::sync::Arc;
use fhe_traits::DeserializeParametrized;
extern crate rand_09;
use fhe_dex_coprocessor::heongpu::{
    self, BfvContext, BfvParams, KeyPair, GaloisKey,
    SecretKey, PublicKey, RelinKey,
    SimdMatcher, SimdMatcherConfig,
    FheCompatKeysSIMD,
    ciphertext_bridge,
    OrderSide,
};

/// Initialize the GPU and create SIMD context + shared keys.
///
/// Generates the fhe crate SIMD key pair first, exports the secret key polynomial,
/// then imports it into HEonGPU to create matching GPU keys. Both libraries now
/// share the same key, enabling ciphertext bridging without decryption.
///
/// Returns HEonGPU's Q-primes and the fhe crate SIMD keys.
fn setup_simd() -> (
    Arc<BfvContext>,
    Arc<SecretKey>,
    Arc<PublicKey>,
    Arc<RelinKey>,
    Arc<GaloisKey>,
    Vec<u64>, // HEonGPU Q-primes only
    FheCompatKeysSIMD, // fhe crate keys (shared secret key)
) {
    heongpu::init().expect("Failed to init HEonGPU");

    let params = BfvParams::for_ranged_comparison();
    let ctx = Arc::new(BfvContext::new(params).expect("Failed to create SIMD context"));

    // Extract HEonGPU's exact NTT primes — only Q-primes for ciphertext bridge
    let (q_primes, p_primes) = ctx.get_moduli().expect("Failed to get HEonGPU moduli");
    println!("HEonGPU primes: {} Q + {} P", q_primes.len(), p_primes.len());
    println!("  Q primes: {:?}", q_primes);
    println!("  P primes: {:?} (NOT used for ciphertext data)", p_primes);

    // Step 1: Generate fhe crate SIMD keys with HEonGPU's exact primes
    let simd_compat_keys = FheCompatKeysSIMD::generate_with_moduli(&q_primes)
        .expect("Failed to generate SIMD compat keys with HEonGPU primes");

    // CRITICAL DIAGNOSTIC: Compare moduli ordering
    let fhe_crate_moduli = simd_compat_keys.get_moduli();
    println!("  fhe crate moduli: {:?}", fhe_crate_moduli);
    println!("  HEonGPU Q primes: {:?}", q_primes);
    if fhe_crate_moduli != q_primes {
        println!("  !!! MODULI ORDER MISMATCH !!!");
        for (i, (a, b)) in fhe_crate_moduli.iter().zip(q_primes.iter()).enumerate() {
            if a != b {
                println!("    Index {}: fhe_crate={}, heongpu={}", i, a, b);
            }
        }
    } else {
        println!("  Moduli match exactly (same order)");
    }

    // Step 2: Export the fhe crate's secret key polynomial
    let sk_poly = simd_compat_keys.export_secret_key_poly()
        .expect("Failed to export secret key polynomial");
    println!("Exported fhe crate SK polynomial: {} coefficients", sk_poly.len());

    // Step 3: Import into HEonGPU and generate full key set
    let keys = KeyPair::from_secret_poly(ctx.clone(), &sk_poly)
        .expect("Failed to create HEonGPU keys from imported polynomial");
    println!("HEonGPU keys generated from imported polynomial — both libraries share the same key");

    (
        ctx,
        Arc::new(keys.secret_key),
        Arc::new(keys.public_key),
        Arc::new(keys.relin_key),
        Arc::new(keys.galois_key),
        q_primes,
        simd_compat_keys,
    )
}

/// Compute the bit widths of given primes (for bridge's modulus_bit_widths parameter).
fn bit_widths_from_primes(primes: &[u64]) -> Vec<usize> {
    primes.iter().map(|&p| (64 - p.leading_zeros()) as usize).collect()
}

/// Create a BFV2 wire-format encrypted one-hot vector using fhe crate SIMD keys.
///
/// Mimics what bfv-wasm's `encryptObliviousOrder()` produces.
///
/// IMPORTANT: Uses `encode_slots_for_heongpu()` to encode SIMD slots with HEonGPU's
/// NTT convention, then encrypts with `Encoding::poly()`. This ensures that when
/// HEonGPU decodes the bridged ciphertext, the slots land in the correct positions.
/// Using `Encoding::simd()` would use the fhe crate's NTT (different primitive root)
/// and the slots would be permuted (e.g., slot 85 → slot 6325).
fn encrypt_oblivious_order_fhe_crate(
    simd_keys: &FheCompatKeysSIMD,
    is_buy: bool,
    volume: u64,
    bucket_index: u16,
    num_buckets: usize,
) -> Vec<u8> {
    use fhe::bfv::{Plaintext, Encoding};
    use fhe_traits::{FheEncoder, FheEncrypter, Serialize as FheSerialize, DeserializeParametrized};

    let params = simd_keys.params();
    let slot_count = params.degree() / 2;

    // Build one-hot SIMD vector with bucket inversion for BOTH sides:
    // aggressive bids (high price) → low slot for prefix sum,
    // aggressive asks (low price) → high slot for suffix sum.
    // Matches V1 add_order_with_volume() convention at simd_matcher.rs:292.
    let mut slots = vec![0u64; slot_count];
    let simd_slot = num_buckets - 1 - bucket_index as usize;
    slots[simd_slot] = volume;

    // Encode slots using HEonGPU's NTT convention (produces polynomial coefficients)
    let coeffs = ciphertext_bridge::encode_slots_for_heongpu(
        &slots, 786433, params.degree(),
    ).expect("Failed to encode slots for HEonGPU");

    // Encrypt with poly encoding (NOT simd — we already applied HEonGPU's INTT)
    let plaintext = Plaintext::try_encode(&coeffs, Encoding::poly(), params)
        .expect("Failed to encode one-hot plaintext");

    let mut rng = rand_09::thread_rng();
    // We need the public key to encrypt — extract from the SIMD keys struct
    let pk_bytes = simd_keys.public_key_bytes();
    let pk = fhe::bfv::PublicKey::from_bytes(pk_bytes, params)
        .expect("Failed to deserialize SIMD public key");
    let ciphertext = pk.try_encrypt(&plaintext, &mut rng)
        .expect("Failed to encrypt one-hot vector");
    let ct_bytes = ciphertext.to_bytes();

    // Build BFV2 wire format
    let side_byte: u8 = if is_buy { 0 } else { 1 };
    let num_buckets_u16 = num_buckets as u16;
    let poly_degree = params.degree() as u32;
    let num_moduli = params.moduli().len() as u32;
    let version: u32 = 2;

    // Sub-header: magic(4) + poly_degree(4) + num_moduli(4) + version(4) + side(1) + num_buckets(2) = 19 bytes
    let sub_header_len = 4 + 4 + 4 + 4 + 1 + 2;
    let payload_len = sub_header_len + ct_bytes.len();

    let mut wire = Vec::with_capacity(8 + payload_len);
    // 8 bytes: payload length
    wire.extend_from_slice(&(payload_len as u64).to_le_bytes());
    // 4 bytes: magic "BFV2"
    wire.extend_from_slice(b"BFV2");
    // 4 bytes: poly_degree
    wire.extend_from_slice(&poly_degree.to_le_bytes());
    // 4 bytes: num_moduli
    wire.extend_from_slice(&num_moduli.to_le_bytes());
    // 4 bytes: version
    wire.extend_from_slice(&version.to_le_bytes());
    // 1 byte: side
    wire.push(side_byte);
    // 2 bytes: num_buckets
    wire.extend_from_slice(&num_buckets_u16.to_le_bytes());
    // Remaining: fhe crate ciphertext
    wire.extend_from_slice(&ct_bytes);

    wire
}

/// Test 1: Bridge roundtrip — encrypt with fhe crate, bridge to HEonGPU, decrypt, verify.
#[test]
fn test_oblivious_bridge_roundtrip() {
    let (ctx, secret_key, public_key, _relin_key, _galois_key, heongpu_primes, simd_compat_keys) = setup_simd();

    let num_buckets = 128usize;
    let volume = 5u64;
    let bucket_index = 42u16;
    let expected_slot = num_buckets - 1 - bucket_index as usize; // = 85

    // === Sanity check: HEonGPU native encrypt/decrypt with shared key ===
    {
        use fhe_dex_coprocessor::heongpu::EncryptedInt;
        let slot_count = ctx.poly_modulus_degree() / 2;
        let mut test_slots = vec![0u64; slot_count];
        test_slots[expected_slot] = volume;
        let native_ct = EncryptedInt::encrypt(&public_key, &test_slots)
            .expect("Native encrypt failed");
        let native_dec = native_ct.decrypt(&secret_key).expect("Native decrypt failed");
        println!("Sanity check: native encrypt/decrypt slot {} = {} (expected {})",
            expected_slot, native_dec[expected_slot], volume);
        assert_eq!(native_dec[expected_slot], volume,
            "SANITY FAIL: HEonGPU native encrypt/decrypt broken — key import issue");
        println!("Sanity check PASSED — shared key works for native HEonGPU encrypt/decrypt");
    }

    // === Also verify fhe crate roundtrip ===
    {
        let fhe_dec = simd_compat_keys.decrypt_simd(
            &{
                use fhe::bfv::{Plaintext, Encoding};
                use fhe_traits::{FheEncoder, FheEncrypter, Serialize as FheSerialize, DeserializeParametrized};
                let params = simd_compat_keys.params();
                let slot_count = params.degree() / 2;
                let mut slots = vec![0u64; slot_count];
                slots[expected_slot] = volume;
                let pt = Plaintext::try_encode(&slots, Encoding::simd(), params).unwrap();
                let pk_bytes = simd_compat_keys.public_key_bytes();
                let pk = fhe::bfv::PublicKey::from_bytes(pk_bytes, params).unwrap();
                let mut rng = rand_09::thread_rng();
                let ct = pk.try_encrypt(&pt, &mut rng).unwrap();
                ct.to_bytes()
            }
        ).expect("fhe crate decrypt failed");
        println!("fhe crate roundtrip: slot {} = {} (expected {})",
            expected_slot, fhe_dec[expected_slot], volume);
        assert_eq!(fhe_dec[expected_slot], volume,
            "fhe crate roundtrip failed");
        println!("fhe crate roundtrip PASSED");
    }

    // === DIAGNOSTIC: Constant vector bridge test ===
    // A constant plaintext polynomial evaluates to the same value at ALL roots,
    // regardless of root ordering. This distinguishes "coefficient layout wrong"
    // from "SIMD slot ordering different".
    {
        use fhe::bfv::{Plaintext, Encoding};
        use fhe_traits::{FheEncoder, FheEncrypter, Serialize as FheSerialize, DeserializeParametrized};

        let params = simd_compat_keys.params();
        let slot_count = params.degree() / 2;

        // All slots = 42
        let const_slots = vec![42u64; slot_count];
        let pt = Plaintext::try_encode(&const_slots, Encoding::simd(), params).unwrap();
        let pk_bytes = simd_compat_keys.public_key_bytes();
        let pk = fhe::bfv::PublicKey::from_bytes(pk_bytes, params).unwrap();
        let mut rng = rand_09::thread_rng();
        let ct = pk.try_encrypt(&pt, &mut rng).unwrap();
        let ct_bytes = ct.to_bytes();

        // Build BFV2 wire format for constant vector
        let poly_degree = params.degree() as u32;
        let num_moduli_val = params.moduli().len() as u32;
        let sub_header_len = 4 + 4 + 4 + 4 + 1 + 2;
        let payload_len = sub_header_len + ct_bytes.len();
        let mut const_wire = Vec::with_capacity(8 + payload_len);
        const_wire.extend_from_slice(&(payload_len as u64).to_le_bytes());
        const_wire.extend_from_slice(b"BFV2");
        const_wire.extend_from_slice(&poly_degree.to_le_bytes());
        const_wire.extend_from_slice(&num_moduli_val.to_le_bytes());
        const_wire.extend_from_slice(&2u32.to_le_bytes());
        const_wire.push(0); // side
        const_wire.extend_from_slice(&128u16.to_le_bytes());
        const_wire.extend_from_slice(&ct_bytes);

        let modulus_bit_widths_const = bit_widths_from_primes(&heongpu_primes);
        let (const_enc, _, _) = ciphertext_bridge::bridge_fhe_crate_to_heongpu(
            &const_wire, ctx.clone(), &modulus_bit_widths_const,
        ).expect("Constant bridge failed");

        let const_dec = const_enc.decrypt(&secret_key).expect("Constant decrypt failed");
        println!("DIAGNOSTIC: Constant (all-42) bridge test:");
        println!("  slots[0..10] = {:?}", &const_dec[0..10]);
        let all_42 = const_dec.iter().take(slot_count).all(|&v| v == 42);
        println!("  All slots == 42? {}", all_42);
        if !all_42 {
            let non42: Vec<(usize, u64)> = const_dec.iter().enumerate()
                .filter(|(_, &v)| v != 42)
                .take(10)
                .map(|(i, &v)| (i, v))
                .collect();
            println!("  First non-42 slots: {:?}", non42);
            println!("  DIAGNOSIS: If ALL slots random → coefficient layout mismatch");
            println!("  DIAGNOSIS: If some slots 42 → SIMD slot ordering difference");
        }
    }

    // === DIAGNOSTIC: Poly encoding bridge test ===
    // Use Encoding::poly() instead of SIMD to test raw coefficient transfer.
    // poly encoding places value at polynomial coefficient, not SIMD slot.
    // m(x) = 42 (constant) → all SIMD slots should decode to 42.
    {
        use fhe::bfv::{Plaintext, Encoding};
        use fhe_traits::{FheEncoder, FheEncrypter, Serialize as FheSerialize, DeserializeParametrized};

        let params = simd_compat_keys.params();
        let slot_count = params.degree() / 2;

        // Encode [42] using poly encoding → m(x) = 42
        let pt = Plaintext::try_encode(&[42u64], Encoding::poly(), params).unwrap();
        let pk_bytes = simd_compat_keys.public_key_bytes();
        let pk = fhe::bfv::PublicKey::from_bytes(pk_bytes, params).unwrap();
        let mut rng = rand_09::thread_rng();
        let ct = pk.try_encrypt(&pt, &mut rng).unwrap();
        let ct_bytes = ct.to_bytes();

        // Build BFV2 wire
        let poly_degree = params.degree() as u32;
        let num_moduli_val = params.moduli().len() as u32;
        let sub_header_len = 4 + 4 + 4 + 4 + 1 + 2;
        let payload_len = sub_header_len + ct_bytes.len();
        let mut poly_wire = Vec::with_capacity(8 + payload_len);
        poly_wire.extend_from_slice(&(payload_len as u64).to_le_bytes());
        poly_wire.extend_from_slice(b"BFV2");
        poly_wire.extend_from_slice(&poly_degree.to_le_bytes());
        poly_wire.extend_from_slice(&num_moduli_val.to_le_bytes());
        poly_wire.extend_from_slice(&2u32.to_le_bytes());
        poly_wire.push(0);
        poly_wire.extend_from_slice(&128u16.to_le_bytes());
        poly_wire.extend_from_slice(&ct_bytes);

        let modulus_bw = bit_widths_from_primes(&heongpu_primes);
        let (poly_enc, _, _) = ciphertext_bridge::bridge_fhe_crate_to_heongpu(
            &poly_wire, ctx.clone(), &modulus_bw,
        ).expect("Poly bridge failed");

        let poly_dec = poly_enc.decrypt(&secret_key).expect("Poly decrypt failed");
        println!("DIAGNOSTIC: Poly encoding (m(x)=42) bridge test:");
        println!("  slots[0..10] = {:?}", &poly_dec[0..10]);
        let all_42_poly = poly_dec.iter().take(slot_count).all(|&v| v == 42);
        println!("  All slots == 42? {} (constant poly should evaluate to 42 at all roots)", all_42_poly);
    }

    // === GPU DATA COMPARISON: native vs bridge ===
    // This is the DEFINITIVE diagnostic. Compare raw GPU data from a native
    // HEonGPU encryption with the bridge data to identify format mismatches.
    {
        use fhe_dex_coprocessor::heongpu::EncryptedInt;

        let modulus_bit_widths = bit_widths_from_primes(&heongpu_primes);
        let slot_count = ctx.poly_modulus_degree() / 2;

        // Encrypt the same plaintext both ways
        let mut test_slots = vec![0u64; slot_count];
        test_slots[expected_slot] = volume;

        // Method 1: Native HEonGPU encryption
        let native_ct = EncryptedInt::encrypt(&public_key, &test_slots)
            .expect("Native encrypt failed");
        let (native_c0, native_c1, native_n, native_q, native_ntt) =
            native_ct.download_gpu_data().expect("Download native data failed");
        println!("\n=== GPU DATA COMPARISON ===");
        println!("Native: N={}, Q={}, in_ntt={}", native_n, native_q, native_ntt);
        println!("Native c0 first 5 values: {:?}", &native_c0[0..5]);
        println!("Native c1 first 5 values: {:?}", &native_c1[0..5]);

        // Method 2: Bridge from fhe crate
        let bridge_wire = encrypt_oblivious_order_fhe_crate(
            &simd_compat_keys, true, volume, bucket_index, num_buckets,
        );

        // Parse the wire format and inspect the ciphertext protobuf
        {
            let (header, ct_bytes) = ciphertext_bridge::parse_wire_format_v2(&bridge_wire)
                .expect("v2 parse failed");
            println!("Wire header: poly_degree={}, num_moduli={}, side={}, num_buckets={}",
                header.poly_degree, header.num_moduli, header.side, header.num_buckets);

            // Parse the fhe crate ciphertext to check representation
            let parsed = ciphertext_bridge::parse_fhe_crate_ciphertext(
                ct_bytes, &modulus_bit_widths, ctx.poly_modulus_degree(),
            ).expect("parse failed");
            println!("Parsed c0 representation: {:?}", parsed.c0.representation);
            println!("Parsed c1 representation: {:?}", parsed.c1.representation);
            println!("Parsed c0 moduli count: {}", parsed.c0.coeffs_per_modulus.len());
            println!("Parsed c0 first 5 coeffs [modulus 0]: {:?}", &parsed.c0.coeffs_per_modulus[0][0..5]);
            println!("Parsed c1 first 5 coeffs [modulus 0]: {:?}", &parsed.c1.coeffs_per_modulus[0][0..5]);

            // Check if coefficients are within prime bounds
            let primes = &heongpu_primes;
            for (i, coeffs) in parsed.c0.coeffs_per_modulus.iter().enumerate() {
                let max_val = *coeffs.iter().max().unwrap();
                let in_range = max_val < primes[i];
                println!("c0 modulus {} (prime {}): max_coeff={}, in_range={}",
                    i, primes[i], max_val, in_range);
            }
        }

        let (bridge_ct, side, _) = ciphertext_bridge::bridge_fhe_crate_to_heongpu(
            &bridge_wire, ctx.clone(), &modulus_bit_widths,
        ).expect("Bridge failed");

        let (bridge_c0, bridge_c1, bridge_n, bridge_q, bridge_ntt) =
            bridge_ct.download_gpu_data().expect("Download bridge data failed");
        println!("Bridge: N={}, Q={}, in_ntt={}", bridge_n, bridge_q, bridge_ntt);
        println!("Bridge c0 first 5 values: {:?}", &bridge_c0[0..5]);
        println!("Bridge c1 first 5 values: {:?}", &bridge_c1[0..5]);

        // Compare dimensions
        assert_eq!(native_n, bridge_n, "N mismatch");
        assert_eq!(native_q, bridge_q, "Q mismatch");
        println!("Dimensions match: N={}, Q={}", native_n, native_q);

        // Compare NTT domain flags
        println!("NTT domain: native={}, bridge={}", native_ntt, bridge_ntt);
        if native_ntt != bridge_ntt {
            println!("!!! NTT DOMAIN MISMATCH: native={}, bridge={} !!!", native_ntt, bridge_ntt);
            println!("This explains the garbage decryption!");
        }

        // Statistical comparison of coefficient magnitudes
        let native_max_c0 = native_c0.iter().max().unwrap();
        let bridge_max_c0 = bridge_c0.iter().max().unwrap();
        println!("Max c0 value: native={}, bridge={}", native_max_c0, bridge_max_c0);

        // Check if bridge c0 values are within expected modulus bounds
        let n = native_n;
        let q = native_q;
        for qi in 0..q {
            let start = qi * n;
            let end = start + n;
            let prime = heongpu_primes[qi];
            let bridge_max_qi = bridge_c0[start..end].iter().max().unwrap();
            let native_max_qi = native_c0[start..end].iter().max().unwrap();
            let bridge_in_range = *bridge_max_qi < prime;
            let native_in_range = *native_max_qi < prime;
            if qi < 3 {
                println!("Modulus {} (prime {}): native_max={} (ok={}), bridge_max={} (ok={})",
                    qi, prime, native_max_qi, native_in_range, bridge_max_qi, bridge_in_range);
            }
        }

        // Now try decrypting the bridge ciphertext
        let bridge_dec = bridge_ct.decrypt(&secret_key).expect("Bridge decryption failed");
        println!("\nBridge decrypted slot {} = {} (expected {})", expected_slot, bridge_dec[expected_slot], volume);
        let bridge_nonzero: Vec<(usize, u64)> = bridge_dec.iter().enumerate()
            .filter(|(_, &v)| v != 0).take(10).map(|(i, &v)| (i, v)).collect();
        println!("Bridge non-zero slots: {:?}", bridge_nonzero);

        assert_eq!(side, 0, "Should be buy side");
        assert_eq!(bridge_dec[expected_slot], volume, "Volume at expected slot after bridge");
        for i in 0..num_buckets {
            if i != expected_slot {
                assert_eq!(bridge_dec[i], 0, "Slot {} should be 0, got {}", i, bridge_dec[i]);
            }
        }
    }

    println!("PASS: Bridge roundtrip verified — volume {} at slot {}", volume, expected_slot);
}

/// Test 2: Oblivious add to SimdMatcher — add orders via bridge, run clearing.
#[test]
fn test_oblivious_clearing() {
    let (ctx, secret_key, public_key, relin_key, galois_key, heongpu_primes, simd_compat_keys) = setup_simd();

    let num_buckets = 128usize;
    let config = SimdMatcherConfig::with_num_buckets(100_000_000, 100, num_buckets);

    let mut matcher = SimdMatcher::new(
        ctx.clone(), public_key.clone(), relin_key, galois_key, config,
    ).expect("Failed to create SIMD matcher");

    let modulus_bit_widths = bit_widths_from_primes(&heongpu_primes);

    // Add a buy order at bucket 80 with volume 3
    let buy_wire = encrypt_oblivious_order_fhe_crate(
        &simd_compat_keys, true, 3, 80, num_buckets,
    );
    matcher.add_order_from_wire_v2(
        "buy_1".to_string(),
        &buy_wire,
        &modulus_bit_widths,
        "HYPE".to_string(),
        "USDC".to_string(),
    ).expect("Failed to add oblivious buy order");

    // Add a sell order at bucket 50 with volume 2
    let sell_wire = encrypt_oblivious_order_fhe_crate(
        &simd_compat_keys, false, 2, 50, num_buckets,
    );
    matcher.add_order_from_wire_v2(
        "sell_1".to_string(),
        &sell_wire,
        &modulus_bit_widths,
        "HYPE".to_string(),
        "USDC".to_string(),
    ).expect("Failed to add oblivious sell order");

    // Execute clearing
    let output = matcher.execute_clearing("HYPE", "USDC")
        .expect("Clearing failed");

    // Decrypt result
    let volumes = matcher.get_volumes("HYPE", "USDC").expect("No volumes");
    let decrypted = output.decrypt(volumes, &secret_key)
        .expect("Failed to decrypt clearing result");

    println!("Clearing result: has_clearing={}, bucket={}, matched_volume={}",
        decrypted.clearing.has_clearing,
        decrypted.real_clearing_bucket,
        decrypted.clearing.matched_volume,
    );

    // With buy at bucket 80 (volume 3) and sell at bucket 50 (volume 2),
    // the bid is more aggressive than the ask, so there should be a crossing.
    assert!(decrypted.clearing.has_clearing, "Should have clearing (bid > ask)");
    assert_eq!(decrypted.clearing.matched_volume, 2, "Matched volume = min(3, 2) = 2");

    println!("PASS: Oblivious clearing verified");
}

/// Test 3: Mix of v1 (plaintext) and v2 (oblivious) orders.
#[test]
fn test_oblivious_mixed_v1_v2() {
    let (ctx, secret_key, public_key, relin_key, galois_key, heongpu_primes, simd_compat_keys) = setup_simd();

    let num_buckets = 128usize;
    let config = SimdMatcherConfig::with_num_buckets(100_000_000, 100, num_buckets);

    let mut matcher = SimdMatcher::new(
        ctx.clone(), public_key.clone(), relin_key, galois_key, config,
    ).expect("Failed to create SIMD matcher");

    let modulus_bit_widths = bit_widths_from_primes(&heongpu_primes);

    // Add a buy order via oblivious path (v2)
    let buy_wire = encrypt_oblivious_order_fhe_crate(
        &simd_compat_keys, true, 4, 90, num_buckets,
    );
    matcher.add_order_from_wire_v2(
        "oblivious_buy".to_string(),
        &buy_wire,
        &modulus_bit_widths,
        "HYPE".to_string(),
        "USDC".to_string(),
    ).expect("Failed to add oblivious buy");

    // Add a sell order via plaintext path (v1) using add_order_with_volume
    let sell_order = fhe_dex_coprocessor::heongpu::HEonGpuOrder::from_plaintext(
        &public_key, 50, 3, 0, OrderSide::Sell, 40,
        "HYPE".to_string(), "USDC".to_string(),
        "test_owner".to_string(), [0u8; 32], i64::MAX,
        fhe_dex_coprocessor::heongpu::OrderType::Limit,
    ).expect("Failed to create sell order");
    matcher.add_order_with_volume("v1_sell".to_string(), sell_order, 3)
        .expect("Failed to add v1 sell");

    // Execute clearing
    let output = matcher.execute_clearing("HYPE", "USDC")
        .expect("Clearing failed");

    let volumes = matcher.get_volumes("HYPE", "USDC").expect("No volumes");
    let decrypted = output.decrypt(volumes, &secret_key)
        .expect("Failed to decrypt");

    println!("Mixed v1/v2: has_clearing={}, matched_volume={}",
        decrypted.clearing.has_clearing,
        decrypted.clearing.matched_volume,
    );

    // Buy at 90 (volume 4) vs Sell at 40 (volume 3) — should cross
    assert!(decrypted.clearing.has_clearing, "Should have crossing");

    println!("PASS: Mixed v1/v2 clearing verified");
}

/// Test 4: Benchmark — measure bridge latency and oblivious add latency.
#[test]
fn test_oblivious_benchmark() {
    let (ctx, _secret_key, public_key, relin_key, galois_key, heongpu_primes, simd_compat_keys) = setup_simd();

    let num_buckets = 128usize;
    let config = SimdMatcherConfig::with_num_buckets(100_000_000, 100, num_buckets);

    let mut matcher = SimdMatcher::new(
        ctx.clone(), public_key.clone(), relin_key, galois_key, config,
    ).expect("Failed to create SIMD matcher");

    let modulus_bit_widths = bit_widths_from_primes(&heongpu_primes);

    // Pre-generate 10 wire-format orders
    let orders: Vec<Vec<u8>> = (0..10).map(|i| {
        encrypt_oblivious_order_fhe_crate(
            &simd_compat_keys, i % 2 == 0, (i + 1) as u64, (i * 10) as u16, num_buckets,
        )
    }).collect();

    // Benchmark bridge + add
    let start = std::time::Instant::now();
    for (i, wire) in orders.iter().enumerate() {
        matcher.add_order_from_wire_v2(
            format!("bench_{}", i),
            wire,
            &modulus_bit_widths,
            "HYPE".to_string(),
            "USDC".to_string(),
        ).expect("Failed to add order");
    }
    let elapsed = start.elapsed();

    let per_order_us = elapsed.as_micros() as f64 / orders.len() as f64;
    println!("Oblivious insertion: {:.1}µs/order ({} orders in {:.1}ms)",
        per_order_us, orders.len(), elapsed.as_secs_f64() * 1000.0);

    // Should be well under 10ms per order (bridge ~1ms + add ~4µs)
    assert!(per_order_us < 10_000.0, "Bridge+add should be under 10ms/order");

    println!("PASS: Benchmark completed");
}

/// Test 5: Verify wire format v2 detection.
#[test]
fn test_wire_format_v2_detection() {
    // Construct valid BFV2 header:
    // [8B length][4B "BFV2"][4B degree][4B num_moduli][4B version=2][1B side][2B num_buckets]
    let fake_ct = vec![0u8; 50];
    let sub_header_len = 4 + 4 + 4 + 4 + 1 + 2; // 19 bytes
    let payload_len = sub_header_len + fake_ct.len();

    let mut bfv2_wire = Vec::new();
    bfv2_wire.extend_from_slice(&(payload_len as u64).to_le_bytes()); // length prefix
    bfv2_wire.extend_from_slice(b"BFV2");                              // magic
    bfv2_wire.extend_from_slice(&16384u32.to_le_bytes());             // poly_degree
    bfv2_wire.extend_from_slice(&6u32.to_le_bytes());                 // num_moduli
    bfv2_wire.extend_from_slice(&2u32.to_le_bytes());                 // version = 2
    bfv2_wire.push(0);                                                 // side = buy
    bfv2_wire.extend_from_slice(&128u16.to_le_bytes());               // num_buckets
    bfv2_wire.extend_from_slice(&fake_ct);                            // fake ciphertext

    let (header, ct_bytes) = ciphertext_bridge::parse_wire_format_v2(&bfv2_wire)
        .expect("Should parse v2 header");
    assert_eq!(header.version, 2);
    assert_eq!(header.poly_degree, 16384);
    assert_eq!(header.num_moduli, 6);
    assert_eq!(header.side, 0);
    assert_eq!(header.num_buckets, 128);
    assert_eq!(ct_bytes.len(), fake_ct.len());

    // Legacy BFV1 format should fail
    let mut bfv1_wire = Vec::new();
    bfv1_wire.extend_from_slice(&(payload_len as u64).to_le_bytes());
    bfv1_wire.extend_from_slice(b"BFV1"); // Wrong magic
    bfv1_wire.extend_from_slice(&16384u32.to_le_bytes());
    bfv1_wire.extend_from_slice(&6u32.to_le_bytes());
    bfv1_wire.extend_from_slice(&2u32.to_le_bytes());
    bfv1_wire.push(0);
    bfv1_wire.extend_from_slice(&128u16.to_le_bytes());
    bfv1_wire.extend_from_slice(&fake_ct);

    assert!(ciphertext_bridge::parse_wire_format_v2(&bfv1_wire).is_err(),
        "BFV1 should fail v2 parsing");

    println!("PASS: Wire format v2 detection verified");
}

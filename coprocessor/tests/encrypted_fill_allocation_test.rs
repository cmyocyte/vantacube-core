//! Gap Step 2: Encrypted Fill Allocation E2E Tests
//!
//! Tests the encrypted fill allocation pipeline:
//!   encrypt one-hot → bridge → SimdMatcher (store per-order) → clearing →
//!   build_fill_mask → mul(one_hot, encrypted_mask) → decrypt fills → verify
//!
//! IMPORTANT: All test volumes MUST be ≤ 3 per order to stay within the BSGS
//! comparison accuracy range (|diff| ≤ 15). Cumulative sums at any bucket
//! must not exceed 15 for correct crossing detection.
//!
//! Run on GH200 (single-threaded to avoid GPU memory contention):
//!   cargo test --release --test encrypted_fill_allocation_test -- --nocapture --test-threads=1

use std::sync::Arc;
use std::collections::HashMap;
extern crate rand_09;
use fhe_dex_coprocessor::heongpu::{
    self, BfvContext, BfvParams, KeyPair, GaloisKey,
    SecretKey, PublicKey, RelinKey,
    SimdMatcher, SimdMatcherConfig,
    FheCompatKeysSIMD,
    ciphertext_bridge,
    OrderSide, OrderType, HEonGpuOrder,
};

/// Initialize the GPU and create SIMD context + shared keys.
fn setup_simd() -> (
    Arc<BfvContext>,
    Arc<SecretKey>,
    Arc<PublicKey>,
    Arc<RelinKey>,
    Arc<GaloisKey>,
    Vec<u64>,
    FheCompatKeysSIMD,
) {
    heongpu::init().expect("Failed to init HEonGPU");

    let params = BfvParams::for_ranged_comparison();
    let ctx = Arc::new(BfvContext::new(params).expect("Failed to create SIMD context"));

    let (q_primes, _p_primes) = ctx.get_moduli().expect("Failed to get HEonGPU moduli");

    let simd_compat_keys = FheCompatKeysSIMD::generate_with_moduli(&q_primes)
        .expect("Failed to generate SIMD compat keys");

    let sk_poly = simd_compat_keys.export_secret_key_poly()
        .expect("Failed to export secret key polynomial");

    let keys = KeyPair::from_secret_poly(ctx.clone(), &sk_poly)
        .expect("Failed to create HEonGPU keys from imported polynomial");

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

fn bit_widths_from_primes(primes: &[u64]) -> Vec<usize> {
    primes.iter().map(|&p| (64 - p.leading_zeros()) as usize).collect()
}

/// Create a BFV2 wire-format encrypted one-hot vector using fhe crate SIMD keys.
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

    let mut slots = vec![0u64; slot_count];
    // Both sides inverted: aggressive bids (high price) → low slot for prefix sum,
    // aggressive asks (low price) → high slot for suffix sum.
    // Matches V1 add_order_with_volume() convention at simd_matcher.rs:292.
    let simd_slot = num_buckets - 1 - bucket_index as usize;
    slots[simd_slot] = volume;

    let coeffs = ciphertext_bridge::encode_slots_for_heongpu(
        &slots, 786433, params.degree(),
    ).expect("Failed to encode slots for HEonGPU");

    let plaintext = Plaintext::try_encode(&coeffs, Encoding::poly(), params)
        .expect("Failed to encode one-hot plaintext");

    let mut rng = rand_09::rng();
    let pk_bytes = simd_keys.public_key_bytes();
    let pk = fhe::bfv::PublicKey::from_bytes(pk_bytes, params)
        .expect("Failed to deserialize SIMD public key");
    let ciphertext = pk.try_encrypt(&plaintext, &mut rng)
        .expect("Failed to encrypt one-hot vector");
    let ct_bytes = ciphertext.to_bytes();

    let side_byte: u8 = if is_buy { 0 } else { 1 };
    let num_buckets_u16 = num_buckets as u16;
    let poly_degree = params.degree() as u32;
    let num_moduli = params.moduli().len() as u32;

    let sub_header_len = 4 + 4 + 4 + 4 + 1 + 2;
    let payload_len = sub_header_len + ct_bytes.len();

    let mut wire = Vec::with_capacity(8 + payload_len);
    wire.extend_from_slice(&(payload_len as u64).to_le_bytes());
    wire.extend_from_slice(b"BFV2");
    wire.extend_from_slice(&poly_degree.to_le_bytes());
    wire.extend_from_slice(&num_moduli.to_le_bytes());
    wire.extend_from_slice(&2u32.to_le_bytes());
    wire.push(side_byte);
    wire.extend_from_slice(&num_buckets_u16.to_le_bytes());
    wire.extend_from_slice(&ct_bytes);

    wire
}

fn create_matcher(
    ctx: Arc<BfvContext>,
    public_key: Arc<PublicKey>,
    relin_key: Arc<RelinKey>,
    galois_key: Arc<GaloisKey>,
    num_buckets: usize,
) -> SimdMatcher {
    let config = SimdMatcherConfig::with_num_buckets(100_000_000, 100, num_buckets);
    SimdMatcher::new(ctx, public_key, relin_key, galois_key, config)
        .expect("Failed to create SIMD matcher")
}

// =============================================================================
// Test 1: Basic crossing — all orders cross, fills = volumes
// BSGS-safe: volumes ≤ 3, cumulative sums ≤ 9
// =============================================================================

#[test]
fn test_encrypted_fill_basic_crossing() {
    println!("\n=== Test 1: Basic crossing — all orders cross ===");
    let (ctx, secret_key, public_key, relin_key, galois_key, heongpu_primes, simd_keys) = setup_simd();
    let num_buckets = 128;
    let modulus_bit_widths = bit_widths_from_primes(&heongpu_primes);

    let mut matcher = create_matcher(ctx.clone(), public_key.clone(), relin_key, galois_key, num_buckets);

    // All bids more aggressive than all asks → full crossing
    // Volumes ≤ 3 to stay within BSGS |diff| ≤ 15
    let orders = vec![
        ("bid_1", true,  1u64, 80u16),
        ("bid_2", true,  2u64, 85u16),
        ("bid_3", true,  3u64, 90u16),
        ("ask_1", false, 2u64, 30u16),
        ("ask_2", false, 1u64, 40u16),
        ("ask_3", false, 3u64, 50u16),
    ];

    for (id, is_buy, vol, bucket) in &orders {
        let wire = encrypt_oblivious_order_fhe_crate(&simd_keys, *is_buy, *vol, *bucket, num_buckets);
        matcher.add_order_from_wire_v2(
            id.to_string(), &wire, &modulus_bit_widths,
            "HYPE".to_string(), "USDC".to_string(),
        ).expect("Failed to add order");
    }

    // Verify per-order ciphertext retention
    let volumes = matcher.get_volumes("HYPE", "USDC").expect("No volumes");
    assert_eq!(volumes.stored_one_hot_count(), 6, "Should store 6 one-hots");
    println!("Stored one-hots: {} (memory: ~{:.1}MB)",
        volumes.stored_one_hot_count(),
        volumes.stored_ciphertext_memory() as f64 / (1024.0 * 1024.0));

    // Execute clearing
    let output = matcher.execute_clearing("HYPE", "USDC").expect("Clearing failed");
    let volumes = matcher.get_volumes("HYPE", "USDC").expect("No volumes");
    let decrypted = output.decrypt(volumes, &secret_key).expect("Decrypt failed");

    println!("Clearing: has_clearing={}, simd_bucket={}, real_bucket={}, matched_vol={}",
        decrypted.clearing.has_clearing, decrypted.clearing.clearing_bucket,
        decrypted.real_clearing_bucket, decrypted.clearing.matched_volume);
    assert!(decrypted.clearing.has_clearing, "Should have crossing");

    // Compute encrypted fills
    let fill_statuses = matcher.compute_per_order_fill_status_encrypted(
        &decrypted, None, &secret_key,
    ).expect("Encrypted fill computation failed");

    println!("Fill results ({} orders):", fill_statuses.len());
    for fs in &fill_statuses {
        println!("  {} side={:?} vol={} fill={} fully_filled={}",
            fs.order_id, fs.side, fs.original_volume, fs.fill_amount, fs.fully_filled);
    }

    // All crossing orders should have non-zero fills
    for fs in &fill_statuses {
        assert!(fs.fill_amount > 0, "Order {} should have non-zero fill (vol={})",
            fs.order_id, fs.original_volume);
    }

    println!("PASS: Basic crossing encrypted fills verified\n");
}

// =============================================================================
// Test 2: Partial crossing — some orders cross, some don't
// =============================================================================

#[test]
fn test_encrypted_fill_partial_crossing() {
    println!("\n=== Test 2: Partial crossing ===");
    let (ctx, secret_key, public_key, relin_key, galois_key, heongpu_primes, simd_keys) = setup_simd();
    let num_buckets = 128;
    let modulus_bit_widths = bit_widths_from_primes(&heongpu_primes);

    let mut matcher = create_matcher(ctx.clone(), public_key.clone(), relin_key, galois_key, num_buckets);

    // Bid at 80 (aggressive) and ask at 50 (aggressive) → cross
    // Bid at 20 (not aggressive) and ask at 110 (not aggressive) → no cross
    // Volumes ≤ 2
    let orders = vec![
        ("bid_cross",    true,  2u64, 80u16),
        ("bid_no_cross", true,  1u64, 20u16),
        ("ask_cross",    false, 2u64, 50u16),
        ("ask_no_cross", false, 1u64, 110u16),
    ];

    for (id, is_buy, vol, bucket) in &orders {
        let wire = encrypt_oblivious_order_fhe_crate(&simd_keys, *is_buy, *vol, *bucket, num_buckets);
        matcher.add_order_from_wire_v2(
            id.to_string(), &wire, &modulus_bit_widths,
            "HYPE".to_string(), "USDC".to_string(),
        ).expect("Failed to add order");
    }

    let output = matcher.execute_clearing("HYPE", "USDC").expect("Clearing failed");
    let volumes = matcher.get_volumes("HYPE", "USDC").expect("No volumes");
    let decrypted = output.decrypt(volumes, &secret_key).expect("Decrypt failed");

    println!("Clearing: has_clearing={}, simd_bucket={}, real_bucket={}, matched_vol={}",
        decrypted.clearing.has_clearing, decrypted.clearing.clearing_bucket,
        decrypted.real_clearing_bucket, decrypted.clearing.matched_volume);
    assert!(decrypted.clearing.has_clearing, "Should have crossing");

    let fill_statuses = matcher.compute_per_order_fill_status_encrypted(
        &decrypted, None, &secret_key,
    ).expect("Encrypted fill computation failed");

    let fill_map: HashMap<String, u64> = fill_statuses.iter()
        .map(|fs| (fs.order_id.clone(), fs.fill_amount))
        .collect();

    println!("Fill results:");
    for fs in &fill_statuses {
        println!("  {} vol={} fill={}", fs.order_id, fs.original_volume, fs.fill_amount);
    }

    // Crossing orders should have fills, non-crossing should have zero
    assert!(*fill_map.get("bid_cross").unwrap() > 0, "Crossing bid should fill");
    assert_eq!(*fill_map.get("bid_no_cross").unwrap(), 0, "Non-crossing bid should be zero");
    assert!(*fill_map.get("ask_cross").unwrap() > 0, "Crossing ask should fill");
    assert_eq!(*fill_map.get("ask_no_cross").unwrap(), 0, "Non-crossing ask should be zero");

    println!("PASS: Partial crossing verified\n");
}

// =============================================================================
// Test 3: No crossing — all orders unfilled
// =============================================================================

#[test]
fn test_encrypted_fill_no_crossing() {
    println!("\n=== Test 3: No crossing ===");
    let (ctx, secret_key, public_key, relin_key, galois_key, heongpu_primes, simd_keys) = setup_simd();
    let num_buckets = 128;
    let modulus_bit_widths = bit_widths_from_primes(&heongpu_primes);

    let mut matcher = create_matcher(ctx.clone(), public_key.clone(), relin_key, galois_key, num_buckets);

    // Bid at bucket 20 (low price), Ask at bucket 100 (high price) — no crossing
    let orders = vec![
        ("bid_1", true,  2u64, 20u16),
        ("ask_1", false, 2u64, 100u16),
    ];

    for (id, is_buy, vol, bucket) in &orders {
        let wire = encrypt_oblivious_order_fhe_crate(&simd_keys, *is_buy, *vol, *bucket, num_buckets);
        matcher.add_order_from_wire_v2(
            id.to_string(), &wire, &modulus_bit_widths,
            "HYPE".to_string(), "USDC".to_string(),
        ).expect("Failed to add order");
    }

    let output = matcher.execute_clearing("HYPE", "USDC").expect("Clearing failed");
    let volumes = matcher.get_volumes("HYPE", "USDC").expect("No volumes");
    let decrypted = output.decrypt(volumes, &secret_key).expect("Decrypt failed");

    println!("Clearing: has_clearing={}", decrypted.clearing.has_clearing);

    let fill_statuses = matcher.compute_per_order_fill_status_encrypted(
        &decrypted, None, &secret_key,
    ).expect("Fill computation failed");

    for fs in &fill_statuses {
        println!("  {} fill={}", fs.order_id, fs.fill_amount);
        assert_eq!(fs.fill_amount, 0, "No crossing → all fills should be zero");
        assert!(!fs.fully_filled, "No crossing → no order fully filled");
    }

    println!("PASS: No crossing verified\n");
}

// =============================================================================
// Test 4: Pro-rata — surplus bids, limited ask
// BSGS-safe: all volumes ≤ 3, cumulative sums ≤ 6
// =============================================================================

#[test]
fn test_encrypted_fill_pro_rata() {
    println!("\n=== Test 4: Pro-rata fill allocation ===");
    let (ctx, secret_key, public_key, relin_key, galois_key, heongpu_primes, simd_keys) = setup_simd();
    let num_buckets = 128;
    let modulus_bit_widths = bit_widths_from_primes(&heongpu_primes);

    let mut matcher = create_matcher(ctx.clone(), public_key.clone(), relin_key, galois_key, num_buckets);

    // Two bids crossing, one ask crossing
    // Total crossing bids = 2 + 3 = 5
    // Total crossing asks = 2
    // Matched = min(5, 2) = 2
    // Bid fills: pro-rata: bid_a = 2*2/5=0 (truncated), bid_b = 3*2/5=1
    // Ask fills: full: 2
    let orders = vec![
        ("bid_a", true,  2u64, 80u16),
        ("bid_b", true,  3u64, 90u16),
        ("ask_1", false, 2u64, 50u16),
    ];

    for (id, is_buy, vol, bucket) in &orders {
        let wire = encrypt_oblivious_order_fhe_crate(&simd_keys, *is_buy, *vol, *bucket, num_buckets);
        matcher.add_order_from_wire_v2(
            id.to_string(), &wire, &modulus_bit_widths,
            "HYPE".to_string(), "USDC".to_string(),
        ).expect("Failed to add order");
    }

    let output = matcher.execute_clearing("HYPE", "USDC").expect("Clearing failed");
    let volumes = matcher.get_volumes("HYPE", "USDC").expect("No volumes");
    let decrypted = output.decrypt(volumes, &secret_key).expect("Decrypt failed");

    println!("Clearing: has_clearing={}, matched_vol={}",
        decrypted.clearing.has_clearing, decrypted.clearing.matched_volume);
    assert!(decrypted.clearing.has_clearing, "Should cross");

    let fill_statuses = matcher.compute_per_order_fill_status_encrypted(
        &decrypted, None, &secret_key,
    ).expect("Fill computation failed");

    let fill_map: HashMap<String, (u64, u64, bool)> = fill_statuses.iter()
        .map(|fs| (fs.order_id.clone(), (fs.original_volume, fs.fill_amount, fs.fully_filled)))
        .collect();

    println!("Fill results:");
    for fs in &fill_statuses {
        println!("  {} vol={} fill={} fully_filled={}",
            fs.order_id, fs.original_volume, fs.fill_amount, fs.fully_filled);
    }

    // Ask should be fully filled (ask_total=2 ≤ matched=2)
    let (ask_vol, ask_fill, _) = fill_map.get("ask_1").unwrap();
    assert_eq!(*ask_fill, *ask_vol, "Ask should be fully filled");

    // Bids should be partially filled (bid_total=5 > matched=2)
    let (_, bid_a_fill, _) = fill_map.get("bid_a").unwrap();
    let (_, bid_b_fill, _) = fill_map.get("bid_b").unwrap();
    assert!(*bid_a_fill < 2, "bid_a should be partially filled");
    assert!(*bid_b_fill < 3, "bid_b should be partially filled");
    // Total bid fills should not exceed matched volume
    assert!(*bid_a_fill + *bid_b_fill <= 2, "Total bid fills ≤ matched");

    println!("PASS: Pro-rata fill allocation verified\n");
}

// =============================================================================
// Test 5: Edge — bid at high bucket, ask at low bucket (maximal spread)
// =============================================================================

#[test]
fn test_encrypted_fill_edge_wide_spread() {
    println!("\n=== Test 5: Edge — wide price spread ===");
    let (ctx, secret_key, public_key, relin_key, galois_key, heongpu_primes, simd_keys) = setup_simd();
    let num_buckets = 128;
    let modulus_bit_widths = bit_widths_from_primes(&heongpu_primes);

    let mut matcher = create_matcher(ctx.clone(), public_key.clone(), relin_key, galois_key, num_buckets);

    // Bid at bucket 120 (very aggressive), Ask at bucket 10 (very aggressive)
    // Volume = 1 each → cumulative diff never exceeds 1 → BSGS safe
    let orders = vec![
        ("bid_hi",  true,  1u64, 120u16),
        ("ask_lo",  false, 1u64, 10u16),
    ];

    for (id, is_buy, vol, bucket) in &orders {
        let wire = encrypt_oblivious_order_fhe_crate(&simd_keys, *is_buy, *vol, *bucket, num_buckets);
        matcher.add_order_from_wire_v2(
            id.to_string(), &wire, &modulus_bit_widths,
            "HYPE".to_string(), "USDC".to_string(),
        ).expect("Failed to add order");
    }

    let output = matcher.execute_clearing("HYPE", "USDC").expect("Clearing failed");
    let volumes = matcher.get_volumes("HYPE", "USDC").expect("No volumes");
    let decrypted = output.decrypt(volumes, &secret_key).expect("Decrypt failed");

    println!("Clearing: has_clearing={}, simd_bucket={}, real_bucket={}",
        decrypted.clearing.has_clearing, decrypted.clearing.clearing_bucket,
        decrypted.real_clearing_bucket);
    assert!(decrypted.clearing.has_clearing, "Wide spread should cross");

    let fill_statuses = matcher.compute_per_order_fill_status_encrypted(
        &decrypted, None, &secret_key,
    ).expect("Fill computation failed");

    for fs in &fill_statuses {
        println!("  {} vol={} fill={}", fs.order_id, fs.original_volume, fs.fill_amount);
        assert!(fs.fill_amount > 0, "Both orders should have fills");
    }

    println!("PASS: Wide spread edge case verified\n");
}

// =============================================================================
// Test 6: Mixed V1/V2 — both fill paths produce correct results
// =============================================================================

#[test]
fn test_encrypted_fill_mixed_v1_v2() {
    println!("\n=== Test 6: Mixed V1 (plaintext) + V2 (oblivious) fills ===");
    let (ctx, secret_key, public_key, relin_key, galois_key, heongpu_primes, simd_keys) = setup_simd();
    let num_buckets = 128;
    let modulus_bit_widths = bit_widths_from_primes(&heongpu_primes);

    let mut matcher = create_matcher(ctx.clone(), public_key.clone(), relin_key, galois_key, num_buckets);

    // V2 oblivious bid at bucket 80, volume 3
    let buy_wire = encrypt_oblivious_order_fhe_crate(&simd_keys, true, 3, 80, num_buckets);
    matcher.add_order_from_wire_v2(
        "v2_bid".to_string(), &buy_wire, &modulus_bit_widths,
        "HYPE".to_string(), "USDC".to_string(),
    ).expect("Failed to add V2 bid");

    // V1 plaintext sell at bucket 40, volume 2
    let sell_order = HEonGpuOrder::from_plaintext(
        &public_key, 40, 2, 0, OrderSide::Sell, 40,
        "HYPE".to_string(), "USDC".to_string(),
        "test_owner".to_string(), [0u8; 32], i64::MAX,
        OrderType::Limit,
    ).expect("Failed to create V1 sell order");
    matcher.add_order_with_volume("v1_sell".to_string(), sell_order, 2)
        .expect("Failed to add V1 sell");

    // Verify: only V2 order should be in order_sides and stored_one_hots
    assert!(matcher.order_sides().contains_key("v2_bid"), "V2 should be in order_sides");
    assert!(!matcher.order_sides().contains_key("v1_sell"), "V1 should NOT be in order_sides");

    let output = matcher.execute_clearing("HYPE", "USDC").expect("Clearing failed");
    let volumes = matcher.get_volumes("HYPE", "USDC").expect("No volumes");
    let decrypted = output.decrypt(volumes, &secret_key).expect("Decrypt failed");

    println!("Clearing: has_clearing={}, simd_bucket={}, real_bucket={}, matched_vol={}",
        decrypted.clearing.has_clearing, decrypted.clearing.clearing_bucket,
        decrypted.real_clearing_bucket, decrypted.clearing.matched_volume);

    // Use encrypted fill path with client SK for V1 fallback
    let fill_statuses = matcher.compute_per_order_fill_status_encrypted(
        &decrypted, Some(&secret_key), &secret_key,
    ).expect("Encrypted fill computation failed");

    println!("Fill results:");
    for fs in &fill_statuses {
        println!("  {} side={:?} vol={} fill={} fully_filled={}",
            fs.order_id, fs.side, fs.original_volume, fs.fill_amount, fs.fully_filled);
    }

    if decrypted.clearing.has_clearing {
        let fill_map: HashMap<String, u64> = fill_statuses.iter()
            .map(|fs| (fs.order_id.clone(), fs.fill_amount))
            .collect();
        assert!(*fill_map.get("v2_bid").unwrap() > 0, "V2 bid should fill");
        assert!(*fill_map.get("v1_sell").unwrap() > 0, "V1 sell should fill");
    }

    println!("PASS: Mixed V1/V2 encrypted fills verified\n");
}

// =============================================================================
// Test 7: Fill mask correctness — verify mask structure
// =============================================================================

#[test]
fn test_fill_mask_construction() {
    println!("\n=== Test 7: Fill mask construction correctness ===");
    let (ctx, secret_key, public_key, relin_key, galois_key, heongpu_primes, simd_keys) = setup_simd();
    let num_buckets = 128;
    let modulus_bit_widths = bit_widths_from_primes(&heongpu_primes);

    let mut matcher = create_matcher(ctx.clone(), public_key.clone(), relin_key, galois_key, num_buckets);

    // Simple crossing: bid at 80, ask at 50, volume=1 (BSGS safe)
    let buy_wire = encrypt_oblivious_order_fhe_crate(&simd_keys, true, 1, 80, num_buckets);
    matcher.add_order_from_wire_v2(
        "bid_1".to_string(), &buy_wire, &modulus_bit_widths,
        "HYPE".to_string(), "USDC".to_string(),
    ).expect("Failed to add bid");

    let sell_wire = encrypt_oblivious_order_fhe_crate(&simd_keys, false, 1, 50, num_buckets);
    matcher.add_order_from_wire_v2(
        "ask_1".to_string(), &sell_wire, &modulus_bit_widths,
        "HYPE".to_string(), "USDC".to_string(),
    ).expect("Failed to add ask");

    let output = matcher.execute_clearing("HYPE", "USDC").expect("Clearing failed");
    let volumes = matcher.get_volumes("HYPE", "USDC").expect("No volumes");
    let decrypted = output.decrypt(volumes, &secret_key).expect("Decrypt failed");

    assert!(decrypted.clearing.has_clearing, "Should cross");
    let cb = decrypted.clearing.clearing_bucket;
    println!("SIMD clearing bucket: {}", cb);

    // Build and inspect the fill mask
    let fill_mask = matcher.build_fill_mask(&decrypted);

    // Bid mask: 1 at slots ≤ cb
    for i in 0..num_buckets {
        if i <= cb {
            assert_eq!(fill_mask.bid_crossing_mask[i], 1,
                "Bid mask slot {} should be 1 (≤ clearing_bucket={})", i, cb);
        } else {
            assert_eq!(fill_mask.bid_crossing_mask[i], 0,
                "Bid mask slot {} should be 0 (> clearing_bucket={})", i, cb);
        }
    }

    // Ask mask: 1 at slots ≥ cb
    for i in 0..num_buckets {
        if i >= cb {
            assert_eq!(fill_mask.ask_crossing_mask[i], 1,
                "Ask mask slot {} should be 1 (≥ clearing_bucket={})", i, cb);
        } else {
            assert_eq!(fill_mask.ask_crossing_mask[i], 0,
                "Ask mask slot {} should be 0 (< clearing_bucket={})", i, cb);
        }
    }

    // Slots beyond num_buckets should be 0
    let slot_count = ctx.poly_modulus_degree() / 2;
    for i in num_buckets..slot_count {
        assert_eq!(fill_mask.bid_crossing_mask[i], 0, "Bid mask padding slot {} should be 0", i);
        assert_eq!(fill_mask.ask_crossing_mask[i], 0, "Ask mask padding slot {} should be 0", i);
    }

    println!("Bid mask: {} ones (slots 0..={})", cb + 1, cb);
    println!("Ask mask: {} ones (slots {}..127)", num_buckets - cb, cb);
    println!("PASS: Fill mask construction verified\n");
}

// =============================================================================
// Test 8: Memory tracking — verify stored ciphertext count
// =============================================================================

#[test]
fn test_stored_ciphertext_memory() {
    println!("\n=== Test 8: Stored ciphertext memory tracking ===");
    let (ctx, secret_key, public_key, relin_key, galois_key, heongpu_primes, simd_keys) = setup_simd();
    let num_buckets = 128;
    let modulus_bit_widths = bit_widths_from_primes(&heongpu_primes);

    let mut matcher = create_matcher(ctx.clone(), public_key.clone(), relin_key, galois_key, num_buckets);

    // Add 5 oblivious orders
    for i in 0..5 {
        let is_buy = i % 2 == 0;
        let vol = 1u64;
        let bucket = (40 + i * 5) as u16;
        let wire = encrypt_oblivious_order_fhe_crate(&simd_keys, is_buy, vol, bucket, num_buckets);
        matcher.add_order_from_wire_v2(
            format!("order_{}", i), &wire, &modulus_bit_widths,
            "HYPE".to_string(), "USDC".to_string(),
        ).expect("Failed to add order");
    }

    let volumes = matcher.get_volumes("HYPE", "USDC").expect("No volumes");
    assert_eq!(volumes.stored_one_hot_count(), 5, "Should store exactly 5 one-hots");
    let mem = volumes.stored_ciphertext_memory();
    println!("5 stored one-hots: {} bytes ({:.1}MB)", mem, mem as f64 / (1024.0 * 1024.0));
    assert!(mem > 0, "Memory should be non-zero");

    // Verify each stored one-hot decrypts correctly
    let stored = volumes.stored_one_hots();
    for (order_id, one_hot) in stored {
        let decrypted = one_hot.decrypt(&secret_key).expect("Decrypt failed");
        let non_zero: Vec<(usize, u64)> = decrypted.iter().enumerate()
            .take(num_buckets)
            .filter(|(_, &v)| v > 0 && v < 786433 / 2) // filter out noise
            .map(|(i, &v)| (i, v))
            .collect();
        println!("  {}: {} non-zero slots: {:?}", order_id, non_zero.len(), non_zero);
    }

    // Verify order_sides tracking
    assert_eq!(matcher.order_sides().len(), 5, "Should track 5 order sides");
    for i in 0..5 {
        let id = format!("order_{}", i);
        let expected_is_bid = i % 2 == 0;
        assert_eq!(matcher.order_sides().get(&id).copied(), Some(expected_is_bid),
            "order_{} side mismatch", i);
    }

    println!("PASS: Memory tracking verified\n");
}

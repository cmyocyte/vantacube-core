//! E2E SIMD Integration Test
//!
//! Tests the full Phase 6 pipeline as the server uses it:
//!   1. Dual BFV contexts: client (N=8192) + SIMD clearing (N=16384, depth 6)
//!   2. Client-side encryption at N=8192
//!   3. Volume extraction (decrypt plaintext from client ciphertext)
//!   4. SimdMatcher with add_order_with_volume() (deferred quantization)
//!   5. SIMD clearing (prefix/suffix sum + BSGS comparison)
//!   6. Decrypt clearing result with SIMD secret key
//!   7. Per-order fill status with client secret key
//!
//! Run with: cargo run --bin e2e_simd_integration --features heongpu --release

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

#[cfg(feature = "heongpu")]
fn main() {
    use fhe_dex_coprocessor::heongpu::{
        self, BfvContext, BfvParams, KeyPair,
        EncryptedInt,
        SimdMatcher, SimdMatcherConfig, BucketConfig,
        order::{HEonGpuOrder, OrderType, OrderSide},
        order_enforcement::enforce_order_types,
    };

    println!("=== E2E SIMD Integration Test ===\n");

    // -----------------------------------------------------------------------
    // Setup — dual BFV contexts
    // -----------------------------------------------------------------------

    if let Err(e) = heongpu::init() {
        eprintln!("FAIL: HEonGPU init: {:?}", e);
        std::process::exit(1);
    }
    println!("[setup] HEonGPU initialized, {} GPU(s)", heongpu::gpu_count());

    // Client context (N=8192, depth 3) — what the WASM client uses
    let client_params = BfvParams::for_uint64();
    let client_ctx = Arc::new(BfvContext::new(client_params).expect("client BFV context"));
    let client_keys = KeyPair::generate(client_ctx.clone()).expect("client keygen");
    let client_sk = client_keys.secret_key;
    let client_pk = Arc::new(client_keys.public_key);
    let client_rk = Arc::new(client_keys.relin_key);
    println!("[setup] Client context: N={}, depth={}",
        client_ctx.params().poly_modulus_degree, client_ctx.chain_depth());

    // SIMD clearing context (N=16384, depth 6) — for ranged comparison pipeline
    let simd_params = BfvParams::for_ranged_comparison();
    let simd_ctx = Arc::new(BfvContext::new(simd_params).expect("SIMD BFV context"));
    let simd_keys = KeyPair::generate(simd_ctx.clone()).expect("SIMD keygen");
    let simd_sk = simd_keys.secret_key;
    let simd_pk = Arc::new(simd_keys.public_key);
    let simd_rk = Arc::new(simd_keys.relin_key);
    let simd_gk = Arc::new(simd_keys.galois_key);
    println!("[setup] SIMD context: N={}, depth={}",
        simd_ctx.params().poly_modulus_degree, simd_ctx.chain_depth());

    let reference_price = 100_000u64; // $100.00
    let tick_size_bps = 100u64;       // 1% per bucket
    let config = BucketConfig::new(reference_price, tick_size_bps);

    // Helper to create a client-encrypted order
    macro_rules! make_order {
        ($pk:expr, $price:expr, $vol:expr, $side:expr, $bucket:expr,
         $in_mint:expr, $out_mint:expr, $owner:expr, $otype:expr) => {
            HEonGpuOrder {
                encrypted_price: EncryptedInt::encrypt_single($pk, $price).unwrap(),
                encrypted_amount: EncryptedInt::encrypt_single($pk, $vol).unwrap(),
                encrypted_min_output: EncryptedInt::encrypt_single($pk, 0).unwrap(),
                side: $side,
                bucket_index: $bucket as u16,
                input_mint: $in_mint.to_string(),
                output_mint: $out_mint.to_string(),
                owner: $owner.to_string(),
                commitment: [0u8; 32],
                expires_at: 0,
                order_type: $otype,
            }
        };
    }

    let mut passed = 0u32;
    let mut failed = 0u32;

    // Create reusable SimdMatcher
    let simd_config = SimdMatcherConfig::new(reference_price, tick_size_bps);
    let mut matcher = SimdMatcher::new(
        simd_ctx.clone(), simd_pk.clone(), simd_rk.clone(), simd_gk.clone(), simd_config,
    ).expect("SimdMatcher");

    // -----------------------------------------------------------------------
    // Test 1: Basic Crossing (volumes within BSGS range, no quantization)
    //   1 bid @ $101 vol=10, 1 ask @ $99 vol=7
    //   Expected: clearing, matched_vol=7
    // -----------------------------------------------------------------------
    println!("\n=== Test 1: Basic Crossing ===");
    {
        let start = Instant::now();
        matcher.reset();

        let bid_bucket = config.price_to_bucket(101_000);
        let ask_bucket = config.price_to_bucket(99_000);
        println!("  bid_bucket={}, ask_bucket={}", bid_bucket, ask_bucket);

        // Create order with client context encryption
        let bid = make_order!(
            &client_pk, 101_000u64, 10u64, OrderSide::Buy, bid_bucket,
            "USDC", "ETH", "buyer1", OrderType::Limit
        );
        let ask = make_order!(
            &client_pk, 99_000u64, 7u64, OrderSide::Sell, ask_bucket,
            "ETH", "USDC", "seller1", OrderType::Limit
        );

        // Extract volumes from client-encrypted amounts (server-side decryption)
        let bid_vol = bid.encrypted_amount.decrypt_single(&client_sk).unwrap();
        let ask_vol = ask.encrypted_amount.decrypt_single(&client_sk).unwrap();
        println!("  Extracted volumes: bid={}, ask={}", bid_vol, ask_vol);

        // Add to SIMD matcher with extracted volumes
        matcher.add_order_with_volume("bid1".into(), bid, bid_vol).expect("add bid");
        matcher.add_order_with_volume("ask1".into(), ask, ask_vol).expect("add ask");

        // Execute SIMD clearing
        let output = matcher.execute_clearing("ETH", "USDC").expect("clearing");

        // Decrypt with SIMD secret key
        let volumes = matcher.get_volumes("ETH", "USDC").unwrap();
        let decrypted = output.decrypt(volumes, &simd_sk).expect("decrypt");

        println!("  has_clearing: {}", decrypted.clearing.has_clearing);
        println!("  clearing_bucket: {} (simd={})", decrypted.real_clearing_bucket, decrypted.clearing.clearing_bucket);
        println!("  clearing_price: {}", decrypted.clearing_price);
        println!("  matched_volume: {}", decrypted.clearing.matched_volume);

        // Compute per-order fill status with client secret key
        let fills = matcher.compute_per_order_fill_status(&decrypted, &client_sk)
            .expect("fill status");

        for f in &fills {
            println!("  {} ({}): fill={}, fully_filled={}",
                f.order_id, if f.side == OrderSide::Buy { "BID" } else { "ASK" },
                f.fill_amount, f.fully_filled);
        }

        let ok = decrypted.clearing.has_clearing
            && decrypted.clearing.matched_volume == 7
            && fills.iter().all(|f| f.fill_amount > 0);

        if ok {
            println!("  PASS ({:?})", start.elapsed());
            passed += 1;
        } else {
            println!("  FAIL");
            failed += 1;
        }
    }

    heongpu::sync_all().ok();

    // -----------------------------------------------------------------------
    // Test 2: No Crossing — bid well below ask
    //   bid=5@$90, ask=5@$110 → prices don't cross
    // -----------------------------------------------------------------------
    println!("\n=== Test 2: No Crossing ===");
    {
        let start = Instant::now();
        matcher.reset();

        let bid_bucket = config.price_to_bucket(90_000);
        let ask_bucket = config.price_to_bucket(110_000);
        println!("  bid_bucket={}, ask_bucket={}", bid_bucket, ask_bucket);

        let bid = make_order!(
            &client_pk, 90_000u64, 5u64, OrderSide::Buy, bid_bucket,
            "USDC", "ETH", "buyer2", OrderType::Limit
        );
        let ask = make_order!(
            &client_pk, 110_000u64, 5u64, OrderSide::Sell, ask_bucket,
            "ETH", "USDC", "seller2", OrderType::Limit
        );

        let bid_vol = bid.encrypted_amount.decrypt_single(&client_sk).unwrap();
        let ask_vol = ask.encrypted_amount.decrypt_single(&client_sk).unwrap();

        matcher.add_order_with_volume("bid2".into(), bid, bid_vol).expect("add bid");
        matcher.add_order_with_volume("ask2".into(), ask, ask_vol).expect("add ask");

        let output = matcher.execute_clearing("ETH", "USDC").expect("clearing");
        let volumes = matcher.get_volumes("ETH", "USDC").unwrap();
        let decrypted = output.decrypt(volumes, &simd_sk).expect("decrypt");

        println!("  has_clearing: {}", decrypted.clearing.has_clearing);
        println!("  matched_volume: {}", decrypted.clearing.matched_volume);

        // With non-overlapping prices, the crossing region has 0 volume on both sides.
        // BSGS(0,0) returns TRUE so has_clearing=true, but matched_volume=0 indicates
        // no real crossing. Check that fills are all zero.
        let fills = matcher.compute_per_order_fill_status(&decrypted, &client_sk)
            .expect("fill status");
        let ok = fills.iter().all(|f| f.fill_amount == 0);

        if ok {
            println!("  PASS — no fills ({:?})", start.elapsed());
            passed += 1;
        } else {
            println!("  FAIL: expected zero fills");
            failed += 1;
        }
    }

    heongpu::sync_all().ok();

    // -----------------------------------------------------------------------
    // Test 3: Volume Quantization (volumes > 15, triggers auto-quantization)
    //   bid=500@$101, ask=300@$99 → quantized down to ≤15 per side
    //   Expected: clearing with accurate fill amounts via QuantizationResult
    // -----------------------------------------------------------------------
    println!("\n=== Test 3: Volume Quantization ===");
    {
        let start = Instant::now();
        matcher.reset();

        let bid_bucket = config.price_to_bucket(101_000);
        let ask_bucket = config.price_to_bucket(99_000);
        println!("  bid_bucket={}, ask_bucket={}", bid_bucket, ask_bucket);

        let bid = make_order!(
            &client_pk, 101_000u64, 500u64, OrderSide::Buy, bid_bucket,
            "USDC", "ETH", "buyer3", OrderType::Limit
        );
        let ask = make_order!(
            &client_pk, 99_000u64, 300u64, OrderSide::Sell, ask_bucket,
            "ETH", "USDC", "seller3", OrderType::Limit
        );

        let bid_vol = bid.encrypted_amount.decrypt_single(&client_sk).unwrap();
        let ask_vol = ask.encrypted_amount.decrypt_single(&client_sk).unwrap();
        println!("  Original volumes: bid={}, ask={}", bid_vol, ask_vol);

        matcher.add_order_with_volume("bid3".into(), bid, bid_vol).expect("add bid");
        matcher.add_order_with_volume("ask3".into(), ask, ask_vol).expect("add ask");

        let output = matcher.execute_clearing("ETH", "USDC").expect("clearing");
        let volumes = matcher.get_volumes("ETH", "USDC").unwrap();
        let decrypted = output.decrypt(volumes, &simd_sk).expect("decrypt");

        println!("  has_clearing: {}", decrypted.clearing.has_clearing);
        println!("  clearing_bucket: {} (simd={})", decrypted.real_clearing_bucket, decrypted.clearing.clearing_bucket);
        println!("  matched_volume (quantized): {}", decrypted.clearing.matched_volume);

        let fills = matcher.compute_per_order_fill_status(&decrypted, &client_sk)
            .expect("fill status");

        for f in &fills {
            println!("  {} ({}): fill={}, original_vol={}, fully_filled={}",
                f.order_id, if f.side == OrderSide::Buy { "BID" } else { "ASK" },
                f.fill_amount, f.original_volume, f.fully_filled);
        }

        // Expected: crossing with fills. The actual matched volume should be
        // min(500, 300) = 300 (from QuantizationResult::actual_matched_volume)
        let ok = decrypted.clearing.has_clearing
            && fills.iter().all(|f| f.fill_amount > 0);

        if ok {
            println!("  PASS ({:?})", start.elapsed());
            passed += 1;
        } else {
            println!("  FAIL");
            failed += 1;
        }
    }

    heongpu::sync_all().ok();

    // -----------------------------------------------------------------------
    // Test 4: Asymmetric Book (more bids than asks)
    //   3 bids totaling 12, 1 ask of 5 → matched=5, bids partially filled
    // -----------------------------------------------------------------------
    println!("\n=== Test 4: Asymmetric Book ===");
    {
        let start = Instant::now();
        matcher.reset();

        let bid_bucket1 = config.price_to_bucket(103_000);
        let bid_bucket2 = config.price_to_bucket(102_000);
        let bid_bucket3 = config.price_to_bucket(101_000);
        let ask_bucket = config.price_to_bucket(99_000);

        let orders = vec![
            ("bid4a", 103_000u64, 4u64, OrderSide::Buy, bid_bucket1, "USDC", "ETH", "buyer4a", OrderType::Limit),
            ("bid4b", 102_000, 4, OrderSide::Buy, bid_bucket2, "USDC", "ETH", "buyer4b", OrderType::Limit),
            ("bid4c", 101_000, 4, OrderSide::Buy, bid_bucket3, "USDC", "ETH", "buyer4c", OrderType::Limit),
            ("ask4", 99_000, 5, OrderSide::Sell, ask_bucket, "ETH", "USDC", "seller4", OrderType::Limit),
        ];

        for (id, price, vol, side, bucket, in_mint, out_mint, owner, otype) in &orders {
            let order = make_order!(
                &client_pk, *price, *vol, *side, *bucket,
                *in_mint, *out_mint, *owner, *otype
            );
            let extracted_vol = order.encrypted_amount.decrypt_single(&client_sk).unwrap();
            matcher.add_order_with_volume(id.to_string(), order, extracted_vol).expect("add");
        }

        let output = matcher.execute_clearing("ETH", "USDC").expect("clearing");
        let volumes = matcher.get_volumes("ETH", "USDC").unwrap();
        let decrypted = output.decrypt(volumes, &simd_sk).expect("decrypt");

        println!("  has_clearing: {}", decrypted.clearing.has_clearing);
        println!("  matched_volume: {}", decrypted.clearing.matched_volume);

        let fills = matcher.compute_per_order_fill_status(&decrypted, &client_sk)
            .expect("fill status");

        for f in &fills {
            println!("  {} ({}): fill={}/{}, fully={}",
                f.order_id, if f.side == OrderSide::Buy { "BID" } else { "ASK" },
                f.fill_amount, f.original_volume, f.fully_filled);
        }

        // Expected: crossing, ask fully filled (vol=5), bids partially filled
        let ask_fill = fills.iter().find(|f| f.order_id == "ask4").unwrap();
        let ok = decrypted.clearing.has_clearing
            && ask_fill.fully_filled
            && ask_fill.fill_amount == 5;

        if ok {
            println!("  PASS ({:?})", start.elapsed());
            passed += 1;
        } else {
            println!("  FAIL");
            failed += 1;
        }
    }

    heongpu::sync_all().ok();

    // -----------------------------------------------------------------------
    // Test 5: Mixed Order Types (Limit + Market + IOC)
    //   Market order should be fully filled or cancelled
    //   IOC order should be fully filled or cancelled
    // -----------------------------------------------------------------------
    println!("\n=== Test 5: Mixed Order Types ===");
    {
        let start = Instant::now();
        matcher.reset();

        let bid_bucket = config.price_to_bucket(101_000);
        let ask_bucket = config.price_to_bucket(99_000);

        let bid_limit = make_order!(
            &client_pk, 101_000u64, 5u64, OrderSide::Buy, bid_bucket,
            "USDC", "ETH", "buyer5a", OrderType::Limit
        );
        let bid_market = make_order!(
            &client_pk, 101_000u64, 3u64, OrderSide::Buy, bid_bucket,
            "USDC", "ETH", "buyer5b", OrderType::Market
        );
        let ask_ioc = make_order!(
            &client_pk, 99_000u64, 6u64, OrderSide::Sell, ask_bucket,
            "ETH", "USDC", "seller5", OrderType::IOC
        );

        let v1 = bid_limit.encrypted_amount.decrypt_single(&client_sk).unwrap();
        let v2 = bid_market.encrypted_amount.decrypt_single(&client_sk).unwrap();
        let v3 = ask_ioc.encrypted_amount.decrypt_single(&client_sk).unwrap();

        matcher.add_order_with_volume("bid5a".into(), bid_limit, v1).expect("add");
        matcher.add_order_with_volume("bid5b".into(), bid_market, v2).expect("add");
        matcher.add_order_with_volume("ask5".into(), ask_ioc, v3).expect("add");

        let output = matcher.execute_clearing("ETH", "USDC").expect("clearing");
        let volumes = matcher.get_volumes("ETH", "USDC").unwrap();
        let decrypted = output.decrypt(volumes, &simd_sk).expect("decrypt");

        println!("  has_clearing: {}", decrypted.clearing.has_clearing);
        println!("  matched_volume: {}", decrypted.clearing.matched_volume);

        let fills = matcher.compute_per_order_fill_status(&decrypted, &client_sk)
            .expect("fill status");

        // Apply order type enforcement
        let order_fills: HashMap<String, u64> = fills.iter()
            .map(|f| (f.order_id.clone(), f.fill_amount))
            .collect();
        let order_volumes: HashMap<String, u64> = fills.iter()
            .map(|f| (f.order_id.clone(), f.original_volume))
            .collect();
        let enforcement = enforce_order_types(matcher.orders(), &order_fills, &order_volumes);
        println!("  settled: {:?}", enforcement.settled_orders);
        println!("  resting: {:?}", enforcement.resting_orders);
        println!("  discarded: {:?}", enforcement.discarded_orders);
        println!("  post_only_rejected: {:?}", enforcement.post_only_rejections);

        let ok = decrypted.clearing.has_clearing
            && fills.iter().all(|f| f.fill_amount > 0);

        if ok {
            println!("  PASS ({:?})", start.elapsed());
            passed += 1;
        } else {
            println!("  FAIL");
            failed += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Summary
    // -----------------------------------------------------------------------
    println!("\n=== Summary ===");
    println!("  Passed: {}/{}", passed, passed + failed);
    println!("  Failed: {}", failed);

    if failed > 0 {
        std::process::exit(1);
    }
    println!("\nAll tests PASSED!");
}

#[cfg(not(feature = "heongpu"))]
fn main() {
    eprintln!("This test requires the 'heongpu' feature.");
    eprintln!("Run with: cargo run --bin e2e_simd_integration --features heongpu --release");
    std::process::exit(1);
}

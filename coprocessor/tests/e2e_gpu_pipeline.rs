//! E2E GPU Pipeline Test
//!
//! Exercises the full FHE clearing pipeline in a single process:
//!   Encrypt → Submit to matcher → SIMD clearing → Decrypt → Fill status → Order enforcement
//!
//! NOTE: Volumes are kept ≤ 15 per side so that the BSGS polynomial comparison
//! (degree 30, exact for |diff| ≤ 15) produces correct crossing flags at every bucket.
//!
//! Run with: cargo run --bin e2e_gpu_pipeline --features heongpu --release

use std::sync::Arc;
use std::collections::HashMap;
use std::time::Instant;

#[cfg(feature = "heongpu")]
fn main() {
    use fhe_dex_coprocessor::heongpu::{
        self, BfvContext, BfvParams, KeyPair,
        EncryptedInt,
        HEonGpuBucketMatcher, HEonGpuOrder, BucketConfig,
        order::{OrderType, OrderSide},
        order_enforcement::enforce_order_types,
    };

    println!("=== E2E GPU Pipeline Test ===\n");

    // -----------------------------------------------------------------------
    // Setup — single context, keys, and matcher shared across all tests
    // -----------------------------------------------------------------------

    if let Err(e) = heongpu::init() {
        eprintln!("FAIL: HEonGPU init: {:?}", e);
        eprintln!("Make sure libheongpu_bfv_wrapper.so is installed.");
        std::process::exit(1);
    }
    println!("[setup] HEonGPU initialized, {} GPU(s)", heongpu::gpu_count());

    // Use comparison context (N=16384, depth 5) — required for clearing comparisons
    let params = BfvParams::for_comparison();
    let ctx = Arc::new(BfvContext::new(params).expect("BFV context"));
    println!("[setup] BFV context: N=16384, chain_depth={}", ctx.chain_depth());

    let KeyPair { secret_key, public_key, relin_key, galois_key: _ } =
        KeyPair::generate(ctx.clone()).expect("keygen");
    let public_key = Arc::new(public_key);
    let relin_key = Arc::new(relin_key);

    let num_streams = 8;
    let reference_price = 100_000u64; // $100.00
    let tick_size_bps = 100u64;       // 1% per bucket

    // Create ONE matcher and reuse across tests via reset()
    let mut matcher = HEonGpuBucketMatcher::new(
        ctx.clone(),
        public_key.clone(),
        relin_key.clone(),
        reference_price,
        tick_size_bps,
        num_streams,
    ).expect("matcher");

    let config = BucketConfig::new(reference_price, tick_size_bps);

    let mut passed = 0u32;
    let mut failed = 0u32;

    // Helper to create an order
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

    // -----------------------------------------------------------------------
    // Test 1: Basic Crossing — 1 bid (vol=10), 1 ask (vol=7)
    //   Both crossing. matched_vol = min(10, 7) = 7.
    //   Max |diff| at any bucket: 10 (within BSGS ±15)
    // -----------------------------------------------------------------------
    println!("\n=== Test 1: Basic Crossing ===");
    {
        let start = Instant::now();
        matcher.reset();

        let bid_bucket = config.price_to_bucket(101_000); // $101
        let ask_bucket = config.price_to_bucket(99_000);  // $99
        println!("  bid_bucket={}, ask_bucket={}", bid_bucket, ask_bucket);

        matcher.add_order("bid1".into(), make_order!(
            &public_key, 101_000u64, 10u64, OrderSide::Buy, bid_bucket,
            "USDC", "ETH", "buyer1", OrderType::Limit
        )).expect("add bid");

        matcher.add_order("ask1".into(), make_order!(
            &public_key, 99_000u64, 7u64, OrderSide::Sell, ask_bucket,
            "ETH", "USDC", "seller1", OrderType::Limit
        )).expect("add ask");

        let result = matcher.execute_clearing("ETH", "USDC").expect("clearing");
        let decrypted = result.decrypt(&secret_key).expect("decrypt");

        println!("  Clearing valid: {}", decrypted.is_valid);
        println!("  Clearing bucket: {}", decrypted.clearing_bucket);
        println!("  Clearing price: {}", decrypted.clearing_price);
        println!("  Matched volume: {}", decrypted.matched_volume);

        let fills = matcher.compute_per_order_fill_status(
            &decrypted, "ETH", "USDC", &secret_key,
        ).expect("fill status");

        for f in &fills {
            println!("  {} ({}): fill={}, fully_filled={}",
                f.order_id, if f.side == OrderSide::Buy { "BID" } else { "ASK" },
                f.fill_amount, f.fully_filled);
        }

        // Expected: is_valid=true, matched_volume=7, both have fills
        let ok = decrypted.is_valid
            && decrypted.matched_volume == 7
            && fills.iter().all(|f| f.fill_amount > 0);

        if ok {
            println!("  PASS ({:?})", start.elapsed());
            passed += 1;
        } else {
            println!("  FAIL: expected crossing with matched_vol=7");
            failed += 1;
        }
    }

    heongpu::sync_all().ok();

    // -----------------------------------------------------------------------
    // Test 2: No Crossing — bid well below ask
    //   bid=5@$90, ask=5@$110 → prices don't cross
    //   Max |diff| at any bucket: 5 (within BSGS ±15)
    // -----------------------------------------------------------------------
    println!("\n=== Test 2: No Crossing ===");
    {
        let start = Instant::now();
        matcher.reset();

        let bid_bucket = config.price_to_bucket(90_000); // $90
        let ask_bucket = config.price_to_bucket(110_000); // $110
        println!("  bid_bucket={}, ask_bucket={}", bid_bucket, ask_bucket);

        matcher.add_order("bid2".into(), make_order!(
            &public_key, 90_000u64, 5u64, OrderSide::Buy, bid_bucket,
            "USDC", "ETH", "buyer2", OrderType::Limit
        )).expect("add bid");

        matcher.add_order("ask2".into(), make_order!(
            &public_key, 110_000u64, 5u64, OrderSide::Sell, ask_bucket,
            "ETH", "USDC", "seller2", OrderType::Limit
        )).expect("add ask");

        let result = matcher.execute_clearing("ETH", "USDC").expect("clearing");
        let decrypted = result.decrypt(&secret_key).expect("decrypt");

        println!("  Clearing valid: {} (expected: false)", decrypted.is_valid);
        println!("  Matched volume: {} (expected: 0)", decrypted.matched_volume);

        let ok = !decrypted.is_valid && decrypted.matched_volume == 0;

        if ok {
            println!("  PASS ({:?})", start.elapsed());
            passed += 1;
        } else {
            println!("  FAIL: expected no crossing");
            failed += 1;
        }
    }

    heongpu::sync_all().ok();

    // -----------------------------------------------------------------------
    // Test 3: Multi-Order Batch — 5 bids + 5 asks, all crossing
    //   Bid total = 9, Ask total = 9. All diffs ≤ 9 (within BSGS ±15)
    //   Expected matched_vol = 9
    // -----------------------------------------------------------------------
    println!("\n=== Test 3: Multi-Order Batch ===");
    {
        let start = Instant::now();
        matcher.reset();

        // 5 bids at prices above center (crossing)
        let bid_specs: Vec<(u64, u64)> = vec![
            (101_000, 2), (102_000, 3), (103_000, 1), (104_000, 2), (105_000, 1),
        ]; // total = 9

        for (i, &(price, vol)) in bid_specs.iter().enumerate() {
            let bucket = config.price_to_bucket(price);
            matcher.add_order(format!("bid{}", i), make_order!(
                &public_key, price, vol, OrderSide::Buy, bucket,
                "USDC", "ETH", format!("buyer{}", i), OrderType::Limit
            )).expect("add bid");
        }

        // 5 asks at prices below center (crossing)
        let ask_specs: Vec<(u64, u64)> = vec![
            (95_000, 1), (96_000, 2), (97_000, 1), (98_000, 2), (99_000, 3),
        ]; // total = 9

        for (i, &(price, vol)) in ask_specs.iter().enumerate() {
            let bucket = config.price_to_bucket(price);
            matcher.add_order(format!("ask{}", i), make_order!(
                &public_key, price, vol, OrderSide::Sell, bucket,
                "ETH", "USDC", format!("seller{}", i), OrderType::Limit
            )).expect("add ask");
        }

        let result = matcher.execute_clearing("ETH", "USDC").expect("clearing");
        let decrypted = result.decrypt(&secret_key).expect("decrypt");

        println!("  Clearing valid: {}", decrypted.is_valid);
        println!("  Clearing bucket: {}", decrypted.clearing_bucket);
        println!("  Matched volume: {}", decrypted.matched_volume);

        let fills = matcher.compute_per_order_fill_status(
            &decrypted, "ETH", "USDC", &secret_key,
        ).expect("fill status");

        let total_bid_fill: u64 = fills.iter()
            .filter(|f| f.side == OrderSide::Buy)
            .map(|f| f.fill_amount)
            .sum();
        let total_ask_fill: u64 = fills.iter()
            .filter(|f| f.side == OrderSide::Sell)
            .map(|f| f.fill_amount)
            .sum();

        println!("  Total bid fill: {}", total_bid_fill);
        println!("  Total ask fill: {}", total_ask_fill);

        // All orders on crossing side, totals = 9 each, matched_vol = 9
        let ok = decrypted.is_valid
            && decrypted.matched_volume == 9
            && total_bid_fill > 0
            && total_ask_fill > 0;

        if ok {
            println!("  PASS ({:?})", start.elapsed());
            passed += 1;
        } else {
            println!("  FAIL: expected multi-order crossing with matched_vol=9");
            failed += 1;
        }
    }

    heongpu::sync_all().ok();

    // -----------------------------------------------------------------------
    // Test 4: Order Type Enforcement — Market discard, Limit rest
    //   No crossing (bid below ask). Market bid → discarded, Limit ask → rests.
    // -----------------------------------------------------------------------
    println!("\n=== Test 4: Order Type Enforcement ===");
    {
        let start = Instant::now();
        matcher.reset();

        let bid_bucket = config.price_to_bucket(90_000);
        let ask_bucket = config.price_to_bucket(110_000);

        matcher.add_order("market_bid".into(), make_order!(
            &public_key, 90_000u64, 5u64, OrderSide::Buy, bid_bucket,
            "USDC", "ETH", "market_buyer", OrderType::Market
        )).expect("add bid");

        matcher.add_order("limit_ask".into(), make_order!(
            &public_key, 110_000u64, 5u64, OrderSide::Sell, ask_bucket,
            "ETH", "USDC", "limit_seller", OrderType::Limit
        )).expect("add ask");

        let result = matcher.execute_clearing("ETH", "USDC").expect("clearing");
        let decrypted = result.decrypt(&secret_key).expect("decrypt");

        let fills = matcher.compute_per_order_fill_status(
            &decrypted, "ETH", "USDC", &secret_key,
        ).expect("fill status");

        let mut order_fills = HashMap::new();
        let mut order_volumes = HashMap::new();
        for f in &fills {
            order_fills.insert(f.order_id.clone(), f.fill_amount);
            order_volumes.insert(f.order_id.clone(), f.original_volume);
        }

        let enforcement = enforce_order_types(matcher.orders(), &order_fills, &order_volumes);

        println!("  Clearing valid: {} (expected: false)", decrypted.is_valid);
        println!("  Settled: {:?}", enforcement.settled_orders);
        println!("  Discarded: {:?}", enforcement.discarded_orders);
        println!("  Resting: {:?}", enforcement.resting_orders);

        let market_discarded = enforcement.discarded_orders.contains(&"market_bid".to_string());
        let limit_resting = enforcement.resting_orders.iter()
            .any(|(id, _, _)| id == "limit_ask");

        let ok = !decrypted.is_valid
            && market_discarded
            && limit_resting;

        if ok {
            println!("  PASS ({:?})", start.elapsed());
            passed += 1;
        } else {
            println!("  FAIL: market_discarded={}, limit_resting={}", market_discarded, limit_resting);
            failed += 1;
        }
    }

    heongpu::sync_all().ok();

    // -----------------------------------------------------------------------
    // Test 5: Round-Trip Integrity — exact matched volume verification
    //   bid=8@$102, ask=5@$98. expected matched = min(8, 5) = 5.
    //   ask fully filled, bid partially filled.
    // -----------------------------------------------------------------------
    println!("\n=== Test 5: Round-Trip Integrity ===");
    {
        let start = Instant::now();
        matcher.reset();

        let known_bid_vol = 8u64;
        let known_ask_vol = 5u64;
        let known_bid_price = 102_000u64;
        let known_ask_price = 98_000u64;

        let bid_bucket = config.price_to_bucket(known_bid_price);
        let ask_bucket = config.price_to_bucket(known_ask_price);
        println!("  bid_bucket={}, ask_bucket={}", bid_bucket, ask_bucket);

        matcher.add_order("rt_bid".into(), make_order!(
            &public_key, known_bid_price, known_bid_vol, OrderSide::Buy, bid_bucket,
            "USDC", "ETH", "integrity_buyer", OrderType::Limit
        )).expect("add bid");

        matcher.add_order("rt_ask".into(), make_order!(
            &public_key, known_ask_price, known_ask_vol, OrderSide::Sell, ask_bucket,
            "ETH", "USDC", "integrity_seller", OrderType::Limit
        )).expect("add ask");

        let result = matcher.execute_clearing("ETH", "USDC").expect("clearing");
        let decrypted = result.decrypt(&secret_key).expect("decrypt");

        let expected_matched = known_bid_vol.min(known_ask_vol); // 5

        println!("  Expected matched volume: {}", expected_matched);
        println!("  Actual matched volume: {}", decrypted.matched_volume);

        let fills = matcher.compute_per_order_fill_status(
            &decrypted, "ETH", "USDC", &secret_key,
        ).expect("fill status");

        let bid_fill = fills.iter().find(|f| f.order_id == "rt_bid").unwrap();
        let ask_fill = fills.iter().find(|f| f.order_id == "rt_ask").unwrap();

        println!("  Bid fill: {} (vol={}), fully_filled: {}", bid_fill.fill_amount, bid_fill.original_volume, bid_fill.fully_filled);
        println!("  Ask fill: {} (vol={}), fully_filled: {}", ask_fill.fill_amount, ask_fill.original_volume, ask_fill.fully_filled);

        // ask(5) fully filled, bid(8) partially filled with 5/8
        let ok = decrypted.is_valid
            && decrypted.matched_volume == expected_matched
            && ask_fill.fully_filled
            && !bid_fill.fully_filled
            && ask_fill.fill_amount == known_ask_vol
            && bid_fill.original_volume == known_bid_vol;

        if ok {
            println!("  PASS ({:?})", start.elapsed());
            passed += 1;
        } else {
            println!("  FAIL: round-trip integrity check failed");
            failed += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Summary
    // -----------------------------------------------------------------------
    println!("\n=== E2E GPU Pipeline: {}/{} passed ===", passed, passed + failed);
    if failed > 0 {
        std::process::exit(1);
    }
}

#[cfg(not(feature = "heongpu"))]
fn main() {
    println!("This test requires the 'heongpu' feature.");
    println!("Run with: cargo run --bin e2e_gpu_pipeline --features heongpu --release");
}

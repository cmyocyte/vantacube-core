//! GPU Integration Test: Encrypted Resting Book E2E
//!
//! Tests the full EncryptedBookManager lifecycle on real GPU hardware:
//!   - Insert levels into plaintext shadow + SIMD-packed encryption
//!   - Match incoming orders via oblivious matching pipeline (depth 5)
//!   - Decrypt and apply fills
//!   - Cancel + repack
//!   - Targeted fast-path insert (add_plain, depth 0)
//!
//! Run with: cargo run --bin resting_book_gpu_test --features heongpu --release

use std::sync::Arc;
use std::time::Instant;

#[cfg(feature = "heongpu")]
fn main() {
    use fhe_dex_coprocessor::heongpu::{
        self, BfvContext, BfvParams, KeyPair,
        EncryptedInt,
        EncryptedBookManager, HEonGpuRestingBookConfig, FallbackMode,
        PlaintextObliviousMatch, PlaintextPriceLevel,
    };
    use fhe_dex_coprocessor::config::buckets::BucketParams;
    use std::time::Duration;

    println!("=== Resting Book GPU Integration Test ===\n");

    // -----------------------------------------------------------------------
    // Setup — BFV comparison context (depth 5) for matching pipeline
    // -----------------------------------------------------------------------

    if let Err(e) = heongpu::init() {
        eprintln!("FAIL: HEonGPU init: {:?}", e);
        std::process::exit(1);
    }
    println!("[setup] HEonGPU initialized, {} GPU(s)", heongpu::gpu_count());

    let params = BfvParams::for_comparison();
    let ctx = Arc::new(BfvContext::new(params).expect("BFV context"));
    let keys = KeyPair::generate(ctx.clone()).expect("keygen");
    let sk = Arc::new(keys.secret_key);
    let pk = Arc::new(keys.public_key);
    let rk = Arc::new(keys.relin_key);
    let gk = Arc::new(keys.galois_key);
    println!("[setup] BFV context: N={}, depth={}, p={}",
        ctx.params().poly_modulus_degree, ctx.chain_depth(), ctx.params().plain_modulus);

    let num_streams = 8;

    let mut passed = 0u32;
    let mut failed = 0u32;

    // -----------------------------------------------------------------------
    // Scenario A: Insert + Match Incoming Buy Order
    //
    // Book state:
    //   5 ask levels: prices 100..104, volume 10 each
    //   5 bid levels: prices 90..94, volume 20 each
    //
    // Incoming: Buy @ 103, volume 35
    //   → Crosses 4 ask levels (100, 101, 102, 103)
    //   → Fills: 10+10+10+5 = 35 total
    // -----------------------------------------------------------------------
    println!("\n=== Scenario A: Insert + Match ===");
    {
        let start = Instant::now();

        let config = HEonGpuRestingBookConfig {
            max_levels: 32,
            max_depth: 8,
            max_match_latency_ms: 500,
            max_insert_latency_ms: 100,
            fallback_mode: FallbackMode::PassiveStorage,
            max_idle: Duration::from_secs(3600),
            max_clearings: 100,
            bucket_params: BucketParams::default(),
        };

        let mut manager = EncryptedBookManager::new(
            ctx.clone(), pk.clone(), sk.clone(), rk.clone(), gk.clone(),
            config.clone(), num_streams,
        ).expect("create manager");

        // Insert ask levels
        for i in 0..5 {
            let price = 100 + i as u64;
            manager.insert(price, 10, false).expect("insert ask");
        }
        // Insert bid levels
        for i in 0..5 {
            let price = 90 + i as u64;
            manager.insert(price, 20, true).expect("insert bid");
        }

        println!("  Book: {} active levels", manager.num_active());
        let stats = manager.stats();
        println!("  Total ask: {}, Total bid: {}", stats.total_ask_volume, stats.total_bid_volume);
        println!("  Best ask: {:?}, Best bid: {:?}", stats.best_ask_price, stats.best_bid_price);

        // Encrypt incoming buy order price
        let slot_count = ctx.params().poly_modulus_degree / 2;
        let mut price_pt = vec![0u64; slot_count];
        price_pt[0] = 103; // incoming price in slot 0
        let incoming_price = EncryptedInt::encrypt(&pk, &price_pt).expect("encrypt price");

        // Match incoming buy order
        let match_result = manager.match_incoming(&incoming_price, true)
            .expect("match_incoming");

        // Decrypt and apply
        let fill = manager.apply_match_result(&match_result, 35, true)
            .expect("apply_match_result");

        println!("  total_filled: {}", fill.total_filled);
        println!("  remaining: {}", fill.remaining);
        println!("  num_crossing: {}", fill.num_crossing);
        println!("  fills: {:?}", fill.fills);
        println!("  any_depleted: {}", fill.any_depleted);

        // Verify against plaintext reference
        let mut ref_levels = vec![
            PlaintextPriceLevel::empty(); 32
        ];
        for i in 0..5 {
            ref_levels[i] = PlaintextPriceLevel { price: 100 + i as u64, bid_volume: 0, ask_volume: 10, is_active: true };
        }
        for i in 0..5 {
            ref_levels[5 + i] = PlaintextPriceLevel { price: 90 + i as u64, bid_volume: 20, ask_volume: 0, is_active: true };
        }
        let ref_engine = PlaintextObliviousMatch::new(config);
        let ref_result = ref_engine.match_against_levels(&mut ref_levels, 103, 35, true);

        println!("  Reference: filled={}, remaining={}", ref_result.total_filled, ref_result.remaining);

        let ok = fill.total_filled == ref_result.total_filled
            && fill.remaining == ref_result.remaining
            && manager.num_active() == 10; // some asks may be depleted but levels stay active until volume=0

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
    // Scenario B: Insert + Cancel + Repack + Match
    //
    // Note: Chebyshev comparison is exact for |diff| ≤ 3 only.
    // Prices must be within ±3 of the incoming price for correct results.
    //
    // 1. Insert 6 ask levels (prices 100..105, vol 5 each)
    // 2. Cancel 2 levels (101, 104) — removes 10 volume
    // 3. Repack (depth resets to 0)
    // 4. Match incoming buy @ 103, volume 50
    //    → Crosses asks at prices 100(diff=3), 102(diff=1), 103(diff=0) = 3 levels
    //    → Total crossing volume = 15
    //    → Fills 15, remaining 35
    // -----------------------------------------------------------------------
    println!("\n=== Scenario B: Insert + Cancel + Repack + Match ===");
    {
        let start = Instant::now();

        let config = HEonGpuRestingBookConfig {
            max_levels: 32,
            max_depth: 8,
            ..Default::default()
        };

        let mut manager = EncryptedBookManager::new(
            ctx.clone(), pk.clone(), sk.clone(), rk.clone(), gk.clone(),
            config, num_streams,
        ).expect("create manager");

        // Insert 6 ask levels (prices within Chebyshev range of incoming)
        for i in 0..6 {
            manager.insert(100 + i as u64, 5, false).expect("insert ask");
        }
        println!("  After insert: {} active levels", manager.num_active());
        assert_eq!(manager.num_active(), 6);

        // Cancel 2 levels completely
        let c1 = manager.cancel(101, 5, false).expect("cancel 101");
        let c2 = manager.cancel(104, 5, false).expect("cancel 104");
        println!("  Cancelled: {} + {} = {}", c1, c2, c1 + c2);
        assert_eq!(c1 + c2, 10);
        println!("  After cancel: {} active levels", manager.num_active());
        assert_eq!(manager.num_active(), 4); // 100, 102, 103, 105

        // Force repack (reset depth to 0)
        manager.repack().expect("repack");

        // Match incoming buy @ 103, volume 50
        // Crossing (diff ≤ 3): 100(d=3), 102(d=1), 103(d=0) → 3 levels × 5 = 15
        // 105 has diff=-2 (ask > incoming, no cross)
        let slot_count = ctx.params().poly_modulus_degree / 2;
        let mut price_pt = vec![0u64; slot_count];
        price_pt[0] = 103;
        let incoming_price = EncryptedInt::encrypt(&pk, &price_pt).expect("encrypt price");

        let match_result = manager.match_incoming(&incoming_price, true)
            .expect("match_incoming");

        let fill = manager.apply_match_result(&match_result, 50, true)
            .expect("apply_match_result");

        println!("  total_filled: {}", fill.total_filled);
        println!("  remaining: {}", fill.remaining);
        println!("  fills: {:?}", fill.fills);

        // 3 crossing asks × 5 volume = 15 total crossing
        let ok = fill.total_filled == 15 && fill.remaining == 35;

        if ok {
            println!("  PASS ({:?})", start.elapsed());
            passed += 1;
        } else {
            println!("  FAIL (expected filled=15, remaining=35)");
            failed += 1;
        }
    }
    heongpu::sync_all().ok();

    // -----------------------------------------------------------------------
    // Scenario C: Targeted Fast Path (add_plain at depth 0)
    //
    // Note: Chebyshev comparison is exact for |diff| ≤ 3 only.
    // All ask prices are within 3 of incoming price 103.
    //
    // 1. Fresh manager (depth=0 after construction)
    // 2. Insert 6 ask levels via targeted add_plain (no depth consumed)
    // 3. Match incoming order
    // 4. Verify fills are correct
    // -----------------------------------------------------------------------
    println!("\n=== Scenario C: Targeted Fast Path ===");
    {
        let start = Instant::now();

        let config = HEonGpuRestingBookConfig {
            max_levels: 32,
            max_depth: 8,
            ..Default::default()
        };

        let mut manager = EncryptedBookManager::new(
            ctx.clone(), pk.clone(), sk.clone(), rk.clone(), gk.clone(),
            config, num_streams,
        ).expect("create manager");

        // Insert 6 ask levels — prices 100..105, volumes 5 each
        // All within Chebyshev range of incoming price 103 (max diff = 3)
        for i in 0..6 {
            manager.insert(100 + i as u64, 5, false).expect("insert ask");
        }

        let stats = manager.stats();
        println!("  Inserted {} levels, total_ask={}", manager.num_active(), stats.total_ask_volume);
        assert_eq!(stats.total_ask_volume, 30);

        // Match incoming buy @ 103, volume 18
        // Crossing (diff ≤ 3): 100(d=3), 101(d=2), 102(d=1), 103(d=0) → 4 levels × 5 = 20
        // Fill 18 out of 20: greedy → 5+5+5+3 = 18
        let slot_count = ctx.params().poly_modulus_degree / 2;
        let mut price_pt = vec![0u64; slot_count];
        price_pt[0] = 103;
        let incoming_price = EncryptedInt::encrypt(&pk, &price_pt).expect("encrypt price");

        let match_result = manager.match_incoming(&incoming_price, true)
            .expect("match_incoming");

        let fill = manager.apply_match_result(&match_result, 18, true)
            .expect("apply_match_result");

        println!("  total_filled: {}", fill.total_filled);
        println!("  remaining: {}", fill.remaining);
        println!("  fills: {:?}", fill.fills);

        let ok = fill.total_filled == 18 && fill.remaining == 0;

        if ok {
            println!("  PASS ({:?})", start.elapsed());
            passed += 1;
        } else {
            println!("  FAIL (expected filled=18, remaining=0)");
            failed += 1;
        }
    }
    heongpu::sync_all().ok();

    // -----------------------------------------------------------------------
    // Scenario D: Match Sell Order Against Bid Levels
    //
    // Book: 5 bid levels at prices 500..504, volume 15 each
    // Incoming: Sell @ 502, volume 40
    //   → Crosses bid levels >= 502: prices 502, 503, 504
    //   → Available: 15+15+15 = 45
    //   → Fill 40 out of 45
    // -----------------------------------------------------------------------
    println!("\n=== Scenario D: Match Sell Against Bids ===");
    {
        let start = Instant::now();

        let config = HEonGpuRestingBookConfig {
            max_levels: 32,
            max_depth: 8,
            ..Default::default()
        };

        let mut manager = EncryptedBookManager::new(
            ctx.clone(), pk.clone(), sk.clone(), rk.clone(), gk.clone(),
            config, num_streams,
        ).expect("create manager");

        for i in 0..5 {
            manager.insert(500 + i as u64, 15, true).expect("insert bid");
        }

        let stats = manager.stats();
        println!("  Book: {} active, total_bid={}", manager.num_active(), stats.total_bid_volume);

        let slot_count = ctx.params().poly_modulus_degree / 2;
        let mut price_pt = vec![0u64; slot_count];
        price_pt[0] = 502;
        let incoming_price = EncryptedInt::encrypt(&pk, &price_pt).expect("encrypt price");

        let match_result = manager.match_incoming(&incoming_price, false)
            .expect("match_incoming sell");

        let fill = manager.apply_match_result(&match_result, 40, false)
            .expect("apply_match_result");

        println!("  total_filled: {}", fill.total_filled);
        println!("  remaining: {}", fill.remaining);
        println!("  fills: {:?}", fill.fills);

        let ok = fill.total_filled == 40 && fill.remaining == 0;

        if ok {
            println!("  PASS ({:?})", start.elapsed());
            passed += 1;
        } else {
            println!("  FAIL (expected filled=40, remaining=0)");
            failed += 1;
        }
    }
    heongpu::sync_all().ok();

    // -----------------------------------------------------------------------
    // Scenario E: No Crossing — All Orders on Same Side
    //
    // Book: 5 bid levels at prices 100..104, volume 10 each
    // Incoming: Buy @ 110, volume 50
    //   → Buy against bids → no crossing (buy matches against asks, no asks in book)
    //   → Fill = 0
    // -----------------------------------------------------------------------
    println!("\n=== Scenario E: No Crossing ===");
    {
        let start = Instant::now();

        let config = HEonGpuRestingBookConfig {
            max_levels: 32,
            max_depth: 8,
            ..Default::default()
        };

        let mut manager = EncryptedBookManager::new(
            ctx.clone(), pk.clone(), sk.clone(), rk.clone(), gk.clone(),
            config, num_streams,
        ).expect("create manager");

        // Only bid levels, no asks
        for i in 0..5 {
            manager.insert(100 + i as u64, 10, true).expect("insert bid");
        }

        let slot_count = ctx.params().poly_modulus_degree / 2;
        let mut price_pt = vec![0u64; slot_count];
        price_pt[0] = 110;
        let incoming_price = EncryptedInt::encrypt(&pk, &price_pt).expect("encrypt price");

        // Buy incoming → matches against ask volumes (all zero)
        let match_result = manager.match_incoming(&incoming_price, true)
            .expect("match_incoming");

        let fill = manager.apply_match_result(&match_result, 50, true)
            .expect("apply_match_result");

        println!("  total_filled: {}", fill.total_filled);
        println!("  remaining: {}", fill.remaining);

        let ok = fill.total_filled == 0 && fill.remaining == 50;

        if ok {
            println!("  PASS ({:?})", start.elapsed());
            passed += 1;
        } else {
            println!("  FAIL (expected no fills)");
            failed += 1;
        }
    }
    heongpu::sync_all().ok();

    // -----------------------------------------------------------------------
    // Summary
    // -----------------------------------------------------------------------
    println!("\n=== Summary ===");
    println!("  Passed: {}/{}", passed, passed + failed);
    if failed > 0 {
        println!("  FAILED: {}", failed);
        std::process::exit(1);
    } else {
        println!("  ALL PASS");
    }
}

#[cfg(not(feature = "heongpu"))]
fn main() {
    eprintln!("Needs heongpu feature. Run with: cargo run --bin resting_book_gpu_test --features heongpu --release");
}

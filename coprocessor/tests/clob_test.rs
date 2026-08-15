///! Frontier 3: CLOB Integration Tests
///!
///! Tests the ClobOrderBook engine with additional scenarios beyond the
///! unit tests in clob.rs. These tests focus on:
///! - Larger book scenarios (100+ orders)
///! - Price-time priority invariants
///! - Concurrent-style interleaved operations
///! - ClobWithSimd wrapper (GPU tests, GH200 only)
///!
///! Run with: cargo test --test clob_test (CPU-only tests)

use fhe_dex_coprocessor::heongpu::{
    ClobOrderBook, IncomingOrder,
    ClobWithSimd,
};
use fhe_dex_coprocessor::heongpu::order::{OrderType, OrderSide};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn buy(id: &str, price: u64, volume: u64) -> IncomingOrder {
    IncomingOrder {
        order_id: id.to_string(),
        owner: format!("owner_{}", id),
        price,
        volume,
        side: OrderSide::Buy,
        order_type: OrderType::Limit,
        input_mint: "USDC".to_string(),
        output_mint: "HYPE".to_string(),
    }
}

fn sell(id: &str, price: u64, volume: u64) -> IncomingOrder {
    IncomingOrder {
        order_id: id.to_string(),
        owner: format!("owner_{}", id),
        price,
        volume,
        side: OrderSide::Sell,
        order_type: OrderType::Limit,
        input_mint: "HYPE".to_string(),
        output_mint: "USDC".to_string(),
    }
}

fn buy_typed(id: &str, price: u64, volume: u64, ot: OrderType) -> IncomingOrder {
    IncomingOrder {
        order_id: id.to_string(),
        owner: format!("owner_{}", id),
        price,
        volume,
        side: OrderSide::Buy,
        order_type: ot,
        input_mint: "USDC".to_string(),
        output_mint: "HYPE".to_string(),
    }
}

fn sell_typed(id: &str, price: u64, volume: u64, ot: OrderType) -> IncomingOrder {
    IncomingOrder {
        order_id: id.to_string(),
        owner: format!("owner_{}", id),
        price,
        volume,
        side: OrderSide::Sell,
        order_type: ot,
        input_mint: "HYPE".to_string(),
        output_mint: "USDC".to_string(),
    }
}

fn buy_owned(id: &str, owner: &str, price: u64, volume: u64) -> IncomingOrder {
    IncomingOrder {
        order_id: id.to_string(),
        owner: owner.to_string(),
        price,
        volume,
        side: OrderSide::Buy,
        order_type: OrderType::Limit,
        input_mint: "USDC".to_string(),
        output_mint: "HYPE".to_string(),
    }
}

fn sell_owned(id: &str, owner: &str, price: u64, volume: u64) -> IncomingOrder {
    IncomingOrder {
        order_id: id.to_string(),
        owner: owner.to_string(),
        price,
        volume,
        side: OrderSide::Sell,
        order_type: OrderType::Limit,
        input_mint: "HYPE".to_string(),
        output_mint: "USDC".to_string(),
    }
}

// ===========================================================================
// Test 1: Large book — 100 orders across 20 price levels
// ===========================================================================

#[test]
fn test_large_book_100_orders() {
    let mut book = ClobOrderBook::new();

    // Place 50 asks across 10 price levels (5 per level)
    for i in 0..50 {
        let price = 100 + (i % 10); // 100-109
        book.match_order(sell(&format!("ask_{}", i), price as u64, 10));
    }

    // Place 50 bids across 10 price levels (5 per level)
    for i in 0..50 {
        let price = 90 + (i % 10); // 90-99
        book.match_order(buy(&format!("bid_{}", i), price as u64, 10));
    }

    assert_eq!(book.order_count(), 100);
    assert_eq!(book.bid_level_count(), 10);
    assert_eq!(book.ask_level_count(), 10);
    assert_eq!(book.best_bid(), Some(99));
    assert_eq!(book.best_ask(), Some(100));
    assert_eq!(book.spread(), Some(1));
    assert_eq!(book.total_bid_volume(), 500);
    assert_eq!(book.total_ask_volume(), 500);

    // Large buy crosses all asks: fill 500 volume across 10 levels
    let result = book.match_order(buy("big_buy", 110, 500));
    assert_eq!(result.total_filled, 500);
    assert_eq!(result.fills.len(), 50); // 50 individual fills (5 per level × 10 levels)
    assert_eq!(result.remaining, 0);
    assert!(!result.is_resting);

    // Verify price priority: fills should be at 100, 101, ..., 109
    let mut last_price = 0;
    for fill in &result.fills {
        assert!(fill.price >= last_price, "Fills should be in price order");
        last_price = fill.price;
    }

    // Ask side should be empty, bid side still has 50 orders
    assert_eq!(book.ask_level_count(), 0);
    assert_eq!(book.bid_level_count(), 10);
    assert_eq!(book.order_count(), 50);
}

// ===========================================================================
// Test 2: Interleaved buy/sell matching
// ===========================================================================

#[test]
fn test_interleaved_matching() {
    let mut book = ClobOrderBook::new();

    // Sequence of alternating buys and sells that progressively cross
    book.match_order(sell("s1", 105, 10)); // Ask at 105
    book.match_order(buy("b1", 100, 10));  // Bid at 100, no cross (spread=5)

    assert_eq!(book.spread(), Some(5));

    book.match_order(sell("s2", 103, 10)); // Ask at 103
    book.match_order(buy("b2", 102, 10));  // Bid at 102, no cross (spread=1)

    assert_eq!(book.spread(), Some(1));
    assert_eq!(book.order_count(), 4);

    // Now a buy at 103 crosses s2
    let result = book.match_order(buy("b3", 103, 15));
    assert_eq!(result.total_filled, 10);
    assert_eq!(result.fills.len(), 1);
    assert_eq!(result.fills[0].resting_order_id, "s2");
    assert_eq!(result.fills[0].price, 103);
    assert_eq!(result.remaining, 5);
    assert!(result.is_resting); // Remainder rests at 103

    // Now best ask is 105, spread = 105-103 = 2
    assert_eq!(book.best_ask(), Some(105));
    assert_eq!(book.best_bid(), Some(103));
    assert_eq!(book.spread(), Some(2));
}

// ===========================================================================
// Test 3: Market order sweeps entire book
// ===========================================================================

#[test]
fn test_market_sweep() {
    let mut book = ClobOrderBook::new();

    // Build 5-level ask book
    for i in 0..5 {
        book.match_order(sell(&format!("s{}", i), 100 + i as u64, 100));
    }

    assert_eq!(book.total_ask_volume(), 500);

    // Market buy sweeps everything
    let result = book.match_order(buy_typed("mb", u64::MAX, 1000, OrderType::Market));
    assert_eq!(result.total_filled, 500);
    assert_eq!(result.remaining, 500);
    assert!(!result.is_resting); // Market doesn't rest
    assert_eq!(book.order_count(), 0);
    assert_eq!(book.total_ask_volume(), 0);
}

// ===========================================================================
// Test 4: Cancel and re-match
// ===========================================================================

#[test]
fn test_cancel_and_rematch() {
    let mut book = ClobOrderBook::new();

    // Place 3 asks
    book.match_order(sell("s1", 100, 50));
    book.match_order(sell("s2", 101, 50));
    book.match_order(sell("s3", 102, 50));

    // Cancel the cheapest ask
    let cancelled = book.cancel_order("s1").unwrap();
    assert_eq!(cancelled.remaining_volume, 50);

    // Buy at 100 — should NOT fill (s1 was cancelled)
    let result = book.match_order(buy("b1", 100, 30));
    assert_eq!(result.total_filled, 0);
    assert!(result.is_resting);

    // Buy at 101 fills s2
    let result = book.match_order(buy("b2", 101, 30));
    assert_eq!(result.total_filled, 30);
    assert_eq!(result.fills[0].resting_order_id, "s2");
}

// ===========================================================================
// Test 5: PostOnly + spread dynamics
// ===========================================================================

#[test]
fn test_post_only_spread() {
    let mut book = ClobOrderBook::new();

    // Build spread: bid=98, ask=102
    book.match_order(buy("b1", 98, 10));
    book.match_order(sell("s1", 102, 10));

    // PostOnly at 99 — inside spread, doesn't cross → rests
    let result = book.match_order(buy_typed("po1", 99, 10, OrderType::PostOnly));
    assert!(!result.rejected);
    assert!(result.is_resting);
    assert_eq!(book.best_bid(), Some(99));

    // PostOnly sell at 101 — inside spread, doesn't cross → rests
    let result = book.match_order(sell_typed("po2", 101, 10, OrderType::PostOnly));
    assert!(!result.rejected);
    assert!(result.is_resting);
    assert_eq!(book.best_ask(), Some(101));

    // PostOnly buy at 101 — crosses best ask → rejected
    let result = book.match_order(buy_typed("po3", 101, 10, OrderType::PostOnly));
    assert!(result.rejected);
    assert_eq!(book.order_count(), 4); // Unchanged
}

// ===========================================================================
// Test 6: GTC order lifecycle
// ===========================================================================

#[test]
fn test_gtc_lifecycle() {
    let mut book = ClobOrderBook::new();

    // GTC buy — no asks → rests
    let result = book.match_order(buy_typed("gtc1", 100, 50, OrderType::GTC));
    assert!(result.is_resting);
    assert_eq!(result.total_filled, 0);

    // Partial fill — someone sells 20
    let result = book.match_order(sell("s1", 100, 20));
    assert_eq!(result.total_filled, 20);

    // GTC order should still be resting with 30 remaining
    let gtc = book.get_order("gtc1").unwrap();
    assert_eq!(gtc.remaining_volume, 30);

    // Another sell fills the rest
    let result = book.match_order(sell("s2", 99, 50));
    assert_eq!(result.total_filled, 30);
    assert!(result.is_resting); // s2 remainder (20) rests
    assert!(!book.has_order("gtc1")); // Fully filled, removed
}

// ===========================================================================
// Test 7: IOC all-or-nothing behavior
// ===========================================================================

#[test]
fn test_ioc_fills_then_discards() {
    let mut book = ClobOrderBook::new();

    book.match_order(sell("s1", 100, 10));
    book.match_order(sell("s2", 101, 10));

    // IOC buy at 100 for 30 — fills 10 from s1, discards 20
    let result = book.match_order(buy_typed("ioc1", 100, 30, OrderType::IOC));
    assert_eq!(result.total_filled, 10);
    assert_eq!(result.remaining, 20);
    assert!(!result.is_resting);
    assert_eq!(book.order_count(), 1); // Only s2 remains
}

// ===========================================================================
// Test 8: Self-trade prevention across multiple levels
// ===========================================================================

#[test]
fn test_self_trade_multi_level() {
    let mut book = ClobOrderBook::new();

    // Alice posts asks at 100, 101, 102
    book.match_order(sell_owned("s1", "alice", 100, 10));
    book.match_order(sell_owned("s2", "alice", 101, 10));
    book.match_order(sell_owned("s3", "alice", 102, 10));
    // Bob posts ask at 103
    book.match_order(sell_owned("s4", "bob", 103, 10));

    // Alice buys at 103 for 25 — skips all her own orders, fills Bob's 10
    let result = book.match_order(buy_owned("b1", "alice", 103, 25));
    assert_eq!(result.total_filled, 10);
    assert_eq!(result.fills.len(), 1);
    assert_eq!(result.fills[0].resting_owner, "bob");
    assert!(result.is_resting); // Remainder (15) rests as bid at 103
}

// ===========================================================================
// Test 9: Book depth accuracy after mixed operations
// ===========================================================================

#[test]
fn test_depth_after_operations() {
    let mut book = ClobOrderBook::new();

    // Build book
    for i in 0..10 {
        book.match_order(sell(&format!("s{}", i), 100 + (i / 2) as u64, 10));
    }
    for i in 0..10 {
        book.match_order(buy(&format!("b{}", i), 90 + (i / 2) as u64, 10));
    }

    // Cancel some
    book.cancel_order("s0");
    book.cancel_order("b9");

    // Partial fill
    book.match_order(buy("buyer1", 100, 5));

    let depth = book.depth();

    // Ask side: s0 cancelled, s1 at 100 had 10, 5 filled → 5 remaining
    // Plus s2,s3 at 101 (20), s4,s5 at 102 (20), s6,s7 at 103 (20), s8,s9 at 104 (20)
    assert_eq!(depth.total_ask_volume, 85); // 100 - 10 (cancel) - 5 (fill)
    assert_eq!(depth.best_ask, Some(100));

    // Bid side: b9 cancelled (10 less), buyer1 didn't rest (filled 5)
    assert_eq!(depth.total_bid_volume, 90); // 100 - 10 (cancel)
    assert_eq!(depth.best_bid, Some(94));

    // Total orders: 20 initial - 2 cancelled = 18 (buyer1 partially filled s1, neither removed)
    assert_eq!(depth.total_orders, 18);
}

// ===========================================================================
// Test 10: ClobWithSimd wrapper — plaintext mode
// ===========================================================================

#[test]
fn test_clob_with_simd_plaintext_mode() {
    let mut clob = ClobWithSimd::new();

    // Without SIMD init, falls back to plaintext matching
    assert!(!clob.simd_available());

    // Match order uses plaintext CLOB
    let result = clob.match_order(sell("s1", 100, 50));
    assert_eq!(result.total_filled, 0);
    assert!(result.is_resting);
    assert_eq!(clob.book().order_count(), 1);

    let result = clob.match_order(buy("b1", 100, 30));
    assert_eq!(result.total_filled, 30);
    assert_eq!(result.remaining, 0);

    // Cancel
    let cancelled = clob.cancel_order("s1").unwrap();
    assert_eq!(cancelled.remaining_volume, 20);
    assert_eq!(clob.book().order_count(), 0);
}

// ===========================================================================
// Test 11: ClobWithSimd — match_order_with_simd without GPU falls back
// ===========================================================================

#[test]
fn test_clob_with_simd_fallback() {
    let mut clob = ClobWithSimd::new();

    // Place asks
    clob.match_order(sell("s1", 100, 50));
    clob.match_order(sell("s2", 101, 50));

    // match_order_with_simd without GPU should fall back to plaintext
    let result = clob.match_order_with_simd(buy("b1", 101, 60), None).unwrap();
    assert_eq!(result.total_filled, 60);
    assert_eq!(result.fills.len(), 2);
    assert_eq!(result.fills[0].price, 100);
    assert_eq!(result.fills[1].price, 101);
    assert!(!result.is_resting);
}

// ===========================================================================
// Test 12: PostOnly via match_order_with_simd
// ===========================================================================

#[test]
fn test_clob_simd_post_only() {
    let mut clob = ClobWithSimd::new();

    clob.match_order(sell("s1", 100, 10));

    // PostOnly buy at 100 would cross → rejected
    let result = clob.match_order_with_simd(buy_typed("po1", 100, 10, OrderType::PostOnly), None).unwrap();
    assert!(result.rejected);
    assert_eq!(result.total_filled, 0);

    // PostOnly buy at 99 doesn't cross → rests
    let result = clob.match_order_with_simd(buy_typed("po2", 99, 10, OrderType::PostOnly), None).unwrap();
    assert!(!result.rejected);
    assert!(result.is_resting);
    assert_eq!(clob.book().order_count(), 2);
}

// ===========================================================================
// Test 13: Stress test — 1000 orders
// ===========================================================================

#[test]
fn test_stress_1000_orders() {
    let mut book = ClobOrderBook::new();

    // Insert 500 asks across 50 levels
    for i in 0..500 {
        let price = 100 + (i % 50);
        book.match_order(sell(&format!("ask_{}", i), price as u64, 10));
    }

    // Insert 500 bids across 50 levels
    for i in 0..500 {
        let price = 50 + (i % 50); // 50-99
        book.match_order(buy(&format!("bid_{}", i), price as u64, 10));
    }

    assert_eq!(book.order_count(), 1000);
    assert_eq!(book.total_ask_volume(), 5000);
    assert_eq!(book.total_bid_volume(), 5000);
    assert_eq!(book.best_bid(), Some(99));
    assert_eq!(book.best_ask(), Some(100));

    // Cancel 100 orders
    for i in 0..50 {
        book.cancel_order(&format!("ask_{}", i));
        book.cancel_order(&format!("bid_{}", i));
    }

    assert_eq!(book.order_count(), 900);

    // Large sweep
    let result = book.match_order(buy("sweep", 149, 10000));
    assert!(result.total_filled > 0);
    assert!(result.is_resting || result.remaining == 0);
}

// ===========================================================================
// Test 14: Volume tracking invariant
// ===========================================================================

#[test]
fn test_volume_invariant() {
    let mut book = ClobOrderBook::new();

    // Helper: check volume invariants
    fn check_invariant(book: &ClobOrderBook) {
        let depth = book.depth();
        let calc_bid_vol: u64 = depth.bids.iter().map(|l| l.total_volume).sum();
        let calc_ask_vol: u64 = depth.asks.iter().map(|l| l.total_volume).sum();
        assert_eq!(depth.total_bid_volume, calc_bid_vol, "Bid volume mismatch");
        assert_eq!(depth.total_ask_volume, calc_ask_vol, "Ask volume mismatch");
        assert_eq!(book.total_bid_volume(), calc_bid_vol);
        assert_eq!(book.total_ask_volume(), calc_ask_vol);
    }

    // Build
    for i in 0..20 {
        book.match_order(sell(&format!("s{}", i), 100 + (i % 5) as u64, 10 + i as u64));
        check_invariant(&book);
    }

    for i in 0..20 {
        book.match_order(buy(&format!("b{}", i), 90 + (i % 5) as u64, 10 + i as u64));
        check_invariant(&book);
    }

    // Matching
    let _r = book.match_order(buy("buyer", 102, 50));
    check_invariant(&book);

    // Cancels
    book.cancel_order("s10");
    check_invariant(&book);
    book.cancel_order("b15");
    check_invariant(&book);
}

// ===========================================================================
// Test 15: Best bid/ask updates correctly
// ===========================================================================

#[test]
fn test_best_price_updates() {
    let mut book = ClobOrderBook::new();

    // Empty book
    assert_eq!(book.best_bid(), None);
    assert_eq!(book.best_ask(), None);
    assert_eq!(book.spread(), None);

    // Add ask
    book.match_order(sell("s1", 105, 10));
    assert_eq!(book.best_ask(), Some(105));
    assert_eq!(book.best_bid(), None);

    // Add bid
    book.match_order(buy("b1", 100, 10));
    assert_eq!(book.best_bid(), Some(100));
    assert_eq!(book.spread(), Some(5));

    // Tighten spread
    book.match_order(buy("b2", 103, 10));
    assert_eq!(book.best_bid(), Some(103));
    assert_eq!(book.spread(), Some(2));

    // Cancel best bid → next best
    book.cancel_order("b2");
    assert_eq!(book.best_bid(), Some(100));
    assert_eq!(book.spread(), Some(5));

    // Fill best ask
    book.match_order(buy("b3", 105, 10));
    assert_eq!(book.best_ask(), None); // No asks left
    assert_eq!(book.spread(), None);
}

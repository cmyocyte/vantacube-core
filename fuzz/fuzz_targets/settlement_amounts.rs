//! Fuzz target: Settlement amount calculations
//!
//! Tests that settlement amount arithmetic doesn't overflow or produce
//! invalid results for arbitrary price/amount inputs.
//!
//! Run: cargo +nightly fuzz run fuzz_settlement_amounts

#![no_main]
use libfuzzer_sys::fuzz_target;
use arbitrary::Arbitrary;

/// Price uses 6 decimal fixed-point (1_000_000 = $1.00)
const PRICE_DECIMALS: u64 = 1_000_000;

/// Maximum allowed price (1 billion basis points, ~$1000 at 6 decimals)
const MAX_PRICE: u64 = 1_000_000_000;

/// Maximum token amount (u64 max, but practically limited by supply)
const MAX_AMOUNT: u64 = u64::MAX / PRICE_DECIMALS; // prevent obvious overflow

#[derive(Arbitrary, Debug)]
struct SettlementInput {
    bid_price: u64,
    ask_price: u64,
    bid_amount: u64,
    ask_amount: u64,
    clearing_price: u64,
    clearing_amount: u64,
}

/// Calculate settlement amounts (mirrors on-chain logic)
fn calculate_settlement(
    clearing_price: u64,
    clearing_amount: u64,
) -> Option<(u64, u64)> {
    // Total cost = clearing_price * clearing_amount / PRICE_DECIMALS
    let total_cost = (clearing_price as u128)
        .checked_mul(clearing_amount as u128)?;

    let cost_in_tokens = total_cost.checked_div(PRICE_DECIMALS as u128)?;

    // Must fit in u64
    if cost_in_tokens > u64::MAX as u128 {
        return None;
    }

    Some((clearing_amount, cost_in_tokens as u64))
}

/// Calculate MEV surplus distribution
fn calculate_mev_surplus(
    bid_price: u64,
    ask_price: u64,
    clearing_price: u64,
    clearing_amount: u64,
) -> Option<(u64, u64)> {
    // Bid surplus = (bid_price - clearing_price) * clearing_amount / PRICE_DECIMALS
    let bid_surplus = if bid_price > clearing_price {
        let diff = (bid_price - clearing_price) as u128;
        let surplus = diff.checked_mul(clearing_amount as u128)?;
        (surplus / PRICE_DECIMALS as u128) as u64
    } else {
        0
    };

    // Ask surplus = (clearing_price - ask_price) * clearing_amount / PRICE_DECIMALS
    let ask_surplus = if clearing_price > ask_price {
        let diff = (clearing_price - ask_price) as u128;
        let surplus = diff.checked_mul(clearing_amount as u128)?;
        (surplus / PRICE_DECIMALS as u128) as u64
    } else {
        0
    };

    Some((bid_surplus, ask_surplus))
}

fuzz_target!(|input: SettlementInput| {
    // Test basic settlement calculation
    if let Some((amount, cost)) = calculate_settlement(input.clearing_price, input.clearing_amount) {
        // Amount should equal clearing_amount
        assert_eq!(amount, input.clearing_amount);

        // Cost should be <= price * amount (no overflow)
        let expected = (input.clearing_price as u128) * (input.clearing_amount as u128) / (PRICE_DECIMALS as u128);
        assert_eq!(cost, expected as u64);

        // Cost should be 0 if either price or amount is 0
        if input.clearing_price == 0 || input.clearing_amount == 0 {
            assert_eq!(cost, 0);
        }
    }

    // Test MEV surplus calculation
    if input.bid_price <= MAX_PRICE && input.ask_price <= MAX_PRICE && input.clearing_price <= MAX_PRICE {
        // Valid match: bid_price >= ask_price
        if input.bid_price >= input.ask_price {
            // Clearing price should be between bid and ask
            let clearing = input.clearing_price.clamp(input.ask_price, input.bid_price);

            if let Some((bid_surplus, ask_surplus)) = calculate_mev_surplus(
                input.bid_price,
                input.ask_price,
                clearing,
                input.clearing_amount,
            ) {
                // Surplus should be non-negative
                // (guaranteed by the if conditions in the function)

                // Total surplus should not exceed spread * amount
                let total_surplus = bid_surplus as u128 + ask_surplus as u128;
                let max_surplus = ((input.bid_price - input.ask_price) as u128)
                    * (input.clearing_amount as u128)
                    / (PRICE_DECIMALS as u128);
                assert!(
                    total_surplus <= max_surplus + 1, // +1 for rounding
                    "surplus {} exceeds max {}",
                    total_surplus,
                    max_surplus
                );
            }
        }
    }

    // Test overflow boundary conditions
    let _ = calculate_settlement(u64::MAX, u64::MAX);
    let _ = calculate_settlement(0, u64::MAX);
    let _ = calculate_settlement(u64::MAX, 0);
    let _ = calculate_settlement(0, 0);
});

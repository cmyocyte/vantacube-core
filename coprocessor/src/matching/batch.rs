//! Batch Matching Engine
//!
//! Optimized batch matching for multiple encrypted orders using FHE.
//! Implements call auction style matching where all orders are matched
//! simultaneously to find the optimal clearing price.

use anyhow::Result;
use tfhe::{FheBool, FheUint64, ClientKey};
use tfhe::prelude::*;

use super::comparators::EncryptedComparators;
use crate::encryption::order::EncryptedOrder;

/// Encrypted batch match result (before decryption)
pub struct EncryptedBatchMatchResult {
    /// Order indices that matched (pairs)
    pub matched_pairs: Vec<(usize, usize)>,
    /// Encrypted clearing prices for each match
    pub clearing_prices: Vec<FheUint64>,
    /// Encrypted amounts for each match
    pub match_amounts: Vec<FheUint64>,
    /// Encrypted match validity flags
    pub match_valid: Vec<FheBool>,
}

/// Decrypted batch match result
#[derive(Debug, Clone)]
pub struct DecryptedBatchMatchResult {
    /// Order indices that matched (pairs)
    pub matched_pairs: Vec<(usize, usize)>,
    /// Clearing prices for each match
    pub clearing_prices: Vec<u64>,
    /// Amounts for each match
    pub match_amounts: Vec<u64>,
}

impl EncryptedBatchMatchResult {
    /// Decrypt the batch match result
    pub fn decrypt(&self, client_key: &ClientKey) -> DecryptedBatchMatchResult {
        let mut matched_pairs = Vec::new();
        let mut clearing_prices = Vec::new();
        let mut match_amounts = Vec::new();

        for (_i, ((pair, price), (amount, valid))) in self.matched_pairs.iter()
            .zip(self.clearing_prices.iter())
            .zip(self.match_amounts.iter().zip(self.match_valid.iter()))
            .enumerate()
        {
            let is_valid: bool = valid.decrypt(client_key);
            let amount_val: u64 = amount.decrypt(client_key);

            if is_valid && amount_val > 0 {
                matched_pairs.push(*pair);
                clearing_prices.push(price.decrypt(client_key));
                match_amounts.push(amount_val);
            }
        }

        DecryptedBatchMatchResult {
            matched_pairs,
            clearing_prices,
            match_amounts,
        }
    }
}

/// Batch matcher for encrypted order matching
///
/// Performs call auction style matching on encrypted orders without
/// revealing individual order details until after matching is complete.
pub struct BatchMatcher {
    /// Maximum orders to process in one batch
    max_batch_size: usize,
}

impl BatchMatcher {
    /// Create a new batch matcher
    pub fn new(max_batch_size: usize) -> Self {
        Self { max_batch_size }
    }

    /// Match a single encrypted bid against a single encrypted ask
    ///
    /// This is the core matching function that operates entirely on ciphertexts.
    /// Returns the match result with encrypted amount, price, and validity flag.
    pub fn match_pair(
        bid: &EncryptedOrder,
        ask: &EncryptedOrder,
    ) -> (FheUint64, FheUint64, FheBool) {
        // 1. Check if prices cross (bid >= ask)
        let prices_cross = EncryptedComparators::prices_cross(
            &bid.encrypted_price,
            &ask.encrypted_price,
        );

        // 2. Calculate match amount (min of both)
        let match_amount = EncryptedComparators::min(
            &bid.encrypted_amount,
            &ask.encrypted_amount,
        );

        // 3. Calculate clearing price (average)
        let clearing_price = EncryptedComparators::avg(
            &bid.encrypted_price,
            &ask.encrypted_price,
        );

        // 4. Check slippage constraints
        let bid_slippage_ok = EncryptedComparators::meets_threshold(
            &match_amount,
            &bid.encrypted_min_output,
        );
        let ask_slippage_ok = EncryptedComparators::meets_threshold(
            &match_amount,
            &ask.encrypted_min_output,
        );

        // 5. Check amount is positive
        let amount_positive = EncryptedComparators::is_positive(&match_amount);

        // 6. Combine all conditions
        let can_match = &(&(&prices_cross & &bid_slippage_ok) & &ask_slippage_ok) & &amount_positive;

        // 7. Return zero if can't match
        let zero = EncryptedComparators::zero();
        let final_amount = EncryptedComparators::select(&can_match, &match_amount, &zero);
        let final_price = EncryptedComparators::select(&can_match, &clearing_price, &zero);

        (final_amount, final_price, can_match)
    }

    /// Perform batch matching on encrypted orders
    ///
    /// Matches bids against asks using a greedy algorithm where each bid
    /// is matched with the first compatible ask. All operations are performed
    /// on encrypted data.
    pub fn match_batch(
        &self,
        bids: &[&EncryptedOrder],
        asks: &[&EncryptedOrder],
    ) -> Result<EncryptedBatchMatchResult> {
        let num_bids = bids.len().min(self.max_batch_size);
        let num_asks = asks.len().min(self.max_batch_size);

        let mut matched_pairs = Vec::new();
        let mut clearing_prices = Vec::new();
        let mut match_amounts = Vec::new();
        let mut match_valid = Vec::new();

        // Track which orders have been matched
        // In a fully encrypted system, we'd use encrypted flags,
        // but for now we use plaintext indices for bookkeeping
        let mut bid_matched = vec![false; num_bids];
        let mut ask_matched = vec![false; num_asks];

        // Greedy matching: try each bid against each unmatched ask
        for (i, bid) in bids.iter().enumerate().take(num_bids) {
            if bid_matched[i] {
                continue;
            }

            for (j, ask) in asks.iter().enumerate().take(num_asks) {
                if ask_matched[j] {
                    continue;
                }

                // Skip self-matching: don't match orders from the same owner
                if bid.owner == ask.owner {
                    continue;
                }

                // Try to match this pair
                let (amount, price, valid) = Self::match_pair(bid, ask);

                // Store the match result
                matched_pairs.push((i, j));
                clearing_prices.push(price);
                match_amounts.push(amount);
                match_valid.push(valid.clone());

                // For now, we track matches optimistically
                // In production, we'd use encrypted flags
                bid_matched[i] = true;
                ask_matched[j] = true;
                break;
            }
        }

        Ok(EncryptedBatchMatchResult {
            matched_pairs,
            clearing_prices,
            match_amounts,
            match_valid,
        })
    }
}

impl Default for BatchMatcher {
    fn default() -> Self {
        Self::new(100)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encryption::{KeyManager, PlaintextOrder, OrderSide};

    fn setup_keys() -> KeyManager {
        let mut km = KeyManager::new().unwrap();
        km.generate_keys().unwrap();
        km.set_server_key_global().unwrap();
        km
    }

    #[test]
    fn test_match_pair_crosses() {
        let km = setup_keys();
        let pk = km.get_client_key().unwrap();
        let ck = km.get_client_key().unwrap();

        // Create a bid at price 100, amount 50, min_output 45
        let bid = PlaintextOrder::new(
            OrderSide::Buy,
            100, 50, 45,
            "SOL".to_string(), "USDC".to_string(),
            "bidder".to_string(), 1704067200,
        );

        // Create an ask at price 95, amount 60, min_output 50
        let ask = PlaintextOrder::new(
            OrderSide::Sell,
            95, 60, 50,
            "SOL".to_string(), "USDC".to_string(),
            "asker".to_string(), 1704067200,
        );

        let enc_bid = bid.encrypt(&pk).unwrap();
        let enc_ask = ask.encrypt(&pk).unwrap();

        let (amount, price, valid) = BatchMatcher::match_pair(&enc_bid, &enc_ask);

        let dec_amount: u64 = amount.decrypt(&*ck);
        let dec_price: u64 = price.decrypt(&*ck);
        let dec_valid: bool = valid.decrypt(&*ck);

        assert!(dec_valid, "Orders should match");
        assert_eq!(dec_amount, 50, "Match amount should be min(50, 60)");
        assert_eq!(dec_price, 97, "Clearing price should be (100 + 95) / 2");
    }

    #[test]
    fn test_match_pair_no_cross() {
        let km = setup_keys();
        let pk = km.get_client_key().unwrap();
        let ck = km.get_client_key().unwrap();

        // Create a bid at price 90 (below ask)
        let bid = PlaintextOrder::new(
            OrderSide::Buy,
            90, 50, 45,
            "SOL".to_string(), "USDC".to_string(),
            "bidder".to_string(), 1704067200,
        );

        // Create an ask at price 95
        let ask = PlaintextOrder::new(
            OrderSide::Sell,
            95, 60, 50,
            "SOL".to_string(), "USDC".to_string(),
            "asker".to_string(), 1704067200,
        );

        let enc_bid = bid.encrypt(&pk).unwrap();
        let enc_ask = ask.encrypt(&pk).unwrap();

        let (amount, _, valid) = BatchMatcher::match_pair(&enc_bid, &enc_ask);

        let dec_amount: u64 = amount.decrypt(&*ck);
        let dec_valid: bool = valid.decrypt(&*ck);

        assert!(!dec_valid, "Orders should not match (bid < ask)");
        assert_eq!(dec_amount, 0, "Match amount should be 0 when no match");
    }

    #[test]
    fn test_match_pair_slippage_fail() {
        let km = setup_keys();
        let pk = km.get_client_key().unwrap();
        let ck = km.get_client_key().unwrap();

        // Create a bid with high min_output requirement
        let bid = PlaintextOrder::new(
            OrderSide::Buy,
            100, 50, 55, // min_output 55 > amount 50
            "SOL".to_string(), "USDC".to_string(),
            "bidder".to_string(), 1704067200,
        );

        let ask = PlaintextOrder::new(
            OrderSide::Sell,
            95, 40, 35,
            "SOL".to_string(), "USDC".to_string(),
            "asker".to_string(), 1704067200,
        );

        let enc_bid = bid.encrypt(&pk).unwrap();
        let enc_ask = ask.encrypt(&pk).unwrap();

        let (amount, _, valid) = BatchMatcher::match_pair(&enc_bid, &enc_ask);

        let dec_amount: u64 = amount.decrypt(&*ck);
        let dec_valid: bool = valid.decrypt(&*ck);

        assert!(!dec_valid, "Orders should not match (slippage fail)");
        assert_eq!(dec_amount, 0, "Match amount should be 0 when slippage fails");
    }

    #[test]
    fn test_batch_matching() {
        let km = setup_keys();
        let pk = km.get_client_key().unwrap();
        let ck = km.get_client_key().unwrap();

        // Create two bids
        let bid1 = PlaintextOrder::new(
            OrderSide::Buy,
            100, 50, 45,
            "SOL".to_string(), "USDC".to_string(),
            "bidder1".to_string(), 1704067200,
        );
        let bid2 = PlaintextOrder::new(
            OrderSide::Buy,
            98, 30, 25,
            "SOL".to_string(), "USDC".to_string(),
            "bidder2".to_string(), 1704067200,
        );

        // Create two asks
        let ask1 = PlaintextOrder::new(
            OrderSide::Sell,
            95, 60, 50,
            "SOL".to_string(), "USDC".to_string(),
            "asker1".to_string(), 1704067200,
        );
        let ask2 = PlaintextOrder::new(
            OrderSide::Sell,
            99, 40, 35,
            "SOL".to_string(), "USDC".to_string(),
            "asker2".to_string(), 1704067200,
        );

        let enc_bid1 = bid1.encrypt(&pk).unwrap();
        let enc_bid2 = bid2.encrypt(&pk).unwrap();
        let enc_ask1 = ask1.encrypt(&pk).unwrap();
        let enc_ask2 = ask2.encrypt(&pk).unwrap();

        let bids: Vec<&EncryptedOrder> = vec![&enc_bid1, &enc_bid2];
        let asks: Vec<&EncryptedOrder> = vec![&enc_ask1, &enc_ask2];

        let matcher = BatchMatcher::new(10);
        let result = matcher.match_batch(&bids, &asks).unwrap();

        let decrypted = result.decrypt(&*ck);

        // First bid (100) should match first ask (95)
        assert!(decrypted.matched_pairs.contains(&(0, 0)));

        // Verify match amounts and prices
        assert!(!decrypted.match_amounts.is_empty());
    }
}

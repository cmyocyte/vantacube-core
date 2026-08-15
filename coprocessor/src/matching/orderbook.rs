//! Encrypted Orderbook
//!
//! Stores encrypted orders and performs matching on ciphertexts using FHE.
//! Orders are grouped by trading pair for efficient matching.

use anyhow::{anyhow, Result};
use std::collections::HashMap;
use tfhe::{FheBool, FheUint64, ClientKey};
use tfhe::prelude::*;
use tracing::info;

use crate::encryption::order::EncryptedOrder;
use super::batch::BatchMatcher;

/// Match result containing encrypted values
pub struct MatchResult {
    /// Bid order ID
    pub bid_order_id: String,
    /// Ask order ID
    pub ask_order_id: String,
    /// Encrypted matched amount
    pub encrypted_amount: FheUint64,
    /// Encrypted clearing price
    pub encrypted_price: FheUint64,
    /// Encrypted validity flag
    pub is_valid: FheBool,
    /// Bid order's encrypted limit price (for MEV calculation)
    pub bid_limit_price: FheUint64,
    /// Ask order's encrypted limit price (for MEV calculation)
    pub ask_limit_price: FheUint64,
    /// Bid order's encrypted min output (for MEV calculation)
    pub bid_min_output: FheUint64,
    /// Ask order's encrypted min output (for MEV calculation)
    pub ask_min_output: FheUint64,
}

impl MatchResult {
    /// Decrypt the match result
    pub fn decrypt(&self, client_key: &ClientKey) -> DecryptedMatchResult {
        DecryptedMatchResult {
            bid_order_id: self.bid_order_id.clone(),
            ask_order_id: self.ask_order_id.clone(),
            amount: self.encrypted_amount.decrypt(client_key),
            price: self.encrypted_price.decrypt(client_key),
            is_valid: self.is_valid.decrypt(client_key),
            bid_limit_price: self.bid_limit_price.decrypt(client_key),
            ask_limit_price: self.ask_limit_price.decrypt(client_key),
            bid_min_output: self.bid_min_output.decrypt(client_key),
            ask_min_output: self.ask_min_output.decrypt(client_key),
        }
    }
}

/// Decrypted match result
#[derive(Debug, Clone)]
pub struct DecryptedMatchResult {
    pub bid_order_id: String,
    pub ask_order_id: String,
    pub amount: u64,
    pub price: u64,
    pub is_valid: bool,
    /// Bid order's limit price (for MEV calculation)
    pub bid_limit_price: u64,
    /// Ask order's limit price (for MEV calculation)
    pub ask_limit_price: u64,
    /// Bid order's min output (for MEV calculation)
    pub bid_min_output: u64,
    /// Ask order's min output (for MEV calculation)
    pub ask_min_output: u64,
}

/// Stored order entry
pub struct StoredOrder {
    /// Unique order identifier
    pub id: String,
    /// The encrypted order
    pub order: EncryptedOrder,
    /// Timestamp when order was added
    pub added_at: i64,
}

/// Encrypted orderbook managing orders for multiple trading pairs
///
/// Orders are indexed by trading pair (input_mint, output_mint) for
/// efficient matching. All sensitive order data remains encrypted.
pub struct EncryptedOrderbook {
    /// Orders indexed by ID
    orders: HashMap<String, StoredOrder>,
    /// Order IDs indexed by trading pair
    pair_index: HashMap<(String, String), Vec<String>>,
    /// Batch matcher for processing matches
    matcher: BatchMatcher,
}

impl EncryptedOrderbook {
    /// Create a new encrypted orderbook
    pub fn new() -> Self {
        Self {
            orders: HashMap::new(),
            pair_index: HashMap::new(),
            matcher: BatchMatcher::new(100),
        }
    }

    /// Create with custom batch size
    pub fn with_batch_size(max_batch_size: usize) -> Self {
        Self {
            orders: HashMap::new(),
            pair_index: HashMap::new(),
            matcher: BatchMatcher::new(max_batch_size),
        }
    }

    /// Add an encrypted order to the orderbook
    pub fn add_order(&mut self, id: String, order: EncryptedOrder) -> Result<()> {
        let input_mint = order.input_mint.clone();
        let output_mint = order.output_mint.clone();

        info!("Adding order {} to orderbook: {} -> {}", id, input_mint, output_mint);

        let stored = StoredOrder {
            id: id.clone(),
            order,
            added_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0),
        };

        // Add to pair index
        let pair_key = (input_mint.clone(), output_mint.clone());
        self.pair_index
            .entry(pair_key.clone())
            .or_default()
            .push(id.clone());

        info!("Order {} indexed under pair ({}, {})", id, input_mint, output_mint);

        // Add to main store
        self.orders.insert(id, stored);

        Ok(())
    }

    /// Remove an order from the orderbook
    pub fn remove_order(&mut self, id: &str) -> Result<EncryptedOrder> {
        let stored = self.orders.remove(id)
            .ok_or_else(|| anyhow!("Order not found: {}", id))?;

        // Remove from pair index
        let key = (stored.order.input_mint.clone(), stored.order.output_mint.clone());
        if let Some(ids) = self.pair_index.get_mut(&key) {
            ids.retain(|oid| oid != id);
            if ids.is_empty() {
                self.pair_index.remove(&key);
            }
        }

        Ok(stored.order)
    }

    /// Get an order by ID
    pub fn get_order(&self, id: &str) -> Option<&EncryptedOrder> {
        self.orders.get(id).map(|s| &s.order)
    }

    /// Match orders for a trading pair
    ///
    /// For pair (A, B), matches orders where:
    /// - Bids: users selling A to buy B (input_mint=A, output_mint=B)
    /// - Asks: users selling B to buy A (input_mint=B, output_mint=A)
    pub fn match_orders(
        &mut self,
        base_mint: &str,
        quote_mint: &str,
        current_time: i64,
    ) -> Result<Vec<MatchResult>> {
        info!("match_orders called: base={}, quote={}", base_mint, quote_mint);
        info!("Pair index has {} entries", self.pair_index.len());
        for (key, orders) in &self.pair_index {
            info!("  Pair ({}, {}): {} orders", key.0, key.1, orders.len());
        }

        // Bids: selling quote for base (e.g., selling USDC to buy SOL)
        let bid_key = (quote_mint.to_string(), base_mint.to_string());
        // Asks: selling base for quote (e.g., selling SOL to get USDC)
        let ask_key = (base_mint.to_string(), quote_mint.to_string());

        info!("Looking for bids with key: ({}, {})", bid_key.0, bid_key.1);
        info!("Looking for asks with key: ({}, {})", ask_key.0, ask_key.1);

        // Get order IDs, filtering expired orders
        let bid_ids: Vec<String> = self.pair_index
            .get(&bid_key)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|id| {
                self.orders.get(id)
                    .map(|s| !s.order.is_expired(current_time))
                    .unwrap_or(false)
            })
            .collect();

        let ask_ids: Vec<String> = self.pair_index
            .get(&ask_key)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|id| {
                self.orders.get(id)
                    .map(|s| !s.order.is_expired(current_time))
                    .unwrap_or(false)
            })
            .collect();

        info!("Found {} bids and {} asks", bid_ids.len(), ask_ids.len());

        if bid_ids.is_empty() || ask_ids.is_empty() {
            info!("Cannot match: need both bids and asks");
            return Ok(Vec::new());
        }

        // Collect order references
        let bids: Vec<&EncryptedOrder> = bid_ids.iter()
            .filter_map(|id| self.orders.get(id).map(|s| &s.order))
            .collect();

        let asks: Vec<&EncryptedOrder> = ask_ids.iter()
            .filter_map(|id| self.orders.get(id).map(|s| &s.order))
            .collect();

        // Perform batch matching
        let batch_result = self.matcher.match_batch(&bids, &asks)?;

        // Convert to match results
        let mut results = Vec::new();
        let mut matched_bid_ids = Vec::new();
        let mut matched_ask_ids = Vec::new();

        for (_i, ((bid_idx, ask_idx), (amount, (price, valid)))) in batch_result.matched_pairs.iter()
            .zip(batch_result.match_amounts.iter()
                .zip(batch_result.clearing_prices.iter()
                    .zip(batch_result.match_valid.iter())))
            .enumerate()
        {
            let bid_id = &bid_ids[*bid_idx];
            let ask_id = &ask_ids[*ask_idx];

            // Get the original orders to extract limit prices for MEV calculation
            let bid_order = &bids[*bid_idx];
            let ask_order = &asks[*ask_idx];

            results.push(MatchResult {
                bid_order_id: bid_id.clone(),
                ask_order_id: ask_id.clone(),
                encrypted_amount: amount.clone(),
                encrypted_price: price.clone(),
                is_valid: valid.clone(),
                // Capture limit prices from original orders for MEV calculation
                bid_limit_price: bid_order.encrypted_price.clone(),
                ask_limit_price: ask_order.encrypted_price.clone(),
                bid_min_output: bid_order.encrypted_min_output.clone(),
                ask_min_output: ask_order.encrypted_min_output.clone(),
            });

            // Track for removal (we'll decrypt validity later in production)
            // For now, optimistically mark as matched
            matched_bid_ids.push(bid_id.clone());
            matched_ask_ids.push(ask_id.clone());
        }

        // Remove matched orders
        for id in matched_bid_ids.iter().chain(matched_ask_ids.iter()) {
            let _ = self.remove_order(id);
        }

        Ok(results)
    }

    /// Get number of orders in the orderbook
    pub fn order_count(&self) -> usize {
        self.orders.len()
    }

    /// Get orders for a trading pair
    pub fn get_pair_orders(&self, input_mint: &str, output_mint: &str) -> Vec<&str> {
        let key = (input_mint.to_string(), output_mint.to_string());
        self.pair_index
            .get(&key)
            .map(|ids| ids.iter().map(|s| s.as_str()).collect())
            .unwrap_or_default()
    }

    /// Get all trading pairs with orders
    pub fn get_active_pairs(&self) -> Vec<(&str, &str)> {
        self.pair_index.keys()
            .map(|(a, b)| (a.as_str(), b.as_str()))
            .collect()
    }

    /// Remove expired orders
    pub fn cleanup_expired(&mut self, current_time: i64) -> usize {
        let expired_ids: Vec<String> = self.orders.iter()
            .filter(|(_, stored)| stored.order.is_expired(current_time))
            .map(|(id, _)| id.clone())
            .collect();

        let count = expired_ids.len();
        for id in expired_ids {
            let _ = self.remove_order(&id);
        }
        count
    }
}

impl Default for EncryptedOrderbook {
    fn default() -> Self {
        Self::new()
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
    fn test_add_remove_order() {
        let km = setup_keys();
        let pk = km.get_client_key().unwrap();

        let order = PlaintextOrder::new(
            OrderSide::Buy,
            100, 50, 45,
            "SOL".to_string(), "USDC".to_string(),
            "owner".to_string(), i64::MAX,
        );
        let encrypted = order.encrypt(&pk).unwrap();

        let mut orderbook = EncryptedOrderbook::new();

        // Add order
        orderbook.add_order("order1".to_string(), encrypted).unwrap();
        assert_eq!(orderbook.order_count(), 1);

        // Get order
        assert!(orderbook.get_order("order1").is_some());

        // Remove order
        orderbook.remove_order("order1").unwrap();
        assert_eq!(orderbook.order_count(), 0);
    }

    #[test]
    fn test_pair_indexing() {
        let km = setup_keys();
        let pk = km.get_client_key().unwrap();

        let order1 = PlaintextOrder::new(
            OrderSide::Buy, 100, 50, 45,
            "SOL".to_string(), "USDC".to_string(),
            "owner1".to_string(), i64::MAX,
        );
        let order2 = PlaintextOrder::new(
            OrderSide::Sell, 95, 60, 50,
            "USDC".to_string(), "SOL".to_string(),
            "owner2".to_string(), i64::MAX,
        );

        let enc1 = order1.encrypt(&pk).unwrap();
        let enc2 = order2.encrypt(&pk).unwrap();

        let mut orderbook = EncryptedOrderbook::new();
        orderbook.add_order("order1".to_string(), enc1).unwrap();
        orderbook.add_order("order2".to_string(), enc2).unwrap();

        let sol_usdc_orders = orderbook.get_pair_orders("SOL", "USDC");
        assert_eq!(sol_usdc_orders.len(), 1);

        let usdc_sol_orders = orderbook.get_pair_orders("USDC", "SOL");
        assert_eq!(usdc_sol_orders.len(), 1);
    }

    #[test]
    fn test_matching() {
        let km = setup_keys();
        let pk = km.get_client_key().unwrap();
        let ck = km.get_client_key().unwrap();

        // Bid: selling USDC to buy SOL at price 100
        let bid = PlaintextOrder::new(
            OrderSide::Buy, 100, 50, 45,
            "USDC".to_string(), "SOL".to_string(),
            "bidder".to_string(), i64::MAX,
        );

        // Ask: selling SOL to get USDC at price 95
        let ask = PlaintextOrder::new(
            OrderSide::Sell, 95, 60, 50,
            "SOL".to_string(), "USDC".to_string(),
            "asker".to_string(), i64::MAX,
        );

        let enc_bid = bid.encrypt(&pk).unwrap();
        let enc_ask = ask.encrypt(&pk).unwrap();

        let mut orderbook = EncryptedOrderbook::new();
        orderbook.add_order("bid1".to_string(), enc_bid).unwrap();
        orderbook.add_order("ask1".to_string(), enc_ask).unwrap();

        // Match SOL/USDC pair
        let matches = orderbook.match_orders("SOL", "USDC", 0).unwrap();

        assert_eq!(matches.len(), 1);

        let decrypted = matches[0].decrypt(&*ck);
        assert!(decrypted.is_valid);
        assert_eq!(decrypted.amount, 50);
        assert_eq!(decrypted.price, 97); // (100 + 95) / 2

        // Orders should be removed after matching
        assert_eq!(orderbook.order_count(), 0);
    }
}

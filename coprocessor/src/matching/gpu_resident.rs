//! GPU-Resident Encrypted Orderbook - Phase 2d Implementation
//!
//! This implementation stores actual tfhe FHE types (FheUint64, FheBool) which are
//! automatically GPU-resident when the GPU server key is active.
//!
//! Key insight from tfhe-rs:
//! - When `set_server_key(gpu_key)` is called, all FHE operations use GPU
//! - FheUint64 values are automatically kept on GPU between operations
//! - No explicit CUDA memory management needed - tfhe-rs handles it
//!
//! This eliminates the CPU↔GPU transfer overhead that dominated Phase 2 benchmarks.

use std::collections::HashMap;
use std::sync::RwLock;
use tfhe::{FheBool, FheUint64};
use tfhe::prelude::*;

use crate::encryption::order::EncryptedOrder;
use crate::matching::comparators::EncryptedComparators;

/// GPU-resident order storing actual FHE ciphertexts
///
/// When the GPU server key is active (via `set_server_key(gpu_key)`),
/// these FheUint64 values are automatically GPU-resident.
pub struct GpuResidentOrder {
    /// Order ID
    pub order_id: String,
    /// Encrypted side (Buy = true, Sell = false)
    pub encrypted_side: FheBool,
    /// Encrypted limit price
    pub encrypted_price: FheUint64,
    /// Encrypted amount
    pub encrypted_amount: FheUint64,
    /// Encrypted minimum output
    pub encrypted_min_output: FheUint64,
    /// Token being sold (public)
    pub input_mint: String,
    /// Token being bought (public)
    pub output_mint: String,
    /// Owner's public key (public, for settlement routing)
    pub owner: String,
    /// Whether order is still active
    pub active: bool,
}

impl GpuResidentOrder {
    /// Create from an EncryptedOrder
    ///
    /// The FHE values are cloned, which with GPU key active means they
    /// stay on GPU memory.
    pub fn from_encrypted_order(order_id: String, order: &EncryptedOrder) -> Self {
        Self {
            order_id,
            encrypted_side: order.encrypted_side.clone(),
            encrypted_price: order.encrypted_price.clone(),
            encrypted_amount: order.encrypted_amount.clone(),
            encrypted_min_output: order.encrypted_min_output.clone(),
            input_mint: order.input_mint.clone(),
            output_mint: order.output_mint.clone(),
            owner: order.owner.clone(),
            active: true,
        }
    }
}

/// Result of GPU-resident matching containing FHE ciphertexts
pub struct GpuResidentMatchResult {
    /// Bid order ID
    pub bid_order_id: String,
    /// Ask order ID
    pub ask_order_id: String,
    /// Encrypted match amount (GPU-resident)
    pub encrypted_amount: FheUint64,
    /// Encrypted clearing price (GPU-resident)
    pub encrypted_price: FheUint64,
    /// Encrypted validity flag (GPU-resident)
    pub is_valid: FheBool,
}

/// GPU-Resident Orderbook using actual tfhe types
///
/// This is the Phase 2d implementation that keeps ciphertexts on GPU.
/// All matching operations happen on GPU-resident FHE values.
pub struct TfheGpuOrderbook {
    /// Orders indexed by ID - contains actual FHE ciphertexts
    orders: RwLock<HashMap<String, GpuResidentOrder>>,
    /// Pair index for efficient lookup: (input_mint, output_mint) -> order_ids
    pair_index: RwLock<HashMap<(String, String), Vec<String>>>,
    /// Order counter for stats
    order_count: RwLock<usize>,
}

impl TfheGpuOrderbook {
    /// Create a new GPU-resident orderbook
    pub fn new() -> Self {
        Self {
            orders: RwLock::new(HashMap::new()),
            pair_index: RwLock::new(HashMap::new()),
            order_count: RwLock::new(0),
        }
    }

    /// Add an encrypted order to the GPU-resident orderbook
    ///
    /// The order's FHE ciphertexts are stored directly. With GPU key active,
    /// they remain on GPU memory.
    pub fn add_order(&self, order_id: String, order: &EncryptedOrder) -> Result<(), GpuResidentError> {
        let gpu_order = GpuResidentOrder::from_encrypted_order(order_id.clone(), order);

        let input_mint = gpu_order.input_mint.clone();
        let output_mint = gpu_order.output_mint.clone();

        // Add to orders map
        {
            let mut orders = self.orders.write().expect("orderbook lock poisoned");
            orders.insert(order_id.clone(), gpu_order);
        }

        // Add to pair index
        {
            let mut pair_index = self.pair_index.write().expect("orderbook lock poisoned");
            pair_index
                .entry((input_mint, output_mint))
                .or_default()
                .push(order_id);
        }

        // Update count
        {
            let mut count = self.order_count.write().expect("orderbook lock poisoned");
            *count += 1;
        }

        Ok(())
    }

    /// Match orders for a trading pair - all operations on GPU
    ///
    /// This performs FHE matching operations on GPU-resident ciphertexts.
    /// No CPU↔GPU transfer happens during matching.
    pub fn match_pair(
        &self,
        base_mint: &str,
        quote_mint: &str,
    ) -> Result<Vec<GpuResidentMatchResult>, GpuResidentError> {
        // Bids: want to buy base with quote (input=quote, output=base)
        let bid_key = (quote_mint.to_string(), base_mint.to_string());
        // Asks: want to sell base for quote (input=base, output=quote)
        let ask_key = (base_mint.to_string(), quote_mint.to_string());

        let pair_index = self.pair_index.read().expect("orderbook lock poisoned");
        let orders = self.orders.read().expect("orderbook lock poisoned");

        // Get active bids
        let bid_ids: Vec<&String> = pair_index
            .get(&bid_key)
            .map(|ids| ids.iter().collect())
            .unwrap_or_default();

        let bids: Vec<&GpuResidentOrder> = bid_ids
            .iter()
            .filter_map(|id| orders.get(*id))
            .filter(|o| o.active)
            .collect();

        // Get active asks
        let ask_ids: Vec<&String> = pair_index
            .get(&ask_key)
            .map(|ids| ids.iter().collect())
            .unwrap_or_default();

        let asks: Vec<&GpuResidentOrder> = ask_ids
            .iter()
            .filter_map(|id| orders.get(*id))
            .filter(|o| o.active)
            .collect();

        if bids.is_empty() || asks.is_empty() {
            return Ok(Vec::new());
        }

        // Perform GPU-resident matching
        self.execute_gpu_matching(&bids, &asks)
    }

    /// Execute matching entirely on GPU-resident ciphertexts
    ///
    /// All FHE operations here use GPU when GPU key is active.
    fn execute_gpu_matching(
        &self,
        bids: &[&GpuResidentOrder],
        asks: &[&GpuResidentOrder],
    ) -> Result<Vec<GpuResidentMatchResult>, GpuResidentError> {
        let mut results = Vec::new();

        for bid in bids {
            for ask in asks {
                // Skip self-matching (plaintext check - OK to do on CPU)
                if bid.owner == ask.owner {
                    continue;
                }

                // All these FHE operations happen on GPU when GPU key is active:

                // 1. Check price crossing: bid_price >= ask_price
                let prices_cross = EncryptedComparators::prices_cross(
                    &bid.encrypted_price,
                    &ask.encrypted_price,
                );

                // 2. Calculate match amount: min(bid_amount, ask_amount)
                let match_amount = EncryptedComparators::min(
                    &bid.encrypted_amount,
                    &ask.encrypted_amount,
                );

                // 3. Calculate clearing price: (bid_price + ask_price) / 2
                let price_sum = &bid.encrypted_price + &ask.encrypted_price;
                let clearing_price = &price_sum >> 1u8; // Divide by 2

                // 4. Conditionally set amount to 0 if no crossing
                let zero = &match_amount - &match_amount; // Encrypted 0
                let final_amount = prices_cross.if_then_else(&match_amount, &zero);

                results.push(GpuResidentMatchResult {
                    bid_order_id: bid.order_id.clone(),
                    ask_order_id: ask.order_id.clone(),
                    encrypted_amount: final_amount,
                    encrypted_price: clearing_price,
                    is_valid: prices_cross,
                });
            }
        }

        Ok(results)
    }

    /// Remove an order from the orderbook
    pub fn remove_order(&self, order_id: &str) -> Result<(), GpuResidentError> {
        let order = {
            let mut orders = self.orders.write().expect("orderbook lock poisoned");
            orders.remove(order_id)
        };

        if let Some(order) = order {
            // Remove from pair index
            let mut pair_index = self.pair_index.write().expect("orderbook lock poisoned");
            let key = (order.input_mint, order.output_mint);
            if let Some(ids) = pair_index.get_mut(&key) {
                ids.retain(|id| id != order_id);
            }

            // Update count
            let mut count = self.order_count.write().expect("orderbook lock poisoned");
            *count = count.saturating_sub(1);
        }

        Ok(())
    }

    /// Mark an order as inactive (filled/cancelled)
    pub fn deactivate_order(&self, order_id: &str) -> Result<(), GpuResidentError> {
        let mut orders = self.orders.write().expect("orderbook lock poisoned");
        if let Some(order) = orders.get_mut(order_id) {
            order.active = false;
            Ok(())
        } else {
            Err(GpuResidentError::OrderNotFound(order_id.to_string()))
        }
    }

    /// Get orderbook statistics
    pub fn stats(&self) -> GpuOrderbookStats {
        let orders = self.orders.read().expect("orderbook lock poisoned");
        let active_count = orders.values().filter(|o| o.active).count();

        GpuOrderbookStats {
            total_orders: orders.len(),
            active_orders: active_count,
        }
    }
}

impl Default for TfheGpuOrderbook {
    fn default() -> Self {
        Self::new()
    }
}

/// Statistics for the GPU-resident orderbook
#[derive(Debug, Clone)]
pub struct GpuOrderbookStats {
    pub total_orders: usize,
    pub active_orders: usize,
}

/// Errors for GPU-resident orderbook operations
#[derive(Debug)]
pub enum GpuResidentError {
    OrderNotFound(String),
    MatchingFailed(String),
}

impl std::fmt::Display for GpuResidentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OrderNotFound(id) => write!(f, "Order not found: {}", id),
            Self::MatchingFailed(msg) => write!(f, "Matching failed: {}", msg),
        }
    }
}

impl std::error::Error for GpuResidentError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encryption::keys::KeyManager;
    use crate::encryption::order::{PlaintextOrder, OrderSide};

    fn setup_keys() -> KeyManager {
        let mut km = KeyManager::new().unwrap();
        km.generate_keys().unwrap();
        km.set_server_key_global().unwrap();
        km
    }

    #[test]
    fn test_gpu_orderbook_creation() {
        let orderbook = TfheGpuOrderbook::new();
        let stats = orderbook.stats();
        assert_eq!(stats.total_orders, 0);
        assert_eq!(stats.active_orders, 0);
    }

    #[test]
    fn test_add_order() {
        let km = setup_keys();
        let client_key = km.get_client_key().unwrap();

        let order = PlaintextOrder::new(
            OrderSide::Buy,
            10000,
            50,
            45,
            "USDC".to_string(),
            "SOL".to_string(),
            "alice".to_string(),
            i64::MAX,
        );
        let encrypted = order.encrypt(&client_key).unwrap();

        let orderbook = TfheGpuOrderbook::new();
        orderbook.add_order("order1".to_string(), &encrypted).unwrap();

        let stats = orderbook.stats();
        assert_eq!(stats.total_orders, 1);
        assert_eq!(stats.active_orders, 1);
    }

    #[test]
    fn test_self_match_prevention() {
        let km = setup_keys();
        let client_key = km.get_client_key().unwrap();

        // Create bid and ask from same owner
        let bid = PlaintextOrder::new(
            OrderSide::Buy,
            10000,
            50,
            45,
            "USDC".to_string(),
            "SOL".to_string(),
            "alice".to_string(), // same owner
            i64::MAX,
        ).encrypt(&client_key).unwrap();

        let ask = PlaintextOrder::new(
            OrderSide::Sell,
            9000,
            50,
            45,
            "SOL".to_string(),
            "USDC".to_string(),
            "alice".to_string(), // same owner
            i64::MAX,
        ).encrypt(&client_key).unwrap();

        let orderbook = TfheGpuOrderbook::new();
        orderbook.add_order("bid1".to_string(), &bid).unwrap();
        orderbook.add_order("ask1".to_string(), &ask).unwrap();

        let matches = orderbook.match_pair("SOL", "USDC").unwrap();

        // Should have no valid matches (same owner)
        assert!(matches.is_empty());
    }

    #[test]
    fn test_matching_different_owners() {
        let km = setup_keys();
        let client_key = km.get_client_key().unwrap();

        // Create crossing orders from different owners
        let bid = PlaintextOrder::new(
            OrderSide::Buy,
            10000, // willing to pay up to 10000
            50,
            45,
            "USDC".to_string(),
            "SOL".to_string(),
            "alice".to_string(),
            i64::MAX,
        ).encrypt(&client_key).unwrap();

        let ask = PlaintextOrder::new(
            OrderSide::Sell,
            9000, // willing to sell at 9000
            50,
            45,
            "SOL".to_string(),
            "USDC".to_string(),
            "bob".to_string(), // different owner
            i64::MAX,
        ).encrypt(&client_key).unwrap();

        let orderbook = TfheGpuOrderbook::new();
        orderbook.add_order("bid1".to_string(), &bid).unwrap();
        orderbook.add_order("ask1".to_string(), &ask).unwrap();

        let matches = orderbook.match_pair("SOL", "USDC").unwrap();

        // Should have a match
        assert_eq!(matches.len(), 1);

        // Verify the match validity by decrypting
        let match_result = &matches[0];
        let is_valid: bool = match_result.is_valid.decrypt(&client_key);
        assert!(is_valid, "Crossing orders should produce valid match");

        // Verify the clearing price (should be (10000 + 9000) / 2 = 9500)
        let price: u64 = match_result.encrypted_price.decrypt(&client_key);
        assert_eq!(price, 9500);
    }

    #[test]
    fn test_non_crossing_orders() {
        let km = setup_keys();
        let client_key = km.get_client_key().unwrap();

        // Create non-crossing orders (bid below ask)
        let bid = PlaintextOrder::new(
            OrderSide::Buy,
            8000, // only willing to pay 8000
            50,
            45,
            "USDC".to_string(),
            "SOL".to_string(),
            "alice".to_string(),
            i64::MAX,
        ).encrypt(&client_key).unwrap();

        let ask = PlaintextOrder::new(
            OrderSide::Sell,
            9000, // wants at least 9000
            50,
            45,
            "SOL".to_string(),
            "USDC".to_string(),
            "bob".to_string(),
            i64::MAX,
        ).encrypt(&client_key).unwrap();

        let orderbook = TfheGpuOrderbook::new();
        orderbook.add_order("bid1".to_string(), &bid).unwrap();
        orderbook.add_order("ask1".to_string(), &ask).unwrap();

        let matches = orderbook.match_pair("SOL", "USDC").unwrap();

        // Match attempt exists but should be invalid
        assert_eq!(matches.len(), 1);

        let match_result = &matches[0];
        let is_valid: bool = match_result.is_valid.decrypt(&client_key);
        assert!(!is_valid, "Non-crossing orders should not be valid");

        // Amount should be 0 for invalid match
        let amount: u64 = match_result.encrypted_amount.decrypt(&client_key);
        assert_eq!(amount, 0);
    }
}

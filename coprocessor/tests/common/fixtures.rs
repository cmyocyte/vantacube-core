//! Test Fixtures
//!
//! Provides deterministic test data for integration testing.
//! All fixtures use a fixed seed for reproducibility.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Test order data (plaintext, for mock matching)
#[derive(Debug, Clone)]
pub struct TestOrder {
    pub id: String,
    pub input_mint: String,
    pub output_mint: String,
    pub owner: String,
    pub amount: u64,
    pub price: u64,
    pub is_bid: bool,
    pub expires_at: u64,
}

impl TestOrder {
    /// Create a test bid order
    pub fn bid(id: &str, amount: u64, price: u64) -> Self {
        Self {
            id: id.to_string(),
            input_mint: "USDC".to_string(),
            output_mint: "SOL".to_string(),
            owner: format!("owner_{}", id),
            amount,
            price,
            is_bid: true,
            expires_at: current_timestamp() + 3600, // 1 hour from now
        }
    }

    /// Create a test ask order
    /// Uses same pair as bid (USDC/SOL) so they're matched in the same orderbook
    pub fn ask(id: &str, amount: u64, price: u64) -> Self {
        Self {
            id: id.to_string(),
            input_mint: "USDC".to_string(),
            output_mint: "SOL".to_string(),
            owner: format!("owner_{}", id),
            amount,
            price,
            is_bid: false,
            expires_at: current_timestamp() + 3600,
        }
    }

    /// Create an expired order
    /// Uses same pair for both bids and asks
    pub fn expired(id: &str, is_bid: bool) -> Self {
        Self {
            id: id.to_string(),
            input_mint: "USDC".to_string(),
            output_mint: "SOL".to_string(),
            owner: format!("owner_{}", id),
            amount: 100,
            price: 100_000,
            is_bid,
            expires_at: current_timestamp() - 60, // Expired 1 minute ago
        }
    }

    /// Trading pair tuple
    pub fn pair(&self) -> (String, String) {
        (self.input_mint.clone(), self.output_mint.clone())
    }
}

/// Current Unix timestamp in seconds
pub fn current_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Test bucket configuration
#[derive(Debug, Clone)]
pub struct TestBucketConfig {
    pub reference_price: u64,
    pub tick_bps: u64,
    pub num_buckets: usize,
}

impl Default for TestBucketConfig {
    fn default() -> Self {
        Self {
            reference_price: 100_000, // $100.00
            tick_bps: 100,            // 1% tick size
            num_buckets: 128,
        }
    }
}

impl TestBucketConfig {
    /// Convert price to bucket index
    pub fn price_to_bucket(&self, price: u64) -> usize {
        let center = self.num_buckets / 2;
        let tick_size = self.reference_price * self.tick_bps / 10_000;

        if tick_size == 0 {
            return center;
        }

        let price_diff = price as i64 - self.reference_price as i64;
        let bucket_offset = price_diff / tick_size as i64;

        let bucket = center as i64 + bucket_offset;
        bucket.clamp(0, (self.num_buckets - 1) as i64) as usize
    }

    /// Convert bucket index to representative price
    pub fn bucket_to_price(&self, bucket: usize) -> u64 {
        let center = self.num_buckets / 2;
        let tick_size = self.reference_price * self.tick_bps / 10_000;

        let offset = bucket as i64 - center as i64;
        let price = self.reference_price as i64 + (offset * tick_size as i64);

        price.max(0) as u64
    }
}

/// Generate matching order pairs that will cross
pub fn generate_crossing_orders(count: usize) -> (Vec<TestOrder>, Vec<TestOrder>) {
    let mut bids = Vec::with_capacity(count);
    let mut asks = Vec::with_capacity(count);

    let base_price = 100_000u64; // $100.00

    for i in 0..count {
        // Bids at higher prices (willing to pay more)
        let bid_price = base_price + 1000 + (i as u64 * 100);
        bids.push(TestOrder::bid(&format!("bid_{}", i), 100 + (i as u64 * 10), bid_price));

        // Asks at lower prices (willing to accept less)
        let ask_price = base_price - 1000 + (i as u64 * 100);
        asks.push(TestOrder::ask(&format!("ask_{}", i), 100 + (i as u64 * 10), ask_price));
    }

    (bids, asks)
}

/// Generate non-crossing order pairs (no matches possible)
pub fn generate_non_crossing_orders(count: usize) -> (Vec<TestOrder>, Vec<TestOrder>) {
    let mut bids = Vec::with_capacity(count);
    let mut asks = Vec::with_capacity(count);

    let base_price = 100_000u64;

    for i in 0..count {
        // Bids at lower prices
        let bid_price = base_price - 5000 - (i as u64 * 100);
        bids.push(TestOrder::bid(&format!("bid_{}", i), 100, bid_price));

        // Asks at higher prices
        let ask_price = base_price + 5000 + (i as u64 * 100);
        asks.push(TestOrder::ask(&format!("ask_{}", i), 100, ask_price));
    }

    (bids, asks)
}

/// Generate orders for multi-pair testing
/// All orders for a pair use the same input/output mints regardless of bid/ask
pub fn generate_multi_pair_orders(pairs: &[(String, String)], orders_per_pair: usize) -> Vec<TestOrder> {
    let mut orders = Vec::new();
    let base_price = 100_000u64;

    for (idx, (input, output)) in pairs.iter().enumerate() {
        for i in 0..orders_per_pair {
            let is_bid = i % 2 == 0;
            // Bids at higher prices (willing to pay more), asks at lower prices
            let price = if is_bid {
                base_price + 500 + (i as u64 * 50)
            } else {
                base_price - 500 + (i as u64 * 50)
            };

            orders.push(TestOrder {
                id: format!("order_{}_{}", idx, i),
                input_mint: input.clone(),
                output_mint: output.clone(),
                owner: format!("owner_{}_{}", idx, i),
                amount: 100 + (i as u64 * 10),
                price,
                is_bid,
                expires_at: current_timestamp() + 3600,
            });
        }
    }

    orders
}

/// Batch window test configuration
#[derive(Debug, Clone)]
pub struct TestBatchConfig {
    /// Window duration
    pub window_duration: Duration,
    /// Maximum orders per batch
    pub max_batch_size: usize,
}

impl Default for TestBatchConfig {
    fn default() -> Self {
        Self {
            window_duration: Duration::from_millis(100),
            max_batch_size: 1000,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bid_order_creation() {
        let order = TestOrder::bid("test1", 100, 100_000);
        assert_eq!(order.id, "test1");
        assert!(order.is_bid);
        assert_eq!(order.amount, 100);
        assert_eq!(order.price, 100_000);
        assert!(order.expires_at > current_timestamp());
    }

    #[test]
    fn test_ask_order_creation() {
        let order = TestOrder::ask("test2", 200, 99_000);
        assert!(!order.is_bid);
        assert_eq!(order.amount, 200);
    }

    #[test]
    fn test_expired_order() {
        let order = TestOrder::expired("exp1", true);
        assert!(order.expires_at < current_timestamp());
    }

    #[test]
    fn test_bucket_config_roundtrip() {
        let config = TestBucketConfig::default();

        // Test center bucket
        let center_bucket = config.price_to_bucket(100_000);
        assert_eq!(center_bucket, 64);

        // Test price recovery
        let recovered = config.bucket_to_price(center_bucket);
        assert_eq!(recovered, 100_000);
    }

    #[test]
    fn test_crossing_orders_generated() {
        let (bids, asks) = generate_crossing_orders(10);
        assert_eq!(bids.len(), 10);
        assert_eq!(asks.len(), 10);

        // Verify bids have higher prices than asks (crossing)
        for (bid, ask) in bids.iter().zip(asks.iter()) {
            assert!(bid.price > ask.price, "Bid should be higher than ask for crossing");
        }
    }

    #[test]
    fn test_non_crossing_orders_generated() {
        let (bids, asks) = generate_non_crossing_orders(10);

        // Verify no crossings (all bids lower than all asks)
        for bid in &bids {
            for ask in &asks {
                assert!(bid.price < ask.price, "Bids should be lower than asks for non-crossing");
            }
        }
    }
}

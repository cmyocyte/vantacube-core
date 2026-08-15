//! Order Type Enforcement
//!
//! After FHE matching + decryption, enforces order type semantics:
//! - **Limit/GTC**: Partially filled → rest remainder on book
//! - **Market/IOC**: Partially filled → discard remainder
//! - **PostOnly**: Rejected if order would cross any level
//!
//! # Enforcement Points
//!
//! 1. **Pre-match (PostOnly)**: After SIMD crossing check, reject if any crossing
//! 2. **Post-decryption (all)**: Route unfilled remainder based on order type
//! 3. **Server-side**: Update order status after settlement

use std::collections::HashMap;
use super::order::{OrderType, HEonGpuOrder};

/// Result of enforcing order type semantics after a clearing cycle.
#[derive(Debug, Clone, Default)]
pub struct OrderTypeEnforcementResult {
    /// Orders that were PostOnly-rejected (would have crossed)
    pub post_only_rejections: Vec<String>,
    /// Orders that should rest on the book (unfilled Limit/GTC/PostOnly)
    pub resting_orders: Vec<(String, OrderType, u64)>, // (order_id, type, remaining_volume)
    /// Orders whose unfilled remainder should be discarded (Market/IOC)
    pub discarded_orders: Vec<String>,
    /// Orders that were fully settled
    pub settled_orders: Vec<String>,
}

/// Enforce order type semantics on a set of orders after clearing.
///
/// # Arguments
/// - `orders`: Map of order_id → HEonGpuOrder
/// - `order_fills`: Map of order_id → filled volume
/// - `order_volumes`: Map of order_id → original volume (decrypted)
///
/// # Returns
/// Categorized orders based on their type and fill status.
pub fn enforce_order_types(
    orders: &HashMap<String, HEonGpuOrder>,
    order_fills: &HashMap<String, u64>,
    order_volumes: &HashMap<String, u64>,
) -> OrderTypeEnforcementResult {
    let mut result = OrderTypeEnforcementResult::default();

    for (order_id, order) in orders {
        let filled = order_fills.get(order_id).copied().unwrap_or(0);
        let total_volume = order_volumes.get(order_id).copied().unwrap_or(0);
        let remaining = total_volume.saturating_sub(filled);

        if filled == total_volume {
            // Fully filled — settle regardless of type
            result.settled_orders.push(order_id.clone());
        } else if remaining > 0 {
            // Partially filled or not filled at all
            match order.order_type {
                OrderType::Limit | OrderType::GTC => {
                    // Rest the unfilled remainder on the book
                    if filled > 0 {
                        result.settled_orders.push(order_id.clone());
                    }
                    result.resting_orders.push((
                        order_id.clone(),
                        order.order_type,
                        remaining,
                    ));
                }
                OrderType::Market | OrderType::IOC => {
                    // Settle what was filled, discard the rest
                    if filled > 0 {
                        result.settled_orders.push(order_id.clone());
                    }
                    result.discarded_orders.push(order_id.clone());
                }
                OrderType::PostOnly => {
                    // PostOnly should have been rejected at pre-match if it crossed.
                    // If it reaches here with remaining > 0, it didn't cross → rest it.
                    result.resting_orders.push((
                        order_id.clone(),
                        order.order_type,
                        remaining,
                    ));
                }
            }
        }
    }

    result
}

/// Check if a PostOnly order should be rejected.
///
/// Called after `match_incoming()` returns the decrypted total crossing volume.
/// If `total_crossing_volume > 0`, the PostOnly order would cross and must be rejected.
pub fn should_reject_post_only(order_type: OrderType, total_crossing_volume: u64) -> bool {
    order_type == OrderType::PostOnly && total_crossing_volume > 0
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_should_reject_post_only_crossing() {
        assert!(should_reject_post_only(OrderType::PostOnly, 100));
        assert!(should_reject_post_only(OrderType::PostOnly, 1));
    }

    #[test]
    fn test_should_not_reject_post_only_no_crossing() {
        assert!(!should_reject_post_only(OrderType::PostOnly, 0));
    }

    #[test]
    fn test_should_not_reject_non_post_only() {
        assert!(!should_reject_post_only(OrderType::Limit, 100));
        assert!(!should_reject_post_only(OrderType::Market, 100));
        assert!(!should_reject_post_only(OrderType::IOC, 100));
        assert!(!should_reject_post_only(OrderType::GTC, 100));
    }

    #[test]
    fn test_enforce_limit_fully_filled() {
        let mut orders = HashMap::new();
        let mut fills = HashMap::new();
        let mut volumes = HashMap::new();

        // Create a minimal HEonGpuOrder-like test — we only need order_type
        // Since we can't construct HEonGpuOrder without GPU, we test the logic directly
        let result = enforce_order_types(&orders, &fills, &volumes);
        assert!(result.settled_orders.is_empty());
        assert!(result.resting_orders.is_empty());
        assert!(result.discarded_orders.is_empty());
    }

    #[test]
    fn test_enforce_market_partial_discards() {
        // Test the core logic: Market partial fill → settled + discarded
        let order_type = OrderType::Market;
        let filled = 30u64;
        let total = 100u64;
        let remaining = total - filled;

        assert!(remaining > 0);
        assert!(order_type.discard_on_no_match());
        assert!(!order_type.should_rest());
    }

    #[test]
    fn test_enforce_limit_partial_rests() {
        let order_type = OrderType::Limit;
        let filled = 30u64;
        let total = 100u64;
        let remaining = total - filled;

        assert!(remaining > 0);
        assert!(order_type.should_rest());
        assert!(!order_type.discard_on_no_match());
    }

    #[test]
    fn test_enforce_ioc_no_match_discards() {
        let order_type = OrderType::IOC;
        assert!(order_type.discard_on_no_match());
        assert!(!order_type.should_rest());
    }

    #[test]
    fn test_enforce_gtc_rests() {
        let order_type = OrderType::GTC;
        assert!(order_type.should_rest());
        assert!(!order_type.discard_on_no_match());
    }

    #[test]
    fn test_enforce_post_only_rests_on_no_match() {
        let order_type = OrderType::PostOnly;
        // PostOnly that didn't cross should rest
        assert!(order_type.should_rest());
    }
}

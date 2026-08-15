//! Order Type Definitions
//!
//! Re-exports `OrderType` from `heongpu::order` and adds matching-engine-specific
//! behavior wrappers. The canonical `OrderType` enum lives in `heongpu::order`
//! so that it's available regardless of feature flags.
//!
//! # Order Types
//!
//! | Type | Rests? | Partial Fill? | Description |
//! |------|--------|---------------|-------------|
//! | Limit | Yes (GTC) | Yes | Standard limit order, rests until filled/cancelled |
//! | Market | No | Yes | Fills immediately at best available, remainder discarded |
//! | IOC | No | Yes | Immediate-or-Cancel: fill what you can, cancel rest |
//! | PostOnly | Yes | No | Must rest on book, rejected if would cross |
//! | GTC | Yes | Yes | Good-til-Cancelled: explicit long-lived limit |

pub use crate::heongpu::order::OrderType;

/// Configuration for how an order type behaves during clearing.
#[derive(Debug, Clone)]
pub struct OrderTypeBehavior {
    /// The order type
    pub order_type: OrderType,
    /// Whether the order rests after no match
    pub rests: bool,
    /// Whether partial fills are allowed
    pub partial_fill: bool,
    /// Whether to discard on no match
    pub discard_on_no_match: bool,
    /// Whether the order must add liquidity
    pub must_add_liquidity: bool,
}

impl From<OrderType> for OrderTypeBehavior {
    fn from(order_type: OrderType) -> Self {
        Self {
            order_type,
            rests: order_type.should_rest(),
            partial_fill: order_type.allows_partial_fill(),
            discard_on_no_match: order_type.discard_on_no_match(),
            must_add_liquidity: matches!(order_type, OrderType::PostOnly),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_order_type_resting() {
        assert!(OrderType::Limit.should_rest());
        assert!(!OrderType::Market.should_rest());
        assert!(!OrderType::IOC.should_rest());
        assert!(OrderType::PostOnly.should_rest());
        assert!(OrderType::GTC.should_rest());
    }

    #[test]
    fn test_order_type_partial_fill() {
        assert!(OrderType::Limit.allows_partial_fill());
        assert!(OrderType::Market.allows_partial_fill());
        assert!(OrderType::IOC.allows_partial_fill());
        assert!(!OrderType::PostOnly.allows_partial_fill());
        assert!(OrderType::GTC.allows_partial_fill());
    }

    #[test]
    fn test_order_type_discard_on_no_match() {
        assert!(!OrderType::Limit.discard_on_no_match());
        assert!(OrderType::Market.discard_on_no_match());
        assert!(OrderType::IOC.discard_on_no_match());
        assert!(!OrderType::PostOnly.discard_on_no_match());
        assert!(!OrderType::GTC.discard_on_no_match());
    }

    #[test]
    fn test_order_type_u8_roundtrip() {
        for ot in [
            OrderType::Limit,
            OrderType::Market,
            OrderType::IOC,
            OrderType::PostOnly,
            OrderType::GTC,
        ] {
            assert_eq!(OrderType::from_u8(ot.to_u8()), Some(ot));
        }
        assert_eq!(OrderType::from_u8(255), None);
    }

    #[test]
    fn test_order_type_default() {
        assert_eq!(OrderType::default(), OrderType::Limit);
    }

    #[test]
    fn test_behavior_from_order_type() {
        let behavior = OrderTypeBehavior::from(OrderType::GTC);
        assert!(behavior.rests);
        assert!(behavior.partial_fill);
        assert!(!behavior.discard_on_no_match);
        assert!(!behavior.must_add_liquidity);
    }
}

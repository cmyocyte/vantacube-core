//! Volume Quantization for BSGS Accuracy
//!
//! The BSGS sign-extraction polynomial is exact for |diff| ≤ 15 (COMPARISON_POLY_N).
//! When cumulative bucket volumes exceed this range, the encrypted comparison
//! `cum_bids[i] >= cum_asks[i]` can produce wrong results due to polynomial
//! oscillation (Runge's phenomenon).
//!
//! This module provides volume quantization: scaling all order volumes so that
//! `max(total_bids, total_asks) ≤ BSGS_MAX_CUMULATIVE`, preserving relative
//! proportions while keeping all encrypted comparisons within the exact range.
//!
//! # Algorithm
//!
//! 1. Aggregate individual order volumes per bucket (bid/ask separately)
//! 2. Compute `max_side = max(sum(bid_buckets), sum(ask_buckets))`
//! 3. If `max_side ≤ BSGS_MAX_CUMULATIVE`, no scaling needed
//! 4. Otherwise, scale ALL bucket volumes by `BSGS_MAX_CUMULATIVE / max_side`
//!    using floor division to guarantee the budget constraint
//! 5. Record the scale factor so settlement can reverse-quantize matched volumes
//!
//! # Settlement Reversal
//!
//! The clearing engine determines the **clearing bucket** (which bucket the
//! cumulative curves cross at). This bucket index is exact regardless of
//! quantization since the relative ordering is preserved.
//!
//! Matched volume at the clearing bucket is quantized. To recover actual volume:
//! ```text
//! actual_matched = quantized_matched * original_max / BSGS_MAX_CUMULATIVE
//! ```
//! For precise settlement, use the original (unscaled) per-order encrypted amounts.

use super::comparison::COMPARISON_POLY_N;

/// Maximum cumulative volume on either side that guarantees BSGS accuracy.
///
/// Equal to `COMPARISON_POLY_N` (15). All comparisons `cum_bids[i] - cum_asks[i]`
/// will have |diff| ≤ this value after quantization.
pub const BSGS_MAX_CUMULATIVE: u64 = COMPARISON_POLY_N as u64;

/// A pending order waiting to be quantized and encrypted.
#[derive(Debug, Clone)]
pub struct PendingOrder {
    /// Price bucket index (0..num_buckets-1)
    pub bucket_idx: usize,
    /// Raw (unscaled) volume
    pub volume: u64,
    /// true = bid, false = ask
    pub is_bid: bool,
    /// Original order ID (for tracking)
    pub order_id: String,
}

/// Result of volume quantization.
#[derive(Debug, Clone)]
pub struct QuantizationResult {
    /// Quantized bid volumes per bucket (indexed by bucket)
    pub bid_buckets: Vec<u64>,
    /// Quantized ask volumes per bucket (indexed by bucket)
    pub ask_buckets: Vec<u64>,
    /// Original (unscaled) bid volumes per bucket
    pub original_bid_buckets: Vec<u64>,
    /// Original (unscaled) ask volumes per bucket
    pub original_ask_buckets: Vec<u64>,
    /// Scale factor applied: quantized = floor(original * scale_factor)
    /// For reversal: actual ≈ quantized / scale_factor
    pub scale_factor: f64,
    /// Whether scaling was applied
    pub was_scaled: bool,
    /// Total original bid volume
    pub bid_total_original: u64,
    /// Total original ask volume
    pub ask_total_original: u64,
    /// Total scaled bid volume
    pub bid_total_scaled: u64,
    /// Total scaled ask volume
    pub ask_total_scaled: u64,
}

impl QuantizationResult {
    /// Reverse-quantize a matched volume back to approximate original scale.
    ///
    /// Use this to convert the quantized clearing volume back to an estimate
    /// of the actual matched volume. For exact settlement, use the original
    /// per-order encrypted amounts instead.
    pub fn reverse_quantize(&self, quantized_volume: u64) -> u64 {
        if !self.was_scaled || self.scale_factor == 0.0 {
            return quantized_volume;
        }
        (quantized_volume as f64 / self.scale_factor).round() as u64
    }

    /// Compute the actual matched volume from the clearing bucket using
    /// original (unscaled) per-bucket volumes.
    ///
    /// This is more accurate than `reverse_quantize()` because it avoids
    /// rounding errors from the scale factor.
    pub fn actual_matched_volume(&self, clearing_bucket: usize) -> u64 {
        if clearing_bucket >= self.original_bid_buckets.len() {
            return 0;
        }
        // Actual cumulative bids at clearing bucket (prefix sum)
        let cum_bids: u64 = self.original_bid_buckets[..=clearing_bucket].iter().sum();
        // Actual cumulative asks at clearing bucket (suffix sum)
        let cum_asks: u64 = self.original_ask_buckets[clearing_bucket..].iter().sum();
        cum_bids.min(cum_asks)
    }
}

/// Quantize a batch of pending orders so cumulative volumes stay within
/// BSGS accuracy range.
///
/// # Arguments
/// * `orders` - Pending orders with raw volumes
/// * `num_buckets` - Total number of price buckets
///
/// # Returns
/// `QuantizationResult` with per-bucket scaled volumes ready for encryption.
pub fn quantize_order_batch(orders: &[PendingOrder], num_buckets: usize) -> QuantizationResult {
    // Step 1: Aggregate per-bucket volumes
    let mut bid_buckets = vec![0u64; num_buckets];
    let mut ask_buckets = vec![0u64; num_buckets];

    for order in orders {
        if order.bucket_idx < num_buckets {
            if order.is_bid {
                bid_buckets[order.bucket_idx] += order.volume;
            } else {
                ask_buckets[order.bucket_idx] += order.volume;
            }
        }
    }

    let bid_total: u64 = bid_buckets.iter().sum();
    let ask_total: u64 = ask_buckets.iter().sum();
    let max_cumulative = bid_total.max(ask_total);

    // Step 2: Check if scaling is needed
    if max_cumulative <= BSGS_MAX_CUMULATIVE {
        return QuantizationResult {
            original_bid_buckets: bid_buckets.clone(),
            original_ask_buckets: ask_buckets.clone(),
            bid_buckets,
            ask_buckets,
            scale_factor: 1.0,
            was_scaled: false,
            bid_total_original: bid_total,
            ask_total_original: ask_total,
            bid_total_scaled: bid_total,
            ask_total_scaled: ask_total,
        };
    }

    // Step 3: Independent scaling per side.
    //
    // Each side gets its own scale factor so that its total ≤ BSGS_MAX_CUMULATIVE.
    // This ensures the ge_bsgs crossing comparison works even when bid/ask totals
    // differ (e.g., 24 buys vs 25 sells due to a dropped HTTP request). With a
    // shared scale factor, floor division can make the smaller side permanently
    // below the larger side at every slot, causing the crossing to be missed.
    //
    // Independent scaling transforms the comparison from absolute volumes to
    // proportional curves. The crossing bucket is still correct because we
    // compare what fraction of each side has been accumulated. Settlement uses
    // original (unscaled) volumes via actual_matched_volume().
    let bid_scale = if bid_total > BSGS_MAX_CUMULATIVE {
        BSGS_MAX_CUMULATIVE as f64 / bid_total as f64
    } else {
        1.0
    };
    let ask_scale = if ask_total > BSGS_MAX_CUMULATIVE {
        BSGS_MAX_CUMULATIVE as f64 / ask_total as f64
    } else {
        1.0
    };
    // For reverse_quantize() compatibility, store the max-side scale
    let scale_factor = BSGS_MAX_CUMULATIVE as f64 / max_cumulative as f64;

    let original_bid_buckets = bid_buckets.clone();
    let original_ask_buckets = ask_buckets.clone();

    for v in bid_buckets.iter_mut() {
        if *v > 0 {
            *v = (*v as f64 * bid_scale).floor() as u64;
        }
    }

    for v in ask_buckets.iter_mut() {
        if *v > 0 {
            *v = (*v as f64 * ask_scale).floor() as u64;
        }
    }

    let bid_total_scaled: u64 = bid_buckets.iter().sum();
    let ask_total_scaled: u64 = ask_buckets.iter().sum();

    // Verify budget constraint (should always hold with floor, but check)
    debug_assert!(
        bid_total_scaled <= BSGS_MAX_CUMULATIVE,
        "bid scaled total {} exceeds budget {}", bid_total_scaled, BSGS_MAX_CUMULATIVE
    );
    debug_assert!(
        ask_total_scaled <= BSGS_MAX_CUMULATIVE,
        "ask scaled total {} exceeds budget {}", ask_total_scaled, BSGS_MAX_CUMULATIVE
    );

    QuantizationResult {
        bid_buckets,
        ask_buckets,
        original_bid_buckets,
        original_ask_buckets,
        scale_factor,
        was_scaled: true,
        bid_total_original: bid_total,
        ask_total_original: ask_total,
        bid_total_scaled,
        ask_total_scaled,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_no_scaling_needed() {
        let orders = vec![
            PendingOrder { bucket_idx: 60, volume: 3, is_bid: true, order_id: "b1".into() },
            PendingOrder { bucket_idx: 62, volume: 2, is_bid: true, order_id: "b2".into() },
            PendingOrder { bucket_idx: 64, volume: 4, is_bid: false, order_id: "a1".into() },
            PendingOrder { bucket_idx: 66, volume: 3, is_bid: false, order_id: "a2".into() },
        ];

        let result = quantize_order_batch(&orders, 128);

        assert!(!result.was_scaled);
        assert_eq!(result.scale_factor, 1.0);
        assert_eq!(result.bid_buckets[60], 3);
        assert_eq!(result.bid_buckets[62], 2);
        assert_eq!(result.ask_buckets[64], 4);
        assert_eq!(result.ask_buckets[66], 3);
        assert_eq!(result.bid_total_scaled, 5);
        assert_eq!(result.ask_total_scaled, 7);
    }

    #[test]
    fn test_scaling_applied() {
        // Total bid = 100 (bid_scale = 15/100 = 0.15)
        // Total ask = 80  (ask_scale = 15/80  = 0.1875)
        // Independent scaling: each side gets its own scale factor
        let orders = vec![
            PendingOrder { bucket_idx: 60, volume: 40, is_bid: true, order_id: "b1".into() },
            PendingOrder { bucket_idx: 62, volume: 60, is_bid: true, order_id: "b2".into() },
            PendingOrder { bucket_idx: 64, volume: 30, is_bid: false, order_id: "a1".into() },
            PendingOrder { bucket_idx: 66, volume: 50, is_bid: false, order_id: "a2".into() },
        ];

        let result = quantize_order_batch(&orders, 128);

        assert!(result.was_scaled);
        assert!(result.bid_total_scaled <= BSGS_MAX_CUMULATIVE);
        assert!(result.ask_total_scaled <= BSGS_MAX_CUMULATIVE);

        // Bid side: floor(40 * 0.15) = 6, floor(60 * 0.15) = 9
        assert_eq!(result.bid_buckets[60], 6);
        assert_eq!(result.bid_buckets[62], 9);
        assert_eq!(result.bid_total_scaled, 15);

        // Ask side: floor(30 * 0.1875) = 5, floor(50 * 0.1875) = 9
        assert_eq!(result.ask_buckets[64], 5);
        assert_eq!(result.ask_buckets[66], 9);
        assert_eq!(result.ask_total_scaled, 14); // 5 + 9
    }

    #[test]
    fn test_large_volumes() {
        // 10 orders with volume 1000 each on bid side = 10000 total
        let mut orders = Vec::new();
        for i in 0..10 {
            orders.push(PendingOrder {
                bucket_idx: 55 + i,
                volume: 1000,
                is_bid: true,
                order_id: format!("b{}", i),
            });
        }
        // 8 orders with volume 800 each on ask side = 6400 total
        for i in 0..8 {
            orders.push(PendingOrder {
                bucket_idx: 64 + i,
                volume: 800,
                is_bid: false,
                order_id: format!("a{}", i),
            });
        }

        let result = quantize_order_batch(&orders, 128);

        assert!(result.was_scaled);
        assert!(result.bid_total_scaled <= BSGS_MAX_CUMULATIVE);
        assert!(result.ask_total_scaled <= BSGS_MAX_CUMULATIVE);

        // scale = 15 / 10000 = 0.0015
        // Each bid bucket: floor(1000 * 0.0015) = floor(1.5) = 1
        for i in 0..10 {
            assert_eq!(result.bid_buckets[55 + i], 1);
        }
        assert_eq!(result.bid_total_scaled, 10);
    }

    #[test]
    fn test_budget_guarantee() {
        // Stress test: many orders with various volumes
        let mut orders = Vec::new();
        for i in 0..50 {
            orders.push(PendingOrder {
                bucket_idx: i % 128,
                volume: (i as u64 + 1) * 100,
                is_bid: i < 25,
                order_id: format!("o{}", i),
            });
        }

        let result = quantize_order_batch(&orders, 128);

        assert!(result.bid_total_scaled <= BSGS_MAX_CUMULATIVE,
            "bid total {} > {}", result.bid_total_scaled, BSGS_MAX_CUMULATIVE);
        assert!(result.ask_total_scaled <= BSGS_MAX_CUMULATIVE,
            "ask total {} > {}", result.ask_total_scaled, BSGS_MAX_CUMULATIVE);
    }

    #[test]
    fn test_reverse_quantize() {
        let orders = vec![
            PendingOrder { bucket_idx: 60, volume: 500, is_bid: true, order_id: "b1".into() },
            PendingOrder { bucket_idx: 64, volume: 500, is_bid: false, order_id: "a1".into() },
        ];

        let result = quantize_order_batch(&orders, 128);

        assert!(result.was_scaled);
        // scale = 15/500 = 0.03, floor(500 * 0.03) = 15
        assert_eq!(result.bid_total_scaled, 15);

        // Reverse quantize: 15 / 0.03 = 500
        let actual = result.reverse_quantize(15);
        assert_eq!(actual, 500);
    }

    #[test]
    fn test_actual_matched_volume() {
        let orders = vec![
            PendingOrder { bucket_idx: 60, volume: 300, is_bid: true, order_id: "b1".into() },
            PendingOrder { bucket_idx: 62, volume: 200, is_bid: true, order_id: "b2".into() },
            PendingOrder { bucket_idx: 63, volume: 250, is_bid: false, order_id: "a1".into() },
            PendingOrder { bucket_idx: 65, volume: 150, is_bid: false, order_id: "a2".into() },
        ];

        let result = quantize_order_batch(&orders, 128);

        // At clearing bucket 62:
        // cum_bids[0..=62] = 300 + 200 = 500
        // cum_asks[62..] = 250 + 150 = 400
        // matched = min(500, 400) = 400
        let actual = result.actual_matched_volume(62);
        assert_eq!(actual, 400);
    }

    #[test]
    fn test_order_aggregation() {
        // Multiple orders at the same bucket should aggregate
        let orders = vec![
            PendingOrder { bucket_idx: 60, volume: 10, is_bid: true, order_id: "b1".into() },
            PendingOrder { bucket_idx: 60, volume: 20, is_bid: true, order_id: "b2".into() },
            PendingOrder { bucket_idx: 60, volume: 30, is_bid: true, order_id: "b3".into() },
        ];

        let result = quantize_order_batch(&orders, 128);

        // All three aggregate at bucket 60
        assert_eq!(result.bid_buckets[60], 60); // 10+20+30, no scaling since 60 > 15 → wait
        // Total = 60 > 15, so scaling IS needed
        assert!(result.was_scaled);
        assert!(result.bid_total_scaled <= BSGS_MAX_CUMULATIVE);
        // floor(60 * 15/60) = 15
        assert_eq!(result.bid_buckets[60], 15);
    }

    #[test]
    fn test_empty_orders() {
        let result = quantize_order_batch(&[], 128);
        assert!(!result.was_scaled);
        assert_eq!(result.bid_total_original, 0);
        assert_eq!(result.ask_total_original, 0);
    }
}

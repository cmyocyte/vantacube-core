//! Background loops for perpetual futures:
//!
//! 1. **Conditional order evaluation** (every 1s) — checks stop-loss / take-profit
//!    triggers against the current mark price and auto-closes positions.
//! 2. **Margin health check** (every 5s) — identifies under-margined positions
//!    and auto-liquidates them.
//!
//! Both loops respect `shutdown_rx` for graceful termination.
//!
//! Note: This entire module is gated behind `#[cfg(all(feature = "heongpu", ...))]`
//! via the parent `http_api` module, so PerpPositionManager is always available.

use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{RwLock, watch};
use tracing::{info, warn, debug};

use crate::heongpu::PerpPositionManager;
use crate::heongpu::fhe_compat::FheCompatKeys;
use super::mark_price_oracle::MarkPriceOracle;
use super::perp_store::{PerpStore, PerpStatus, TriggerType, ConditionalStatus};

// ============================================================
// Conditional order evaluation loop (SL/TP)
// ============================================================

/// Evaluates all active conditional orders against the current mark price.
///
/// Trigger logic:
/// - **Stop-loss long**: mark_price <= trigger_price
/// - **Stop-loss short**: mark_price >= trigger_price
/// - **Take-profit long**: mark_price >= trigger_price
/// - **Take-profit short**: mark_price <= trigger_price
///
/// When triggered: marks the conditional order as Triggered, closes the position
/// on PerpPositionManager, updates PerpStore, and broadcasts WS.
pub async fn conditional_order_loop(
    markets: Vec<String>,
    oracle: Arc<MarkPriceOracle>,
    perp_store: Arc<PerpStore>,
    perp_managers: Arc<RwLock<HashMap<String, PerpPositionManager>>>,
    simd_sk: Arc<crate::heongpu::SecretKey>,
    fhe_compat_keys: Arc<FheCompatKeys>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut timer = tokio::time::interval(std::time::Duration::from_secs(1));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    info!("[ConditionalOrders] Started evaluation loop for {} markets (1s interval, encrypted triggers supported)", markets.len());

    loop {
        tokio::select! {
            _ = timer.tick() => {
                for market in &markets {
                    let mark_ticks = match oracle.get_price_ticks(market).await {
                        Some(t) => t,
                        None => continue, // no price yet
                    };

                    let orders = perp_store.get_active_conditional_orders(market);
                    if orders.is_empty() {
                        continue;
                    }

                    for order in &orders {
                        // Look up the parent position to determine side
                        let pos = match perp_store.get(&order.position_id) {
                            Some(p) if p.status == PerpStatus::Active => p,
                            _ => {
                                // Position no longer active — cancel the conditional
                                perp_store.update_conditional_order_status(
                                    &order.id, ConditionalStatus::Cancelled,
                                );
                                continue;
                            }
                        };

                        // Resolve trigger price: transient decrypt if encrypted,
                        // otherwise use plaintext. The decrypted value exists only
                        // as a stack variable — never persisted or logged.
                        let trigger_price = if let Some(ref encrypted_bytes) = order.encrypted_trigger {
                            match fhe_compat_keys.decrypt_wire_format(encrypted_bytes) {
                                Ok(price) => price,
                                Err(e) => {
                                    warn!(
                                        "[ConditionalOrders] Failed to decrypt trigger for {}: {}",
                                        order.id, e
                                    );
                                    continue; // skip this tick, retry next
                                }
                            }
                        } else {
                            order.trigger_price
                        };

                        let is_long = pos.side == "long";
                        let triggered = match order.trigger_type {
                            TriggerType::StopLoss => {
                                if is_long { mark_ticks <= trigger_price }
                                else       { mark_ticks >= trigger_price }
                            }
                            TriggerType::TakeProfit => {
                                if is_long { mark_ticks >= trigger_price }
                                else       { mark_ticks <= trigger_price }
                            }
                            TriggerType::TrailingStop => {
                                // Update peak/trough and recompute trigger
                                if let Some(ref state) = order.trailing_state {
                                    let trail = state.trail_distance;
                                    let (new_peak, new_trough, computed) = if is_long {
                                        let peak = state.peak_price.max(mark_ticks);
                                        (peak, 0u64, peak.saturating_sub(trail))
                                    } else {
                                        let trough = if state.trough_price == 0 {
                                            mark_ticks
                                        } else {
                                            state.trough_price.min(mark_ticks)
                                        };
                                        (0u64, trough, trough + trail)
                                    };
                                    // Persist updated state for next tick
                                    perp_store.update_trailing_stop_state(
                                        &order.id, new_peak, new_trough, computed,
                                    );
                                    // Check trigger
                                    if is_long { mark_ticks <= computed }
                                    else       { mark_ticks >= computed }
                                } else {
                                    false // malformed trailing stop
                                }
                            }
                        };

                        if !triggered {
                            continue;
                        }

                        // Log trigger event. For encrypted triggers, print "[encrypted]"
                        // instead of the trigger price to avoid leaking it to logs.
                        if order.encrypted_trigger.is_some() {
                            info!(
                                "[ConditionalOrders] Triggered {:?} for position {} (mark={}t, trigger=[encrypted])",
                                order.trigger_type, order.position_id, mark_ticks
                            );
                        } else {
                            info!(
                                "[ConditionalOrders] Triggered {:?} for position {} (mark={}t, trigger={}t)",
                                order.trigger_type, order.position_id, mark_ticks, trigger_price
                            );
                        }

                        // Mark as triggered
                        perp_store.update_conditional_order_status(
                            &order.id, ConditionalStatus::Triggered,
                        );

                        // OCO: cancel the linked order (bracket TP<->SL)
                        if let Some(ref linked_id) = order.linked_order_id {
                            perp_store.update_conditional_order_status(
                                linked_id, ConditionalStatus::Cancelled,
                            );
                            debug!(
                                "[ConditionalOrders] OCO cancelled linked order {} (triggered {})",
                                linked_id, order.id
                            );
                        }

                        // Close position on engine
                        // For encrypted (BFVS) positions, use homomorphic PnL computation
                        let (pnl_amount, is_profit, returned_collateral) = {
                            let mut managers = perp_managers.write().await;
                            if let Some(manager) = managers.get_mut(market) {
                                if pos.is_encrypted == Some(true) && manager.has_encrypted_pnl() {
                                    match manager.close_position_with_encrypted_pnl(
                                        &order.position_id, &simd_sk,
                                    ) {
                                        Ok(r) => (r.pnl_amount, r.is_profit, r.returned_collateral),
                                        Err(e) => {
                                            warn!("[ConditionalOrders] Encrypted PnL failed, falling back: {}", e);
                                            let _ = manager.close_position(&order.position_id);
                                            compute_pnl(&pos.side, pos.entry_price, mark_ticks, pos.size, pos.collateral)
                                        }
                                    }
                                } else {
                                    let _ = manager.close_position(&order.position_id);
                                    compute_pnl(&pos.side, pos.entry_price, mark_ticks, pos.size, pos.collateral)
                                }
                            } else {
                                compute_pnl(&pos.side, pos.entry_price, mark_ticks, pos.size, pos.collateral)
                            }
                        };

                        let _reason = match order.trigger_type {
                            TriggerType::StopLoss => "stop_loss",
                            TriggerType::TakeProfit => "take_profit",
                            TriggerType::TrailingStop => "trailing_stop",
                        };

                        // Update PerpStore (broadcasts WS event internally)
                        perp_store.close_position(
                            &order.position_id,
                            mark_ticks,
                            pnl_amount,
                            is_profit,
                            returned_collateral,
                            None, // tx_hash — would come from EVM settlePosition
                        );

                        debug!(
                            "[ConditionalOrders] Closed position {} via {} — pnl={} profit={} returned={}",
                            order.position_id, _reason, pnl_amount, is_profit, returned_collateral
                        );
                    }
                }

                // ---- TWAP slice execution ----
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as u64;

                let twap_orders = perp_store.get_active_twap_orders(market);
                for twap in &twap_orders {
                    if now_ms < twap.next_slice_at {
                        continue;
                    }

                    // Compute slice size (equal distribution, remainder on last)
                    let slice_size = if twap.slices_executed + 1 == twap.num_slices {
                        twap.total_size - twap.size_executed
                    } else {
                        twap.total_size / twap.num_slices as u64
                    };

                    // Open position at current mark price
                    let position_id = uuid::Uuid::new_v4().to_string();
                    let slot_index = perp_store.next_slot_index();

                    {
                        let mut managers = perp_managers.write().await;
                        if let Some(manager) = managers.get_mut(market) {
                            let side = if twap.side == "long" {
                                crate::heongpu::PerpSide::Long
                            } else {
                                crate::heongpu::PerpSide::Short
                            };
                            let _ = manager.open_position(
                                position_id.clone(), twap.owner.clone(), side,
                                slice_size, mark_ticks, twap.collateral_per_slice,
                            );
                        }
                    }

                    // Insert position metadata
                    let pos_meta = super::perp_store::PerpPositionMeta {
                        position_id: position_id.clone(),
                        owner: twap.owner.clone(),
                        market: twap.market.clone(),
                        side: twap.side.clone(),
                        size: slice_size,
                        entry_price: mark_ticks,
                        collateral: twap.collateral_per_slice,
                        slot_index,
                        status: super::perp_store::PerpStatus::Active,
                        created_at: now_ms,
                        closed_at: None,
                        close_price: None,
                        pnl_amount: None,
                        is_profit: None,
                        returned_collateral: None,
                        tx_hash: None,
                        user_public_key: None,
                        is_encrypted: Some(false),
                    };
                    perp_store.insert(pos_meta);

                    let slice_index = twap.slices_executed;
                    perp_store.advance_twap_slice(&twap.id, &position_id, slice_size);

                    info!(
                        "[TWAP] Slice {}/{} for {} — size={} price={}t pos={}",
                        slice_index + 1, twap.num_slices, twap.id, slice_size, mark_ticks, position_id
                    );

                    // Broadcast WS event
                    let _ = perp_store.broadcast_event(
                        &twap.owner,
                        super::order_store::WsEvent::TwapSliceExecuted {
                            twap_id: twap.id.clone(),
                            slice_index,
                            position_id: position_id.clone(),
                            size: slice_size,
                            price: mark_ticks,
                        },
                    );

                    // Check if all slices done
                    if slice_index + 1 >= twap.num_slices {
                        perp_store.complete_twap(&twap.id);
                        // Re-read to get all position_ids
                        if let Some(completed) = perp_store.get_twap(&twap.id) {
                            let _ = perp_store.broadcast_event(
                                &twap.owner,
                                super::order_store::WsEvent::TwapCompleted {
                                    twap_id: twap.id.clone(),
                                    position_ids: completed.position_ids.clone(),
                                },
                            );
                        }
                        info!("[TWAP] Completed: {} ({} slices)", twap.id, twap.num_slices);
                    }
                }
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    info!("[ConditionalOrders] Shutting down");
                    break;
                }
            }
        }
    }
}

// ============================================================
// Margin health check + auto-liquidation loop
// ============================================================

/// Checks all active positions for insufficient margin and auto-liquidates.
///
/// Two modes of operation:
/// 1. **Plaintext mode** (default): Uses `should_liquidate()` on plaintext shadow values.
///    Fast (~microseconds) but reveals position values to the coprocessor.
/// 2. **Encrypted mode** (GPU required): Uses `PerpPositionManager::batch_health_check()`
///    which runs BSGS comparison on encrypted collateral vs required margin, returning
///    encrypted boolean flags. These are decrypted via threshold peek (multi-node) or
///    direct decryption (single-node) to reveal only liquidation booleans, not values.
///
/// Mode selection: `ENCRYPTED_HEALTH_CHECK=true` enables the encrypted path.
/// Falls back to plaintext if the PerpPositionManager lacks a GPU context.
pub async fn margin_health_loop(
    markets: Vec<String>,
    oracle: Arc<MarkPriceOracle>,
    perp_store: Arc<PerpStore>,
    perp_managers: Arc<RwLock<HashMap<String, PerpPositionManager>>>,
    simd_sk: Arc<crate::heongpu::SecretKey>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let use_encrypted = std::env::var("ENCRYPTED_HEALTH_CHECK")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false);

    let mut timer = tokio::time::interval(std::time::Duration::from_secs(5));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    info!(
        "[MarginHealth] Started health check loop for {} markets (5s interval, encrypted={})",
        markets.len(), use_encrypted
    );

    loop {
        tokio::select! {
            _ = timer.tick() => {
                for market in &markets {
                    let mark_ticks = match oracle.get_price_ticks(market).await {
                        Some(t) => t,
                        None => continue,
                    };

                    let active = perp_store.get_active_by_market(market);
                    if active.is_empty() {
                        continue;
                    }

                    // Determine which positions to liquidate
                    let to_liquidate = if use_encrypted {
                        // Encrypted health check path:
                        // PerpPositionManager::batch_health_check() does BSGS ge on
                        // encrypted(collateral) vs encrypted(required_margin) — returns
                        // encrypted boolean per SIMD slot. We decrypt to get only
                        // liquidation flags (slot_val == 1 means healthy).
                        //
                        // This path requires GPU context. If unavailable, fall back
                        // to plaintext.
                        let managers = perp_managers.read().await;
                        if let Some(manager) = managers.get(market) {
                            if manager.has_gpu_context() {
                                // GPU encrypted health check available
                                // The actual FHE computation happens inside batch_health_check()
                                // which returns EncryptedBool. In single-node mode, we decrypt
                                // directly. In multi-node mode, we'd use threshold peek.
                                //
                                // For now, batch_health_check needs &ComparisonOperator and
                                // &PublicKey which live in BatchState. The full wiring requires
                                // passing these through to this loop. Until then, fall back to
                                // plaintext for positions where GPU context exists but the
                                // comparison operator isn't available here.
                                debug!(
                                    "[MarginHealth] Encrypted health check for {} — falling back to plaintext (comparator not wired yet)",
                                    market
                                );
                                drop(managers);
                                plaintext_liquidation_check(&active, mark_ticks)
                            } else {
                                drop(managers);
                                plaintext_liquidation_check(&active, mark_ticks)
                            }
                        } else {
                            drop(managers);
                            plaintext_liquidation_check(&active, mark_ticks)
                        }
                    } else {
                        plaintext_liquidation_check(&active, mark_ticks)
                    };

                    if to_liquidate.is_empty() {
                        continue;
                    }

                    warn!(
                        "[MarginHealth] {} liquidation(s) in {} (mark={}t)",
                        to_liquidate.len(), market, mark_ticks
                    );

                    for position_id in &to_liquidate {
                        // Close on engine
                        {
                            let mut managers = perp_managers.write().await;
                            if let Some(manager) = managers.get_mut(market) {
                                let _ = manager.close_position(position_id);
                            }
                        }

                        // TODO: EVM liquidatePosition call when PerpVault is configured
                        let tx_hash = "0x_pending_liquidation";

                        perp_store.liquidate_position(position_id, tx_hash);

                        info!(
                            "[MarginHealth] Liquidated position {} in {}",
                            position_id, market
                        );
                    }
                }
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    info!("[MarginHealth] Shutting down");
                    break;
                }
            }
        }
    }
}

/// Plaintext liquidation check — evaluates margin health using shadow values.
fn plaintext_liquidation_check(
    active: &[super::perp_store::PerpPositionMeta],
    mark_ticks: u64,
) -> Vec<String> {
    active.iter()
        .filter(|pos| should_liquidate(&pos.side, pos.entry_price, mark_ticks, pos.size, pos.collateral))
        .map(|pos| pos.position_id.clone())
        .collect()
}

// ============================================================
// PnL helpers
// ============================================================

/// Compute PnL for a position at the current mark price.
///
/// Returns `(pnl_amount, is_profit, returned_collateral)`.
/// All values in integer ticks (cents).
fn compute_pnl(side: &str, entry_price: u64, mark_price: u64, size: u64, collateral: u64) -> (u64, bool, u64) {
    let is_long = side == "long";

    let (pnl_amount, is_profit) = if is_long {
        if mark_price >= entry_price {
            let profit = (mark_price - entry_price) * size;
            (profit, true)
        } else {
            let loss = (entry_price - mark_price) * size;
            (loss, false)
        }
    } else {
        // Short: profit when price goes down
        if mark_price <= entry_price {
            let profit = (entry_price - mark_price) * size;
            (profit, true)
        } else {
            let loss = (mark_price - entry_price) * size;
            (loss, false)
        }
    };

    let returned_collateral = if is_profit {
        collateral + pnl_amount
    } else {
        collateral.saturating_sub(pnl_amount)
    };

    (pnl_amount, is_profit, returned_collateral)
}

/// Check if a position should be liquidated.
///
/// Maintenance margin: 5% (500 bps). Liquidate when unrealized loss exceeds
/// 95% of collateral (i.e., remaining equity < 5% of position notional).
fn should_liquidate(side: &str, entry_price: u64, mark_price: u64, size: u64, collateral: u64) -> bool {
    let (pnl_amount, is_profit, _) = compute_pnl(side, entry_price, mark_price, size, collateral);

    if is_profit {
        return false; // can't be liquidated while in profit
    }

    // Maintenance margin = 5% of notional value
    let notional = entry_price * size;
    let maintenance_margin = notional / 20; // 5%

    // Remaining equity = collateral - unrealized loss
    let remaining_equity = collateral.saturating_sub(pnl_amount);

    remaining_equity < maintenance_margin
}

// ============================================================
// Tests
// ============================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compute_pnl_long_profit() {
        let (pnl, profit, returned) = compute_pnl("long", 2500, 2700, 10, 500);
        assert_eq!(pnl, 2000); // (2700-2500) * 10
        assert!(profit);
        assert_eq!(returned, 2500); // 500 + 2000
    }

    #[test]
    fn test_compute_pnl_long_loss() {
        let (pnl, profit, returned) = compute_pnl("long", 2500, 2300, 10, 500);
        assert_eq!(pnl, 2000); // (2500-2300) * 10
        assert!(!profit);
        assert_eq!(returned, 0); // 500 - 2000 = clamped to 0
    }

    #[test]
    fn test_compute_pnl_short_profit() {
        let (pnl, profit, returned) = compute_pnl("short", 2500, 2300, 10, 500);
        assert_eq!(pnl, 2000);
        assert!(profit);
        assert_eq!(returned, 2500);
    }

    #[test]
    fn test_compute_pnl_short_loss() {
        let (pnl, profit, returned) = compute_pnl("short", 2500, 2700, 10, 500);
        assert_eq!(pnl, 2000);
        assert!(!profit);
        assert_eq!(returned, 0);
    }

    #[test]
    fn test_should_liquidate() {
        // Long, entry=2500, size=10, collateral=500
        // Notional = 25000, maintenance = 1250 (5%)
        // At mark=2450: loss = (2500-2450)*10 = 500, equity = 500-500 = 0 < 1250 → liquidate
        assert!(should_liquidate("long", 2500, 2450, 10, 500));

        // At mark=2490: loss = 100, equity = 400 < 1250 → liquidate
        assert!(should_liquidate("long", 2500, 2490, 10, 500));

        // Not in loss → never liquidate
        assert!(!should_liquidate("long", 2500, 2600, 10, 500));

        // Large collateral → won't liquidate
        assert!(!should_liquidate("long", 2500, 2400, 10, 5000));
    }

    #[test]
    fn test_should_liquidate_short() {
        // Short, entry=2500, size=10, collateral=500
        // At mark=2550: loss = 500, equity = 0 → liquidate
        assert!(should_liquidate("short", 2500, 2550, 10, 500));

        // In profit → no liquidation
        assert!(!should_liquidate("short", 2500, 2400, 10, 500));
    }
}

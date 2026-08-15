//! Async Settlement Pipeline
//!
//! Non-blocking settlement queue with background flush task.
//! The clearing loop calls `queue()` (nanoseconds, mpsc send),
//! and a separate tokio task batches and submits settlements to VantaVault.
//!
//! Graceful degradation: if `VANTA_VAULT_ADDRESS` or `COPROCESSOR_PRIVATE_KEY`
//! are not set, the pipeline is disabled and matching continues without settlement.

use alloy::primitives::Address;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{mpsc, watch};
use tracing::{error, info, warn};

use super::client::EvmClient;
use super::settlement::SettlementSubmitter;
use super::types::{SettlementData, BalanceDelta, DeltaBatch};

/// A pending settlement entry, built from clearing results.
#[derive(Debug, Clone)]
pub struct PendingSettlement {
    /// Unique settlement ID (SHA-256 of match components)
    pub settlement_id: [u8; 32],
    /// Buyer address
    pub user_a: Address,
    /// Seller address
    pub user_b: Address,
    /// Token A (base token of the pair)
    pub token_a: Address,
    /// Token B (quote token of the pair)
    pub token_b: Address,
    /// Amount of token A exchanged
    pub amount_a: u64,
    /// Amount of token B exchanged
    pub amount_b: u64,
    /// Order IDs involved (for status updates)
    pub order_ids: Vec<String>,
    /// Match ID (for tracking)
    pub match_id: String,
}

/// Trait for order status callbacks used by the settlement pipeline.
///
/// This decouples `settlement_pipeline` (in the lib crate) from `OrderStore`
/// (defined in `main.rs`'s `http_api` module).
pub trait SettlementOrderCallbacks: Send + Sync + 'static {
    /// Mark orders as "settling" (queued for on-chain settlement).
    fn mark_settling(&self, order_id: &str);
    /// Record a successful settlement with the transaction hash.
    fn record_settlement(&self, order_id: &str, tx_hash: &str);
    /// Mark orders as "failed" after settlement failure.
    fn mark_failed(&self, order_id: &str);
}

/// Configuration for the settlement pipeline.
#[derive(Debug, Clone)]
pub struct SettlementPipelineConfig {
    /// Max settlements per batch (default: 50)
    pub max_batch_size: usize,
    /// Flush interval in milliseconds (default: 5000)
    pub flush_interval_ms: u64,
    /// Use delta settlement (Level 1 privacy) instead of per-trade settlement
    pub use_delta_settlement: bool,
}

impl Default for SettlementPipelineConfig {
    fn default() -> Self {
        Self {
            max_batch_size: 50,
            flush_interval_ms: 5000,
            use_delta_settlement: false,
        }
    }
}

impl SettlementPipelineConfig {
    /// Read configuration from environment variables.
    pub fn from_env() -> Self {
        Self {
            max_batch_size: std::env::var("SETTLEMENT_BUFFER_SIZE")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(50),
            flush_interval_ms: std::env::var("SETTLEMENT_FLUSH_INTERVAL_MS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(5000),
            use_delta_settlement: std::env::var("USE_DELTA_SETTLEMENT")
                .map(|v| v == "true" || v == "1")
                .unwrap_or(false),
        }
    }
}

/// Non-blocking settlement pipeline.
///
/// The clearing loop calls `queue()` which pushes to an mpsc channel (nanoseconds).
/// A background task drains the channel, batches settlements, and submits to VantaVault.
pub struct SettlementPipeline {
    tx: mpsc::UnboundedSender<PendingSettlement>,
    enabled: bool,
}

impl SettlementPipeline {
    /// Create the pipeline and spawn the background flush task.
    ///
    /// Returns `None` if EVM settlement is not configured (graceful degradation).
    pub fn try_new<C: SettlementOrderCallbacks>(
        callbacks: Arc<C>,
        config: SettlementPipelineConfig,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Option<(Self, tokio::task::JoinHandle<()>)> {
        // Try to initialize EVM config
        let evm_config = match super::config::EvmConfig::from_env() {
            Ok(cfg) => cfg,
            Err(e) => {
                warn!("Settlement pipeline disabled: {}", e);
                return None;
            }
        };

        if evm_config.vault_address == Address::ZERO {
            warn!("Settlement pipeline disabled: VANTA_VAULT_ADDRESS is zero");
            return None;
        }
        if evm_config.private_key.is_none() {
            warn!("Settlement pipeline disabled: COPROCESSOR_PRIVATE_KEY not set");
            return None;
        }

        let (tx, rx) = mpsc::unbounded_channel();

        let handle = tokio::spawn(Self::flush_loop(
            rx,
            evm_config,
            callbacks,
            config,
            shutdown_rx,
        ));

        Some((Self { tx, enabled: true }, handle))
    }

    /// Queue a settlement (non-blocking, called from clearing loop).
    pub fn queue(&self, settlement: PendingSettlement) {
        if !self.enabled {
            return;
        }
        if let Err(e) = self.tx.send(settlement) {
            error!("Settlement queue send failed: {}", e);
        }
    }

    /// Create a disabled pipeline (for when EVM is not configured).
    pub fn disabled() -> Self {
        let (tx, _rx) = mpsc::unbounded_channel();
        Self { tx, enabled: false }
    }

    /// Whether the pipeline is enabled.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Background task: drain channel, batch, submit to VantaVault.
    async fn flush_loop<C: SettlementOrderCallbacks>(
        mut rx: mpsc::UnboundedReceiver<PendingSettlement>,
        evm_config: super::config::EvmConfig,
        callbacks: Arc<C>,
        config: SettlementPipelineConfig,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        // Connect to EVM
        let evm_client = match EvmClient::new(evm_config).await {
            Ok(c) => Arc::new(c),
            Err(e) => {
                error!("Settlement pipeline: EVM client init failed: {}", e);
                return;
            }
        };

        let flush_interval = std::time::Duration::from_millis(config.flush_interval_ms);
        let mut buffer: Vec<PendingSettlement> = Vec::new();
        let mut flush_timer = tokio::time::interval(flush_interval);

        let use_deltas = config.use_delta_settlement;
        info!(
            "Settlement pipeline started (batch_size={}, flush_interval={}ms, delta_mode={})",
            config.max_batch_size, config.flush_interval_ms, use_deltas
        );

        loop {
            tokio::select! {
                // Receive new settlements from clearing loop
                entry = rx.recv() => {
                    match entry {
                        Some(settlement) => {
                            // Update order statuses to Settling
                            for oid in &settlement.order_ids {
                                callbacks.mark_settling(oid);
                            }
                            buffer.push(settlement);

                            // Flush if buffer is full
                            if buffer.len() >= config.max_batch_size {
                                Self::flush_batch(
                                    &mut buffer,
                                    &evm_client,
                                    &callbacks,
                                    config.max_batch_size,
                                    use_deltas,
                                ).await;
                            }
                        }
                        None => {
                            // Channel closed
                            break;
                        }
                    }
                }

                // Periodic flush
                _ = flush_timer.tick() => {
                    if !buffer.is_empty() {
                        Self::flush_batch(
                            &mut buffer,
                            &evm_client,
                            &callbacks,
                            config.max_batch_size,
                            use_deltas,
                        ).await;
                    }
                }

                // Shutdown signal
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        if !buffer.is_empty() {
                            info!(
                                "Settlement pipeline: flushing {} remaining before shutdown",
                                buffer.len()
                            );
                            Self::flush_batch(
                                &mut buffer,
                                &evm_client,
                                &callbacks,
                                config.max_batch_size,
                                use_deltas,
                            ).await;
                        }
                        info!("Settlement pipeline shut down");
                        break;
                    }
                }
            }
        }
    }

    /// Flush a batch of pending settlements to VantaVault.
    async fn flush_batch<C: SettlementOrderCallbacks>(
        buffer: &mut Vec<PendingSettlement>,
        evm_client: &Arc<EvmClient>,
        callbacks: &Arc<C>,
        max_batch_size: usize,
        use_delta_settlement: bool,
    ) {
        let batch: Vec<PendingSettlement> = buffer.drain(..).collect();
        let count = batch.len();
        info!("Settlement pipeline: flushing {} settlement(s)", count);

        let submitter = SettlementSubmitter::new(evm_client.clone(), max_batch_size);

        if use_delta_settlement {
            // Level 1 Privacy: Compute net deltas per (user, token) — no counterparty linkage
            let delta_batch = Self::compute_deltas(&batch);
            info!(
                "Delta settlement: {} trades → {} net deltas",
                count,
                delta_batch.deltas.len()
            );

            match submitter.submit_deltas(delta_batch).await {
                Ok(result) => {
                    let tx_hash_hex = hex::encode(result.tx_hash);
                    info!(
                        "Delta batch confirmed: tx={}, block={}, gas={}, deltas={}",
                        tx_hash_hex, result.block_number, result.gas_used, result.settlements_count
                    );
                    for entry in &batch {
                        for oid in &entry.order_ids {
                            callbacks.record_settlement(oid, &tx_hash_hex);
                        }
                    }
                }
                Err(e) => {
                    error!("Delta settlement failed: {}", e);
                    for entry in &batch {
                        for oid in &entry.order_ids {
                            callbacks.mark_failed(oid);
                        }
                    }
                }
            }
        } else {
            // Legacy per-trade settlement
            let settlement_data: Vec<SettlementData> = batch
                .iter()
                .map(|p| {
                    SettlementData::new(
                        p.settlement_id,
                        p.user_a,
                        p.user_b,
                        p.token_a,
                        p.token_b,
                        p.amount_a,
                        p.amount_b,
                    )
                })
                .collect();

            match submitter.submit_batch(settlement_data).await {
                Ok(result) => {
                    let tx_hash_hex = hex::encode(result.tx_hash);
                    info!(
                        "Settlement batch confirmed: tx={}, block={}, gas={}, count={}",
                        tx_hash_hex, result.block_number, result.gas_used, result.settlements_count
                    );
                    for entry in &batch {
                        for oid in &entry.order_ids {
                            callbacks.record_settlement(oid, &tx_hash_hex);
                        }
                    }
                }
                Err(e) => {
                    warn!("Settlement batch failed ({}), falling back to individual submissions", e);

                    for entry in &batch {
                        let data = SettlementData::new(
                            entry.settlement_id,
                            entry.user_a,
                            entry.user_b,
                            entry.token_a,
                            entry.token_b,
                            entry.amount_a,
                            entry.amount_b,
                        );
                        match submitter.submit_single(data).await {
                            Ok(result) => {
                                let tx_hash_hex = hex::encode(result.tx_hash);
                                for oid in &entry.order_ids {
                                    callbacks.record_settlement(oid, &tx_hash_hex);
                                }
                            }
                            Err(e2) => {
                                error!(
                                    "Individual settlement failed for {}: {}",
                                    entry.match_id, e2
                                );
                                for oid in &entry.order_ids {
                                    callbacks.mark_failed(oid);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /// Compute net balance deltas from a batch of per-trade settlements.
    ///
    /// For each trade: userA sends amountA of tokenA, receives amountB of tokenB.
    ///                 userB sends amountB of tokenB, receives amountA of tokenA.
    ///
    /// Output: per-(user, token) net delta. No counterparty information.
    fn compute_deltas(settlements: &[PendingSettlement]) -> DeltaBatch {
        let mut delta_map: HashMap<(Address, Address), i128> = HashMap::new();

        for s in settlements {
            // userA: -amountA of tokenA, +amountB of tokenB
            *delta_map.entry((s.user_a, s.token_a)).or_default() -= s.amount_a as i128;
            *delta_map.entry((s.user_a, s.token_b)).or_default() += s.amount_b as i128;

            // userB: -amountB of tokenB, +amountA of tokenA
            *delta_map.entry((s.user_b, s.token_b)).or_default() -= s.amount_b as i128;
            *delta_map.entry((s.user_b, s.token_a)).or_default() += s.amount_a as i128;
        }

        // Filter out zero deltas
        let deltas: Vec<BalanceDelta> = delta_map
            .into_iter()
            .filter(|(_, delta)| *delta != 0)
            .map(|((user, token), delta)| BalanceDelta { user, token, delta })
            .collect();

        // Generate batch ID from all settlement IDs
        let mut hasher = Sha256::new();
        hasher.update(b"delta_batch:");
        for s in settlements {
            hasher.update(&s.settlement_id);
        }
        let hash = hasher.finalize();
        let mut batch_id = [0u8; 32];
        batch_id.copy_from_slice(&hash);

        DeltaBatch {
            batch_id,
            deltas,
        }
    }
}

/// Generate a deterministic settlement ID from match components.
pub fn compute_settlement_id(match_id: &str, user_a: &str, user_b: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(match_id.as_bytes());
    hasher.update(b":");
    hasher.update(user_a.as_bytes());
    hasher.update(b":");
    hasher.update(user_b.as_bytes());
    let result = hasher.finalize();
    let mut id = [0u8; 32];
    id.copy_from_slice(&result);
    id
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compute_settlement_id_deterministic() {
        let id1 = compute_settlement_id("match_1_order_a", "0xAlice", "0xBob");
        let id2 = compute_settlement_id("match_1_order_a", "0xAlice", "0xBob");
        assert_eq!(id1, id2);
    }

    #[test]
    fn test_compute_settlement_id_unique() {
        let id1 = compute_settlement_id("match_1_order_a", "0xAlice", "0xBob");
        let id2 = compute_settlement_id("match_2_order_a", "0xAlice", "0xBob");
        assert_ne!(id1, id2);
    }

    #[test]
    fn test_config_defaults() {
        let config = SettlementPipelineConfig::default();
        assert_eq!(config.max_batch_size, 50);
        assert_eq!(config.flush_interval_ms, 5000);
    }

    #[test]
    fn test_compute_deltas_basic() {
        // Alice buys 100 HYPE for 2000 USDC from Bob
        let token_a = Address::from([0xAA; 20]); // USDC
        let token_b = Address::from([0xBB; 20]); // HYPE
        let alice = Address::from([0x01; 20]);
        let bob = Address::from([0x02; 20]);

        let settlements = vec![PendingSettlement {
            settlement_id: [1u8; 32],
            user_a: alice,
            user_b: bob,
            token_a,
            token_b,
            amount_a: 2000,
            amount_b: 100,
            order_ids: vec![],
            match_id: "m1".into(),
        }];

        let batch = SettlementPipeline::compute_deltas(&settlements);
        assert_eq!(batch.deltas.len(), 4); // Alice USDC-, Alice HYPE+, Bob USDC+, Bob HYPE-

        let mut map: HashMap<(Address, Address), i128> = HashMap::new();
        for d in &batch.deltas {
            map.insert((d.user, d.token), d.delta);
        }

        assert_eq!(map[&(alice, token_a)], -2000); // Alice -2000 USDC
        assert_eq!(map[&(alice, token_b)], 100);    // Alice +100 HYPE
        assert_eq!(map[&(bob, token_a)], 2000);     // Bob +2000 USDC
        assert_eq!(map[&(bob, token_b)], -100);     // Bob -100 HYPE
    }

    #[test]
    fn test_compute_deltas_netting() {
        // Alice buys from Bob AND Charlie — net deltas collapse
        let usdc = Address::from([0xAA; 20]);
        let hype = Address::from([0xBB; 20]);
        let alice = Address::from([0x01; 20]);
        let bob = Address::from([0x02; 20]);
        let charlie = Address::from([0x03; 20]);

        let settlements = vec![
            PendingSettlement {
                settlement_id: [1u8; 32],
                user_a: alice, user_b: bob,
                token_a: usdc, token_b: hype,
                amount_a: 500, amount_b: 100,
                order_ids: vec![], match_id: "m1".into(),
            },
            PendingSettlement {
                settlement_id: [2u8; 32],
                user_a: alice, user_b: charlie,
                token_a: usdc, token_b: hype,
                amount_a: 250, amount_b: 50,
                order_ids: vec![], match_id: "m2".into(),
            },
        ];

        let batch = SettlementPipeline::compute_deltas(&settlements);

        let mut map: HashMap<(Address, Address), i128> = HashMap::new();
        for d in &batch.deltas {
            map.insert((d.user, d.token), d.delta);
        }

        // Alice's trades are netted: -500-250 = -750 USDC, +100+50 = +150 HYPE
        assert_eq!(map[&(alice, usdc)], -750);
        assert_eq!(map[&(alice, hype)], 150);
        // Bob and Charlie are independent
        assert_eq!(map[&(bob, usdc)], 500);
        assert_eq!(map[&(bob, hype)], -100);
        assert_eq!(map[&(charlie, usdc)], 250);
        assert_eq!(map[&(charlie, hype)], -50);
    }

    #[test]
    fn test_disabled_pipeline() {
        let pipeline = SettlementPipeline::disabled();
        assert!(!pipeline.is_enabled());
        // queue() should not panic on disabled pipeline
        pipeline.queue(PendingSettlement {
            settlement_id: [0u8; 32],
            user_a: Address::ZERO,
            user_b: Address::ZERO,
            token_a: Address::ZERO,
            token_b: Address::ZERO,
            amount_a: 0,
            amount_b: 0,
            order_ids: vec![],
            match_id: String::new(),
        });
    }
}

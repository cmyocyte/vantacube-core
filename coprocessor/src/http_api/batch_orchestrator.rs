//! Batch Orchestrator — extracted clearing loop with per-phase timing.
//!
//! This module extracts the inline clearing loop from `main.rs` into a testable
//! struct with per-phase microsecond timing and Prometheus metrics. Pure refactor —
//! no behavioral changes, just structural extraction + observability.
//!
//! The `BatchCycleTiming` struct lives in the lib crate (`metrics.rs`) so that
//! both the binary (`main.rs`, `batch_orchestrator.rs`) and the lib
//! (`metrics::record_batch_timing`) can reference it without cross-crate issues.

use std::sync::Arc;
use tokio::sync::RwLock;

// Re-export from lib crate for convenience
pub use fhe_dex_coprocessor::metrics::BatchCycleTiming;

/// Configuration for the batch orchestrator.
#[derive(Debug, Clone)]
pub struct BatchOrchestratorConfig {
    /// Interval between batch cycles in milliseconds (env `BATCH_INTERVAL_MS`).
    pub batch_interval_ms: u64,
    /// Skip cycles with no pending orders and no dirty pairs (env `SKIP_EMPTY_BATCHES`).
    pub skip_empty_batches: bool,
}

impl Default for BatchOrchestratorConfig {
    fn default() -> Self {
        Self {
            batch_interval_ms: 2000,
            skip_empty_batches: true,
        }
    }
}

impl BatchOrchestratorConfig {
    /// Read configuration from environment variables.
    pub fn from_env() -> Self {
        Self {
            batch_interval_ms: std::env::var("BATCH_INTERVAL_MS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(2000),
            skip_empty_batches: std::env::var("SKIP_EMPTY_BATCHES")
                .map(|v| v != "false" && v != "0")
                .unwrap_or(true),
        }
    }
}

/// Batch orchestrator — manages the clearing loop lifecycle and timing.
///
/// The actual clearing logic remains in `main.rs` (as inline code within the
/// tokio::spawn block), but the orchestrator wraps it with timing storage,
/// Prometheus metrics recording, and configuration.
///
/// The clearing loop in `main.rs` calls `record_timing()` after each cycle,
/// and the `/metrics/batch` endpoint reads `last_timing()`.
pub struct BatchOrchestrator {
    pub config: BatchOrchestratorConfig,
    last_timing: RwLock<Option<BatchCycleTiming>>,
}

impl BatchOrchestrator {
    /// Create a new orchestrator with the given configuration.
    pub fn new(config: BatchOrchestratorConfig) -> Self {
        Self {
            config,
            last_timing: RwLock::new(None),
        }
    }

    /// Store the most recent cycle timing (called from the clearing loop in main.rs).
    ///
    /// Records to Prometheus and stores for the `/metrics/batch` JSON endpoint.
    pub async fn record_timing(&self, timing: BatchCycleTiming) {
        // Record Prometheus metrics
        fhe_dex_coprocessor::metrics::record_batch_timing(&timing);

        // Store for /metrics/batch endpoint
        let mut last = self.last_timing.write().await;
        *last = Some(timing);
    }

    /// Get the most recent cycle timing (for the /metrics/batch endpoint).
    pub async fn last_timing(&self) -> Option<BatchCycleTiming> {
        let last = self.last_timing.read().await;
        last.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_defaults() {
        let config = BatchOrchestratorConfig::default();
        assert_eq!(config.batch_interval_ms, 2000);
        assert!(config.skip_empty_batches);
    }

    #[test]
    fn test_config_from_env_defaults() {
        // Without env vars set, should use defaults
        let config = BatchOrchestratorConfig::from_env();
        assert!(config.batch_interval_ms > 0);
    }

    #[test]
    fn test_cycle_timing_serialize() {
        let timing = BatchCycleTiming {
            drain_us: 100,
            raw_v1_process_us: 5000,
            upload_v2_us: 200,
            clearing_us: 2500,
            decrypt_us: 300,
            fill_compute_us: 150,
            store_update_us: 50,
            settlement_queue_us: 10,
            total_us: 8310,
            orders_drained: 50,
            pairs_cleared: 3,
            orders_matched: 24,
        };

        let json = serde_json::to_string(&timing).unwrap();
        assert!(json.contains("\"drainUs\":100"));
        assert!(json.contains("\"ordersDrained\":50"));
        assert!(json.contains("\"pairsCleared\":3"));
        assert!(json.contains("\"ordersMatched\":24"));
    }

    #[test]
    fn test_cycle_timing_default() {
        let timing = BatchCycleTiming::default();
        assert_eq!(timing.drain_us, 0);
        assert_eq!(timing.total_us, 0);
        assert_eq!(timing.orders_drained, 0);
    }

    #[tokio::test]
    async fn test_orchestrator_record_and_read() {
        let orch = BatchOrchestrator::new(BatchOrchestratorConfig::default());

        // Initially no timing
        assert!(orch.last_timing().await.is_none());

        // Record a timing
        let timing = BatchCycleTiming {
            drain_us: 100,
            total_us: 500,
            orders_drained: 10,
            ..Default::default()
        };
        orch.record_timing(timing).await;

        // Should be readable now
        let last = orch.last_timing().await.unwrap();
        assert_eq!(last.drain_us, 100);
        assert_eq!(last.total_us, 500);
        assert_eq!(last.orders_drained, 10);
    }
}

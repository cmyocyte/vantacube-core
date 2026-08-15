//! Health Check Module
//!
//! Provides health status tracking for the FHE DEX Coprocessor.
//! Supports both readiness (can accept traffic) and liveness (is running) checks.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Health status for the coprocessor service
pub struct HealthStatus {
    /// Whether the service is ready to accept requests
    ready: AtomicBool,
    /// Whether FHE keys are initialized
    fhe_keys_ready: AtomicBool,
    /// Whether GPU is available (if applicable)
    gpu_available: AtomicBool,
    /// Timestamp of last successful clearing (ms since epoch)
    last_clearing_ms: AtomicU64,
    /// Number of pending orders
    pending_orders: AtomicU64,
    /// Number of clearings executed
    clearings_executed: AtomicU64,
    /// Service start time (ms since epoch)
    start_time_ms: AtomicU64,
    /// Liveness timeout in milliseconds (default 60s)
    liveness_timeout_ms: AtomicU64,
}

impl Default for HealthStatus {
    fn default() -> Self {
        Self::new()
    }
}

impl HealthStatus {
    /// Create a new health status tracker
    pub fn new() -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        Self {
            ready: AtomicBool::new(false),
            fhe_keys_ready: AtomicBool::new(false),
            gpu_available: AtomicBool::new(false),
            last_clearing_ms: AtomicU64::new(now), // Initialize to now
            pending_orders: AtomicU64::new(0),
            clearings_executed: AtomicU64::new(0),
            start_time_ms: AtomicU64::new(now),
            liveness_timeout_ms: AtomicU64::new(60_000), // 60 seconds default
        }
    }

    /// Check if the service is ready to accept requests
    ///
    /// Ready means:
    /// - FHE keys are initialized
    /// - GPU is available (if GPU feature is enabled)
    pub fn is_ready(&self) -> bool {
        let fhe_ready = self.fhe_keys_ready.load(Ordering::Relaxed);
        let gpu_ready = self.gpu_available.load(Ordering::Relaxed);

        // In non-GPU mode, we don't require GPU
        fhe_ready && (gpu_ready || !cfg!(feature = "heongpu"))
    }

    /// Check if the service is alive (responsive)
    ///
    /// Live means:
    /// - Either a clearing happened recently, OR
    /// - There are no pending orders (nothing to clear)
    pub fn is_live(&self) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        let last_clearing = self.last_clearing_ms.load(Ordering::Relaxed);
        let timeout = self.liveness_timeout_ms.load(Ordering::Relaxed);
        let pending = self.pending_orders.load(Ordering::Relaxed);

        // Live if:
        // 1. Clearing happened within timeout, OR
        // 2. No pending orders (nothing to process)
        (now - last_clearing < timeout) || pending == 0
    }

    /// Mark service as ready
    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Relaxed);
    }

    /// Mark FHE keys as ready
    pub fn set_fhe_keys_ready(&self, ready: bool) {
        self.fhe_keys_ready.store(ready, Ordering::Relaxed);
    }

    /// Mark GPU as available
    pub fn set_gpu_available(&self, available: bool) {
        self.gpu_available.store(available, Ordering::Relaxed);
    }

    /// Record a successful clearing
    pub fn record_clearing(&self) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        self.last_clearing_ms.store(now, Ordering::Relaxed);
        self.clearings_executed.fetch_add(1, Ordering::Relaxed);
    }

    /// Update pending order count
    pub fn set_pending_orders(&self, count: u64) {
        self.pending_orders.store(count, Ordering::Relaxed);
    }

    /// Increment pending order count
    pub fn increment_pending_orders(&self) {
        self.pending_orders.fetch_add(1, Ordering::Relaxed);
    }

    /// Decrement pending order count
    pub fn decrement_pending_orders(&self, count: u64) {
        self.pending_orders.fetch_sub(count, Ordering::Relaxed);
    }

    /// Set liveness timeout
    pub fn set_liveness_timeout(&self, timeout: Duration) {
        self.liveness_timeout_ms.store(timeout.as_millis() as u64, Ordering::Relaxed);
    }

    /// Get uptime in seconds
    pub fn uptime_secs(&self) -> u64 {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let start = self.start_time_ms.load(Ordering::Relaxed);
        (now - start) / 1000
    }

    /// Get detailed health status as JSON
    pub fn to_json(&self) -> serde_json::Value {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let last_clearing = self.last_clearing_ms.load(Ordering::Relaxed);

        serde_json::json!({
            "ready": self.is_ready(),
            "live": self.is_live(),
            "fhe_keys_ready": self.fhe_keys_ready.load(Ordering::Relaxed),
            "gpu_available": self.gpu_available.load(Ordering::Relaxed),
            "pending_orders": self.pending_orders.load(Ordering::Relaxed),
            "clearings_executed": self.clearings_executed.load(Ordering::Relaxed),
            "last_clearing_ago_ms": now.saturating_sub(last_clearing),
            "uptime_secs": self.uptime_secs(),
            "version": env!("CARGO_PKG_VERSION"),
        })
    }

    /// Get a summary string for logging
    pub fn summary(&self) -> String {
        format!(
            "ready={}, live={}, pending={}, clearings={}",
            self.is_ready(),
            self.is_live(),
            self.pending_orders.load(Ordering::Relaxed),
            self.clearings_executed.load(Ordering::Relaxed),
        )
    }
}

/// Health check response for gRPC
#[derive(Debug, Clone)]
pub struct HealthCheckResponse {
    pub healthy: bool,
    pub ready: bool,
    pub live: bool,
    pub version: String,
    pub details: String,
}

impl From<&HealthStatus> for HealthCheckResponse {
    fn from(status: &HealthStatus) -> Self {
        Self {
            healthy: status.is_ready() && status.is_live(),
            ready: status.is_ready(),
            live: status.is_live(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            details: status.to_json().to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_health_status_new() {
        let health = HealthStatus::new();

        // Initially not ready (FHE keys not initialized)
        assert!(!health.is_ready());

        // Initially live (no pending orders)
        assert!(health.is_live());
    }

    #[test]
    fn test_readiness() {
        let health = HealthStatus::new();

        // Not ready without FHE keys
        assert!(!health.is_ready());

        // Ready with FHE keys (GPU not required in test)
        health.set_fhe_keys_ready(true);

        #[cfg(not(feature = "heongpu"))]
        assert!(health.is_ready());

        // With GPU feature, also need GPU available
        #[cfg(feature = "heongpu")]
        {
            assert!(!health.is_ready());
            health.set_gpu_available(true);
            assert!(health.is_ready());
        }
    }

    #[test]
    fn test_liveness() {
        let health = HealthStatus::new();

        // Set a short timeout for testing
        health.set_liveness_timeout(Duration::from_millis(100));

        // Live with no pending orders
        assert!(health.is_live());

        // Add pending orders
        health.set_pending_orders(10);

        // Still live (just recorded clearing on creation)
        assert!(health.is_live());

        // After timeout with pending orders, would not be live
        // (We can't easily test this without waiting)
    }

    #[test]
    fn test_clearing_recording() {
        let health = HealthStatus::new();

        health.record_clearing();
        health.record_clearing();

        assert_eq!(health.clearings_executed.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn test_pending_orders() {
        let health = HealthStatus::new();

        health.increment_pending_orders();
        health.increment_pending_orders();
        assert_eq!(health.pending_orders.load(Ordering::Relaxed), 2);

        health.decrement_pending_orders(1);
        assert_eq!(health.pending_orders.load(Ordering::Relaxed), 1);

        health.set_pending_orders(100);
        assert_eq!(health.pending_orders.load(Ordering::Relaxed), 100);
    }

    #[test]
    fn test_json_output() {
        let health = HealthStatus::new();
        health.set_fhe_keys_ready(true);
        health.set_gpu_available(true);
        health.set_pending_orders(5);
        health.record_clearing();

        let json = health.to_json();

        assert!(json.get("ready").is_some());
        assert!(json.get("live").is_some());
        assert!(json.get("pending_orders").is_some());
        assert_eq!(json["pending_orders"], 5);
        assert!(json.get("version").is_some());
    }
}

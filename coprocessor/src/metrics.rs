//! Prometheus Metrics for FHE DEX Coprocessor
//!
//! Provides instrumentation for monitoring the coprocessor service.
//! Metrics are exposed via HTTP endpoint for Prometheus scraping.

use lazy_static::lazy_static;
use prometheus::{
    Counter, CounterVec, Gauge, GaugeVec, Histogram, HistogramOpts, HistogramVec,
    IntCounter, IntCounterVec, IntGauge, IntGaugeVec,
    Opts, Registry,
    register_counter, register_counter_vec,
    register_gauge, register_gauge_vec,
    register_histogram, register_histogram_vec,
    register_int_counter, register_int_counter_vec,
    register_int_gauge, register_int_gauge_vec,
};
use std::time::Instant;

lazy_static! {
    // =========================================================================
    // Order Metrics
    // =========================================================================

    /// Total orders submitted
    pub static ref ORDERS_SUBMITTED: IntCounter = register_int_counter!(
        "fhe_dex_orders_submitted_total",
        "Total number of orders submitted to the coprocessor"
    ).expect("failed to register prometheus metric");

    /// Orders by status
    pub static ref ORDERS_BY_STATUS: IntCounterVec = register_int_counter_vec!(
        "fhe_dex_orders_by_status_total",
        "Orders by final status",
        &["status"]  // pending, matched, unmatched, cancelled, expired
    ).expect("failed to register prometheus metric");

    /// Orders by trading pair
    pub static ref ORDERS_BY_PAIR: IntCounterVec = register_int_counter_vec!(
        "fhe_dex_orders_by_pair_total",
        "Orders by trading pair",
        &["input_mint", "output_mint"]
    ).expect("failed to register prometheus metric");

    /// Current pending orders
    pub static ref PENDING_ORDERS: IntGauge = register_int_gauge!(
        "fhe_dex_pending_orders",
        "Current number of pending orders awaiting clearing"
    ).expect("failed to register prometheus metric");

    // =========================================================================
    // Clearing Metrics
    // =========================================================================

    /// Total clearings executed
    pub static ref CLEARINGS_EXECUTED: IntCounter = register_int_counter!(
        "fhe_dex_clearings_total",
        "Total number of clearing cycles executed"
    ).expect("failed to register prometheus metric");

    /// Clearing duration histogram
    pub static ref CLEARING_DURATION: Histogram = register_histogram!(
        "fhe_dex_clearing_duration_seconds",
        "Time to execute a clearing cycle",
        vec![0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0]
    ).expect("failed to register prometheus metric");

    /// Orders processed per clearing
    pub static ref ORDERS_PER_CLEARING: Histogram = register_histogram!(
        "fhe_dex_orders_per_clearing",
        "Number of orders processed per clearing cycle",
        vec![1.0, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0]
    ).expect("failed to register prometheus metric");

    /// Matched orders per clearing
    pub static ref MATCHED_ORDERS_PER_CLEARING: Histogram = register_histogram!(
        "fhe_dex_matched_orders_per_clearing",
        "Number of orders matched per clearing cycle",
        vec![0.0, 1.0, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0]
    ).expect("failed to register prometheus metric");

    /// Clearing in progress flag
    pub static ref CLEARING_IN_PROGRESS: IntGauge = register_int_gauge!(
        "fhe_dex_clearing_in_progress",
        "Whether a clearing is currently in progress (1) or not (0)"
    ).expect("failed to register prometheus metric");

    // =========================================================================
    // FHE Operation Metrics
    // =========================================================================

    /// FHE operations counter by type
    pub static ref FHE_OPERATIONS: IntCounterVec = register_int_counter_vec!(
        "fhe_dex_fhe_operations_total",
        "FHE operations by type",
        &["operation"]  // encrypt, decrypt, add, multiply, compare
    ).expect("failed to register prometheus metric");

    /// FHE operation duration by type
    pub static ref FHE_OPERATION_DURATION: HistogramVec = register_histogram_vec!(
        "fhe_dex_fhe_operation_duration_seconds",
        "Duration of FHE operations",
        &["operation"],
        vec![0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0]
    ).expect("failed to register prometheus metric");

    /// FHE errors by type
    pub static ref FHE_ERRORS: IntCounterVec = register_int_counter_vec!(
        "fhe_dex_fhe_errors_total",
        "FHE errors by type",
        &["error_type"]
    ).expect("failed to register prometheus metric");

    // =========================================================================
    // GPU Metrics
    // =========================================================================

    /// GPU memory usage in bytes
    pub static ref GPU_MEMORY_USED: IntGaugeVec = register_int_gauge_vec!(
        "fhe_dex_gpu_memory_used_bytes",
        "GPU memory currently in use",
        &["device_id"]
    ).expect("failed to register prometheus metric");

    /// GPU memory total in bytes
    pub static ref GPU_MEMORY_TOTAL: IntGaugeVec = register_int_gauge_vec!(
        "fhe_dex_gpu_memory_total_bytes",
        "Total GPU memory available",
        &["device_id"]
    ).expect("failed to register prometheus metric");

    /// GPU utilization percentage
    pub static ref GPU_UTILIZATION: GaugeVec = register_gauge_vec!(
        "fhe_dex_gpu_utilization_percent",
        "GPU utilization percentage",
        &["device_id"]
    ).expect("failed to register prometheus metric");

    /// GPU operations per second
    pub static ref GPU_OPS_PER_SECOND: GaugeVec = register_gauge_vec!(
        "fhe_dex_gpu_ops_per_second",
        "GPU operations per second (throughput)",
        &["device_id"]
    ).expect("failed to register prometheus metric");

    // =========================================================================
    // gRPC Metrics
    // =========================================================================

    /// gRPC requests by method
    pub static ref GRPC_REQUESTS: IntCounterVec = register_int_counter_vec!(
        "fhe_dex_grpc_requests_total",
        "gRPC requests by method and status",
        &["method", "status"]  // status: ok, error
    ).expect("failed to register prometheus metric");

    /// gRPC request duration
    pub static ref GRPC_REQUEST_DURATION: HistogramVec = register_histogram_vec!(
        "fhe_dex_grpc_request_duration_seconds",
        "gRPC request duration by method",
        &["method"],
        vec![0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0]
    ).expect("failed to register prometheus metric");

    /// Active gRPC connections
    pub static ref GRPC_CONNECTIONS: IntGauge = register_int_gauge!(
        "fhe_dex_grpc_connections_active",
        "Number of active gRPC connections"
    ).expect("failed to register prometheus metric");

    // =========================================================================
    // Batch Orchestrator Metrics (Phase 5)
    // =========================================================================

    /// Batch drain duration
    pub static ref BATCH_DRAIN_DURATION: Histogram = register_histogram!(
        "fhe_batch_drain_duration_seconds",
        "Time to drain staged orders from ingestion queue",
        vec![0.00001, 0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05]
    ).expect("failed to register prometheus metric");

    /// Batch RawV1 processing duration
    pub static ref BATCH_RAW_V1_DURATION: Histogram = register_histogram!(
        "fhe_batch_raw_v1_duration_seconds",
        "Time to process deferred RawV1 orders (CPU decrypt + GPU re-encrypt)",
        vec![0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 5.0]
    ).expect("failed to register prometheus metric");

    /// Batch V2 upload duration
    pub static ref BATCH_UPLOAD_V2_DURATION: Histogram = register_histogram!(
        "fhe_batch_upload_v2_duration_seconds",
        "Time to upload pending V2 orders to GPU",
        vec![0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1]
    ).expect("failed to register prometheus metric");

    /// Batch clearing duration
    pub static ref BATCH_CLEARING_DURATION: Histogram = register_histogram!(
        "fhe_batch_clearing_duration_seconds",
        "Time for all clearing operations (per-pair sum)",
        vec![0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0]
    ).expect("failed to register prometheus metric");

    /// Batch decrypt duration
    pub static ref BATCH_DECRYPT_DURATION: Histogram = register_histogram!(
        "fhe_batch_decrypt_duration_seconds",
        "Time for decryption of clearing results",
        vec![0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1]
    ).expect("failed to register prometheus metric");

    /// Batch fill computation duration
    pub static ref BATCH_FILL_COMPUTE_DURATION: Histogram = register_histogram!(
        "fhe_batch_fill_compute_duration_seconds",
        "Time to compute per-order fill statuses",
        vec![0.0001, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5]
    ).expect("failed to register prometheus metric");

    /// Batch store update duration
    pub static ref BATCH_STORE_UPDATE_DURATION: Histogram = register_histogram!(
        "fhe_batch_store_update_duration_seconds",
        "Time to update order store with match results",
        vec![0.00001, 0.0001, 0.0005, 0.001, 0.005, 0.01]
    ).expect("failed to register prometheus metric");

    /// Batch settlement queue duration
    pub static ref BATCH_SETTLEMENT_QUEUE_DURATION: Histogram = register_histogram!(
        "fhe_batch_settlement_queue_duration_seconds",
        "Time to queue settlements",
        vec![0.00001, 0.0001, 0.0005, 0.001, 0.005, 0.01]
    ).expect("failed to register prometheus metric");

    /// Batch total cycle duration
    pub static ref BATCH_TOTAL_DURATION: Histogram = register_histogram!(
        "fhe_batch_total_duration_seconds",
        "Total batch cycle time",
        vec![0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0]
    ).expect("failed to register prometheus metric");

    /// Orders drained per cycle
    pub static ref BATCH_ORDERS_DRAINED: IntGauge = register_int_gauge!(
        "fhe_batch_orders_drained",
        "Number of orders drained in last batch cycle"
    ).expect("failed to register prometheus metric");

    /// Pairs cleared per cycle
    pub static ref BATCH_PAIRS_CLEARED: IntGauge = register_int_gauge!(
        "fhe_batch_pairs_cleared",
        "Number of trading pairs cleared in last batch cycle"
    ).expect("failed to register prometheus metric");

    /// Orders matched per cycle
    pub static ref BATCH_ORDERS_MATCHED: IntGauge = register_int_gauge!(
        "fhe_batch_orders_matched",
        "Number of orders matched in last batch cycle"
    ).expect("failed to register prometheus metric");

    // =========================================================================
    // Encryption Worker Metrics
    // =========================================================================

    /// Pending encryption batches in the worker queue
    pub static ref ENCRYPTION_WORKER_QUEUE_DEPTH: IntGauge = register_int_gauge!(
        "fhe_encryption_worker_queue_depth",
        "Number of pending encryption batches in the worker queue"
    ).expect("failed to register prometheus metric");

    /// Encryption worker batch processing duration
    pub static ref ENCRYPTION_WORKER_BATCH_DURATION: Histogram = register_histogram!(
        "fhe_encryption_worker_batch_duration_seconds",
        "Time to encrypt a batch of per-user fills",
        vec![0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0]
    ).expect("failed to register prometheus metric");

    /// Total fills encrypted by the worker
    pub static ref ENCRYPTION_WORKER_FILLS_ENCRYPTED: IntCounter = register_int_counter!(
        "fhe_encryption_worker_fills_encrypted_total",
        "Total number of per-user fills encrypted by the background worker"
    ).expect("failed to register prometheus metric");

    // =========================================================================
    // System Metrics
    // =========================================================================

    /// Service uptime in seconds
    pub static ref UPTIME_SECONDS: IntGauge = register_int_gauge!(
        "fhe_dex_uptime_seconds",
        "Service uptime in seconds"
    ).expect("failed to register prometheus metric");

    /// Build info (constant labels)
    pub static ref BUILD_INFO: IntGauge = register_int_gauge!(
        "fhe_dex_build_info",
        "Build information"
    ).expect("failed to register prometheus metric");
}

// =========================================================================
// Helper Functions
// =========================================================================

/// Record an order submission
pub fn record_order_submitted(input_mint: &str, output_mint: &str) {
    ORDERS_SUBMITTED.inc();
    ORDERS_BY_PAIR
        .with_label_values(&[input_mint, output_mint])
        .inc();
    PENDING_ORDERS.inc();
}

/// Record order status change
pub fn record_order_status(status: &str) {
    ORDERS_BY_STATUS.with_label_values(&[status]).inc();
    if status != "pending" {
        PENDING_ORDERS.dec();
    }
}

/// Record a clearing cycle
pub fn record_clearing(duration_secs: f64, orders_processed: u64, orders_matched: u64) {
    CLEARINGS_EXECUTED.inc();
    CLEARING_DURATION.observe(duration_secs);
    ORDERS_PER_CLEARING.observe(orders_processed as f64);
    MATCHED_ORDERS_PER_CLEARING.observe(orders_matched as f64);
}

/// Record an FHE operation
pub fn record_fhe_operation(operation: &str, duration_secs: f64) {
    FHE_OPERATIONS.with_label_values(&[operation]).inc();
    FHE_OPERATION_DURATION
        .with_label_values(&[operation])
        .observe(duration_secs);
}

/// Record an FHE error
pub fn record_fhe_error(error_type: &str) {
    FHE_ERRORS.with_label_values(&[error_type]).inc();
}

/// Record a gRPC request
pub fn record_grpc_request(method: &str, status: &str, duration_secs: f64) {
    GRPC_REQUESTS.with_label_values(&[method, status]).inc();
    GRPC_REQUEST_DURATION
        .with_label_values(&[method])
        .observe(duration_secs);
}

/// Record batch orchestrator cycle timing.
///
/// Each phase duration is in microseconds. Observed as seconds in Prometheus.
pub fn record_batch_timing(timing: &BatchCycleTiming) {
    BATCH_DRAIN_DURATION.observe(timing.drain_us as f64 / 1_000_000.0);
    BATCH_RAW_V1_DURATION.observe(timing.raw_v1_process_us as f64 / 1_000_000.0);
    BATCH_UPLOAD_V2_DURATION.observe(timing.upload_v2_us as f64 / 1_000_000.0);
    BATCH_CLEARING_DURATION.observe(timing.clearing_us as f64 / 1_000_000.0);
    BATCH_DECRYPT_DURATION.observe(timing.decrypt_us as f64 / 1_000_000.0);
    BATCH_FILL_COMPUTE_DURATION.observe(timing.fill_compute_us as f64 / 1_000_000.0);
    BATCH_STORE_UPDATE_DURATION.observe(timing.store_update_us as f64 / 1_000_000.0);
    BATCH_SETTLEMENT_QUEUE_DURATION.observe(timing.settlement_queue_us as f64 / 1_000_000.0);
    BATCH_TOTAL_DURATION.observe(timing.total_us as f64 / 1_000_000.0);
    BATCH_ORDERS_DRAINED.set(timing.orders_drained as i64);
    BATCH_PAIRS_CLEARED.set(timing.pairs_cleared as i64);
    BATCH_ORDERS_MATCHED.set(timing.orders_matched as i64);
}

/// Per-phase timing for a single batch cycle (all durations in microseconds).
///
/// Defined in the lib crate so both `metrics.rs` and the binary's
/// `batch_orchestrator.rs` can reference it without cross-crate issues.
#[derive(Debug, Clone, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchCycleTiming {
    pub drain_us: u64,
    pub raw_v1_process_us: u64,
    pub upload_v2_us: u64,
    pub clearing_us: u64,
    pub decrypt_us: u64,
    pub fill_compute_us: u64,
    pub store_update_us: u64,
    pub settlement_queue_us: u64,
    pub total_us: u64,
    pub orders_drained: usize,
    pub pairs_cleared: usize,
    pub orders_matched: usize,
}

/// Update GPU metrics
pub fn update_gpu_metrics(device_id: &str, memory_used: i64, memory_total: i64, utilization: f64) {
    GPU_MEMORY_USED
        .with_label_values(&[device_id])
        .set(memory_used);
    GPU_MEMORY_TOTAL
        .with_label_values(&[device_id])
        .set(memory_total);
    GPU_UTILIZATION
        .with_label_values(&[device_id])
        .set(utilization);
}

/// Set clearing in progress flag
pub fn set_clearing_in_progress(in_progress: bool) {
    CLEARING_IN_PROGRESS.set(if in_progress { 1 } else { 0 });
}

/// Update pending orders count
pub fn set_pending_orders(count: i64) {
    PENDING_ORDERS.set(count);
}

/// Update uptime
pub fn set_uptime(seconds: i64) {
    UPTIME_SECONDS.set(seconds);
}

// =========================================================================
// Timer Helper
// =========================================================================

/// Timer for measuring operation duration
pub struct Timer {
    start: Instant,
    operation: String,
}

impl Timer {
    /// Start a new timer for an operation
    pub fn start(operation: impl Into<String>) -> Self {
        Self {
            start: Instant::now(),
            operation: operation.into(),
        }
    }

    /// Get elapsed time in seconds
    pub fn elapsed_secs(&self) -> f64 {
        self.start.elapsed().as_secs_f64()
    }

    /// Stop and record as FHE operation
    pub fn stop_and_record_fhe(self) {
        record_fhe_operation(&self.operation, self.elapsed_secs());
    }

    /// Stop and record as gRPC request
    pub fn stop_and_record_grpc(self, status: &str) {
        record_grpc_request(&self.operation, status, self.elapsed_secs());
    }
}

// =========================================================================
// Metrics Endpoint
// =========================================================================

/// Generate metrics output in Prometheus text format
pub fn gather_metrics() -> String {
    use prometheus::Encoder;
    let encoder = prometheus::TextEncoder::new();
    let mut buffer = Vec::new();
    encoder.encode(&prometheus::gather(), &mut buffer).expect("failed to register prometheus metric");
    String::from_utf8(buffer).expect("prometheus output should be valid UTF-8")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_order_metrics() {
        record_order_submitted("SOL", "USDC");
        record_order_status("matched");

        let metrics = gather_metrics();
        assert!(metrics.contains("fhe_dex_orders_submitted_total"));
        assert!(metrics.contains("fhe_dex_orders_by_status_total"));
    }

    #[test]
    fn test_clearing_metrics() {
        record_clearing(0.015, 100, 45);

        let metrics = gather_metrics();
        assert!(metrics.contains("fhe_dex_clearings_total"));
        assert!(metrics.contains("fhe_dex_clearing_duration_seconds"));
    }

    #[test]
    fn test_timer() {
        let timer = Timer::start("test_operation");
        std::thread::sleep(std::time::Duration::from_millis(10));
        let elapsed = timer.elapsed_secs();
        assert!(elapsed >= 0.01);
    }
}

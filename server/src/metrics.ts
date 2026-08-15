/**
 * Prometheus Metrics for FHE DEX Server
 *
 * Provides observability metrics for monitoring and alerting.
 */

import {
  Registry,
  Counter,
  Histogram,
  Gauge,
  collectDefaultMetrics,
} from 'prom-client';

// Create a custom registry
export const registry = new Registry();

// Add default Node.js metrics (GC, event loop, memory, etc.)
collectDefaultMetrics({ register: registry });

// =============================================================================
// Order Metrics
// =============================================================================

export const ordersSubmittedTotal = new Counter({
  name: 'fhe_dex_orders_submitted_total',
  help: 'Total number of orders submitted',
  labelNames: ['pair', 'status'],
  registers: [registry],
});

export const ordersCancelledTotal = new Counter({
  name: 'fhe_dex_orders_cancelled_total',
  help: 'Total number of orders cancelled',
  registers: [registry],
});

export const ordersMatchedTotal = new Counter({
  name: 'fhe_dex_orders_matched_total',
  help: 'Total number of orders matched',
  labelNames: ['pair'],
  registers: [registry],
});

export const pendingOrdersGauge = new Gauge({
  name: 'fhe_dex_pending_orders',
  help: 'Current number of pending orders',
  labelNames: ['pair'],
  registers: [registry],
});

// =============================================================================
// Settlement Metrics
// =============================================================================

export const settlementsCreatedTotal = new Counter({
  name: 'fhe_dex_settlements_created_total',
  help: 'Total number of settlements created',
  registers: [registry],
});

export const settlementsCompletedTotal = new Counter({
  name: 'fhe_dex_settlements_completed_total',
  help: 'Total number of settlements completed successfully',
  registers: [registry],
});

export const settlementsRefundedTotal = new Counter({
  name: 'fhe_dex_settlements_refunded_total',
  help: 'Total number of settlements refunded',
  labelNames: ['reason'],
  registers: [registry],
});

export const pendingSettlementsGauge = new Gauge({
  name: 'fhe_dex_pending_settlements',
  help: 'Current number of pending settlements',
  registers: [registry],
});

export const settlementVolumeTotal = new Counter({
  name: 'fhe_dex_settlement_volume_total',
  help: 'Total settlement volume in wei',
  labelNames: ['mint'],
  registers: [registry],
});

// =============================================================================
// FHE Metrics
// =============================================================================

export const fheMatchDurationHistogram = new Histogram({
  name: 'fhe_dex_fhe_match_duration_seconds',
  help: 'Duration of FHE matching operations',
  buckets: [0.1, 0.5, 1, 2, 5, 10, 30],
  registers: [registry],
});

export const fheDecryptionDurationHistogram = new Histogram({
  name: 'fhe_dex_fhe_decryption_duration_seconds',
  help: 'Duration of FHE decryption operations',
  buckets: [0.1, 0.5, 1, 2, 5, 10],
  registers: [registry],
});

export const fheBatchSizeHistogram = new Histogram({
  name: 'fhe_dex_fhe_batch_size',
  help: 'Size of FHE matching batches',
  buckets: [1, 2, 5, 10, 20, 50, 100],
  registers: [registry],
});

// =============================================================================
// API Metrics
// =============================================================================

export const httpRequestDurationHistogram = new Histogram({
  name: 'fhe_dex_http_request_duration_seconds',
  help: 'Duration of HTTP requests',
  labelNames: ['method', 'path', 'status'],
  buckets: [0.01, 0.05, 0.1, 0.5, 1, 2, 5],
  registers: [registry],
});

export const httpRequestsTotal = new Counter({
  name: 'fhe_dex_http_requests_total',
  help: 'Total number of HTTP requests',
  labelNames: ['method', 'path', 'status'],
  registers: [registry],
});

export const httpErrorsTotal = new Counter({
  name: 'fhe_dex_http_errors_total',
  help: 'Total number of HTTP errors',
  labelNames: ['method', 'path', 'status'],
  registers: [registry],
});

// =============================================================================
// WebSocket Metrics
// =============================================================================

export const wsConnectionsGauge = new Gauge({
  name: 'fhe_dex_ws_connections',
  help: 'Current number of WebSocket connections',
  registers: [registry],
});

export const wsMessagesTotal = new Counter({
  name: 'fhe_dex_ws_messages_total',
  help: 'Total number of WebSocket messages',
  labelNames: ['type', 'direction'],
  registers: [registry],
});

// =============================================================================
// MEV Metrics
// =============================================================================

export const mevCapturedTotal = new Counter({
  name: 'fhe_dex_mev_captured_total',
  help: 'Total MEV captured in wei',
  registers: [registry],
});

export const mevDistributedTotal = new Counter({
  name: 'fhe_dex_mev_distributed_total',
  help: 'Total MEV distributed to users',
  registers: [registry],
});

// =============================================================================
// Key Rotation Metrics
// =============================================================================

export const currentKeyEpochGauge = new Gauge({
  name: 'fhe_dex_current_key_epoch',
  help: 'Current FHE key epoch number',
  registers: [registry],
});

export const keyRotationsTotal = new Counter({
  name: 'fhe_dex_key_rotations_total',
  help: 'Total number of key rotations completed',
  registers: [registry],
});

export const keyRotationStatusGauge = new Gauge({
  name: 'fhe_dex_key_rotation_status',
  help: 'Key rotation status (0=stable, 1=preparing, 2=rotating)',
  registers: [registry],
});

export const pendingOrdersByEpochGauge = new Gauge({
  name: 'fhe_dex_pending_orders_by_epoch',
  help: 'Number of pending orders per epoch',
  labelNames: ['epoch'],
  registers: [registry],
});

// =============================================================================
// Threshold Decryption Metrics
// =============================================================================

export const thresholdNodeRequestsTotal = new Counter({
  name: 'fhe_dex_threshold_node_requests_total',
  help: 'Total number of threshold node requests',
  labelNames: ['node', 'status'],
  registers: [registry],
});

export const thresholdNodeTimeoutsTotal = new Counter({
  name: 'fhe_dex_threshold_node_timeouts_total',
  help: 'Total number of threshold node request timeouts',
  labelNames: ['node'],
  registers: [registry],
});

export const thresholdNodeRetriesTotal = new Counter({
  name: 'fhe_dex_threshold_node_retries_total',
  help: 'Total number of threshold node request retries',
  labelNames: ['node'],
  registers: [registry],
});

export const thresholdDecryptionSuccessTotal = new Counter({
  name: 'fhe_dex_threshold_decryption_success_total',
  help: 'Total number of successful threshold decryptions',
  registers: [registry],
});

export const thresholdDecryptionFailureTotal = new Counter({
  name: 'fhe_dex_threshold_decryption_failure_total',
  help: 'Total number of failed threshold decryptions',
  labelNames: ['reason'],
  registers: [registry],
});

export const thresholdSharesReceivedHistogram = new Histogram({
  name: 'fhe_dex_threshold_shares_received',
  help: 'Number of threshold shares received per decryption',
  buckets: [1, 2, 3, 4, 5],
  registers: [registry],
});

// =============================================================================
// Settlement Cancellation Metrics
// =============================================================================

export const settlementsCancelledTotal = new Counter({
  name: 'fhe_dex_settlements_cancelled_total',
  help: 'Total number of settlements cancelled',
  labelNames: ['cancelled_by'],
  registers: [registry],
});

// =============================================================================
// Transaction Verification Metrics
// =============================================================================

export const txVerificationTotal = new Counter({
  name: 'fhe_dex_tx_verification_total',
  help: 'Total number of transaction verifications',
  labelNames: ['result'],
  registers: [registry],
});

export const txVerificationDurationHistogram = new Histogram({
  name: 'fhe_dex_tx_verification_duration_seconds',
  help: 'Duration of transaction verification',
  buckets: [0.001, 0.005, 0.01, 0.05, 0.1],
  registers: [registry],
});

// =============================================================================
// Metric Helper Functions
// =============================================================================

export function recordOrderSubmitted(pair: string, success: boolean): void {
  ordersSubmittedTotal.inc({
    pair,
    status: success ? 'success' : 'failed',
  });
}

export function recordOrderCancelled(): void {
  ordersCancelledTotal.inc();
}

export function recordOrderMatched(pair: string): void {
  ordersMatchedTotal.inc({ pair });
}

export function updatePendingOrders(pair: string, count: number): void {
  pendingOrdersGauge.set({ pair }, count);
}

export function recordSettlementCreated(): void {
  settlementsCreatedTotal.inc();
}

export function recordSettlementCompleted(): void {
  settlementsCompletedTotal.inc();
}

export function recordSettlementRefunded(reason: string): void {
  settlementsRefundedTotal.inc({ reason });
}

export function updatePendingSettlements(count: number): void {
  pendingSettlementsGauge.set(count);
}

export function recordSettlementVolume(mint: string, amount: bigint): void {
  settlementVolumeTotal.inc({ mint }, Number(amount));
}

export function recordFheMatchDuration(durationSeconds: number): void {
  fheMatchDurationHistogram.observe(durationSeconds);
}

export function recordFheDecryptionDuration(durationSeconds: number): void {
  fheDecryptionDurationHistogram.observe(durationSeconds);
}

export function recordFheBatchSize(size: number): void {
  fheBatchSizeHistogram.observe(size);
}

export function recordHttpRequest(
  method: string,
  path: string,
  status: number,
  durationSeconds: number
): void {
  httpRequestDurationHistogram.observe({ method, path, status: String(status) }, durationSeconds);
  httpRequestsTotal.inc({ method, path, status: String(status) });
  if (status >= 400) {
    httpErrorsTotal.inc({ method, path, status: String(status) });
  }
}

export function updateWsConnections(count: number): void {
  wsConnectionsGauge.set(count);
}

export function recordWsMessage(type: string, direction: 'in' | 'out'): void {
  wsMessagesTotal.inc({ type, direction });
}

export function recordMevCaptured(amount: bigint): void {
  mevCapturedTotal.inc(Number(amount));
}

export function recordMevDistributed(amount: bigint): void {
  mevDistributedTotal.inc(Number(amount));
}

// Key Rotation helpers
export function updateCurrentKeyEpoch(epoch: number): void {
  currentKeyEpochGauge.set(epoch);
}

export function recordKeyRotation(): void {
  keyRotationsTotal.inc();
}

export function updateKeyRotationStatus(status: 'stable' | 'preparing' | 'rotating'): void {
  const statusValue = status === 'stable' ? 0 : status === 'preparing' ? 1 : 2;
  keyRotationStatusGauge.set(statusValue);
}

export function updatePendingOrdersByEpoch(epoch: number, count: number): void {
  pendingOrdersByEpochGauge.set({ epoch: String(epoch) }, count);
}

// Threshold Decryption helpers
export function recordThresholdNodeRequest(node: string, success: boolean): void {
  thresholdNodeRequestsTotal.inc({ node, status: success ? 'success' : 'failure' });
}

export function recordThresholdNodeTimeout(node: string): void {
  thresholdNodeTimeoutsTotal.inc({ node });
}

export function recordThresholdNodeRetry(node: string): void {
  thresholdNodeRetriesTotal.inc({ node });
}

export function recordThresholdDecryptionSuccess(): void {
  thresholdDecryptionSuccessTotal.inc();
}

export function recordThresholdDecryptionFailure(reason: string): void {
  thresholdDecryptionFailureTotal.inc({ reason });
}

export function recordThresholdSharesReceived(count: number): void {
  thresholdSharesReceivedHistogram.observe(count);
}

// Settlement Cancellation helpers
export function recordSettlementCancelled(cancelledBy: 'user1' | 'user2'): void {
  settlementsCancelledTotal.inc({ cancelled_by: cancelledBy });
}

// Transaction Verification helpers
export function recordTxVerification(valid: boolean, durationSeconds: number): void {
  txVerificationTotal.inc({ result: valid ? 'valid' : 'invalid' });
  txVerificationDurationHistogram.observe(durationSeconds);
}

export default registry;

/**
 * Structured Security Event Logger
 *
 * Provides structured JSON logging for security-relevant events.
 * Events are categorized by severity and type for monitoring/alerting.
 *
 * All security events include:
 * - ISO timestamp
 * - Event type (enumerated)
 * - Severity (info, warn, critical)
 * - Source IP (when available)
 * - Contextual details
 */

export enum SecurityEventType {
  // Authentication
  AUTH_SIGNATURE_INVALID = 'auth.signature_invalid',
  AUTH_SIGNATURE_EXPIRED = 'auth.signature_expired',
  AUTH_MISSING_CREDENTIALS = 'auth.missing_credentials',

  // Rate limiting
  RATE_LIMIT_HTTP = 'rate_limit.http',
  RATE_LIMIT_WEBSOCKET = 'rate_limit.websocket',

  // Replay attacks
  REPLAY_NONCE_REUSE = 'replay.nonce_reuse',

  // Order validation
  ORDER_INVALID_CIPHERTEXT = 'order.invalid_ciphertext',
  ORDER_INVALID_EPOCH = 'order.invalid_epoch',
  ORDER_VALIDATION_FAILED = 'order.validation_failed',

  // Proof validation
  PROOF_INSUFFICIENT_SHARES = 'proof.insufficient_shares',
  PROOF_GENERATION_FAILED = 'proof.generation_failed',
  PROOF_VERIFICATION_FAILED = 'proof.verification_failed',

  // Settlement
  SETTLEMENT_TX_INVALID = 'settlement.tx_invalid',
  SETTLEMENT_UNAUTHORIZED = 'settlement.unauthorized',

  // Infrastructure
  COPROCESSOR_DISCONNECTED = 'infra.coprocessor_disconnected',
  COPROCESSOR_NODE_FAILED = 'infra.coprocessor_node_failed',
  GRPC_INSECURE = 'infra.grpc_insecure',
  TLS_MISSING = 'infra.tls_missing',

  // Key management
  KEY_ROTATION = 'key.rotation',
  KEY_EXPIRED = 'key.expired',
  KEY_LOAD_FAILED = 'key.load_failed',

  // WebSocket
  WS_INVALID_PUBKEY = 'ws.invalid_pubkey',
  WS_UNKNOWN_MESSAGE = 'ws.unknown_message',
  WS_PARSE_ERROR = 'ws.parse_error',
}

export enum Severity {
  INFO = 'info',
  WARN = 'warn',
  CRITICAL = 'critical',
}

export interface SecurityEvent {
  timestamp: string;
  event: SecurityEventType;
  severity: Severity;
  sourceIp?: string;
  userId?: string;
  details: Record<string, unknown>;
}

class SecurityLogger {
  private events: SecurityEvent[] = [];
  private readonly maxBufferSize = 10000;

  /**
   * Log a security event with structured data
   */
  log(
    event: SecurityEventType,
    severity: Severity,
    details: Record<string, unknown>,
    sourceIp?: string,
    userId?: string,
  ): void {
    const entry: SecurityEvent = {
      timestamp: new Date().toISOString(),
      event,
      severity,
      sourceIp,
      userId,
      details,
    };

    // Structured JSON output for log aggregation (ELK, Datadog, etc.)
    const output = JSON.stringify({
      ...entry,
      _type: 'security_event',
    });

    switch (severity) {
      case Severity.CRITICAL:
        console.error(`[SECURITY] ${output}`);
        break;
      case Severity.WARN:
        console.warn(`[SECURITY] ${output}`);
        break;
      default:
        console.log(`[SECURITY] ${output}`);
    }

    // Buffer for batch export / audit trail
    this.events.push(entry);
    if (this.events.length > this.maxBufferSize) {
      this.events.shift();
    }
  }

  /**
   * Get recent security events (for /admin/security-events endpoint)
   */
  getRecentEvents(count = 100): SecurityEvent[] {
    return this.events.slice(-count);
  }

  /**
   * Get events filtered by type
   */
  getEventsByType(type: SecurityEventType, count = 100): SecurityEvent[] {
    return this.events.filter(e => e.event === type).slice(-count);
  }

  /**
   * Get count of events by severity in the last N minutes
   */
  getEventCounts(windowMinutes = 60): Record<Severity, number> {
    const cutoff = new Date(Date.now() - windowMinutes * 60 * 1000).toISOString();
    const counts = { [Severity.INFO]: 0, [Severity.WARN]: 0, [Severity.CRITICAL]: 0 };

    for (const event of this.events) {
      if (event.timestamp >= cutoff) {
        counts[event.severity]++;
      }
    }
    return counts;
  }

  // ========== Convenience methods ==========

  authFailure(reason: string, sourceIp?: string, userId?: string): void {
    this.log(SecurityEventType.AUTH_SIGNATURE_INVALID, Severity.WARN, { reason }, sourceIp, userId);
  }

  rateLimitHit(endpoint: string, sourceIp?: string, userId?: string): void {
    this.log(SecurityEventType.RATE_LIMIT_HTTP, Severity.WARN, { endpoint }, sourceIp, userId);
  }

  wsRateLimitHit(sourceIp?: string, userId?: string): void {
    this.log(SecurityEventType.RATE_LIMIT_WEBSOCKET, Severity.WARN, {}, sourceIp, userId);
  }

  replayAttack(nonce: string, sourceIp?: string, userId?: string): void {
    this.log(SecurityEventType.REPLAY_NONCE_REUSE, Severity.CRITICAL, { nonce }, sourceIp, userId);
  }

  invalidCiphertext(reason: string, sourceIp?: string, userId?: string): void {
    this.log(SecurityEventType.ORDER_INVALID_CIPHERTEXT, Severity.WARN, { reason }, sourceIp, userId);
  }

  proofFailure(matchId: string, reason: string): void {
    this.log(SecurityEventType.PROOF_GENERATION_FAILED, Severity.CRITICAL, { matchId, reason });
  }

  coprocessorDown(endpoint: string): void {
    this.log(SecurityEventType.COPROCESSOR_DISCONNECTED, Severity.CRITICAL, { endpoint });
  }

  keyRotation(epoch: number): void {
    this.log(SecurityEventType.KEY_ROTATION, Severity.INFO, { epoch });
  }

  settlementTxInvalid(matchId: string, reason: string, sourceIp?: string, userId?: string): void {
    this.log(SecurityEventType.SETTLEMENT_TX_INVALID, Severity.WARN, { matchId, reason }, sourceIp, userId);
  }
}

// Singleton instance
export const securityLogger = new SecurityLogger();

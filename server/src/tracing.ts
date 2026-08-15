/**
 * OpenTelemetry Tracing Module
 *
 * Provides distributed tracing for request flows across the FHE DEX system.
 * Integrates with Jaeger, Zipkin, or any OTLP-compatible backend.
 */

import { NodeSDK } from '@opentelemetry/sdk-node';
import { getNodeAutoInstrumentations } from '@opentelemetry/auto-instrumentations-node';
import { OTLPTraceExporter } from '@opentelemetry/exporter-trace-otlp-http';
import { Resource } from '@opentelemetry/resources';
import {
  SEMRESATTRS_SERVICE_NAME,
  SEMRESATTRS_SERVICE_VERSION,
  SEMRESATTRS_DEPLOYMENT_ENVIRONMENT,
} from '@opentelemetry/semantic-conventions';
import {
  trace,
  context,
  SpanKind,
  SpanStatusCode,
  Span,
  Tracer,
} from '@opentelemetry/api';
import { W3CTraceContextPropagator } from '@opentelemetry/core';

// Configuration from environment
const OTEL_ENDPOINT = process.env.OTEL_EXPORTER_OTLP_ENDPOINT || 'http://localhost:4318/v1/traces';
const SERVICE_NAME = process.env.OTEL_SERVICE_NAME || 'fhe-dex-server';
const SERVICE_VERSION = process.env.npm_package_version || '0.1.0';
const ENVIRONMENT = process.env.NODE_ENV || 'development';
const TRACING_ENABLED = process.env.OTEL_TRACING_ENABLED !== 'false';

let sdk: NodeSDK | null = null;
let tracer: Tracer | null = null;

/**
 * Initialize OpenTelemetry tracing
 */
export async function initTracing(): Promise<void> {
  if (!TRACING_ENABLED) {
    console.log('[Tracing] Disabled via OTEL_TRACING_ENABLED=false');
    return;
  }

  try {
    // Create OTLP exporter
    const traceExporter = new OTLPTraceExporter({
      url: OTEL_ENDPOINT,
    });

    // Create SDK with auto-instrumentations
    sdk = new NodeSDK({
      resource: new Resource({
        [SEMRESATTRS_SERVICE_NAME]: SERVICE_NAME,
        [SEMRESATTRS_SERVICE_VERSION]: SERVICE_VERSION,
        [SEMRESATTRS_DEPLOYMENT_ENVIRONMENT]: ENVIRONMENT,
      }),
      traceExporter,
      instrumentations: [
        getNodeAutoInstrumentations({
          // Disable some noisy instrumentations
          '@opentelemetry/instrumentation-fs': { enabled: false },
          '@opentelemetry/instrumentation-dns': { enabled: false },
        }),
      ],
      textMapPropagator: new W3CTraceContextPropagator(),
    });

    // Start the SDK
    await sdk.start();

    // Get tracer instance
    tracer = trace.getTracer(SERVICE_NAME, SERVICE_VERSION);

    console.log(`[Tracing] OpenTelemetry initialized, exporting to ${OTEL_ENDPOINT}`);
  } catch (error) {
    console.warn('[Tracing] Failed to initialize OpenTelemetry:', error);
    console.warn('[Tracing] Continuing without distributed tracing');
  }
}

/**
 * Shutdown tracing gracefully
 */
export async function shutdownTracing(): Promise<void> {
  if (sdk) {
    try {
      await sdk.shutdown();
      console.log('[Tracing] OpenTelemetry shutdown complete');
    } catch (error) {
      console.error('[Tracing] Error during shutdown:', error);
    }
  }
}

/**
 * Get the tracer instance
 */
export function getTracer(): Tracer {
  if (!tracer) {
    // Return a no-op tracer if not initialized
    return trace.getTracer('noop');
  }
  return tracer;
}

/**
 * Check if tracing is enabled and initialized
 */
export function isTracingEnabled(): boolean {
  return TRACING_ENABLED && tracer !== null;
}

// =============================================================================
// Span Helpers
// =============================================================================

/**
 * Create a new span for an operation
 */
export function startSpan(
  name: string,
  options?: {
    kind?: SpanKind;
    attributes?: Record<string, string | number | boolean>;
  }
): Span {
  const t = getTracer();
  return t.startSpan(name, {
    kind: options?.kind ?? SpanKind.INTERNAL,
    attributes: options?.attributes,
  });
}

/**
 * Run a function within a span context
 */
export async function withSpan<T>(
  name: string,
  fn: (span: Span) => Promise<T>,
  options?: {
    kind?: SpanKind;
    attributes?: Record<string, string | number | boolean>;
  }
): Promise<T> {
  const span = startSpan(name, options);

  try {
    const result = await context.with(trace.setSpan(context.active(), span), () => fn(span));
    span.setStatus({ code: SpanStatusCode.OK });
    return result;
  } catch (error) {
    span.setStatus({
      code: SpanStatusCode.ERROR,
      message: error instanceof Error ? error.message : String(error),
    });
    span.recordException(error instanceof Error ? error : new Error(String(error)));
    throw error;
  } finally {
    span.end();
  }
}

/**
 * Run a synchronous function within a span context
 */
export function withSpanSync<T>(
  name: string,
  fn: (span: Span) => T,
  options?: {
    kind?: SpanKind;
    attributes?: Record<string, string | number | boolean>;
  }
): T {
  const span = startSpan(name, options);

  try {
    const result = context.with(trace.setSpan(context.active(), span), () => fn(span));
    span.setStatus({ code: SpanStatusCode.OK });
    return result;
  } catch (error) {
    span.setStatus({
      code: SpanStatusCode.ERROR,
      message: error instanceof Error ? error.message : String(error),
    });
    span.recordException(error instanceof Error ? error : new Error(String(error)));
    throw error;
  } finally {
    span.end();
  }
}

// =============================================================================
// Application-Specific Span Helpers
// =============================================================================

/**
 * Trace an order submission
 */
export async function traceOrderSubmission<T>(
  orderId: string,
  owner: string,
  pair: string,
  fn: (span: Span) => Promise<T>
): Promise<T> {
  return withSpan('order.submit', fn, {
    kind: SpanKind.SERVER,
    attributes: {
      'order.id': orderId,
      'order.owner': owner,
      'order.pair': pair,
    },
  });
}

/**
 * Trace an FHE matching operation
 */
export async function traceFheMatch<T>(
  batchId: string,
  orderCount: number,
  fn: (span: Span) => Promise<T>
): Promise<T> {
  return withSpan('fhe.match', fn, {
    kind: SpanKind.INTERNAL,
    attributes: {
      'fhe.batch_id': batchId,
      'fhe.order_count': orderCount,
    },
  });
}

/**
 * Trace a threshold decryption operation
 */
export async function traceDecryption<T>(
  matchId: string,
  fn: (span: Span) => Promise<T>
): Promise<T> {
  return withSpan('fhe.decrypt', fn, {
    kind: SpanKind.INTERNAL,
    attributes: {
      'fhe.match_id': matchId,
    },
  });
}

/**
 * Trace a settlement operation
 */
export async function traceSettlement<T>(
  matchId: string,
  bidOwner: string,
  askOwner: string,
  fn: (span: Span) => Promise<T>
): Promise<T> {
  return withSpan('settlement.execute', fn, {
    kind: SpanKind.CLIENT,
    attributes: {
      'settlement.match_id': matchId,
      'settlement.bid_owner': bidOwner,
      'settlement.ask_owner': askOwner,
    },
  });
}

/**
 * Trace a coprocessor gRPC call
 */
export async function traceCoprocessorCall<T>(
  method: string,
  fn: (span: Span) => Promise<T>
): Promise<T> {
  return withSpan(`coprocessor.${method}`, fn, {
    kind: SpanKind.CLIENT,
    attributes: {
      'rpc.system': 'grpc',
      'rpc.service': 'FheCoprocessor',
      'rpc.method': method,
    },
  });
}

/**
 * Trace a database operation
 */
export async function traceDbOperation<T>(
  operation: string,
  table: string,
  fn: (span: Span) => Promise<T>
): Promise<T> {
  return withSpan(`db.${operation}`, fn, {
    kind: SpanKind.CLIENT,
    attributes: {
      'db.system': 'postgresql',
      'db.operation': operation,
      'db.sql.table': table,
    },
  });
}

/**
 * Add attributes to the current span
 */
export function addSpanAttributes(attributes: Record<string, string | number | boolean>): void {
  const span = trace.getActiveSpan();
  if (span) {
    span.setAttributes(attributes);
  }
}

/**
 * Record an event on the current span
 */
export function addSpanEvent(name: string, attributes?: Record<string, string | number | boolean>): void {
  const span = trace.getActiveSpan();
  if (span) {
    span.addEvent(name, attributes);
  }
}

/**
 * Get the current trace ID (for logging correlation)
 */
export function getCurrentTraceId(): string | undefined {
  const span = trace.getActiveSpan();
  if (span) {
    return span.spanContext().traceId;
  }
  return undefined;
}

/**
 * Get the current span ID
 */
export function getCurrentSpanId(): string | undefined {
  const span = trace.getActiveSpan();
  if (span) {
    return span.spanContext().spanId;
  }
  return undefined;
}

// Register shutdown handler
process.on('SIGTERM', async () => {
  await shutdownTracing();
});

process.on('SIGINT', async () => {
  await shutdownTracing();
});

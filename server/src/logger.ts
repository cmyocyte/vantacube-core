/**
 * Structured Logging for Vanta Server
 *
 * Uses pino for high-performance structured logging.
 * In development, logs are pretty-printed.
 * In production, logs are JSON for parsing by log aggregators.
 */

// eslint-disable-next-line @typescript-eslint/no-require-imports
import pinoImport, { stdTimeFunctions } from 'pino';
import type { Logger, LoggerOptions } from 'pino';

const isDevelopment = process.env.NODE_ENV === 'development';

// Handle ESM/CJS interop - cast to any to resolve type mismatch
const pino = pinoImport as unknown as (opts?: LoggerOptions) => Logger;

// Create base logger
export const logger: Logger = pino({
  level: process.env.LOG_LEVEL || (isDevelopment ? 'debug' : 'info'),
  transport: isDevelopment
    ? {
        target: 'pino-pretty',
        options: {
          colorize: true,
          translateTime: 'SYS:standard',
          ignore: 'pid,hostname',
        },
      }
    : undefined,
  base: {
    service: 'vanta-server',
    version: process.env.npm_package_version || '0.2.0',
  },
  formatters: {
    level: (label: string) => {
      return { level: label };
    },
  },
  timestamp: stdTimeFunctions?.isoTime || true,
});

// Component-specific child loggers
export const apiLogger = logger.child({ component: 'api' });
export const orderLogger = logger.child({ component: 'orders' });
export const matchLogger = logger.child({ component: 'matching' });
export const settlementLogger = logger.child({ component: 'settlement' });
export const wsLogger = logger.child({ component: 'websocket' });
export const fheLogger = logger.child({ component: 'fhe' });

// Request logging helper
export function logRequest(
  reqLogger: typeof logger,
  method: string,
  path: string,
  statusCode: number,
  durationMs: number,
  extra?: Record<string, unknown>
): void {
  const level = statusCode >= 500 ? 'error' : statusCode >= 400 ? 'warn' : 'info';
  reqLogger[level]({
    method,
    path,
    statusCode,
    durationMs,
    ...extra,
  });
}

// Order lifecycle logging
export function logOrderSubmitted(orderId: string, owner: string, pair: string): void {
  orderLogger.info({ orderId, owner, pair }, 'Order submitted');
}

export function logOrderMatched(
  orderId: string,
  matchId: string,
  counterpartyOrderId: string
): void {
  matchLogger.info({ orderId, matchId, counterpartyOrderId }, 'Order matched');
}

export function logOrderSettled(
  orderId: string,
  matchId: string,
  txHash: string,
  decryptedAmount: string
): void {
  settlementLogger.info(
    { orderId, matchId, txHash, decryptedAmount },
    'Order settled'
  );
}

export function logOrderCancelled(orderId: string, owner: string, reason?: string): void {
  orderLogger.info({ orderId, owner, reason }, 'Order cancelled');
}

export function logOrderExpired(orderId: string, owner: string): void {
  orderLogger.info({ orderId, owner }, 'Order expired');
}

// WebSocket logging
export function logWsConnected(clientId: string, userAddress?: string): void {
  wsLogger.info({ clientId, userAddress }, 'WebSocket connected');
}

export function logWsDisconnected(clientId: string, userAddress?: string): void {
  wsLogger.info({ clientId, userAddress }, 'WebSocket disconnected');
}

export function logWsMessage(
  clientId: string,
  messageType: string,
  extra?: Record<string, unknown>
): void {
  wsLogger.debug({ clientId, messageType, ...extra }, 'WebSocket message');
}

// Error logging
export function logError(
  component: string,
  message: string,
  error: Error,
  extra?: Record<string, unknown>
): void {
  const componentLogger = logger.child({ component });
  componentLogger.error(
    {
      err: {
        message: error.message,
        name: error.name,
        stack: error.stack,
      },
      ...extra,
    },
    message
  );
}

// FHE-specific logging
export function logFheMatching(
  batchId: string,
  orderCount: number,
  matchCount: number,
  durationMs: number
): void {
  fheLogger.info(
    { batchId, orderCount, matchCount, durationMs },
    'FHE matching completed'
  );
}

export function logFheDecryption(
  matchId: string,
  participantCount: number,
  threshold: number,
  durationMs: number
): void {
  fheLogger.info(
    { matchId, participantCount, threshold, durationMs },
    'Threshold decryption completed'
  );
}

export function logFheSettlement(
  matchId: string,
  txHash: string,
  amount: string,
  price: string
): void {
  fheLogger.info({ matchId, txHash, amount, price }, 'FHE settlement executed');
}

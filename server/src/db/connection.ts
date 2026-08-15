/**
 * Database Connection Module
 *
 * Provides PostgreSQL connection pooling with automatic retries,
 * connection health checks, and graceful shutdown handling.
 */

import pg, { QueryResultRow } from 'pg';
import fs from 'fs';

const { Pool } = pg;

export interface DatabaseConfig {
  host: string;
  port: number;
  database: string;
  user: string;
  password: string;
  ssl?: boolean | { rejectUnauthorized: boolean; ca?: string };
  maxConnections?: number;
  idleTimeoutMs?: number;
  connectionTimeoutMs?: number;
}

// Default configuration from environment variables
function getDefaultConfig(): DatabaseConfig {
  return {
    host: process.env.DB_HOST || 'localhost',
    port: parseInt(process.env.DB_PORT || '5432', 10),
    database: process.env.DB_NAME || 'fhe_dex',
    user: process.env.DB_USER || 'fhe_dex',
    password: process.env.DB_PASSWORD || '',
    ssl: process.env.DB_SSL === 'true'
      ? {
          rejectUnauthorized: process.env.NODE_ENV === 'production',
          ...(process.env.DB_SSL_CA_PATH
            ? { ca: fs.readFileSync(process.env.DB_SSL_CA_PATH, 'utf-8') }
            : {}),
        }
      : false,
    maxConnections: parseInt(process.env.DB_MAX_CONNECTIONS || '20', 10),
    idleTimeoutMs: parseInt(process.env.DB_IDLE_TIMEOUT_MS || '30000', 10),
    connectionTimeoutMs: parseInt(process.env.DB_CONNECTION_TIMEOUT_MS || '5000', 10),
  };
}

let pool: pg.Pool | null = null;
let isShuttingDown = false;

/**
 * Initialize the database connection pool
 */
export async function initDatabase(config?: Partial<DatabaseConfig>): Promise<pg.Pool> {
  if (pool) {
    return pool;
  }

  const fullConfig = { ...getDefaultConfig(), ...config };

  pool = new Pool({
    host: fullConfig.host,
    port: fullConfig.port,
    database: fullConfig.database,
    user: fullConfig.user,
    password: fullConfig.password,
    ssl: fullConfig.ssl,
    max: fullConfig.maxConnections,
    idleTimeoutMillis: fullConfig.idleTimeoutMs,
    connectionTimeoutMillis: fullConfig.connectionTimeoutMs,
  });

  // Handle pool errors
  pool.on('error', (err: Error) => {
    console.error('[Database] Unexpected pool error:', err);
  });

  pool.on('connect', () => {
    console.log('[Database] New client connected to pool');
  });

  // Test connection
  try {
    const client = await pool.connect();
    await client.query('SELECT NOW()');
    client.release();
    console.log(`[Database] Connected to PostgreSQL at ${fullConfig.host}:${fullConfig.port}/${fullConfig.database}`);
  } catch (error) {
    console.error('[Database] Failed to connect:', error);
    throw error;
  }

  // Register shutdown handlers
  process.on('SIGINT', () => gracefulShutdown('SIGINT'));
  process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));

  return pool;
}

/**
 * Get the database pool (throws if not initialized)
 */
export function getPool(): pg.Pool {
  if (!pool) {
    throw new Error('Database not initialized. Call initDatabase() first.');
  }
  return pool;
}

/**
 * Check if database is available
 */
export function isDatabaseAvailable(): boolean {
  return pool !== null && !isShuttingDown;
}

/**
 * Execute a query with automatic retry on transient failures
 */
export async function query<T extends QueryResultRow = QueryResultRow>(
  text: string,
  params?: unknown[],
  retries = 3
): Promise<pg.QueryResult<T>> {
  const db = getPool();

  for (let attempt = 1; attempt <= retries; attempt++) {
    try {
      return await db.query<T>(text, params);
    } catch (error) {
      const isTransient = isTransientError(error);

      if (attempt === retries || !isTransient) {
        console.error(`[Database] Query failed after ${attempt} attempts:`, error);
        throw error;
      }

      // Exponential backoff
      const delay = Math.min(100 * Math.pow(2, attempt - 1), 2000);
      console.warn(`[Database] Transient error, retrying in ${delay}ms (attempt ${attempt}/${retries})`);
      await sleep(delay);
    }
  }

  throw new Error('Query failed after all retries');
}

/**
 * Execute a transaction with automatic retry
 */
export async function transaction<T>(
  callback: (client: pg.PoolClient) => Promise<T>,
  retries = 3
): Promise<T> {
  const db = getPool();

  for (let attempt = 1; attempt <= retries; attempt++) {
    const client = await db.connect();

    try {
      await client.query('BEGIN');
      const result = await callback(client);
      await client.query('COMMIT');
      return result;
    } catch (error) {
      await client.query('ROLLBACK');
      const isTransient = isTransientError(error);

      if (attempt === retries || !isTransient) {
        console.error(`[Database] Transaction failed after ${attempt} attempts:`, error);
        throw error;
      }

      const delay = Math.min(100 * Math.pow(2, attempt - 1), 2000);
      console.warn(`[Database] Transient error in transaction, retrying in ${delay}ms`);
      await sleep(delay);
    } finally {
      client.release();
    }
  }

  throw new Error('Transaction failed after all retries');
}

/**
 * Check if an error is transient (connection issues, deadlocks)
 */
function isTransientError(error: unknown): boolean {
  if (error instanceof Error) {
    const code = (error as { code?: string }).code;

    // PostgreSQL transient error codes
    const transientCodes = [
      'ECONNRESET',
      'ECONNREFUSED',
      'ETIMEDOUT',
      '40001', // serialization_failure
      '40P01', // deadlock_detected
      '57P01', // admin_shutdown
      '57P02', // crash_shutdown
      '57P03', // cannot_connect_now
      '08000', // connection_exception
      '08003', // connection_does_not_exist
      '08006', // connection_failure
    ];

    return transientCodes.includes(code || '');
  }
  return false;
}

/**
 * Graceful shutdown
 */
async function gracefulShutdown(signal: string): Promise<void> {
  if (isShuttingDown) return;
  isShuttingDown = true;

  console.log(`[Database] Received ${signal}, closing pool...`);

  if (pool) {
    try {
      await pool.end();
      console.log('[Database] Pool closed gracefully');
    } catch (error) {
      console.error('[Database] Error closing pool:', error);
    }
  }
}

/**
 * Close the database pool (for testing/cleanup)
 */
export async function closeDatabase(): Promise<void> {
  if (pool) {
    await pool.end();
    pool = null;
    isShuttingDown = false;
    console.log('[Database] Connection closed');
  }
}

/**
 * Health check - verify database is responsive
 */
export async function healthCheck(): Promise<{ healthy: boolean; latencyMs: number }> {
  const start = Date.now();

  try {
    await query('SELECT 1');
    return {
      healthy: true,
      latencyMs: Date.now() - start,
    };
  } catch {
    return {
      healthy: false,
      latencyMs: Date.now() - start,
    };
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise(resolve => setTimeout(resolve, ms));
}

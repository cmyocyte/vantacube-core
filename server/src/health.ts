/**
 * Health Check Module
 *
 * Provides comprehensive health checks for all system components.
 * Used by Kubernetes liveness/readiness probes and monitoring systems.
 */

import { Request, Response, Router } from 'express';
import { healthCheck as dbHealthCheck, isDatabaseAvailable } from './db/connection.js';
import { isRedisAvailable, getRedis } from './db/redis.js';
import { registry } from './metrics.js';
import { getCurrentTraceId, isTracingEnabled } from './tracing.js';

export interface HealthStatus {
  status: 'healthy' | 'degraded' | 'unhealthy';
  timestamp: string;
  version: string;
  uptime: number;
  traceId?: string;
  checks: {
    [key: string]: {
      status: 'pass' | 'warn' | 'fail';
      latencyMs?: number;
      message?: string;
    };
  };
}

const startTime = Date.now();
const VERSION = process.env.npm_package_version || '0.1.0';

// External health check hooks (set by coordinator/store at startup)
type CoprocessorHealthResult = { healthy: boolean; latencyMs?: number; version?: string };
type OrderPoolStats = { pending: number; matched: number };
let coprocessorHealthFn: (() => Promise<CoprocessorHealthResult>) | null = null;
let orderPoolStatsFn: (() => Promise<OrderPoolStats>) | null = null;

/**
 * Register the coprocessor health check function.
 * Called by FheCoordinator during initialization.
 */
export function setCoprocessorHealthFn(fn: () => Promise<CoprocessorHealthResult>): void {
  coprocessorHealthFn = fn;
}

/**
 * Register the order pool stats function.
 * Called by EncryptedOrderStore during initialization.
 */
export function setOrderPoolStatsFn(fn: () => Promise<OrderPoolStats>): void {
  orderPoolStatsFn = fn;
}

/**
 * Measure event loop lag by scheduling a timer and checking actual vs expected delay.
 */
function measureEventLoopLag(): Promise<number> {
  return new Promise((resolve) => {
    const start = process.hrtime.bigint();
    setImmediate(() => {
      const elapsed = Number(process.hrtime.bigint() - start) / 1_000_000; // ns -> ms
      resolve(Math.round(elapsed));
    });
  });
}

/**
 * Perform comprehensive health check
 */
export async function getHealthStatus(): Promise<HealthStatus> {
  const checks: HealthStatus['checks'] = {};

  // Database check
  if (isDatabaseAvailable()) {
    try {
      const dbResult = await dbHealthCheck();
      checks.database = {
        status: dbResult.healthy ? 'pass' : 'fail',
        latencyMs: dbResult.latencyMs,
      };
    } catch (error) {
      checks.database = {
        status: 'fail',
        message: error instanceof Error ? error.message : 'Unknown error',
      };
    }
  } else {
    checks.database = {
      status: 'warn',
      message: 'Not configured (using in-memory storage)',
    };
  }

  // Redis check
  if (isRedisAvailable()) {
    try {
      const redis = getRedis();
      if (redis) {
        const start = Date.now();
        await redis.ping();
        const latencyMs = Date.now() - start;
        checks.redis = {
          status: 'pass',
          latencyMs,
        };
      } else {
        checks.redis = {
          status: 'fail',
          message: 'Redis client not available',
        };
      }
    } catch (error) {
      checks.redis = {
        status: 'fail',
        message: error instanceof Error ? error.message : 'Unknown error',
      };
    }
  } else {
    checks.redis = {
      status: 'warn',
      message: 'Not configured (using in-memory fallback)',
    };
  }

  // Tracing check
  checks.tracing = {
    status: isTracingEnabled() ? 'pass' : 'warn',
    message: isTracingEnabled() ? 'OpenTelemetry active' : 'Disabled',
  };

  // Memory check
  const memUsage = process.memoryUsage();
  const heapUsedMB = memUsage.heapUsed / 1024 / 1024;
  const heapTotalMB = memUsage.heapTotal / 1024 / 1024;
  const heapUsagePercent = (heapUsedMB / heapTotalMB) * 100;

  checks.memory = {
    status: heapUsagePercent > 90 ? 'warn' : 'pass',
    message: `${heapUsedMB.toFixed(1)}MB / ${heapTotalMB.toFixed(1)}MB (${heapUsagePercent.toFixed(1)}%)`,
  };

  // Event loop lag check
  const lagMs = await measureEventLoopLag();
  checks.eventLoop = {
    status: lagMs > 500 ? 'warn' : lagMs > 1000 ? 'fail' : 'pass',
    latencyMs: lagMs,
    message: `${lagMs}ms lag`,
  };

  // Coprocessor connectivity (registered externally via setCoprocessorHealthFn)
  if (coprocessorHealthFn) {
    try {
      const coprocessorResult = await coprocessorHealthFn();
      checks.coprocessor = {
        status: coprocessorResult.healthy ? 'pass' : 'fail',
        latencyMs: coprocessorResult.latencyMs,
        message: coprocessorResult.version
          ? `v${coprocessorResult.version}`
          : coprocessorResult.healthy ? 'connected' : 'unreachable',
      };
    } catch {
      checks.coprocessor = {
        status: 'fail',
        message: 'Health check threw exception',
      };
    }
  } else {
    checks.coprocessor = {
      status: 'warn',
      message: 'Not configured',
    };
  }

  // Order pool stats (registered externally via setOrderPoolStatsFn)
  if (orderPoolStatsFn) {
    try {
      const poolStats = await orderPoolStatsFn();
      checks.orderPool = {
        status: 'pass',
        message: `${poolStats.pending} pending, ${poolStats.matched} matched`,
      };
    } catch {
      checks.orderPool = {
        status: 'warn',
        message: 'Could not fetch pool stats',
      };
    }
  }

  // Determine overall status
  const failCount = Object.values(checks).filter((c) => c.status === 'fail').length;
  const warnCount = Object.values(checks).filter((c) => c.status === 'warn').length;

  let status: HealthStatus['status'] = 'healthy';
  if (failCount > 0) {
    status = 'unhealthy';
  } else if (warnCount > 0) {
    status = 'degraded';
  }

  return {
    status,
    timestamp: new Date().toISOString(),
    version: VERSION,
    uptime: Math.floor((Date.now() - startTime) / 1000),
    traceId: getCurrentTraceId(),
    checks,
  };
}

/**
 * Create health check router
 */
export function createHealthRouter(): Router {
  const router = Router();

  // Liveness probe - basic check that the server is running
  router.get('/health/live', (_req: Request, res: Response) => {
    res.json({
      status: 'ok',
      timestamp: new Date().toISOString(),
    });
  });

  // Readiness probe - check that the server is ready to accept traffic
  router.get('/health/ready', async (_req: Request, res: Response) => {
    try {
      const health = await getHealthStatus();

      if (health.status === 'unhealthy') {
        return res.status(503).json(health);
      }

      res.json(health);
    } catch (error) {
      res.status(503).json({
        status: 'unhealthy',
        timestamp: new Date().toISOString(),
        error: error instanceof Error ? error.message : 'Health check failed',
      });
    }
  });

  // Detailed health - full health check with all component status
  router.get('/health', async (_req: Request, res: Response) => {
    try {
      const health = await getHealthStatus();
      const statusCode = health.status === 'unhealthy' ? 503 : 200;
      res.status(statusCode).json(health);
    } catch (error) {
      res.status(503).json({
        status: 'unhealthy',
        timestamp: new Date().toISOString(),
        error: error instanceof Error ? error.message : 'Health check failed',
      });
    }
  });

  // Prometheus metrics endpoint
  router.get('/metrics', async (_req: Request, res: Response) => {
    try {
      res.set('Content-Type', registry.contentType);
      res.end(await registry.metrics());
    } catch (error) {
      res.status(500).json({
        error: 'Failed to collect metrics',
      });
    }
  });

  // Version endpoint
  router.get('/version', (_req: Request, res: Response) => {
    res.json({
      version: VERSION,
      environment: process.env.NODE_ENV || 'development',
      nodeVersion: process.version,
      uptime: Math.floor((Date.now() - startTime) / 1000),
    });
  });

  return router;
}

export default createHealthRouter;

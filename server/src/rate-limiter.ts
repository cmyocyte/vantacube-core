/**
 * Redis-Backed Rate Limiter
 *
 * Provides distributed rate limiting using Redis sliding window algorithm.
 * Falls back to in-memory rate limiting when Redis is unavailable.
 */

import { Request, Response, NextFunction, RequestHandler } from 'express';
import { isRedisAvailable, checkRateLimit } from './db/redis.js';

export interface RateLimitConfig {
  /** Time window in milliseconds */
  windowMs: number;
  /** Maximum requests per window */
  max: number;
  /** Key generator function (default: IP address) */
  keyGenerator?: (req: Request) => string;
  /** Custom message for rate limit exceeded */
  message?: string | object;
  /** Skip rate limiting for certain requests */
  skip?: (req: Request) => boolean;
  /** Include rate limit headers in response */
  headers?: boolean;
}

// In-memory fallback store
const memoryStore = new Map<string, { count: number; resetAt: number }>();

// Cleanup interval for memory store
setInterval(() => {
  const now = Date.now();
  for (const [key, value] of memoryStore.entries()) {
    if (value.resetAt < now) {
      memoryStore.delete(key);
    }
  }
}, 60000); // Cleanup every minute

/**
 * Check rate limit using in-memory store (fallback)
 */
function checkMemoryRateLimit(
  key: string,
  windowMs: number,
  maxRequests: number
): { allowed: boolean; remaining: number; resetAt: number } {
  const now = Date.now();
  const record = memoryStore.get(key);

  if (!record || record.resetAt < now) {
    // New window
    memoryStore.set(key, { count: 1, resetAt: now + windowMs });
    return { allowed: true, remaining: maxRequests - 1, resetAt: now + windowMs };
  }

  // Existing window
  record.count++;
  const allowed = record.count <= maxRequests;
  const remaining = Math.max(0, maxRequests - record.count);

  return { allowed, remaining, resetAt: record.resetAt };
}

/**
 * Create a rate limiter middleware
 */
export function createRateLimiter(config: RateLimitConfig): RequestHandler {
  const {
    windowMs,
    max,
    keyGenerator = (req) => req.ip || req.socket.remoteAddress || 'unknown',
    message = { success: false, error: 'Too many requests. Please try again later.' },
    skip,
    headers = true,
  } = config;

  return async (req: Request, res: Response, next: NextFunction) => {
    // Check if we should skip rate limiting
    if (skip && skip(req)) {
      return next();
    }

    const key = keyGenerator(req);

    try {
      let result: { allowed: boolean; remaining: number; resetAt: number };

      if (isRedisAvailable()) {
        // Use Redis for distributed rate limiting
        const redisResult = await checkRateLimit(key, max, Math.floor(windowMs / 1000));
        result = {
          allowed: redisResult.allowed,
          remaining: redisResult.remaining,
          resetAt: Date.now() + redisResult.resetIn * 1000,
        };
      } else {
        // Fallback to in-memory rate limiting
        result = checkMemoryRateLimit(key, windowMs, max);
      }

      // Set rate limit headers
      if (headers) {
        res.setHeader('X-RateLimit-Limit', max);
        res.setHeader('X-RateLimit-Remaining', result.remaining);
        res.setHeader('X-RateLimit-Reset', Math.ceil(result.resetAt / 1000));
      }

      if (!result.allowed) {
        res.setHeader('Retry-After', Math.ceil((result.resetAt - Date.now()) / 1000));
        return res.status(429).json(message);
      }

      next();
    } catch (error) {
      console.error('[RateLimiter] Error:', error);
      // Fail open - allow request if rate limiting fails
      next();
    }
  };
}

/**
 * Get rate limit status without incrementing
 */
export async function getRateLimitInfo(
  identifier: string,
  windowMs: number,
  maxRequests: number
): Promise<{ remaining: number; resetAt: number; isLimited: boolean }> {
  // Check memory store (Redis would increment, so we only use memory for status checks)
  const now = Date.now();
  const record = memoryStore.get(identifier);

  if (!record || record.resetAt < now) {
    return { remaining: maxRequests, resetAt: now + windowMs, isLimited: false };
  }

  return {
    remaining: Math.max(0, maxRequests - record.count),
    resetAt: record.resetAt,
    isLimited: record.count >= maxRequests,
  };
}

// =============================================================================
// Pre-configured Rate Limiters
// =============================================================================

/**
 * Rate limiter for order submissions (10 orders per minute per IP)
 */
export const orderSubmissionLimiter: RequestHandler = createRateLimiter({
  windowMs: 60 * 1000,
  max: 10,
  message: {
    success: false,
    error: 'Too many orders submitted. Please try again later.',
  },
});

/**
 * Rate limiter for order submissions by wallet (20 orders per minute per wallet)
 */
export const orderSubmissionByWalletLimiter: RequestHandler = createRateLimiter({
  windowMs: 60 * 1000,
  max: 20,
  keyGenerator: (req) => {
    // Extract wallet from request body
    const owner = req.body?.owner;
    return owner ? `wallet:${owner}` : req.ip || 'unknown';
  },
  message: {
    success: false,
    error: 'Too many orders from this wallet. Please try again later.',
  },
});

/**
 * Rate limiter for cancellations (5 per minute per IP)
 */
export const cancellationLimiter: RequestHandler = createRateLimiter({
  windowMs: 60 * 1000,
  max: 5,
  message: {
    success: false,
    error: 'Too many cancellation requests. Please try again later.',
  },
});

/**
 * Rate limiter for general API (100 requests per minute per IP)
 */
export const generalApiLimiter: RequestHandler = createRateLimiter({
  windowMs: 60 * 1000,
  max: 100,
  message: {
    success: false,
    error: 'Too many requests. Please try again later.',
  },
});

/**
 * Rate limiter for FHE public key requests (30 per minute)
 * This endpoint is resource-intensive
 */
export const fheKeyLimiter: RequestHandler = createRateLimiter({
  windowMs: 60 * 1000,
  max: 30,
  message: {
    success: false,
    error: 'Too many key requests. Please cache the public key.',
  },
});

/**
 * Strict rate limiter for authenticated endpoints (by wallet)
 */
export function createWalletRateLimiter(
  windowMs: number,
  max: number,
  walletExtractor: (req: Request) => string | undefined
): RequestHandler {
  return createRateLimiter({
    windowMs,
    max,
    keyGenerator: (req) => {
      const wallet = walletExtractor(req);
      return wallet ? `wallet:${wallet}` : `ip:${req.ip || 'unknown'}`;
    },
  });
}

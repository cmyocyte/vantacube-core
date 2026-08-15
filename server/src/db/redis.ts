/**
 * Redis Client Module
 *
 * Provides Redis connection for:
 * - Nonce tracking (replay protection)
 * - Rate limiting
 * - Caching
 */

// Use dynamic import for ioredis
let Redis: any = null;
type RedisClient = any;

async function loadRedis() {
  if (!Redis) {
    const mod = await import('ioredis');
    Redis = mod.default;
  }
  return Redis;
}

export interface RedisConfig {
  host: string;
  port: number;
  password?: string;
  db?: number;
  keyPrefix?: string;
  maxRetriesPerRequest?: number;
  enableReadyCheck?: boolean;
}

// Default configuration from environment variables
function getDefaultConfig(): RedisConfig {
  return {
    host: process.env.REDIS_HOST || 'localhost',
    port: parseInt(process.env.REDIS_PORT || '6379', 10),
    password: process.env.REDIS_PASSWORD || undefined,
    db: parseInt(process.env.REDIS_DB || '0', 10),
    keyPrefix: process.env.REDIS_KEY_PREFIX || 'nexus:',
    maxRetriesPerRequest: 3,
    enableReadyCheck: true,
  };
}

let redis: RedisClient | null = null;
let isAvailable = false;

/**
 * Initialize the Redis connection
 */
export async function initRedis(config?: Partial<RedisConfig>): Promise<RedisClient | null> {
  if (redis) {
    return redis;
  }

  const fullConfig = { ...getDefaultConfig(), ...config };

  try {
    const RedisClass = await loadRedis();
    const newRedis = new RedisClass({
      host: fullConfig.host,
      port: fullConfig.port,
      password: fullConfig.password,
      db: fullConfig.db,
      keyPrefix: fullConfig.keyPrefix,
      maxRetriesPerRequest: fullConfig.maxRetriesPerRequest,
      enableReadyCheck: fullConfig.enableReadyCheck,
      lazyConnect: true,
    });

    // Handle connection events
    newRedis.on('error', (err: Error) => {
      console.error('[Redis] Connection error:', err.message);
      isAvailable = false;
    });

    newRedis.on('connect', () => {
      console.log(`[Redis] Connected to ${fullConfig.host}:${fullConfig.port}`);
      isAvailable = true;
    });

    newRedis.on('close', () => {
      console.log('[Redis] Connection closed');
      isAvailable = false;
    });

    // Connect
    await newRedis.connect();

    // Test connection
    await newRedis.ping();
    isAvailable = true;
    redis = newRedis;

    console.log(`[Redis] Ready - using db ${fullConfig.db}`);
    return redis;
  } catch (error) {
    console.warn('[Redis] Failed to connect:', error instanceof Error ? error.message : error);
    console.warn('[Redis] Running without Redis - nonce tracking will use in-memory fallback');
    isAvailable = false;
    redis = null;
    return null;
  }
}

/**
 * Get the Redis client (may be null if not available)
 */
export function getRedis(): RedisClient | null {
  return redis;
}

/**
 * Check if Redis is available
 */
export function isRedisAvailable(): boolean {
  return isAvailable;
}

/**
 * Close the Redis connection
 */
export async function closeRedis(): Promise<void> {
  if (redis) {
    await redis.quit();
    redis = null;
    isAvailable = false;
    console.log('[Redis] Connection closed');
  }
}

// =============================================================================
// Nonce Tracking Functions
// =============================================================================

const NONCE_PREFIX = 'nonce:';
const NONCE_EXPIRY_SECONDS = 3600; // 1 hour

/**
 * Check if a nonce has been used and mark it as used (atomic operation)
 * Returns true if nonce was successfully recorded (not seen before)
 * Returns false if nonce was already used (replay attack)
 */
export async function checkAndRecordNonce(wallet: string, nonce: number): Promise<boolean> {
  if (!redis) {
    // Fall back to in-memory tracking when Redis is unavailable
    return checkAndRecordNonceInMemory(wallet, nonce);
  }

  const key = `${NONCE_PREFIX}${wallet}:${nonce}`;

  try {
    // SETNX: Set if not exists, returns 1 if set, 0 if already exists
    const result = await redis.setnx(key, Date.now().toString());

    if (result === 1) {
      // Set expiry on the key
      await redis.expire(key, NONCE_EXPIRY_SECONDS);
      return true;
    }

    return false; // Nonce already exists
  } catch (error) {
    console.error('[Redis] Nonce check failed:', error);
    // Fall back to in-memory on error
    return checkAndRecordNonceInMemory(wallet, nonce);
  }
}

// In-memory fallback for nonce tracking
const inMemoryNonces = new Map<string, Set<number>>();

function checkAndRecordNonceInMemory(wallet: string, nonce: number): boolean {
  if (!inMemoryNonces.has(wallet)) {
    inMemoryNonces.set(wallet, new Set());
  }

  const nonces = inMemoryNonces.get(wallet)!;

  if (nonces.has(nonce)) {
    return false; // Already seen
  }

  nonces.add(nonce);

  // Cleanup old nonces (keep last 1000 per wallet)
  if (nonces.size > 1000) {
    const array = Array.from(nonces);
    const toRemove = array.slice(0, 500);
    toRemove.forEach((n) => nonces.delete(n));
  }

  return true;
}

// =============================================================================
// Rate Limiting Functions
// =============================================================================

const RATE_LIMIT_PREFIX = 'rate:';

/**
 * Check rate limit for a key (e.g., IP address)
 * Returns true if within limit, false if exceeded
 */
export async function checkRateLimit(
  key: string,
  limit: number,
  windowSeconds: number
): Promise<{ allowed: boolean; remaining: number; resetIn: number }> {
  if (!redis) {
    // No rate limiting when Redis is unavailable
    return { allowed: true, remaining: limit, resetIn: windowSeconds };
  }

  const redisKey = `${RATE_LIMIT_PREFIX}${key}`;

  try {
    const multi = redis.multi();
    multi.incr(redisKey);
    multi.ttl(redisKey);

    const results = await multi.exec();
    if (!results) {
      return { allowed: true, remaining: limit, resetIn: windowSeconds };
    }

    const count = results[0][1] as number;
    let ttl = results[1][1] as number;

    // Set expiry on first request
    if (ttl === -1) {
      await redis.expire(redisKey, windowSeconds);
      ttl = windowSeconds;
    }

    const allowed = count <= limit;
    const remaining = Math.max(0, limit - count);

    return { allowed, remaining, resetIn: ttl };
  } catch (error) {
    console.error('[Redis] Rate limit check failed:', error);
    return { allowed: true, remaining: limit, resetIn: windowSeconds };
  }
}

// =============================================================================
// Caching Functions
// =============================================================================

const CACHE_PREFIX = 'cache:';

/**
 * Get a cached value
 */
export async function getCached<T>(key: string): Promise<T | null> {
  if (!redis) {
    return null;
  }

  try {
    const value = await redis.get(`${CACHE_PREFIX}${key}`);
    if (value) {
      return JSON.parse(value) as T;
    }
    return null;
  } catch (error) {
    console.error('[Redis] Cache get failed:', error);
    return null;
  }
}

/**
 * Set a cached value
 */
export async function setCached<T>(key: string, value: T, ttlSeconds: number): Promise<void> {
  if (!redis) {
    return;
  }

  try {
    await redis.setex(`${CACHE_PREFIX}${key}`, ttlSeconds, JSON.stringify(value));
  } catch (error) {
    console.error('[Redis] Cache set failed:', error);
  }
}

/**
 * Delete a cached value
 */
export async function deleteCached(key: string): Promise<void> {
  if (!redis) {
    return;
  }

  try {
    await redis.del(`${CACHE_PREFIX}${key}`);
  } catch (error) {
    console.error('[Redis] Cache delete failed:', error);
  }
}

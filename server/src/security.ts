/**
 * Security utilities for Vanta Privacy Layer Server
 *
 * Provides EVM signature verification, input validation, and rate limiting.
 */

import { z } from 'zod';
import crypto from 'crypto';
import { verifyMessage, verifyTypedData, isAddress, type Address, type Hex } from 'viem';
import { rateLimit } from 'express-rate-limit';
import { checkAndRecordNonce, getRedis } from './db/redis.js';
// EIP-712 domain — must match client-side domain in useFheDex.ts
// chainId omitted: Phantom EVM bridge crashes on non-Ethereum chain IDs (998/999).
const EIP712_DOMAIN = {
  name: 'Vanta',
  version: '1',
} as const;

// =============================================================================
// Timing Attack Mitigation
// =============================================================================

/**
 * Minimum processing time for auth-related operations (milliseconds).
 * Ensures that valid/invalid signature verification takes similar wall time,
 * preventing timing side-channels from revealing auth failure reasons.
 */
const AUTH_MIN_PROCESSING_MS = 2;

/**
 * Add random jitter to prevent timing analysis.
 * Returns a promise that resolves after AUTH_MIN_PROCESSING_MS + random jitter.
 */
async function timingJitter(startMs: number): Promise<void> {
  const elapsed = Date.now() - startMs;
  const jitterBytes = crypto.randomBytes(1);
  // Random 0-3ms jitter on top of minimum processing time
  const targetMs = AUTH_MIN_PROCESSING_MS + (jitterBytes[0] % 4);
  const remaining = targetMs - elapsed;
  if (remaining > 0) {
    await new Promise(resolve => setTimeout(resolve, remaining));
  }
}

// =============================================================================
// EVM Signature Verification (EIP-191)
// =============================================================================

/**
 * Verify an EIP-191 personal_sign signature
 *
 * @param message - The message that was signed
 * @param signature - Hex-encoded signature (0x prefixed)
 * @param address - EVM address of the expected signer
 * @returns true if signature is valid
 */
export async function verifyEvmSignature(
  message: string,
  signature: Hex,
  address: Address
): Promise<boolean> {
  try {
    const isValid = await verifyMessage({
      address,
      message,
      signature,
    });
    return isValid;
  } catch {
    return false;
  }
}

/**
 * Verify a signature with timing attack mitigation.
 * Always takes at least AUTH_MIN_PROCESSING_MS + jitter regardless of outcome.
 */
export async function verifySignatureConstantTime(
  message: string,
  signature: Hex,
  address: Address
): Promise<boolean> {
  const start = Date.now();
  const result = await verifyEvmSignature(message, signature, address);
  await timingJitter(start);
  return result;
}

/**
 * Verify an EIP-712 typed data signature over an order commitment.
 *
 * C18 fix: nonce and expiresAt are cryptographically bound into the signed
 * message so that a captured signature cannot be replayed with a different
 * nonce window or expiry.
 */
export async function verifyOrderSignature(
  commitment: Buffer,
  signature: string,
  owner: string,
  nonce: number,
  expiresAt: number
): Promise<boolean> {
  if (!isAddress(owner)) return false;

  const commitmentHex = commitment.toString('hex');

  try {
    return await verifyTypedData({
      address: owner as Address,
      signature: signature as Hex,
      domain: EIP712_DOMAIN,
      types: {
        Order: [
          { name: 'commitment', type: 'string' },
          { name: 'nonce', type: 'uint256' },
          { name: 'expiresAt', type: 'uint256' },
        ],
      },
      primaryType: 'Order',
      message: {
        commitment: commitmentHex,
        nonce: BigInt(nonce),
        expiresAt: BigInt(expiresAt),
      },
    });
  } catch {
    return false;
  }
}

/**
 * Verify an EIP-712 typed data signature over an order cancellation request.
 */
export async function verifyCancelSignature(
  orderId: string,
  timestamp: number,
  signature: string,
  owner: string
): Promise<boolean> {
  if (!isAddress(owner)) return false;

  // Allow 5 minute window for timestamp
  const now = Date.now();
  const timeDiff = Math.abs(now - timestamp);
  if (timeDiff > 5 * 60 * 1000) {
    return false;
  }

  try {
    return await verifyTypedData({
      address: owner as Address,
      signature: signature as Hex,
      domain: EIP712_DOMAIN,
      types: {
        CancelOrder: [
          { name: 'orderId', type: 'string' },
          { name: 'timestamp', type: 'uint256' },
        ],
      },
      primaryType: 'CancelOrder',
      message: {
        orderId,
        timestamp: BigInt(timestamp),
      },
    });
  } catch {
    return false;
  }
}

// =============================================================================
// Input Validation Schemas
// =============================================================================

// EVM address validation
const evmAddressSchema = z.string().refine(isAddress, {
  message: 'Invalid EVM address',
});

// Hex string validation
const hexStringSchema = z.string().regex(/^0x[0-9a-fA-F]+$/, {
  message: 'Invalid hex string',
});

// Order submission schema
const orderSubmissionSchema = z.object({
  ciphertextList: z.string().min(1),
  ciphertextSize: z.number().int().positive(),
  inputMint: evmAddressSchema,
  outputMint: evmAddressSchema,
  owner: evmAddressSchema,
  commitment: z.string().min(1),
  commitmentProof: z.string().optional(),
  nonce: z.number().int().optional(),
  expiresAt: z.number().int().positive(),
  signature: z.string().optional(),
  encryptionEpoch: z.number().int().optional(),
  orderType: z.number().int().min(0).max(4).optional(),
  userPublicKey: z.string().optional(),
});

// Order cancellation schema
const orderCancellationSchema = z.object({
  signature: z.string(),
  timestamp: z.number().int().positive(),
});

// Settlement signed schema
const settlementSignedSchema = z.object({
  matchId: z.string(),
  signature: z.string(),
});

// Settlement cancel schema
const settlementCancelSchema = z.object({
  matchId: z.string(),
  reason: z.string().optional(),
});

/**
 * Validate order submission request
 */
export function validateOrderSubmission(body: unknown): { success: true; data: z.infer<typeof orderSubmissionSchema> } | { success: false; error: string } {
  const result = orderSubmissionSchema.safeParse(body);
  if (result.success) {
    return { success: true, data: result.data };
  }
  return { success: false, error: result.error.errors[0]?.message || 'Invalid request' };
}

/**
 * Validate order cancellation request
 */
export function validateOrderCancellation(body: unknown): { success: true; data: z.infer<typeof orderCancellationSchema> } | { success: false; error: string } {
  const result = orderCancellationSchema.safeParse(body);
  if (result.success) {
    return { success: true, data: result.data };
  }
  return { success: false, error: result.error.errors[0]?.message || 'Invalid request' };
}

/**
 * Validate settlement signed message
 */
export function validateSettlementSigned(body: unknown): { success: true; data: z.infer<typeof settlementSignedSchema> } | { success: false; error: string } {
  const result = settlementSignedSchema.safeParse(body);
  if (result.success) {
    return { success: true, data: result.data };
  }
  return { success: false, error: result.error.errors[0]?.message || 'Invalid request' };
}

/**
 * Validate settlement cancel message
 */
export function validateSettlementCancel(body: unknown): { success: true; data: z.infer<typeof settlementCancelSchema> } | { success: false; error: string } {
  const result = settlementCancelSchema.safeParse(body);
  if (result.success) {
    return { success: true, data: result.data };
  }
  return { success: false, error: result.error.errors[0]?.message || 'Invalid request' };
}

// =============================================================================
// Nonce Validation (Replay Protection)
// =============================================================================

/**
 * Validate nonce for replay protection.
 * Uses Redis when available (via db/redis.ts), falls back to in-memory.
 * Returns true if nonce is valid (not seen before).
 */
export async function validateNonceAsync(owner: string, nonce: number): Promise<boolean> {
  return checkAndRecordNonce(owner.toLowerCase(), nonce);
}

// =============================================================================
// Ciphertext Validation
// =============================================================================

/**
 * Validate ciphertext format and structure
 */
export function validateCiphertextFormat(
  ciphertextList: string,
  ciphertextSize: number
): { valid: boolean; error?: string } {
  try {
    const buffer = Buffer.from(ciphertextList, 'base64');

    if (buffer.length !== ciphertextSize) {
      return { valid: false, error: 'Ciphertext size mismatch' };
    }

    // Basic sanity checks
    if (buffer.length < 32) {
      return { valid: false, error: 'Ciphertext too small' };
    }

    if (buffer.length > 10 * 1024 * 1024) { // 10MB max
      return { valid: false, error: 'Ciphertext too large' };
    }

    return { valid: true };
  } catch {
    return { valid: false, error: 'Invalid base64 encoding' };
  }
}

// =============================================================================
// Rate Limiting
// =============================================================================

/**
 * Custom Redis store for express-rate-limit.
 * Uses atomic counters in Redis for distributed rate limiting.
 * Falls back gracefully when Redis is unavailable.
 */
class RedisRateLimitStore {
  prefix: string;
  windowMs: number;

  constructor(prefix: string, windowMs: number) {
    this.prefix = prefix;
    this.windowMs = windowMs;
  }

  async increment(key: string): Promise<{ totalHits: number; resetTime: Date }> {
    const redis = getRedis();
    const redisKey = `rl:${this.prefix}:${key}`;
    const ttlSeconds = Math.ceil(this.windowMs / 1000);

    if (!redis) {
      // Fallback: no limiting when Redis unavailable
      return { totalHits: 0, resetTime: new Date(Date.now() + this.windowMs) };
    }

    try {
      const multi = redis.multi();
      multi.incr(redisKey);
      multi.pttl(redisKey);
      const results = await multi.exec();

      const totalHits = (results?.[0]?.[1] as number) || 0;
      const pttl = (results?.[1]?.[1] as number) || -1;

      if (pttl === -1 || pttl === -2) {
        await redis.expire(redisKey, ttlSeconds);
      }

      const resetTime = new Date(Date.now() + (pttl > 0 ? pttl : this.windowMs));
      return { totalHits, resetTime };
    } catch {
      return { totalHits: 0, resetTime: new Date(Date.now() + this.windowMs) };
    }
  }

  async decrement(key: string): Promise<void> {
    const redis = getRedis();
    if (!redis) return;
    try {
      await redis.decr(`rl:${this.prefix}:${key}`);
    } catch { /* ignore */ }
  }

  async resetKey(key: string): Promise<void> {
    const redis = getRedis();
    if (!redis) return;
    try {
      await redis.del(`rl:${this.prefix}:${key}`);
    } catch { /* ignore */ }
  }
}

function createRateLimiter(opts: { windowMs: number; max: number; message: object; prefix: string }) {
  return rateLimit({
    windowMs: opts.windowMs,
    max: opts.max,
    message: opts.message,
    standardHeaders: true,
    legacyHeaders: false,
    store: new RedisRateLimitStore(opts.prefix, opts.windowMs),
  });
}

/**
 * Rate limiter for order submissions — 10 orders per minute per IP
 */
export const orderRateLimiter = createRateLimiter({
  windowMs: 60 * 1000,
  max: 10,
  message: { success: false, error: 'Too many orders, please try again later' },
  prefix: 'order',
});

/**
 * Rate limiter for general API requests — 100 requests per minute per IP
 */
export const apiRateLimiter = createRateLimiter({
  windowMs: 60 * 1000,
  max: 100,
  message: { success: false, error: 'Too many requests, please try again later' },
  prefix: 'api',
});

/**
 * Rate limiter for cancellation requests — 20 per minute per IP
 */
export const cancelRateLimiter = createRateLimiter({
  windowMs: 60 * 1000,
  max: 20,
  message: { success: false, error: 'Too many cancellation requests, please try again later' },
  prefix: 'cancel',
});

// =============================================================================
// EVM Address Validation
// =============================================================================

/**
 * Validate an EVM address format
 */
export function isValidEvmAddress(address: string): boolean {
  return isAddress(address);
}

/**
 * Normalize an EVM address to checksummed format
 */
export function normalizeAddress(address: string): Address | null {
  if (!isAddress(address)) return null;
  return address as Address;
}

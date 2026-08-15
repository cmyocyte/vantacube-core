/**
 * Threshold Client Tests
 *
 * Tests for threshold decryption share combination, DLEQ proof
 * verification, and Lagrange interpolation math.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import crypto from 'crypto';
import {
  combineShares,
  verifyDleqProof,
  ThresholdClient,
  type DecryptionShare,
  type ThresholdClientConfig,
} from '../threshold-client.js';

// ============================================================
// Helper: create a DecryptionShare
// ============================================================

function makeShare(
  nodeIndex: number,
  shareData: Buffer,
  opts?: Partial<DecryptionShare>
): DecryptionShare {
  return {
    share: shareData,
    nodeIndex,
    nodeUrl: `localhost:5005${nodeIndex}`,
    signerPublicKey: opts?.signerPublicKey ?? Buffer.alloc(32, nodeIndex),
    dleqProof: opts?.dleqProof ?? Buffer.alloc(0), // empty = dev mode
  };
}

/**
 * Write a bigint into a little-endian Buffer (for test fixtures).
 */
function bigintToLE(value: bigint, length: number): Buffer {
  const buf = Buffer.alloc(length);
  let v = value;
  for (let i = 0; i < length; i++) {
    buf[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return buf;
}

/**
 * Read a little-endian Buffer back to bigint (for test assertions).
 */
function leToBigint(buf: Buffer): bigint {
  let result = 0n;
  for (let i = buf.length - 1; i >= 0; i--) {
    result = (result << 8n) | BigInt(buf[i]);
  }
  return result;
}

// BLS12-381 scalar field modulus (same as in threshold-client.ts)
const BLS12_381_R = BigInt(
  '0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001'
);

// ============================================================
// combineShares
// ============================================================

describe('combineShares', () => {
  it('should throw on empty shares array', () => {
    expect(() => combineShares([], 16)).toThrow('No shares to combine');
  });

  describe('small shares (single field element path, ≤32 bytes)', () => {
    it('should recover the secret from a single share (trivial 1-of-1)', () => {
      // With a single node at index 1, Lagrange L_1(0) = (0-1)/(1-1) is
      // degenerate.  But in the code: indices = [1], and the loop skips
      // j===nodeIndex, so numerator=1 and denominator=1 → coeff=1.
      // So combined = shareValue * 1 = shareValue.

      const secret = 42n;
      const share = makeShare(1, bigintToLE(secret, 32));

      const result = combineShares([share], 16);
      expect(result.amount).toBe(secret);
    });

    it('should recover secret from 2-of-3 Shamir shares', () => {
      // Shamir(2,3) over BLS12-381 scalar field.
      // Secret s = 1000, polynomial f(x) = s + a1*x
      // Pick a1 = 7
      const s = 1000n;
      const a1 = 7n;

      // f(1) = s + a1*1 = 1007
      // f(2) = s + a1*2 = 1014
      // f(3) = s + a1*3 = 1021
      const f1 = (s + a1 * 1n) % BLS12_381_R;
      const f2 = (s + a1 * 2n) % BLS12_381_R;
      const f3 = (s + a1 * 3n) % BLS12_381_R;

      // Use shares from nodes 1 and 2 to recover s
      const shares = [
        makeShare(1, bigintToLE(f1, 16)),
        makeShare(2, bigintToLE(f2, 16)),
      ];

      const result = combineShares(shares, 8);

      // The combined value at x=0 is the secret.
      // amount = lower 64 bits of secret
      expect(result.amount).toBe(s);
    });

    it('should recover secret using nodes 1 and 3 (non-consecutive)', () => {
      const s = 500n;
      const a1 = 13n;

      const f1 = (s + a1 * 1n) % BLS12_381_R;
      const f3 = (s + a1 * 3n) % BLS12_381_R;

      const shares = [
        makeShare(1, bigintToLE(f1, 16)),
        makeShare(3, bigintToLE(f3, 16)),
      ];

      const result = combineShares(shares, 8);
      expect(result.amount).toBe(s);
    });

    it('should recover secret from 3-of-5 with degree-2 polynomial', () => {
      // f(x) = s + a1*x + a2*x^2 (mod p)
      const s = 999_999n;
      const a1 = 42n;
      const a2 = 17n;

      const f = (x: bigint) =>
        (((s + a1 * x + a2 * x * x) % BLS12_381_R) + BLS12_381_R) %
        BLS12_381_R;

      const shares = [
        makeShare(1, bigintToLE(f(1n), 32)),
        makeShare(3, bigintToLE(f(3n), 32)),
        makeShare(5, bigintToLE(f(5n), 32)),
      ];

      const result = combineShares(shares, 16);
      expect(result.amount).toBe(s);
    });

    it('should extract amount and price from packed value', () => {
      // Secret = (price << 64) | amount
      const amount = 1_000_000_000_000_000_000n; // 1e18
      const price = 100_000_000n; // 1e8
      const packed = amount | (price << 64n);

      // Trivial 1-of-1 share
      const share = makeShare(1, bigintToLE(packed, 32));
      const result = combineShares([share], 16);

      expect(result.amount).toBe(amount);
      expect(result.price).toBe(price);
    });
  });

  describe('large shares (split into halves, >32 bytes)', () => {
    it('should combine amount and price halves independently', () => {
      // Share size 64 bytes → splits into two 32-byte halves
      const amountSecret = 12345n;
      const priceSecret = 67890n;

      // 1-of-1: trivial case
      const amountHalf = bigintToLE(amountSecret, 32);
      const priceHalf = bigintToLE(priceSecret, 32);
      const shareData = Buffer.concat([amountHalf, priceHalf]);

      const share = makeShare(1, shareData);
      const result = combineShares([share], 32);

      expect(result.amount).toBe(amountSecret);
      expect(result.price).toBe(priceSecret);
    });

    it('should recover both halves from 2-of-3 Shamir', () => {
      const amountSecret = 500n;
      const priceSecret = 700n;
      const a1_amount = 11n;
      const a1_price = 23n;

      const fAmount = (x: bigint) =>
        ((amountSecret + a1_amount * x) % BLS12_381_R + BLS12_381_R) %
        BLS12_381_R;
      const fPrice = (x: bigint) =>
        ((priceSecret + a1_price * x) % BLS12_381_R + BLS12_381_R) %
        BLS12_381_R;

      const makeShareData = (x: bigint) =>
        Buffer.concat([bigintToLE(fAmount(x), 32), bigintToLE(fPrice(x), 32)]);

      const shares = [
        makeShare(2, makeShareData(2n)),
        makeShare(4, makeShareData(4n)),
      ];

      const result = combineShares(shares, 32);

      expect(result.amount).toBe(amountSecret);
      expect(result.price).toBe(priceSecret);
    });

    it('should mask results to u64 range', () => {
      // Secret is larger than u64 — result should be masked
      const bigVal = (1n << 64n) + 42n; // Exceeds u64 by 42
      const share = makeShare(1, bigintToLE(bigVal, 32));

      const result = combineShares([share], 16);
      expect(result.amount).toBe(42n); // Lower 64 bits
    });
  });
});

// ============================================================
// verifyDleqProof
// ============================================================

describe('verifyDleqProof', () => {
  const encryptedData = Buffer.from('test-encrypted-data');

  it('should accept empty proof (development mode)', () => {
    const share = makeShare(1, Buffer.alloc(32), {
      dleqProof: Buffer.alloc(0),
    });

    expect(verifyDleqProof(share, encryptedData)).toBe(true);
  });

  it('should reject proof with wrong length (not 64)', () => {
    const share = makeShare(1, Buffer.alloc(32), {
      dleqProof: Buffer.alloc(48), // Wrong length
    });

    expect(verifyDleqProof(share, encryptedData)).toBe(false);
  });

  it('should accept valid proof with correct SHA256 challenge', () => {
    const nodeIndex = 3;
    const shareData = Buffer.from('share-data-here');
    const signerPk = Buffer.alloc(32, 0xab);

    // Compute the expected challenge:
    // SHA256(node_index_LE_u32 || signerPublicKey || encryptedData || share)
    const hasher = crypto.createHash('sha256');
    const indexBuf = Buffer.alloc(4);
    indexBuf.writeUInt32LE(nodeIndex);
    hasher.update(indexBuf);
    hasher.update(signerPk);
    hasher.update(encryptedData);
    hasher.update(shareData);
    const challenge = hasher.digest();

    // Proof = challenge (32 bytes) || response (32 bytes)
    const response = Buffer.alloc(32, 0xff);
    const proof = Buffer.concat([challenge, response]);

    const share = makeShare(nodeIndex, shareData, {
      signerPublicKey: signerPk,
      dleqProof: proof,
    });

    expect(verifyDleqProof(share, encryptedData)).toBe(true);
  });

  it('should reject proof with incorrect challenge', () => {
    const nodeIndex = 1;
    const shareData = Buffer.from('some-share');
    const signerPk = Buffer.alloc(32, 0x01);

    // Build a wrong challenge (random 32 bytes)
    const wrongChallenge = crypto.randomBytes(32);
    const response = Buffer.alloc(32);
    const proof = Buffer.concat([wrongChallenge, response]);

    const share = makeShare(nodeIndex, shareData, {
      signerPublicKey: signerPk,
      dleqProof: proof,
    });

    expect(verifyDleqProof(share, encryptedData)).toBe(false);
  });

  it('should be sensitive to node index changes', () => {
    const shareData = Buffer.from('share');
    const signerPk = Buffer.alloc(32, 0x42);

    // Compute challenge for node index 1
    const hasher = crypto.createHash('sha256');
    const indexBuf = Buffer.alloc(4);
    indexBuf.writeUInt32LE(1);
    hasher.update(indexBuf);
    hasher.update(signerPk);
    hasher.update(encryptedData);
    hasher.update(shareData);
    const challengeForNode1 = hasher.digest();

    const proof = Buffer.concat([challengeForNode1, Buffer.alloc(32)]);

    // Use the proof with node index 2 — should fail
    const share = makeShare(2, shareData, {
      signerPublicKey: signerPk,
      dleqProof: proof,
    });

    expect(verifyDleqProof(share, encryptedData)).toBe(false);
  });
});

// ============================================================
// ThresholdClient constructor validation
// ============================================================

// Mock gRPC modules so we don't need the actual proto file
vi.mock('@grpc/grpc-js', () => ({
  credentials: {
    createInsecure: vi.fn(() => ({})),
    createSsl: vi.fn(() => ({})),
  },
  loadPackageDefinition: vi.fn(() => ({
    fhe_coprocessor: {
      FheCoprocessor: vi.fn().mockImplementation(() => ({
        requestDecryption: vi.fn(),
        healthCheck: vi.fn(),
        close: vi.fn(),
      })),
    },
  })),
}));

vi.mock('@grpc/proto-loader', () => ({
  loadSync: vi.fn(() => ({})),
}));

vi.mock('fs', async () => {
  const actual = await vi.importActual<typeof import('fs')>('fs');
  return {
    ...actual,
    default: {
      ...actual,
      existsSync: vi.fn(() => true),
      readFileSync: vi.fn(() => Buffer.from('mock-cert')),
    },
    existsSync: vi.fn(() => true),
    readFileSync: vi.fn(() => Buffer.from('mock-cert')),
  };
});

describe('ThresholdClient', () => {
  const baseConfig: ThresholdClientConfig = {
    nodeUrls: [
      'localhost:50051',
      'localhost:50052',
      'localhost:50053',
      'localhost:50054',
      'localhost:50055',
    ],
    threshold: 3,
    nodeTimeoutMs: 5000,
    maxRetries: 1,
  };

  describe('constructor validation', () => {
    it('should throw if fewer nodes than threshold', () => {
      expect(
        () =>
          new ThresholdClient({
            ...baseConfig,
            nodeUrls: ['localhost:50051', 'localhost:50052'],
            threshold: 3,
          })
      ).toThrow('Need at least 3 nodes but only 2 configured');
    });

    it('should accept valid config with exact threshold nodes', () => {
      expect(
        () =>
          new ThresholdClient({
            ...baseConfig,
            nodeUrls: ['localhost:50051', 'localhost:50052', 'localhost:50053'],
            threshold: 3,
          })
      ).not.toThrow();
    });

    it('should accept config with more nodes than threshold', () => {
      expect(() => new ThresholdClient(baseConfig)).not.toThrow();
    });
  });

  describe('initialize and node management', () => {
    it('should initialize gRPC connections to all nodes', async () => {
      const client = new ThresholdClient(baseConfig);
      await client.initialize();

      expect(client.totalNodeCount).toBe(5);
      expect(client.healthyNodeCount).toBe(5);

      client.close();
    });

    it('should report 0 nodes after close', async () => {
      const client = new ThresholdClient(baseConfig);
      await client.initialize();
      client.close();

      expect(client.totalNodeCount).toBe(0);
    });
  });
});

// ============================================================
// Lagrange interpolation mathematical properties
// ============================================================

describe('Lagrange interpolation (via combineShares)', () => {
  it('should be order-independent (same result regardless of share order)', () => {
    const s = 12345n;
    const a1 = 77n;

    const f = (x: bigint) => ((s + a1 * x) % BLS12_381_R + BLS12_381_R) % BLS12_381_R;

    const share1 = makeShare(1, bigintToLE(f(1n), 16));
    const share2 = makeShare(2, bigintToLE(f(2n), 16));

    const result1 = combineShares([share1, share2], 8);
    const result2 = combineShares([share2, share1], 8);

    expect(result1.amount).toBe(result2.amount);
    expect(result1.amount).toBe(s);
  });

  it('should work with any subset of t shares from n', () => {
    // 3-of-5 scheme, degree-2 polynomial
    const s = 100n;
    const a1 = 5n;
    const a2 = 3n;

    const f = (x: bigint) =>
      (((s + a1 * x + a2 * x * x) % BLS12_381_R) + BLS12_381_R) %
      BLS12_381_R;

    const allShares = [1, 2, 3, 4, 5].map((i) =>
      makeShare(i, bigintToLE(f(BigInt(i)), 16))
    );

    // Try multiple 3-element subsets
    const subsets = [
      [0, 1, 2],
      [0, 2, 4],
      [1, 3, 4],
      [2, 3, 4],
      [0, 1, 4],
    ];

    for (const subset of subsets) {
      const shares = subset.map((i) => allShares[i]);
      const result = combineShares(shares, 8);
      expect(result.amount).toBe(s);
    }
  });

  it('should handle large u64 values correctly', () => {
    const amount = (1n << 63n) - 1n; // Large u64
    const price = (1n << 62n) + 42n;
    const packed = amount | (price << 64n);

    const a1 = 999n;
    const f = (x: bigint) =>
      ((packed + a1 * x) % BLS12_381_R + BLS12_381_R) % BLS12_381_R;

    const shares = [
      makeShare(1, bigintToLE(f(1n), 32)),
      makeShare(2, bigintToLE(f(2n), 32)),
    ];

    const result = combineShares(shares, 16);
    expect(result.amount).toBe(amount);
    expect(result.price).toBe(price);
  });

  it('should handle node indices starting from 1 (not 0)', () => {
    // This is important because coprocessor uses 1-based indices
    const s = 7777n;
    const a1 = 33n;

    const f = (x: bigint) => ((s + a1 * x) % BLS12_381_R + BLS12_381_R) % BLS12_381_R;

    // Node indices 1, 2 (1-based, no node 0)
    const shares = [
      makeShare(1, bigintToLE(f(1n), 16)),
      makeShare(2, bigintToLE(f(2n), 16)),
    ];

    const result = combineShares(shares, 8);
    expect(result.amount).toBe(s);
  });

  it('should handle high node indices', () => {
    const s = 555n;
    const a1 = 1n;

    const f = (x: bigint) => ((s + a1 * x) % BLS12_381_R + BLS12_381_R) % BLS12_381_R;

    // Sparse indices
    const shares = [
      makeShare(10, bigintToLE(f(10n), 16)),
      makeShare(100, bigintToLE(f(100n), 16)),
    ];

    const result = combineShares(shares, 8);
    expect(result.amount).toBe(s);
  });
});

/**
 * Threshold Decryption Client
 *
 * Manages a pool of gRPC connections to coprocessor nodes,
 * fans out decryption requests, collects and combines shares
 * using Lagrange interpolation for threshold decryption.
 */

import * as grpc from '@grpc/grpc-js';
import * as protoLoader from '@grpc/proto-loader';
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';

// ============================================================
// Types
// ============================================================

export interface ThresholdClientConfig {
  /** gRPC URLs for all coprocessor nodes */
  nodeUrls: string[];
  /** Minimum nodes needed for threshold decryption */
  threshold: number;
  /** Per-node RPC timeout in milliseconds */
  nodeTimeoutMs: number;
  /** Max retries per node on failure */
  maxRetries: number;
  /** TLS root certificate path (optional) */
  tlsRootCertPath?: string;
}

export interface DecryptionShare {
  share: Buffer;
  nodeIndex: number;
  nodeUrl: string;
  signerPublicKey: Buffer;
  dleqProof: Buffer;
}

export interface DecryptionResult {
  /** Decrypted amount (first u64 from the combined plaintext) */
  amount: bigint;
  /** Decrypted price (second u64 from the combined plaintext) */
  price: bigint;
  /** Number of shares used in combination */
  sharesUsed: number;
  /** URLs of nodes that contributed shares */
  contributingNodes: string[];
}

interface NodeState {
  url: string;
  client: CoprocessorClient;
  healthy: boolean;
  consecutiveFailures: number;
  lastFailure: number;
}

// Circuit breaker thresholds
const CIRCUIT_BREAKER_THRESHOLD = 3;
const CIRCUIT_BREAKER_RESET_MS = 30_000;

// BLS12-381 scalar field modulus
const BLS12_381_R = BigInt(
  '0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001'
);

// ============================================================
// gRPC Client Type
// ============================================================

interface CoprocessorClient extends grpc.Client {
  requestDecryption(
    request: { match_id: string; encrypted_data: Buffer },
    callback: (
      err: grpc.ServiceError | null,
      response: {
        share: Buffer;
        node_index: number;
        success: boolean;
        signer_public_key: Buffer;
        dleq_proof: Buffer;
      }
    ) => void
  ): void;
  computePeekShare(
    request: {
      peek_id: string;
      crossing_ciphertext_c1: Buffer;
      poly_degree: number;
      num_moduli: number;
      moduli: string[];
    },
    callback: (
      err: grpc.ServiceError | null,
      response: {
        success: boolean;
        node_index: number;
        partial_decryption: Buffer;
        error: string;
      }
    ) => void
  ): void;
  healthCheck(
    request: Record<string, never>,
    callback: (
      err: grpc.ServiceError | null,
      response: { healthy: boolean; version: string; ready: boolean }
    ) => void
  ): void;
}

/** Result of a threshold peek ceremony. */
export interface PeekResult {
  /** Crossing flags per SIMD slot (true = crossing at this bucket) */
  crossingFlags: boolean[];
  /** Number of active buckets examined */
  numBuckets: number;
  /** First crossing bucket index (-1 if no crossing) */
  firstCrossing: number;
  /** Contributing node indices */
  contributors: number[];
}

// ============================================================
// Proto Loading
// ============================================================

const PROTO_PATH = path.resolve(
  process.cwd(),
  '../coprocessor/proto/fhe_coprocessor.proto'
);

const PROTO_OPTIONS: protoLoader.Options = {
  keepCase: true,
  longs: String,
  enums: String,
  defaults: true,
  oneofs: true,
};

let cachedProto: any = null;

function getProto(): any {
  if (!cachedProto) {
    if (!fs.existsSync(PROTO_PATH)) {
      throw new Error(`Proto file not found: ${PROTO_PATH}`);
    }
    const packageDefinition = protoLoader.loadSync(PROTO_PATH, PROTO_OPTIONS);
    cachedProto = grpc.loadPackageDefinition(packageDefinition);
  }
  return cachedProto;
}

// ============================================================
// Threshold Decryption Client
// ============================================================

export class ThresholdClient {
  private config: ThresholdClientConfig;
  private nodes: Map<string, NodeState> = new Map();

  constructor(config: ThresholdClientConfig) {
    this.config = config;

    if (config.nodeUrls.length < config.threshold) {
      throw new Error(
        `Need at least ${config.threshold} nodes but only ${config.nodeUrls.length} configured`
      );
    }
  }

  /**
   * Initialize gRPC connections to all nodes
   */
  async initialize(): Promise<void> {
    const proto = getProto();
    const FheCoprocessorService = proto.fhe_coprocessor.FheCoprocessor;

    let credentials: grpc.ChannelCredentials;
    if (this.config.tlsRootCertPath) {
      const rootCert = fs.readFileSync(this.config.tlsRootCertPath);
      credentials = grpc.credentials.createSsl(rootCert);
    } else {
      credentials = grpc.credentials.createInsecure();
    }

    for (const url of this.config.nodeUrls) {
      const client = new FheCoprocessorService(
        url,
        credentials
      ) as CoprocessorClient;

      this.nodes.set(url, {
        url,
        client,
        healthy: true,
        consecutiveFailures: 0,
        lastFailure: 0,
      });
    }

    console.log(
      `[ThresholdClient] Initialized with ${this.nodes.size} nodes, threshold=${this.config.threshold}`
    );
  }

  /**
   * Request threshold peek of crossing flags.
   *
   * Fans out ComputePeekShare RPCs to all healthy nodes in parallel,
   * collects at least `threshold` polynomial partial decryption shares,
   * and combines them via coefficient-wise Lagrange interpolation to
   * recover the plaintext crossing flags.
   *
   * @param peekId - Unique ID for this peek session
   * @param c0 - c0 polynomial (Buffer of u64 LE values)
   * @param c1 - c1 polynomial (Buffer of u64 LE values)
   * @param polyDegree - Polynomial modulus degree (N)
   * @param numModuli - Number of RNS moduli
   * @param moduli - RNS moduli values
   * @param plainModulus - Plaintext modulus (p)
   * @param numBuckets - Number of active price buckets
   */
  async requestThresholdPeek(
    peekId: string,
    c0: Buffer,
    c1: Buffer,
    polyDegree: number,
    numModuli: number,
    moduli: bigint[],
    plainModulus: bigint,
    numBuckets: number,
  ): Promise<PeekResult> {
    const healthyNodes = this.getHealthyNodes();

    if (healthyNodes.length < this.config.threshold) {
      throw new Error(
        `Not enough healthy nodes for peek: ${healthyNodes.length} < ${this.config.threshold}`
      );
    }

    // Fan out ComputePeekShare to all healthy nodes
    const moduliStrings = moduli.map(m => m.toString());
    const sharePromises = healthyNodes.map(node =>
      this.requestPeekShareFromNode(node, peekId, c1, polyDegree, numModuli, moduliStrings)
    );

    const results = await Promise.allSettled(sharePromises);

    // Collect successful shares
    const shares: Array<{ nodeIndex: number; partial: Buffer }> = [];
    for (const result of results) {
      if (result.status === 'fulfilled' && result.value) {
        shares.push(result.value);
      }
    }

    if (shares.length < this.config.threshold) {
      throw new Error(
        `Only ${shares.length} peek shares received, need ${this.config.threshold}`
      );
    }

    // Take exactly threshold shares for combination
    const selectedShares = shares.slice(0, this.config.threshold);

    // Combine shares via coefficient-wise Lagrange interpolation
    return this.combinePeekShares(
      selectedShares, c0, polyDegree, numModuli, moduli, plainModulus, numBuckets,
    );
  }

  private async requestPeekShareFromNode(
    node: NodeState,
    peekId: string,
    c1: Buffer,
    polyDegree: number,
    numModuli: number,
    moduli: string[],
  ): Promise<{ nodeIndex: number; partial: Buffer } | null> {
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.markNodeFailure(node);
        resolve(null);
      }, this.config.nodeTimeoutMs);

      node.client.computePeekShare(
        {
          peek_id: peekId,
          crossing_ciphertext_c1: c1,
          poly_degree: polyDegree,
          num_moduli: numModuli,
          moduli,
        },
        (err: grpc.ServiceError | null, response: any) => {
          clearTimeout(timer);
          if (err || !response?.success) {
            this.markNodeFailure(node);
            resolve(null);
            return;
          }
          this.markNodeSuccess(node);
          resolve({
            nodeIndex: response.node_index,
            partial: Buffer.from(response.partial_decryption),
          });
        }
      );
    });
  }

  /**
   * Combine BFV polynomial peek shares via coefficient-wise Lagrange interpolation.
   *
   * For each RNS modulus q_k and polynomial coefficient j:
   *   combined[k*N + j] = Σ_i λ_i · share_i[k*N + j] (mod q_k)
   *
   * Then: message_poly = c0 + combined (mod Q)
   * Decode: slot value < p/2 → crossing = true
   */
  private combinePeekShares(
    shares: Array<{ nodeIndex: number; partial: Buffer }>,
    c0: Buffer,
    polyDegree: number,
    numModuli: number,
    moduli: bigint[],
    plainModulus: bigint,
    numBuckets: number,
  ): PeekResult {
    const n = polyDegree;
    const expectedU64Count = n * numModuli;
    const expectedBytes = expectedU64Count * 8;

    // Parse c0 and shares as u64 LE arrays
    const c0Values = bufferToU64Array(c0, expectedU64Count);
    const shareValues = shares.map(s => ({
      nodeIndex: s.nodeIndex,
      values: bufferToU64Array(s.partial, expectedU64Count),
    }));

    // Node evaluation points (1-indexed)
    const xValues = shareValues.map(s => BigInt(s.nodeIndex));

    // Combine coefficient-wise
    const combined = new Array<bigint>(expectedU64Count).fill(0n);

    for (let k = 0; k < numModuli; k++) {
      const qk = moduli[k];
      const lambdas = computeLagrangeCoeffsMod(xValues, qk);

      for (let j = 0; j < n; j++) {
        const idx = k * n + j;
        let sum = 0n;
        for (let i = 0; i < shareValues.length; i++) {
          sum += lambdas[i] * shareValues[i].values[idx];
          sum %= qk;
        }
        combined[idx] = sum;
      }
    }

    // message_poly = c0 + combined (mod Q)
    const messagePoly = new Array<bigint>(expectedU64Count);
    for (let k = 0; k < numModuli; k++) {
      const qk = moduli[k];
      for (let j = 0; j < n; j++) {
        const idx = k * n + j;
        messagePoly[idx] = (c0Values[idx] + combined[idx]) % qk;
      }
    }

    // Decode crossing flags from first RNS modulus
    const q0 = moduli[0];
    const halfP = plainModulus / 2n;
    const activeBuckets = Math.min(numBuckets, n / 2);
    const crossingFlags: boolean[] = [];

    for (let j = 0; j < activeBuckets; j++) {
      const val = messagePoly[j];
      const scaled = (val * plainModulus + q0 / 2n) / q0 % plainModulus;
      crossingFlags.push(scaled < halfP);
    }

    const firstCrossing = crossingFlags.indexOf(true);
    const contributors = shareValues.map(s => s.nodeIndex);

    return {
      crossingFlags,
      numBuckets: activeBuckets,
      firstCrossing,
      contributors,
    };
  }

  private markNodeFailure(node: NodeState): void {
    node.consecutiveFailures++;
    node.lastFailure = Date.now();
    if (node.consecutiveFailures >= CIRCUIT_BREAKER_THRESHOLD) {
      node.healthy = false;
    }
  }

  private markNodeSuccess(node: NodeState): void {
    node.consecutiveFailures = 0;
    node.healthy = true;
  }

  /**
   * Close all gRPC connections
   */
  close(): void {
    for (const node of this.nodes.values()) {
      node.client.close();
    }
    this.nodes.clear();
  }

  /**
   * Request threshold decryption from the node cluster.
   *
   * Fans out RequestDecryption RPCs to all healthy nodes in parallel,
   * collects at least `threshold` valid shares, verifies DLEQ proofs,
   * and combines shares via Lagrange interpolation.
   */
  async requestThresholdDecryption(
    matchId: string,
    encryptedAmount: Buffer,
    encryptedPrice: Buffer
  ): Promise<DecryptionResult> {
    const healthyNodes = this.getHealthyNodes();

    if (healthyNodes.length < this.config.threshold) {
      throw new Error(
        `Only ${healthyNodes.length} healthy nodes, need ${this.config.threshold} for threshold decryption`
      );
    }

    // Combine encrypted fields into a single payload for decryption
    // Format: [4-byte amount length][amount ciphertext][price ciphertext]
    const lengthBuf = Buffer.alloc(4);
    lengthBuf.writeUInt32LE(encryptedAmount.length);
    const encryptedData = Buffer.concat([
      lengthBuf,
      encryptedAmount,
      encryptedPrice,
    ]);

    // Fan out decryption requests to all healthy nodes
    const sharePromises = healthyNodes.map((node) =>
      this.requestShareFromNode(node, matchId, encryptedData)
    );

    const results = await Promise.allSettled(sharePromises);

    // Collect successful shares
    const validShares: DecryptionShare[] = [];
    for (const result of results) {
      if (result.status === 'fulfilled' && result.value !== null) {
        validShares.push(result.value);
      }
    }

    if (validShares.length < this.config.threshold) {
      throw new Error(
        `Only ${validShares.length} valid shares received, need ${this.config.threshold}. ` +
          `Check coprocessor node health.`
      );
    }

    // Verify DLEQ proofs on each share
    const verifiedShares: DecryptionShare[] = [];
    for (const share of validShares) {
      if (verifyDleqProof(share, encryptedData)) {
        verifiedShares.push(share);
      } else {
        console.warn(
          `[ThresholdClient] DLEQ proof verification failed for node ${share.nodeUrl} (index ${share.nodeIndex})`
        );
      }
    }

    if (verifiedShares.length < this.config.threshold) {
      throw new Error(
        `Only ${verifiedShares.length} shares passed DLEQ verification, need ${this.config.threshold}`
      );
    }

    // Take exactly threshold shares for combination
    const sharesToUse = verifiedShares.slice(0, this.config.threshold);

    // Combine shares using Lagrange interpolation
    const combined = combineShares(sharesToUse, encryptedAmount.length);

    return {
      amount: combined.amount,
      price: combined.price,
      sharesUsed: sharesToUse.length,
      contributingNodes: sharesToUse.map((s) => s.nodeUrl),
    };
  }

  /**
   * Request a decryption share from a single node with retry logic
   */
  private async requestShareFromNode(
    node: NodeState,
    matchId: string,
    encryptedData: Buffer
  ): Promise<DecryptionShare | null> {
    let lastError: Error | null = null;

    for (let attempt = 0; attempt <= this.config.maxRetries; attempt++) {
      try {
        const share = await this.callRequestDecryption(
          node,
          matchId,
          encryptedData
        );
        // Reset circuit breaker on success
        node.consecutiveFailures = 0;
        node.healthy = true;
        return share;
      } catch (error) {
        lastError = error as Error;
        if (attempt < this.config.maxRetries) {
          // Brief backoff before retry
          await new Promise((r) => setTimeout(r, 100 * (attempt + 1)));
        }
      }
    }

    // Record failure for circuit breaker
    node.consecutiveFailures++;
    node.lastFailure = Date.now();
    if (node.consecutiveFailures >= CIRCUIT_BREAKER_THRESHOLD) {
      node.healthy = false;
      console.warn(
        `[ThresholdClient] Circuit breaker opened for ${node.url} after ${node.consecutiveFailures} failures`
      );
    }

    console.error(
      `[ThresholdClient] Failed to get share from ${node.url}: ${lastError?.message}`
    );
    return null;
  }

  /**
   * Make a single RequestDecryption gRPC call with timeout
   */
  private callRequestDecryption(
    node: NodeState,
    matchId: string,
    encryptedData: Buffer
  ): Promise<DecryptionShare> {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(
        () => reject(new Error(`Timeout calling ${node.url}`)),
        this.config.nodeTimeoutMs
      );

      node.client.requestDecryption(
        { match_id: matchId, encrypted_data: encryptedData },
        (err, response) => {
          clearTimeout(timer);

          if (err) {
            reject(err);
            return;
          }

          if (!response?.success) {
            reject(new Error(`Node ${node.url} returned success=false`));
            return;
          }

          resolve({
            share: Buffer.from(response.share),
            nodeIndex: response.node_index,
            nodeUrl: node.url,
            signerPublicKey: Buffer.from(response.signer_public_key),
            dleqProof: Buffer.from(response.dleq_proof),
          });
        }
      );
    });
  }

  /**
   * Get nodes with open circuits (healthy or circuit reset timeout passed)
   */
  private getHealthyNodes(): NodeState[] {
    const now = Date.now();
    const nodes: NodeState[] = [];

    for (const node of this.nodes.values()) {
      if (node.healthy) {
        nodes.push(node);
      } else if (now - node.lastFailure > CIRCUIT_BREAKER_RESET_MS) {
        // Half-open: allow one attempt to see if node recovered
        node.healthy = true;
        node.consecutiveFailures = 0;
        nodes.push(node);
      }
    }

    return nodes;
  }

  /**
   * Run health checks on all nodes
   */
  async healthCheckAll(): Promise<Map<string, boolean>> {
    const results = new Map<string, boolean>();

    const checks = Array.from(this.nodes.entries()).map(
      async ([url, node]) => {
        try {
          const res = await new Promise<{ healthy: boolean }>(
            (resolve, reject) => {
              const timer = setTimeout(
                () => reject(new Error('timeout')),
                5000
              );
              node.client.healthCheck({}, (err, response) => {
                clearTimeout(timer);
                if (err) reject(err);
                else resolve(response);
              });
            }
          );
          node.healthy = res.healthy;
          results.set(url, res.healthy);
        } catch {
          node.healthy = false;
          results.set(url, false);
        }
      }
    );

    await Promise.allSettled(checks);
    return results;
  }

  /**
   * Get number of currently healthy nodes
   */
  get healthyNodeCount(): number {
    return this.getHealthyNodes().length;
  }

  /**
   * Get total number of configured nodes
   */
  get totalNodeCount(): number {
    return this.nodes.size;
  }
}

// ============================================================
// DLEQ Proof Verification
// ============================================================

/**
 * Verify a DLEQ proof for a decryption share.
 *
 * The coprocessor generates a simplified Schnorr-like proof:
 *   challenge = SHA256(node_index || vk || ciphertext || share)
 *   response = key_fr - challenge * key_fr  (mod BLS12-381 scalar field)
 *
 * We verify by recomputing the challenge hash and checking it matches
 * the first 32 bytes of the proof.
 */
export function verifyDleqProof(
  share: DecryptionShare,
  encryptedData: Buffer
): boolean {
  // Empty proof means the node doesn't have a DKG key share yet
  if (share.dleqProof.length === 0) {
    if (process.env.NODE_ENV === 'production') {
      // Reject shares without proofs in production — DLEQ is required
      return false;
    }
    // Accept during development/testing only
    return true;
  }

  if (share.dleqProof.length !== 64) {
    return false;
  }

  try {
    const proofChallenge = share.dleqProof.subarray(0, 32);

    // Recompute: challenge = SHA256(node_index || vk || ciphertext || share)
    const hasher = crypto.createHash('sha256');

    const indexBuf = Buffer.alloc(4);
    indexBuf.writeUInt32LE(share.nodeIndex);
    hasher.update(indexBuf);

    hasher.update(share.signerPublicKey);
    hasher.update(encryptedData);
    hasher.update(share.share);

    const expectedChallenge = hasher.digest();

    // Constant-time comparison to prevent timing attacks
    return crypto.timingSafeEqual(proofChallenge, expectedChallenge);
  } catch {
    return false;
  }
}

// ============================================================
// Lagrange Interpolation / Share Combination
// ============================================================

/**
 * Modular arithmetic helpers for BLS12-381 scalar field
 */
function modAdd(a: bigint, b: bigint): bigint {
  return ((a + b) % BLS12_381_R + BLS12_381_R) % BLS12_381_R;
}

function modSub(a: bigint, b: bigint): bigint {
  return ((a - b) % BLS12_381_R + BLS12_381_R) % BLS12_381_R;
}

function modMul(a: bigint, b: bigint): bigint {
  return ((a * b) % BLS12_381_R + BLS12_381_R) % BLS12_381_R;
}

/**
 * Modular inverse using extended Euclidean algorithm
 */
function modInverse(a: bigint, m: bigint = BLS12_381_R): bigint {
  let [old_r, r] = [a % m, m];
  let [old_s, s] = [1n, 0n];

  while (r !== 0n) {
    const quotient = old_r / r;
    [old_r, r] = [r, old_r - quotient * r];
    [old_s, s] = [s, old_s - quotient * s];
  }

  return ((old_s % m) + m) % m;
}

/**
 * Compute Lagrange coefficient for node at index `i` given a set of indices.
 *
 * L_i(0) = Π_{j≠i} (0 - x_j) / (x_i - x_j)
 *
 * All arithmetic is in the BLS12-381 scalar field.
 */
function lagrangeCoefficient(
  nodeIndex: number,
  allIndices: number[]
): bigint {
  // Validate no duplicate indices (would cause division by zero)
  const uniqueIndices = new Set(allIndices);
  if (uniqueIndices.size !== allIndices.length) {
    throw new Error('Duplicate node indices in Lagrange interpolation');
  }

  const xi = BigInt(nodeIndex);
  let numerator = 1n;
  let denominator = 1n;

  for (const j of allIndices) {
    if (j === nodeIndex) continue;
    const xj = BigInt(j);
    numerator = modMul(numerator, modSub(0n, xj));       // (0 - x_j)
    denominator = modMul(denominator, modSub(xi, xj));    // (x_i - x_j)
  }

  return modMul(numerator, modInverse(denominator));
}

/**
 * Read a little-endian bigint from a buffer
 */
function bufferToBigIntLE(buf: Buffer): bigint {
  let result = 0n;
  for (let i = buf.length - 1; i >= 0; i--) {
    result = (result << 8n) | BigInt(buf[i]);
  }
  return result;
}

/**
 * Write a bigint as little-endian bytes
 */
function bigIntToBufferLE(value: bigint, length: number): Buffer {
  const buf = Buffer.alloc(length);
  let v = value;
  for (let i = 0; i < length; i++) {
    buf[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return buf;
}

/**
 * Combine threshold decryption shares using Lagrange interpolation.
 *
 * Each share is a byte array representing a partial decryption.
 * The combined result is split into amount and price components.
 *
 * @param shares - Array of at least `threshold` verified decryption shares
 * @param amountCiphertextLength - Length of the amount ciphertext (to split the result)
 * @returns Decrypted amount and price as bigints
 */
export function combineShares(
  shares: DecryptionShare[],
  amountCiphertextLength: number
): { amount: bigint; price: bigint } {
  if (shares.length === 0) {
    throw new Error('No shares to combine');
  }

  const indices = shares.map((s) => s.nodeIndex);

  // Each share may contain data for both amount and price.
  // The share bytes are structured as:
  //   [amount_share (first half)][price_share (second half)]
  // Both are field elements serialized as little-endian bytes.

  const shareSize = shares[0].share.length;

  // If shares are small enough to be single field elements (≤32 bytes),
  // they represent the combined amount+price in a single value
  if (shareSize <= 32) {
    // Single field element — combine and interpret as amount
    // Price comes from a second decryption or is encoded differently
    let combined = 0n;

    for (const share of shares) {
      const coeff = lagrangeCoefficient(share.nodeIndex, indices);
      const shareValue = bufferToBigIntLE(share.share);
      combined = modAdd(combined, modMul(shareValue, coeff));
    }

    // Extract amount and price from combined value
    // Convention: lower 64 bits = amount, upper 64 bits = price
    const amount = combined & ((1n << 64n) - 1n);
    const price = (combined >> 64n) & ((1n << 64n) - 1n);

    return { amount, price };
  }

  // Shares are large enough to split into two halves
  const halfSize = Math.floor(shareSize / 2);

  let amountCombined = 0n;
  let priceCombined = 0n;

  for (const share of shares) {
    const coeff = lagrangeCoefficient(share.nodeIndex, indices);

    const amountPart = bufferToBigIntLE(share.share.subarray(0, halfSize));
    const pricePart = bufferToBigIntLE(share.share.subarray(halfSize));

    amountCombined = modAdd(amountCombined, modMul(amountPart, coeff));
    priceCombined = modAdd(priceCombined, modMul(pricePart, coeff));
  }

  // The combined values are u64 plaintexts within the BLS12-381 field
  // Mask to u64 range
  const amount = amountCombined & ((1n << 64n) - 1n);
  const price = priceCombined & ((1n << 64n) - 1n);

  return { amount, price };
}

// ============================================================
// Frontier 2B: BFV Peek Helpers
// ============================================================

/**
 * Parse a Buffer of little-endian u64 values into a bigint array.
 */
function bufferToU64Array(buf: Buffer, expectedCount: number): bigint[] {
  if (buf.length < expectedCount * 8) {
    throw new Error(`Buffer too short: ${buf.length} bytes, expected ${expectedCount * 8}`);
  }
  const values: bigint[] = [];
  for (let i = 0; i < expectedCount; i++) {
    values.push(buf.readBigUInt64LE(i * 8));
  }
  return values;
}

/**
 * Modular multiplicative inverse using extended Euclidean algorithm.
 */
function modInverseBigInt(a: bigint, m: bigint): bigint {
  a = ((a % m) + m) % m;
  let [old_r, r] = [a, m];
  let [old_s, s] = [1n, 0n];

  while (r !== 0n) {
    const q = old_r / r;
    [old_r, r] = [r, old_r - q * r];
    [old_s, s] = [s, old_s - q * s];
  }

  return ((old_s % m) + m) % m;
}

/**
 * Compute Lagrange coefficients at x=0 for given evaluation points, modulo q.
 * λ_i = Π_{j≠i} (0 - x_j) / (x_i - x_j) mod q
 */
function computeLagrangeCoeffsMod(xValues: bigint[], q: bigint): bigint[] {
  const n = xValues.length;
  const coeffs: bigint[] = [];

  for (let i = 0; i < n; i++) {
    let num = 1n;
    let den = 1n;
    for (let j = 0; j < n; j++) {
      if (i === j) continue;
      // num *= (0 - x_j) mod q = (q - x_j % q) mod q
      num = (num * ((q - (xValues[j] % q)) % q)) % q;
      // den *= (x_i - x_j) mod q
      let diff = ((xValues[i] % q) - (xValues[j] % q) + q) % q;
      den = (den * diff) % q;
    }
    // λ_i = num * den^(-1) mod q
    const denInv = modInverseBigInt(den, q);
    coeffs.push((num * denInv) % q);
  }

  return coeffs;
}

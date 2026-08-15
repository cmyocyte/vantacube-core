/**
 * Client-side Order Encryption
 *
 * Encrypts order data using the network's FHE public key.
 * This ensures order details remain private until matching.
 *
 * Supports two encryption backends:
 * - TFHE (tfhe-rs): Original implementation
 * - BFV (HEonGPU-compatible): Optimized for multi-GPU clearing
 *
 * The BFV backend is recommended for production as it enables direct
 * processing by HEonGPU without server-side re-encryption.
 */

import type { Address } from 'viem';
import { CreateOrderParams, NetworkKey, OrderSide } from './types';

// ============================================================================
// TFHE WASM Module (Original)
// ============================================================================

// WASM module type declarations
interface TfheWasmModule {
  default: () => Promise<void>;
  encrypt_order: (
    is_buy: boolean,
    price: bigint,
    amount: bigint,
    min_output: bigint,
    public_key_bytes: Uint8Array
  ) => WasmEncryptedOrder;
  validate_public_key: (public_key_bytes: Uint8Array) => boolean;
  version: () => string;
}

interface WasmEncryptedOrder {
  ciphertext_list: Uint8Array;
  total_size: number;
  free: () => void;
}

// ============================================================================
// BFV WASM Module (HEonGPU-compatible)
// ============================================================================

interface BfvWasmModule {
  default: () => Promise<void>;
  initBfv: (publicKeyBytes: Uint8Array) => boolean;
  isBfvInitialized: () => boolean;
  encryptOrder: (
    isBuy: boolean,
    price: bigint,
    amount: bigint,
    minOutput: bigint,
    bucketIndex: number,
    inputMint: string,
    outputMint: string,
    owner: string,
    expiresAt: bigint
  ) => Uint8Array;
  computeBucketIndex: (price: bigint, minPrice: bigint, maxPrice: bigint) => number;
  computeCommitment: (
    side: number,
    price: bigint,
    amount: bigint,
    minOutput: bigint,
    inputMint: string,
    outputMint: string,
    owner: string,
    expiresAt: bigint
  ) => Uint8Array;
  getBfvParams: () => string;
  validateValue: (value: bigint) => boolean;
  // Gap Step 3: Per-user key pair and fill decryption
  generateKeyPair: () => { secretKey: Uint8Array; publicKey: Uint8Array };
  decryptFill: (secretKeyBytes: Uint8Array, ciphertextBytes: Uint8Array) => bigint;
  getPublicKeyFromSecret: (secretKeyBytes: Uint8Array) => Uint8Array;
  // Gap Step 1: Oblivious insertion (SIMD one-hot encryption)
  initBfvSimd?: (publicKeyBytes: Uint8Array, numBuckets: number) => boolean;
  initBfvSimdWithModuli?: (publicKeyBytes: Uint8Array, numBuckets: number, moduli: BigUint64Array) => boolean;
  isBfvSimdInitialized?: () => boolean;
  encryptObliviousOrder?: (isBuy: boolean, volume: bigint, bucketIndex: number) => Uint8Array;
  // Encrypted TP/SL trigger prices
  encryptTriggerPrice?: (priceTicks: bigint) => Uint8Array;
}

/** BFV key pair for per-user encrypted fill delivery */
export interface BfvKeyPair {
  secretKey: Uint8Array;
  publicKey: Uint8Array;
}

/** Encryption backend selection */
export enum EncryptionBackend {
  /** TFHE (original, tfhe-rs) */
  TFHE = 'tfhe',
  /** BFV (HEonGPU-compatible, optimized for multi-GPU) */
  BFV = 'bfv',
  /** Mock (development only - no real encryption) */
  MOCK = 'mock',
}

/** Current active backend — BFV is the production default (HEonGPU-compatible) */
let activeBackend: EncryptionBackend = EncryptionBackend.BFV;

// WASM module singletons
let tfheWasmModule: TfheWasmModule | null = null;
let tfheWasmInitPromise: Promise<void> | null = null;

let bfvWasmModule: BfvWasmModule | null = null;
let bfvWasmInitPromise: Promise<void> | null = null;

/**
 * Set the active encryption backend
 *
 * @param backend The encryption backend to use
 *
 * BFV is the recommended production backend (HEonGPU-compatible, real FHE encryption).
 * TFHE is available as a fallback. MOCK is for development only.
 */
export function setEncryptionBackend(backend: EncryptionBackend): void {
  activeBackend = backend;
  console.log(`Encryption backend set to: ${backend}`);
}

/**
 * Get the current active encryption backend
 */
export function getEncryptionBackend(): EncryptionBackend {
  return activeBackend;
}

/**
 * Initialize the TFHE WASM module (lazy loading)
 * Call this early to pre-load the module for faster encryption.
 */
export async function initializeTfheWasm(): Promise<void> {
  if (tfheWasmModule) return;

  if (tfheWasmInitPromise) {
    await tfheWasmInitPromise;
    return;
  }

  tfheWasmInitPromise = (async () => {
    try {
      // Dynamic import of the WASM module
      const module = await import('@fhe-dex/tfhe-wasm') as unknown as TfheWasmModule;
      await module.default(); // Initialize WASM
      tfheWasmModule = module;
      console.log(`TFHE WASM initialized (version ${module.version()})`);
    } catch (error) {
      tfheWasmInitPromise = null;
      throw new Error(`Failed to initialize TFHE WASM module: ${error}`);
    }
  })();

  await tfheWasmInitPromise;
}

/**
 * Initialize the BFV WASM module (lazy loading)
 * Call this early to pre-load the module for faster encryption.
 *
 * @param publicKeyBytes BFV public key bytes from the server
 */
export async function initializeBfvWasm(publicKeyBytes?: Uint8Array): Promise<void> {
  if (bfvWasmModule && (!publicKeyBytes || (typeof bfvWasmModule.isBfvInitialized === 'function' && bfvWasmModule.isBfvInitialized()))) {
    return;
  }

  if (bfvWasmInitPromise && !publicKeyBytes) {
    await bfvWasmInitPromise;
    return;
  }

  bfvWasmInitPromise = (async () => {
    try {
      // Dynamic import of the BFV WASM module
      const module = await import('@fhe-dex/bfv-wasm') as unknown as BfvWasmModule;
      await module.default(); // Initialize WASM

      // Verify this is the real BFV module, not a stub
      if (typeof module.initBfv !== 'function') {
        throw new Error('BFV WASM module is a stub — real WASM not available');
      }

      bfvWasmModule = module;
      console.log(`BFV WASM loaded`);

      // Initialize with public key if provided
      if (publicKeyBytes) {
        if (!module.initBfv(publicKeyBytes)) {
          throw new Error('Failed to initialize BFV with public key');
        }
        console.log(`BFV initialized with public key (${publicKeyBytes.length} bytes)`);
      }
    } catch (error) {
      bfvWasmInitPromise = null;
      throw new Error(`Failed to initialize BFV WASM module: ${error}`);
    }
  })();

  await bfvWasmInitPromise;
}

/**
 * Initialize the WASM module based on current backend (lazy loading)
 * Call this early to pre-load the module for faster encryption.
 *
 * @deprecated Use initializeTfheWasm() or initializeBfvWasm() instead
 */
export async function initializeWasm(): Promise<void> {
  if (activeBackend === EncryptionBackend.MOCK) {
    console.log('[SDK] Mock encryption mode - no WASM initialization needed');
    return;
  }
  if (activeBackend === EncryptionBackend.BFV) {
    await initializeBfvWasm();
  } else {
    await initializeTfheWasm();
  }
}

/**
 * Check if WASM encryption is available for current backend
 */
export function isWasmAvailable(): boolean {
  if (activeBackend === EncryptionBackend.MOCK) {
    return true; // Mock is always available
  }
  if (activeBackend === EncryptionBackend.BFV) {
    return bfvWasmModule !== null && typeof bfvWasmModule.isBfvInitialized === 'function' && bfvWasmModule.isBfvInitialized();
  }
  return tfheWasmModule !== null;
}

/**
 * Check if TFHE WASM is available
 */
export function isTfheAvailable(): boolean {
  return tfheWasmModule !== null;
}

/**
 * Check if BFV WASM is available and initialized
 */
export function isBfvAvailable(): boolean {
  return bfvWasmModule !== null && typeof bfvWasmModule.isBfvInitialized === 'function' && bfvWasmModule.isBfvInitialized();
}

/**
 * Get BFV parameters (for debugging)
 */
export function getBfvParams(): string | null {
  return bfvWasmModule?.getBfvParams() ?? null;
}

/** Encrypted order fields containing the compact ciphertext list */
export interface EncryptedFields {
  /** Serialized CompactCiphertextList containing [side, price, amount, min_output] */
  ciphertextList: Uint8Array;
  /** Total size in bytes */
  totalSize: number;
  /** 32-byte random nonce for commitment binding (used in Groth16 proof) */
  commitmentNonce: Uint8Array;
}

/** Fixed-point scale factor (6 decimal places) — used by TFHE backend */
const FIXED_POINT_SCALE = 1_000_000n;

/** BFV plaintext modulus — values must be strictly less than this */
const BFV_PLAINTEXT_MODULUS = 786_433n;

/**
 * Convert a decimal number to fixed-point u64 (TFHE backend)
 */
function toFixedPoint(value: number | string | bigint): bigint {
  if (typeof value === 'bigint') return value;
  const num = typeof value === 'string' ? parseFloat(value) : value;
  return BigInt(Math.floor(num * Number(FIXED_POINT_SCALE)));
}

/**
 * Convert a value to BFV-safe integer (must be < plaintext modulus 786,433)
 * Uses integer encoding — truncates any decimal part.
 */
function toBfvValue(value: number | string | bigint): bigint {
  if (typeof value === 'bigint') return value;
  const num = typeof value === 'string' ? parseFloat(value) : value;
  return BigInt(Math.floor(num));
}

/** Extended order params for BFV encryption */
export interface BfvOrderParams extends CreateOrderParams {
  /** Owner's wallet address */
  owner: Address;
  /** Order expiration timestamp (Unix seconds) */
  expiresAt?: number;
  /** Price range minimum (for bucket calculation) */
  minPrice?: number | bigint;
  /** Price range maximum (for bucket calculation) */
  maxPrice?: number | bigint;
}

/**
 * Encrypt an order using the network FHE public key
 *
 * Uses the currently active backend (TFHE or BFV).
 * The ciphertext can only be decrypted by the threshold decryption network.
 *
 * @param params Order parameters
 * @param networkKey Network FHE public key
 * @returns Encrypted order fields
 */
export async function encryptOrder(
  params: CreateOrderParams,
  networkKey: NetworkKey
): Promise<EncryptedFields> {
  // Validate inputs
  const amount = toFixedPoint(params.amount);
  const price = toFixedPoint(params.price);
  const minOutput = toFixedPoint(params.minOutput);

  if (amount <= 0n) {
    throw new Error('Amount must be positive');
  }
  if (price <= 0n) {
    throw new Error('Price must be positive');
  }
  if (minOutput <= 0n) {
    throw new Error('Min output must be positive');
  }

  // Check key expiration
  const now = Math.floor(Date.now() / 1000);
  if (networkKey.expiresAt < now) {
    throw new Error('Network key has expired - fetch a new one');
  }

  // Use the appropriate backend
  if (activeBackend === EncryptionBackend.MOCK) {
    return encryptOrderMock(params);
  } else if (activeBackend === EncryptionBackend.BFV) {
    return encryptOrderBfv(params as BfvOrderParams, networkKey);
  } else {
    return encryptOrderTfhe(params, networkKey);
  }
}

/**
 * Mock encryption for development (no real FHE)
 * WARNING: This provides NO privacy - for development only!
 *
 * Format (64 bytes):
 *   Bytes 0-3:   'MOCK' magic header (0x4D, 0x4F, 0x43, 0x4B)
 *   Byte 4:      side (0=sell, 1=buy)
 *   Bytes 5-12:  price (u64 LE)
 *   Bytes 13-20: amount (u64 LE)
 *   Bytes 21-28: minOutput (u64 LE)
 *   Bytes 29-63: zero padding
 */
function encryptOrderMock(params: CreateOrderParams): EncryptedFields {
  console.warn('[SDK] Using MOCK encryption - NO PRIVACY! Development only.');

  const amount = toFixedPoint(params.amount);
  const price = toFixedPoint(params.price);
  const minOutput = toFixedPoint(params.minOutput);
  const isBuy = params.side === OrderSide.Buy;

  // 64 bytes: magic(4) + side(1) + price(8) + amount(8) + minOutput(8) + padding(35)
  const mockCiphertext = new Uint8Array(64);

  // Magic header 'MOCK'
  mockCiphertext[0] = 0x4D; // M
  mockCiphertext[1] = 0x4F; // O
  mockCiphertext[2] = 0x43; // C
  mockCiphertext[3] = 0x4B; // K

  mockCiphertext[4] = isBuy ? 1 : 0;

  // Write price as little-endian u64
  const priceView = new DataView(mockCiphertext.buffer, 5, 8);
  priceView.setBigUint64(0, price, true);

  // Write amount as little-endian u64
  const amountView = new DataView(mockCiphertext.buffer, 13, 8);
  amountView.setBigUint64(0, amount, true);

  // Write minOutput as little-endian u64
  const minOutputView = new DataView(mockCiphertext.buffer, 21, 8);
  minOutputView.setBigUint64(0, minOutput, true);

  // Generate a random nonce for commitment binding in Groth16 proofs
  const commitmentNonce = new Uint8Array(32);
  crypto.getRandomValues(commitmentNonce);

  return {
    ciphertextList: mockCiphertext,
    totalSize: mockCiphertext.length,
    commitmentNonce,
  };
}

/**
 * Encrypt an order using TFHE (original implementation)
 */
async function encryptOrderTfhe(
  params: CreateOrderParams,
  networkKey: NetworkKey
): Promise<EncryptedFields> {
  const amount = toFixedPoint(params.amount);
  const price = toFixedPoint(params.price);
  const minOutput = toFixedPoint(params.minOutput);

  // Ensure WASM is initialized
  await initializeTfheWasm();

  if (!tfheWasmModule) {
    throw new Error('TFHE WASM module not available');
  }

  // Validate the public key before encryption
  const publicKeyBytes = new Uint8Array(networkKey.publicKey);
  if (!tfheWasmModule.validate_public_key(publicKeyBytes)) {
    throw new Error('Invalid network public key');
  }

  // Encrypt the order using WASM
  const isBuy = params.side === OrderSide.Buy;
  const encrypted = tfheWasmModule.encrypt_order(
    isBuy,
    price,
    amount,
    minOutput,
    publicKeyBytes
  );

  // Copy data before freeing WASM memory
  const ciphertextList = new Uint8Array(encrypted.ciphertext_list);
  const totalSize = encrypted.total_size;

  // Free WASM memory
  encrypted.free();

  // Generate a random nonce for commitment binding in Groth16 proofs
  const commitmentNonce = new Uint8Array(32);
  crypto.getRandomValues(commitmentNonce);

  return {
    ciphertextList,
    totalSize,
    commitmentNonce,
  };
}

/**
 * Encrypt an order using BFV (HEonGPU-compatible)
 *
 * This produces ciphertexts that can be directly processed by HEonGPU
 * without server-side re-encryption, enabling multi-GPU clearing.
 */
export async function encryptOrderBfv(
  params: BfvOrderParams,
  networkKey: NetworkKey
): Promise<EncryptedFields> {
  // BFV plaintext modulus is 786,433 — values must fit within this.
  // Use integer encoding (no fixed-point scaling) to maximize range.
  // The SIMD matching engine uses bucket indices, not raw prices.
  const amount = toBfvValue(params.amount);
  const price = toBfvValue(params.price);
  const minOutput = toBfvValue(params.minOutput);

  // Initialize BFV with public key if not already done
  const publicKeyBytes = new Uint8Array(networkKey.publicKey);
  await initializeBfvWasm(publicKeyBytes);

  if (!bfvWasmModule) {
    throw new Error('BFV WASM module not available');
  }

  // Validate values
  if (!bfvWasmModule.validateValue(price)) {
    throw new Error('Price exceeds BFV safe range');
  }
  if (!bfvWasmModule.validateValue(amount)) {
    throw new Error('Amount exceeds BFV safe range');
  }
  if (!bfvWasmModule.validateValue(minOutput)) {
    throw new Error('Min output exceeds BFV safe range');
  }

  // Compute bucket index
  const minPrice = BigInt(params.minPrice ?? 0);
  const maxPrice = BigInt(params.maxPrice ?? price * 2n);
  const bucketIndex = bfvWasmModule.computeBucketIndex(price, minPrice, maxPrice);

  // Set default expiration to 1 hour from now
  const expiresAt = BigInt(params.expiresAt ?? Math.floor(Date.now() / 1000) + 3600);

  // Encrypt the order using BFV WASM
  const isBuy = params.side === OrderSide.Buy;
  const ciphertextList = bfvWasmModule.encryptOrder(
    isBuy,
    price,
    amount,
    minOutput,
    bucketIndex,
    params.inputMint || '',
    params.outputMint || '',
    params.owner || '',
    expiresAt
  );

  // Generate a random nonce for commitment binding in Groth16 proofs
  const commitmentNonce = new Uint8Array(32);
  crypto.getRandomValues(commitmentNonce);

  return {
    ciphertextList,
    totalSize: ciphertextList.length,
    commitmentNonce,
  };
}

/**
 * Compute bucket index for a price (BFV only)
 *
 * @param price Order price
 * @param minPrice Minimum price in range
 * @param maxPrice Maximum price in range
 * @returns Bucket index (0-127)
 */
export async function computeBucketIndex(
  price: number | bigint,
  minPrice: number | bigint,
  maxPrice: number | bigint
): Promise<number> {
  await initializeBfvWasm();

  if (!bfvWasmModule) {
    throw new Error('BFV WASM module not available');
  }

  return bfvWasmModule.computeBucketIndex(
    BigInt(price),
    BigInt(minPrice),
    BigInt(maxPrice)
  );
}

/**
 * Generate commitment hash for on-chain registration
 *
 * The commitment is a cryptographic hash of the encrypted order,
 * binding the user to their order without revealing contents.
 *
 * @param encrypted Encrypted order fields
 * @returns 32-byte commitment hash
 */
export async function generateCommitment(encrypted: EncryptedFields): Promise<Uint8Array> {
  // Hash the entire compact ciphertext list
  return sha256(encrypted.ciphertextList);
}

/**
 * SHA-256 hash using SubtleCrypto
 *
 * Uses the Web Crypto API for cryptographically secure hashing.
 * Works in both browser and Node.js (v15+) environments.
 */
export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const hashBuffer = await crypto.subtle.digest('SHA-256', new Uint8Array(data) as unknown as ArrayBuffer);
  return new Uint8Array(hashBuffer);
}

/**
 * Alias for sha256 (for backward compatibility)
 */
export const sha256Async = sha256;

// ============================================================================
// Gap Step 3: Per-User Key Pair & Fill Decryption
// ============================================================================

/**
 * Generate a BFV key pair for per-user encrypted fill delivery.
 *
 * The public key (~205KB) is sent with orders so the coprocessor can
 * encrypt fill amounts to this key. The secret key (~32KB) is stored
 * locally and used to decrypt fills.
 *
 * Requires BFV WASM to be loaded (call initializeBfvWasm first).
 */
export async function generateBfvKeyPair(): Promise<BfvKeyPair> {
  await initializeBfvWasm();

  if (!bfvWasmModule) {
    throw new Error('BFV WASM module not available');
  }

  if (typeof bfvWasmModule.generateKeyPair !== 'function') {
    throw new Error('BFV WASM module does not support generateKeyPair — rebuild bfv-wasm');
  }

  const kp = bfvWasmModule.generateKeyPair();
  return {
    secretKey: new Uint8Array(kp.secretKey),
    publicKey: new Uint8Array(kp.publicKey),
  };
}

/**
 * Decrypt a per-user encrypted fill amount using the user's BFV secret key.
 *
 * @param secretKey User's BFV secret key (from generateBfvKeyPair)
 * @param ciphertextBytes Encrypted fill ciphertext (from server)
 * @returns Decrypted fill amount as bigint
 */
export async function decryptFill(
  secretKey: Uint8Array,
  ciphertextBytes: Uint8Array
): Promise<bigint> {
  await initializeBfvWasm();

  if (!bfvWasmModule) {
    throw new Error('BFV WASM module not available');
  }

  if (typeof bfvWasmModule.decryptFill !== 'function') {
    throw new Error('BFV WASM module does not support decryptFill — rebuild bfv-wasm');
  }

  return bfvWasmModule.decryptFill(secretKey, ciphertextBytes);
}

// =========================================================================
// Gap Step 1: Oblivious Insertion (SIMD one-hot encryption)
// =========================================================================

/** Whether the SIMD (oblivious insertion) module is initialized. */
let simdInitialized = false;

/**
 * Initialize the BFV SIMD module for oblivious order encryption.
 *
 * Requires the SIMD public key (~900KB) and the number of price buckets
 * from the server's `/fhe/public-key` response.
 *
 * @param simdPublicKeyBytes SIMD BFV public key (N=16384, 7 moduli)
 * @param numBuckets Number of price buckets the matcher is configured for
 */
export async function initializeBfvSimd(
  simdPublicKeyBytes: Uint8Array,
  numBuckets: number,
): Promise<void> {
  await initializeBfvWasm();

  if (!bfvWasmModule) {
    throw new Error('BFV WASM module not available');
  }

  if (typeof bfvWasmModule.initBfvSimd !== 'function') {
    throw new Error('BFV WASM module does not support SIMD (update bfv-wasm)');
  }

  if (!bfvWasmModule.initBfvSimd(simdPublicKeyBytes, numBuckets)) {
    throw new Error('Failed to initialize BFV SIMD with public key');
  }

  simdInitialized = true;
  console.log(`BFV SIMD initialized (${simdPublicKeyBytes.length} byte pk, ${numBuckets} buckets)`);
}

/** Whether SIMD oblivious insertion is available. */
export function isBfvSimdAvailable(): boolean {
  return simdInitialized;
}

/**
 * Encrypt an order for oblivious insertion (BFV2 wire format).
 *
 * Creates a SIMD one-hot volume vector where only the bucket slot contains
 * the volume, all others are zero. Bucket inversion for the clearing
 * convention is handled automatically.
 *
 * Returns BFV2 wire format bytes that can be submitted directly to the server.
 * The coprocessor will bridge from fhe crate format to HEonGPU without decryption.
 *
 * @param isBuy true for buy, false for sell
 * @param volume Order volume (must be < plaintext modulus 786433)
 * @param bucketIndex Price bucket index (0..numBuckets-1)
 */
export async function encryptObliviousOrder(
  isBuy: boolean,
  volume: bigint,
  bucketIndex: number,
): Promise<Uint8Array> {
  await initializeBfvWasm();

  if (!bfvWasmModule) {
    throw new Error('BFV WASM module not available');
  }

  if (typeof bfvWasmModule.encryptObliviousOrder !== 'function') {
    throw new Error('BFV WASM module does not support oblivious insertion');
  }

  if (!simdInitialized) {
    throw new Error('BFV SIMD not initialized — call initializeBfvSimd() first');
  }

  return bfvWasmModule.encryptObliviousOrder(isBuy, volume, bucketIndex);
}

/**
 * Encrypt a trigger price (TP/SL) for server-side evaluation.
 *
 * Uses the client BFV context (N=8192). The server stores the encrypted bytes
 * at rest and transiently decrypts during the 1s evaluation loop — the
 * plaintext trigger price is never persisted or logged on the server.
 *
 * @param priceTicks Trigger price in quantized ticks (cents), e.g. 2547 = $25.47
 * @returns BFV1 wire-format bytes (~410KB)
 */
export async function encryptTriggerPrice(priceTicks: bigint): Promise<Uint8Array> {
  await initializeBfvWasm();

  if (!bfvWasmModule) {
    throw new Error('BFV WASM module not available');
  }

  if (typeof bfvWasmModule.encryptTriggerPrice !== 'function') {
    throw new Error('BFV WASM module does not support encryptTriggerPrice — rebuild bfv-wasm');
  }

  return bfvWasmModule.encryptTriggerPrice(priceTicks);
}

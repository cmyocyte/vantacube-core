/**
 * Vanta Privacy Layer Types
 *
 * Core data structures for the FHE-encrypted privacy layer on HyperEVM.
 */

import type { Address, Hash } from 'viem';

// =============================================================================
// Order Types
// =============================================================================

// Order type determining fill and resting behavior
export enum OrderType {
  Limit = 0,
  Market = 1,
  IOC = 2,
  PostOnly = 3,
  GTC = 4,
}

// Order status lifecycle
export enum OrderStatus {
  Pending = 'pending',
  Queued = 'queued',
  Matching = 'matching',
  Matched = 'matched',
  Decrypting = 'decrypting',
  Settling = 'settling',
  Settled = 'settled',
  Failed = 'failed',
  Expired = 'expired',
  Cancelled = 'cancelled',
}

// Encrypted order structure
export interface EncryptedOrder {
  id: string;

  /**
   * Serialized CompactCiphertextList containing all encrypted fields.
   * Format: [side (bool), price (u64), amount (u64), min_output (u64)]
   * The coprocessor expands this into individual FHE ciphertexts for matching.
   */
  ciphertextList: Buffer;

  /** Total size of the ciphertext in bytes */
  ciphertextSize: number;

  // Public fields (needed for routing)
  inputMint: Address;           // What they're selling (token address)
  outputMint: Address;          // What they're buying (token address)
  owner: Address;               // User's EVM address

  // Verification
  commitment: Buffer;           // Hash commitment for on-chain verification
  commitmentProof?: string;     // ZK proof of correct commitment
  commitmentNonce?: Buffer;     // 32-byte nonce for MiMC commitment in Groth16 proof

  /**
   * FHE key epoch this order was encrypted with.
   * Orders can only be matched with the same epoch key.
   * During key rotation, orders with the old epoch remain valid
   * until the grace period expires.
   */
  encryptionEpoch: number;

  // Metadata
  nonce: number;                // Replay protection
  expiresAt: number;            // Order expiration timestamp
  orderType: OrderType;         // Order type (Limit, Market, IOC, PostOnly, GTC)
  status: OrderStatus;
  createdAt: number;

  // Per-user encryption (Gap Step 3)
  userPublicKey?: Buffer;        // User's BFV public key for encrypted result delivery
  encryptedFill?: Buffer;        // Per-user encrypted fill amount (only user can decrypt)

  // Results (filled after matching/settlement)
  matchedAt?: number;
  matchId?: string;
  settledAt?: number;
  txHash?: Hash;
  decryptedAmount?: bigint;
  decryptedPrice?: bigint;

  // Order type enforcement results
  /** True if this PostOnly order was rejected for crossing */
  postOnlyRejected?: boolean;
  /** Remaining unfilled volume after matching (for resting or discard) */
  remainingAmount?: bigint;
  /** Reason for cancellation (e.g. "post_only_rejected", "ioc_unfilled", "market_unfilled") */
  cancelReason?: string;
}

// =============================================================================
// FHE Types
// =============================================================================

// FHE Network Key (on-chain state representation)
export interface FheNetworkKey {
  epoch: number;
  publicKey: Buffer;
  evaluationKeyHash: Buffer;
  threshold: number;
  totalHolders: number;
  keyHolders: Address[];
  createdAt: number;
  expiresAt: number;
  /** SIMD public key for oblivious insertion (N=16384, ~900KB). Empty if not available. */
  simdPublicKey?: Buffer;
  /** Number of price buckets the SIMD matcher is configured for. */
  numBuckets?: number;
}

// FHE Match result after threshold decryption
export interface FheMatchResult {
  matchId: string;
  amount: bigint;
  price: bigint;
  isValid: boolean;
  /** EVM addresses of threshold signers who contributed to decryption */
  signerAddresses: Address[];
}

// Partial decryption share from a threshold node
export interface PartialDecryptionShare {
  matchId: string;
  nodeId: string;
  holderIndex: number;
  partialAmount: Buffer;
  partialPrice: Buffer;
  correctnessProof: Buffer;
  signature: Buffer;
}

// =============================================================================
// API Types
// =============================================================================

// Server configuration
export interface FheServerConfig {
  port: number;
  rpcUrl: string;
  coprocessorUrl: string;
  batchIntervalMs: number;
  minBatchSize: number;
  maxBatchSize: number;
}

// FHE Order submission request
export interface SubmitEncryptedOrderRequest {
  /**
   * Base64-encoded CompactCiphertextList containing [side, price, amount, min_output]
   */
  ciphertextList: string;
  /** Size of the ciphertext in bytes */
  ciphertextSize: number;
  inputMint: string;            // Token address (hex string)
  outputMint: string;           // Token address (hex string)
  owner: string;                // User's EVM address (hex string)
  commitment: string;           // Hex-encoded commitment
  commitmentProof?: string;
  nonce?: number;
  expiresAt: number;
  signature?: string;           // EIP-191 signature proving ownership
  /**
   * FHE key epoch this order was encrypted with.
   * Must match current network key epoch or be within grace period.
   */
  encryptionEpoch?: number;
  /**
   * Base64-encoded BFV public key for per-user encrypted fill delivery.
   * If provided, coprocessor encrypts fill amounts to this key.
   */
  userPublicKey?: string;
}

// FHE Order submission response
export interface SubmitEncryptedOrderResponse {
  success: boolean;
  orderId?: string;
  status?: OrderStatus;
  error?: string;
}

// =============================================================================
// Event Types
// =============================================================================

// FHE Match event
export interface FheMatchEvent {
  matchId: string;
  bidOrderId: string;
  askOrderId: string;
  bidOwner: Address;
  askOwner: Address;
  inputMint: Address;
  outputMint: Address;
  timestamp: number;
}

// FHE Settlement event
export interface FheSettlementEvent {
  matchId: string;
  bidOrderId: string;
  askOrderId: string;
  bidOwner: Address;
  askOwner: Address;
  decryptedAmount: string;
  decryptedPrice: string;
  txHash: Hash;
  timestamp: number;
}

// =============================================================================
// WebSocket Types
// =============================================================================

// WebSocket message types
export type WsMessageType =
  | 'subscribe'
  | 'unsubscribe'
  | 'order_submitted'
  | 'order_cancelled'
  | 'match_found'
  | 'settlement_sign_request'
  | 'settlement_signed'
  | 'settlement_signed_ack'
  | 'settlement_signed_error'
  | 'settlement_complete'
  | 'settlement_refunded'
  | 'error';

export interface WsMessage {
  type: WsMessageType;
  payload?: unknown;
  timestamp?: number;
}

// Settlement sign request sent to users
export interface SettlementSignRequest {
  matchId: string;
  amount: string;
  inputMint: Address;
  outputMint: Address;
}

// Settlement complete notification
export interface SettlementCompleteEvent {
  matchId: string;
  orderId: string;
  txHash: Hash;
  decryptedAmount?: string;
  decryptedPrice?: string;
  encryptedFill?: string;         // Base64-encoded per-user encrypted fill (Gap Step 3)
}

// Settlement refunded notification
export interface SettlementRefundedEvent {
  matchId: string;
  reason: string;
  txHash?: Hash;
}

// =============================================================================
// Pool Statistics
// =============================================================================

export interface PoolStats {
  pending: number;
  matched: number;
  settled: number;
  total: number;
  volume24h?: string;
}

// =============================================================================
// Utility Types
// =============================================================================

// Generic API response
export interface ApiResponse<T = unknown> {
  success: boolean;
  data?: T;
  error?: string;
}

// Health check response
export interface HealthCheckResponse {
  status: 'healthy' | 'degraded' | 'unhealthy';
  checks: {
    server: boolean;
    coprocessor: boolean;
    evm: boolean;
  };
  version: string;
  uptime: number;
  timestamp: string;
}

// =============================================================================
// Frontier 6: Perpetual Futures Types
// =============================================================================

export enum PerpSide {
  Long = 0,
  Short = 1,
}

export interface PerpPosition {
  positionId: string;
  owner: Address;
  market: string;
  side: PerpSide;
  size: bigint;
  entryPrice: bigint;
  collateral: bigint;
  slotIndex: number;
  isActive: boolean;
  createdAt: number;
}

export interface MarginCheckResult {
  market: string;
  totalPositions: number;
  healthyCount: number;
  liquidatableCount: number;
  liquidatable: Array<{
    positionId: string;
    owner: Address;
    side: PerpSide;
  }>;
  checkDurationMs: number;
}

export interface FundingRate {
  market: string;
  totalLongSize: bigint;
  totalShortSize: bigint;
  rateBps: number;
  timestamp: number;
}

export interface PerpMarketConfig {
  market: string;
  maintenanceMarginBps: number;
  liquidationIncentiveBps: number;
  maxPositionSize: number;
  tickSize: number;
}

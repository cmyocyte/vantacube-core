/**
 * Nexus SDK Type Definitions
 * 
 * Privacy Layer for Hyperliquid - EVM Types
 */

import type { Address, Hash, Hex } from 'viem';

/** Order side: buy or sell */
export enum OrderSide {
  Buy = 0,
  Sell = 1,
}

/** Order type determining fill and resting behavior */
export enum OrderType {
  /** Standard limit order. Rests on book if not immediately filled. */
  Limit = 0,
  /** Market order. Fills at best price, remainder discarded. */
  Market = 1,
  /** Immediate-or-Cancel. Fills what it can, cancels rest. */
  IOC = 2,
  /** Post-Only. Must add liquidity. Rejected if would cross. */
  PostOnly = 3,
  /** Good-til-Cancelled. Long-lived limit order. */
  GTC = 4,
}

/** Order status */
export enum OrderStatus {
  Pending = 'pending',
  Committed = 'committed',
  Matched = 'matched',
  Settled = 'settled',
  Cancelled = 'cancelled',
  Expired = 'expired',
}

/** Client configuration */
export interface VantaConfig {
  /** Intent pool server URL */
  serverUrl: string;
  /** HyperEVM RPC endpoint */
  rpcUrl?: string;
  /** VantaVault contract address */
  vaultAddress: Address;
  /** HyperEVM chain ID */
  chainId?: number;
}

/** @deprecated Use VantaConfig instead */
export type NexusConfig = VantaConfig;

/** Order parameters for creation */
export interface CreateOrderParams {
  /** Buy or sell */
  side: OrderSide;
  /** Token address being sold */
  inputMint: Address;
  /** Token address being bought */
  outputMint: Address;
  /** Amount to trade (in smallest unit) */
  amount: bigint | number;
  /** Limit price (in basis points) */
  price: number;
  /** Minimum acceptable output (slippage protection) */
  minOutput: bigint | number;
  /** Optional expiration time (Unix timestamp in ms) */
  expiresAt?: number;
  /** Order type (default: Limit) */
  orderType?: OrderType;
}

/** Plaintext order (before encryption) */
export interface OrderPlaintext {
  side: OrderSide;
  price: bigint;
  amount: bigint;
  minOutput: bigint;
}

/** Encrypted order ready for submission */
export interface EncryptedOrder {
  /** Unique order ID */
  id: string;
  /**
   * Serialized CompactCiphertextList containing all encrypted fields.
   * Format: [side (bool), price (u64), amount (u64), min_output (u64)]
   * The server expands this into individual FHE ciphertexts for matching.
   */
  ciphertextList: Uint8Array;
  /** Total size of the ciphertext in bytes */
  ciphertextSize: number;
  /** Input token address (public for routing) */
  inputMint: Address;
  /** Output token address (public for routing) */
  outputMint: Address;
  /** Owner's wallet address */
  owner: Address;
  /** Commitment hash for on-chain verification */
  commitment: Uint8Array;
  /** Order hash (keccak256 of commitment) for contract */
  orderHash: Hash;
  /** Expiration timestamp */
  expiresAt: number;
}

/** Order submission result */
export interface SubmitOrderResult {
  /** Transaction hash */
  txHash: Hash;
  /** Order ID in the intent pool */
  orderId: string;
  /** Order hash registered on-chain */
  orderHash: Hash;
  /** Commitment registered on-chain */
  commitment: Uint8Array;
}

/** Match result (after decryption) */
export interface MatchResult {
  /** Match/Settlement ID */
  id: string;
  /** Bid order ID */
  bidOrderId: string;
  /** Ask order ID */
  askOrderId: string;
  /** Matched amount (decrypted) */
  amount: bigint;
  /** Clearing price (decrypted) */
  price: bigint;
  /** Settlement transaction hash (if settled) */
  settlementTxHash?: Hash;
  /** Match status */
  status: OrderStatus | 'pending_settlement' | 'failed';
}

/** Network FHE public key */
export interface NetworkKey {
  /** Key epoch (for rotation) */
  epoch: number;
  /** Public key bytes */
  publicKey: Uint8Array;
  /** Evaluation key hash (for verification) */
  evaluationKeyHash: Uint8Array;
  /** Key expiration timestamp */
  expiresAt: number;
}

/** Order book depth (aggregated, privacy-preserving) */
export interface OrderBookDepth {
  /** Trading pair */
  pair: {
    inputMint: Address;
    outputMint: Address;
  };
  /** Number of active bids (encrypted) */
  bidCount: number;
  /** Number of active asks (encrypted) */
  askCount: number;
  /** Timestamp of last update */
  updatedAt: number;
}

/** Settlement parameters */
export interface SettlementParams {
  /** Settlement ID */
  settlementId: Hash;
  /** First party's wallet */
  userA: Address;
  /** Second party's wallet */
  userB: Address;
  /** Token address userA is selling */
  tokenA: Address;
  /** Token address userB is selling */
  tokenB: Address;
  /** Amount of tokenA */
  amountA: bigint;
  /** Amount of tokenB */
  amountB: bigint;
  /** Clearing price */
  clearingPrice: bigint;
}

/** Vault balance info */
export interface VaultBalance {
  /** Token address */
  token: Address;
  /** Balance amount */
  amount: bigint;
  /** Pending withdrawal amount (if any) */
  pendingWithdrawal?: bigint;
  /** Withdrawal unlock time (if pending) */
  withdrawalUnlockTime?: number;
}

/** Deposit parameters */
export interface DepositParams {
  /** Token to deposit */
  token: Address;
  /** Amount to deposit */
  amount: bigint;
}

/** Withdrawal parameters */
export interface WithdrawParams {
  /** Token to withdraw */
  token: Address;
  /** Amount to withdraw */
  amount: bigint;
}

/** Sovereign withdrawal state */
export interface SovereignWithdrawalState {
  /** Token address */
  token: Address;
  /** Amount requested */
  amount: bigint;
  /** Unix timestamp when withdrawal unlocks */
  unlockTime: number;
  /** Whether withdrawal is ready to execute */
  isReady: boolean;
}

// =============================================================================
// Perpetual Futures Types
// =============================================================================

/** Perpetual position side */
export enum PerpSide {
  Long = 0,
  Short = 1,
}

/** Parameters for opening a perpetual position */
export interface OpenPerpPositionParams {
  /** Market identifier (e.g., "HYPE-PERP") */
  market: string;
  /** Long or short */
  side: PerpSide;
  /** Position size (integer ticks) */
  size: string;
  /** Entry price (integer ticks, cents) */
  entryPrice: string;
  /** Collateral amount (integer ticks) */
  collateral: string;
  /** Optional EIP-712 signature */
  signature?: string;
}

/** Perpetual position info returned from server */
export interface PerpPositionInfo {
  positionId: string;
  owner: string;
  market: string;
  side: 'long' | 'short';
  size: string;
  entryPrice: string;
  collateral: string;
  slotIndex: number;
  status: 'active' | 'closed' | 'liquidated';
  createdAt: number;
  closedAt?: number;
  closePrice?: string;
  pnlAmount?: string;
  isProfit?: boolean;
  returnedCollateral?: string;
  txHash?: string;
}

/** Perpetual market info */
export interface PerpMarketInfo {
  market: string;
  markPrice: number | null;
  markPriceTicks: string | null;
  openInterest: number;
  lastFundingRate: {
    rateBps: number;
    longSize: string;
    shortSize: string;
    appliedAt: number;
  } | null;
}

/** Conditional order parameters */
export interface ConditionalOrderParams {
  positionId: string;
  /** Trigger price in integer ticks (cents) */
  triggerPrice: string;
}

/** Funding rate history entry */
export interface FundingHistoryEntry {
  rateBps: number;
  longSize: string;
  shortSize: string;
  appliedAt: number;
}

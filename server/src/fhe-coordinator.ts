/**
 * FHE Coordinator
 *
 * Bridges the intent pool server with the FHE coprocessor.
 * Handles encrypted order batching, matching coordination,
 * threshold decryption, and settlement execution on HyperEVM.
 */

import { EventEmitter } from 'events';
import * as grpc from '@grpc/grpc-js';
import * as protoLoader from '@grpc/proto-loader';
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';
import { Mutex } from 'async-mutex';
import { type Address, type Hash, keccak256, toHex } from 'viem';
import { EvmClient, type SettlementParams, type DeltaSettlementParams } from './evm-client.js';
import { EncryptedOrderStore } from './encrypted-store.js';
import { MEVLedger } from './mev-ledger.js';
import { EncryptedOrder, OrderType, OrderStatus, FheNetworkKey, FheMatchResult } from './types.js';
import { BatchSurplus, SurplusResult, getTokenPrice } from './surplus-calculator.js';
import { KeyRotationManager, getKeyRotationManager } from './key-rotation.js';
import { ThresholdClient, type DecryptionResult, type PeekResult } from './threshold-client.js';

// AMM fee saved by CoW matching (0.3% average across DEXes)
const AMM_FEE_BPS = 30;

// Get proto path relative to project root
const PROTO_PATH = path.resolve(process.cwd(), '../coprocessor/proto/fhe_coprocessor.proto');

// Proto loading options
const PROTO_OPTIONS: protoLoader.Options = {
  keepCase: true,
  longs: String,
  enums: String,
  defaults: true,
  oneofs: true,
};

// gRPC client types
interface FheCoprocessorClient extends grpc.Client {
  submitOrder(
    request: { order_id: string; encrypted_order: Buffer; input_mint: string; output_mint: string; owner: string; commitment: Buffer; order_type?: number; user_public_key?: Buffer },
    callback: (err: grpc.ServiceError | null, response: { success: boolean; message: string }) => void
  ): void;
  cancelOrder(
    request: { order_id: string; signature: Buffer },
    callback: (err: grpc.ServiceError | null, response: { success: boolean; message: string }) => void
  ): void;
  runMatching(
    request: { input_mint: string; output_mint: string },
    callback: (err: grpc.ServiceError | null, response: { matches: ProtoEncryptedMatch[] }) => void
  ): void;
  requestDecryption(
    request: { match_id: string; encrypted_data: Buffer },
    callback: (err: grpc.ServiceError | null, response: { share: Buffer; node_index: number; success: boolean; signer_public_key: Buffer; dleq_proof: Buffer }) => void
  ): void;
  getPublicKey(
    request: Record<string, never>,
    callback: (err: grpc.ServiceError | null, response: { public_key: Buffer; epoch: string; simd_public_key?: Buffer; num_buckets?: number }) => void
  ): void;
  healthCheck(
    request: Record<string, never>,
    callback: (err: grpc.ServiceError | null, response: { healthy: boolean; version: string }) => void
  ): void;
  getCrossingFlags(
    request: { base_mint: string; quote_mint: string },
    callback: (err: grpc.ServiceError | null, response: {
      success: boolean; crossing_ciphertext_c0: Buffer; crossing_ciphertext_c1: Buffer;
      poly_degree: number; num_moduli: number; moduli: string[];
      plain_modulus: string; num_buckets: number; peek_id: string; error: string;
    }) => void
  ): void;
  submitPeekResult(
    request: { peek_id: string; base_mint: string; quote_mint: string; crossing_flags: boolean[]; num_buckets: number },
    callback: (err: grpc.ServiceError | null, response: {
      success: boolean; matches: ProtoEncryptedMatch[]; clearing_bucket: number;
      clearing_price: string; matched_volume: string; error: string;
    }) => void
  ): void;
  // Frontier 3: CLOB RPCs
  matchSingleOrder(
    request: { order_id: string; encrypted_order: Buffer; input_mint: string; output_mint: string; owner: string; commitment: Buffer; order_type: number; user_public_key?: Buffer },
    callback: (err: grpc.ServiceError | null, response: {
      success: boolean; fills: ProtoClobOrderFill[]; total_filled: string;
      remaining: string; is_resting: boolean; resting_order_id: string;
      rejected: boolean; error: string; taker_encrypted_total_fill: Buffer;
    }) => void
  ): void;
  matchOrderBatch(
    request: { orders: Array<{ order_id: string; encrypted_order: Buffer; input_mint: string; output_mint: string; owner: string; commitment: Buffer; order_type: number; user_public_key?: Buffer }> },
    callback: (err: grpc.ServiceError | null, response: {
      success: boolean; results: Array<{
        success: boolean; fills: ProtoClobOrderFill[]; total_filled: string;
        remaining: string; is_resting: boolean; resting_order_id: string;
        rejected: boolean; error: string; taker_encrypted_total_fill: Buffer;
      }>; error: string;
    }) => void
  ): void;
  cancelRestingOrder(
    request: { order_id: string; base_mint: string; quote_mint: string },
    callback: (err: grpc.ServiceError | null, response: {
      success: boolean; cancelled_volume: string; error: string;
    }) => void
  ): void;
  getBookDepth(
    request: { base_mint: string; quote_mint: string; max_levels: number },
    callback: (err: grpc.ServiceError | null, response: {
      success: boolean; bids: ProtoClobBookLevel[]; asks: ProtoClobBookLevel[];
      best_bid: string; best_ask: string; spread: string;
      total_bid_volume: string; total_ask_volume: string;
      total_orders: number; error: string;
    }) => void
  ): void;
  // Frontier 6: Perpetual Futures RPCs
  openPosition(
    request: { position_id: string; owner: string; market: string; side: number; size_plaintext: string; entry_price_plaintext: string; collateral_plaintext: string },
    callback: (err: grpc.ServiceError | null, response: { success: boolean; position_id: string; slot_index: number; error: string }) => void
  ): void;
  closePosition(
    request: { position_id: string; market: string },
    callback: (err: grpc.ServiceError | null, response: { success: boolean; pnl_amount: string; is_profit: boolean; returned_collateral: string; error: string }) => void
  ): void;
  updateMarkPrice(
    request: { market: string; mark_price: string },
    callback: (err: grpc.ServiceError | null, response: { success: boolean; previous_price: string; active_positions: number; error: string }) => void
  ): void;
  checkMarginHealth(
    request: { market: string },
    callback: (err: grpc.ServiceError | null, response: {
      success: boolean; total_positions: number; healthy_count: number;
      liquidatable_count: number; liquidatable: Array<{ position_id: string; owner: string; side: number }>;
      check_duration_ms: string; error: string;
    }) => void
  ): void;
  getPositionStatus(
    request: { position_id: string; market: string },
    callback: (err: grpc.ServiceError | null, response: {
      success: boolean; is_active: boolean; owner: string; side: number;
      slot_index: number; mark_price: string; maintenance_margin_bps: string; error: string;
    }) => void
  ): void;
  // TPS Tier 2: Bidirectional streaming order submission
  submitOrderStream(): grpc.ClientDuplexStream<
    { order_id: string; encrypted_order: Buffer; input_mint: string; output_mint: string; owner: string; commitment: Buffer; order_type?: number; user_public_key?: Buffer },
    { order_id: string; success: boolean; message: string }
  >;
}

interface ProtoEncryptedMatch {
  bid_order_id: string;
  ask_order_id: string;
  encrypted_amount: Buffer;
  encrypted_price: Buffer;
  bid_limit_price: string;
  ask_limit_price: string;
  bid_min_output: string;
  ask_min_output: string;
  bid_order_type?: number;
  ask_order_type?: number;
  bid_fully_filled?: boolean;
  ask_fully_filled?: boolean;
  bid_encrypted_fill?: Buffer;
  ask_encrypted_fill?: Buffer;
  /** Frontier 4: 128-byte BN254 Groth16 proof */
  match_proof?: Buffer;
  /** Frontier 4: 32-byte MiMC commitment of bid order */
  bid_commitment?: Buffer;
  /** Frontier 4: 32-byte MiMC commitment of ask order */
  ask_commitment?: Buffer;
}

// Frontier 3: CLOB proto types
interface ProtoClobOrderFill {
  resting_order_id: string;
  resting_owner: string;
  price: string;
  volume: string;
  encrypted_fill_volume?: Buffer;
}

interface ProtoClobBookLevel {
  price: string;
  volume: string;
  order_count: number;
}

export interface ClobMatchResult {
  success: boolean;
  fills: Array<{
    restingOrderId: string;
    restingOwner: string;
    price: bigint;
    volume: bigint;
    encryptedFillVolume?: Buffer;
  }>;
  totalFilled: bigint;
  remaining: bigint;
  isResting: boolean;
  restingOrderId: string;
  rejected: boolean;
  takerEncryptedTotalFill?: Buffer;
}

export interface ClobBookDepth {
  bids: Array<{ price: bigint; volume: bigint; orderCount: number }>;
  asks: Array<{ price: bigint; volume: bigint; orderCount: number }>;
  bestBid: bigint;
  bestAsk: bigint;
  spread: bigint;
  totalBidVolume: bigint;
  totalAskVolume: bigint;
  totalOrders: number;
}

export interface FheCoordinatorConfig {
  coprocessorUrl: string;
  batchIntervalMs: number;
  minBatchSize: number;
  maxBatchSize: number;
  thresholdNodes: string[];
  decryptionThreshold: number;
  nodeEnv?: string;
  singleNodeMode?: boolean;
  nodeTimeoutMs?: number;
  maxNodeRetries?: number;
  grpcTls?: {
    rootCertPath?: string;
    certChainPath?: string;
    privateKeyPath?: string;
  };
  tokenAddresses?: Record<string, Address>;
  // Frontier 2B: Threshold peek
  thresholdPeekEnabled?: boolean;
  // Frontier 5A: Settlement batching
  settlementBufferSize?: number;
  settlementFlushIntervalMs?: number;
  // Gap Step 3: Per-user encrypted fills
  perUserEncryptedFills?: boolean;
  // TPS Tier 1: Adaptive batch interval
  batchMinIntervalMs?: number;
  batchMaxIntervalMs?: number;
  batchTriggerSize?: number;
  batchRandomize?: boolean;
  // TPS Tier 2: Streaming gRPC order submission
  useStreamingSubmit?: boolean;
  // Level 1 Privacy: delta settlement (no counterparty linkage)
  useDeltaSettlement?: boolean;
  // Level 2 Privacy: fixed-size obfuscated batches
  privacyFixedBatchSize?: number;
}

// ---------------------------------------------------------------------------
// Frontier 5A: Settlement Batching & Netting
// ---------------------------------------------------------------------------

interface SettlementBufferEntry {
  matchId: string;
  bidOrderId: string;
  askOrderId: string;
  bidOwner: Address;
  askOwner: Address;
  tokenA: Address;
  tokenB: Address;
  amountA: bigint;
  amountB: bigint;
  timestamp: number;
  bidEncryptedFill?: Buffer;
  askEncryptedFill?: Buffer;
  /** Frontier 4: Groth16 proof bytes */
  matchProof?: Buffer;
  /** Frontier 4: bid commitment bytes */
  bidCommitment?: Buffer;
  /** Frontier 4: ask commitment bytes */
  askCommitment?: Buffer;
}

interface NettedSettlement {
  nettedId: Hash;
  userA: Address;
  userB: Address;
  tokenA: Address;
  tokenB: Address;
  netAmountA: bigint;
  netAmountB: bigint;
  constituentMatchIds: string[];
}

const DEFAULT_NODE_TIMEOUT_MS = 10000;
const DEFAULT_MAX_NODE_RETRIES = 2;

// ---------------------------------------------------------------------------
// TPS Tier 1: Async Settlement Tracking
// ---------------------------------------------------------------------------

interface TrackedSettlement {
  txHash: Hash;
  entries: SettlementBufferEntry[];
  submittedAt: number;
  retryCount: number;
}

const MAX_SETTLEMENT_RETRIES = 3;
const SETTLEMENT_MONITOR_INTERVAL_MS = 2000;
const SETTLEMENT_TIMEOUT_MS = 60_000;

interface EncryptedMatch {
  id: string;
  bidOrderId: string;
  askOrderId: string;
  bidOwner: Address;
  askOwner: Address;
  encryptedAmount: Buffer;
  encryptedPrice: Buffer;
  inputMint: Address;
  outputMint: Address;
  bidLimitPrice: bigint;
  askLimitPrice: bigint;
  bidMinOutput: bigint;
  askMinOutput: bigint;
  bidOrderType: OrderType;
  askOrderType: OrderType;
  bidFullyFilled: boolean;
  askFullyFilled: boolean;
  bidEncryptedFill?: Buffer;
  askEncryptedFill?: Buffer;
  /** Frontier 4: 128-byte BN254 Groth16 proof from coprocessor */
  matchProof?: Buffer;
  /** Frontier 4: 32-byte MiMC commitment of bid order */
  bidCommitment?: Buffer;
  /** Frontier 4: 32-byte MiMC commitment of ask order */
  askCommitment?: Buffer;
}

interface PendingSettlement {
  matchId: Uint8Array;
  matchIdHex: string;
  bidOrderId: string;
  askOrderId: string;
  bidOwner: Address;
  askOwner: Address;
  inputMint: Address;
  outputMint: Address;
  amount1: bigint;
  amount2: bigint;
  clearingPrice: bigint;
  createdAt: number;
  bidSigned: boolean;
  askSigned: boolean;
}

/**
 * FHE Coordinator for matching encrypted orders
 */
export class FheCoordinator extends EventEmitter {
  private static readonly MAX_PENDING_SETTLEMENTS = 1000;
  private static readonly MAX_SETTLEMENT_LOCKS = 500;
  private static readonly RECONNECT_COOLDOWN_MS = 10_000; // 10s between reconnection attempts
  private static readonly DEFAULT_SETTLEMENT_BUFFER_SIZE = 50;
  private static readonly DEFAULT_SETTLEMENT_FLUSH_INTERVAL_MS = 5000;

  private config: FheCoordinatorConfig;
  private evmClient: EvmClient;
  private orderStore: EncryptedOrderStore;
  private mevLedger: MEVLedger;
  private coprocessorClient: FheCoprocessorClient | null = null;
  private thresholdClient: ThresholdClient | null = null;
  private batchInterval: NodeJS.Timeout | null = null;
  private settlementMonitorInterval: NodeJS.Timeout | null = null;
  private networkKey: FheNetworkKey | null = null;
  private keyRotationManager: KeyRotationManager;
  private pendingSettlements = new Map<string, PendingSettlement>();
  private settlementLocks = new Set<string>();
  private matchMutex = new Mutex();
  private isConnected = false;
  private reconnectAttemptAt = 0;
  // Frontier 5A: Settlement batching
  private settlementBuffer: SettlementBufferEntry[] = [];
  private settlementFlushTimer: NodeJS.Timeout | null = null;
  // TPS Tier 1: Async settlement tracking
  private pendingSettlementTxs = new Map<Hash, TrackedSettlement>();
  private settlementMonitorTimer: NodeJS.Timeout | null = null;
  // TPS: Track orders already submitted to coprocessor (avoid double-submit)
  private submittedOrders = new Set<string>();
  // TPS: In-flight async submit promises — awaited at start of processBatch
  private inflightSubmits = new Map<string, Promise<void>>();
  // TPS: Pairs with new orders since last clearing — only these need matching
  private dirtyPairs = new Set<string>();
  // UI: Last batch result for /batch/status endpoint
  private lastBatchResult = {
    batchIntervalMs: 0,
    lastBatchAt: 0,
    lastBatchOrderCount: 0,
    lastBatchMatchCount: 0,
    coprocessorConnected: false,
  };

  constructor(
    config: FheCoordinatorConfig,
    evmClient: EvmClient,
    orderStore: EncryptedOrderStore,
    mevLedger: MEVLedger
  ) {
    super();
    this.config = config;
    this.evmClient = evmClient;
    this.orderStore = orderStore;
    this.mevLedger = mevLedger;
    this.keyRotationManager = getKeyRotationManager();
  }

  /**
   * Initialize the FHE coordinator
   */
  async initialize(): Promise<void> {
    console.log('[FheCoordinator] Initializing...');

    // Try to connect to coprocessor
    try {
      await this.connectToCoprocessor();
      console.log('[FheCoordinator] Connected to coprocessor');
    } catch (error) {
      if (this.config.nodeEnv === 'production') {
        throw new Error(`Coprocessor connection required in production: ${error}`);
      }
      console.warn('[FheCoordinator] Failed to connect to coprocessor, running in mock mode:', error);
    }

    // Initialize threshold decryption client (multi-node pool)
    if (this.config.thresholdNodes.length >= this.config.decryptionThreshold) {
      try {
        this.thresholdClient = new ThresholdClient({
          nodeUrls: this.config.thresholdNodes,
          threshold: this.config.decryptionThreshold,
          nodeTimeoutMs: this.config.nodeTimeoutMs ?? DEFAULT_NODE_TIMEOUT_MS,
          maxRetries: this.config.maxNodeRetries ?? DEFAULT_MAX_NODE_RETRIES,
          tlsRootCertPath: this.config.grpcTls?.rootCertPath,
        });
        await this.thresholdClient.initialize();
        console.log(
          `[FheCoordinator] Threshold client initialized: ${this.thresholdClient.totalNodeCount} nodes, ` +
          `threshold=${this.config.decryptionThreshold}`
        );
      } catch (error) {
        if (this.config.nodeEnv === 'production') {
          throw new Error(`Threshold client required in production: ${error}`);
        }
        console.warn('[FheCoordinator] Failed to initialize threshold client:', error);
        this.thresholdClient = null;
      }
    } else {
      console.warn(
        `[FheCoordinator] Threshold client not initialized: ` +
        `${this.config.thresholdNodes.length} nodes < ${this.config.decryptionThreshold} threshold`
      );
    }

    // Fetch initial network key
    try {
      await this.fetchNetworkKey();
      console.log('[FheCoordinator] Network key fetched');
    } catch (error) {
      if (this.config.nodeEnv === 'production') {
        throw new Error(`Network key required in production: ${error}`);
      }
      console.warn('[FheCoordinator] Failed to fetch network key, using mock key');
      this.networkKey = this.createMockNetworkKey();
    }

    console.log('[FheCoordinator] Initialized');
  }

  /**
   * Connect to the FHE coprocessor via gRPC
   */
  private async connectToCoprocessor(): Promise<void> {
    return new Promise((resolve, reject) => {
      try {
        // Check if proto file exists
        if (!fs.existsSync(PROTO_PATH)) {
          throw new Error(`Proto file not found: ${PROTO_PATH}`);
        }

        const packageDefinition = protoLoader.loadSync(PROTO_PATH, PROTO_OPTIONS);
        const protoDescriptor = grpc.loadPackageDefinition(packageDefinition) as any;
        const FheCoprocessorService = protoDescriptor.fhe_coprocessor.FheCoprocessor;

        // Create gRPC credentials
        let credentials: grpc.ChannelCredentials;
        if (this.config.grpcTls?.rootCertPath) {
          const rootCert = fs.readFileSync(this.config.grpcTls.rootCertPath);
          const certChain = this.config.grpcTls.certChainPath
            ? fs.readFileSync(this.config.grpcTls.certChainPath)
            : null;
          const privateKey = this.config.grpcTls.privateKeyPath
            ? fs.readFileSync(this.config.grpcTls.privateKeyPath)
            : null;
          credentials = grpc.credentials.createSsl(rootCert, privateKey, certChain);
        } else {
          credentials = grpc.credentials.createInsecure();
        }

        const client = new FheCoprocessorService(
          this.config.coprocessorUrl,
          credentials,
          {
            // Batch RPCs send N × 1.2MB ciphertexts in single messages
            'grpc.max_send_message_length': 256 * 1024 * 1024,     // 256MB
            'grpc.max_receive_message_length': 256 * 1024 * 1024,  // 256MB
          }
        ) as FheCoprocessorClient;
        this.coprocessorClient = client;

        // Health check
        client.healthCheck({}, (err, response) => {
          if (err) {
            reject(err);
          } else if (response?.healthy) {
            this.isConnected = true;
            resolve();
          } else {
            reject(new Error('Coprocessor health check failed'));
          }
        });
      } catch (error) {
        reject(error);
      }
    });
  }

  /**
   * Check if coprocessor is connected
   */
  isCoprocessorConnected(): boolean {
    return this.isConnected;
  }

  /**
   * Fetch the FHE network public key
   */
  private async fetchNetworkKey(): Promise<void> {
    if (!this.coprocessorClient) {
      throw new Error('Coprocessor not connected');
    }

    return new Promise((resolve, reject) => {
      this.coprocessorClient!.getPublicKey({}, (err, response) => {
        if (err) {
          reject(err);
        } else {
          this.networkKey = {
            epoch: parseInt(response.epoch),
            publicKey: response.public_key,
            evaluationKeyHash: Buffer.alloc(32),
            threshold: this.config.decryptionThreshold,
            totalHolders: this.config.thresholdNodes.length,
            keyHolders: this.config.thresholdNodes as Address[],
            createdAt: Date.now(),
            expiresAt: Date.now() + 24 * 60 * 60 * 1000,
            simdPublicKey: response.simd_public_key?.length ? response.simd_public_key : undefined,
            numBuckets: response.num_buckets ?? undefined,
          };
          resolve();
        }
      });
    });
  }

  /**
   * Create a mock network key for testing
   */
  private createMockNetworkKey(): FheNetworkKey {
    return {
      epoch: 1,
      publicKey: crypto.randomBytes(32),
      evaluationKeyHash: crypto.randomBytes(32),
      threshold: 3,
      totalHolders: 5,
      keyHolders: [],
      createdAt: Date.now(),
      expiresAt: Date.now() + 24 * 60 * 60 * 1000,
    };
  }

  /**
   * Get the current network public key
   */
  async getNetworkPublicKey(): Promise<FheNetworkKey> {
    if (!this.networkKey) {
      this.networkKey = this.createMockNetworkKey();
    }
    return this.networkKey;
  }

  /**
   * Validate an order's encryption epoch
   */
  validateOrderEpoch(epoch: number): { valid: boolean; reason?: string } {
    if (epoch <= 0) {
      return { valid: false, reason: 'Invalid epoch: must be positive' };
    }

    const key = this.keyRotationManager.getKeyForEpoch(epoch);
    if (key) {
      return { valid: true };
    }

    // Determine rejection reason
    const state = this.keyRotationManager.getState();
    if (state.previousKey?.epoch === epoch) {
      return { valid: false, reason: `Epoch ${epoch} past grace period` };
    }

    const currentEpoch = state.currentKey?.epoch ?? 'unknown';
    return { valid: false, reason: `Invalid epoch: ${epoch}, current: ${currentEpoch}` };
  }

  /**
   * Get all valid epochs for matching.
   * Returns epochs whose keys are currently usable.
   */
  getValidMatchingEpochs(): number[] {
    const epochs: number[] = [];
    const state = this.keyRotationManager.getState();

    if (!state.currentKey) return [];

    epochs.push(state.currentKey.epoch);

    if (state.previousKey) {
      const key = this.keyRotationManager.getKeyForEpoch(state.previousKey.epoch);
      if (key) epochs.push(state.previousKey.epoch);
    }

    if (state.nextKey) {
      epochs.push(state.nextKey.epoch);
    }

    return epochs;
  }

  /**
   * Start the batch processor
   */
  startBatchProcessor(): void {
    if (this.batchInterval) {
      return;
    }

    const minIntervalMs = this.config.batchMinIntervalMs ?? 5;
    const maxJitterMs = this.config.batchMaxIntervalMs ?? 10;
    const triggerSize = this.config.batchTriggerSize ?? 10;
    const maxIntervalMs = this.config.batchIntervalMs;
    const randomize = this.config.batchRandomize ?? true;

    console.log(
      `[FheCoordinator] Starting adaptive batch processor ` +
      `(max: ${maxIntervalMs}ms, min: ${minIntervalMs}ms, jitter: ${maxJitterMs}ms, ` +
      `trigger: ${triggerSize} orders, randomize: ${randomize})`
    );

    let lastBatchTime = 0;

    const scheduleNext = () => {
      // Randomized poll interval prevents strategic timing attacks [Budish '15, Cboe Europe]
      const pollMs = randomize
        ? minIntervalMs + Math.floor(Math.random() * (maxJitterMs - minIntervalMs))
        : minIntervalMs;

      this.batchInterval = setTimeout(async () => {
        const now = Date.now();
        const elapsed = now - lastBatchTime;
        const pendingCount = this.orderStore.getPendingCount();

        // Trigger if: enough orders AND min cooldown elapsed,
        //          or: any orders >= minBatchSize AND max interval elapsed
        const shouldBatch =
          (pendingCount >= triggerSize && elapsed >= minIntervalMs) ||
          (pendingCount >= this.config.minBatchSize && elapsed >= maxIntervalMs);

        if (shouldBatch) {
          lastBatchTime = Date.now();
          await this.processBatch();
        }

        // Reschedule if still running
        if (this.batchInterval) {
          scheduleNext();
        }
      }, pollMs);
    };

    scheduleNext();

    // TPS Tier 1: Start async settlement tx tracker
    this.startAsyncSettlementTracker();

    // Frontier 5A: Start settlement buffer flush timer
    const flushInterval = this.config.settlementFlushIntervalMs
      ?? FheCoordinator.DEFAULT_SETTLEMENT_FLUSH_INTERVAL_MS;
    if (!this.settlementFlushTimer) {
      this.settlementFlushTimer = setInterval(async () => {
        if (this.settlementBuffer.length > 0) {
          const release = await this.matchMutex.acquire();
          try {
            await this.flushSettlementBuffer();
          } finally {
            release();
          }
        }
      }, flushInterval);
    }
  }

  /**
   * Stop the batch processor
   */
  /** Expose last batch result for the /batch/status UI endpoint. */
  getBatchStatus() {
    return {
      ...this.lastBatchResult,
      batchIntervalMs: this.config.batchIntervalMs,
      coprocessorConnected: this.isConnected,
    };
  }

  stopBatchProcessor(): void {
    if (this.batchInterval) {
      clearTimeout(this.batchInterval);
      this.batchInterval = null;
      console.log('[FheCoordinator] Batch processor stopped');
    }
    if (this.settlementFlushTimer) {
      clearInterval(this.settlementFlushTimer);
      this.settlementFlushTimer = null;
    }
    this.stopAsyncSettlementTracker();
  }

  /**
   * Process a batch of orders
   */
  private async processBatch(): Promise<void> {
    const release = await this.matchMutex.acquire();
    try {
      // Await any in-flight async submits (from HTTP handler) so they land
      // in the coprocessor's ingestion queue before we start matching.
      // This replaces the old 30ms settle delay with precise promise tracking.
      if (this.inflightSubmits.size > 0) {
        const inflight = this.inflightSubmits.size;
        await Promise.allSettled(this.inflightSubmits.values());
        console.log(`[FheCoordinator] Awaited ${inflight} in-flight submits`);
      }

      const pendingOrders = await this.orderStore.getPendingOrders();

      if (pendingOrders.length < this.config.minBatchSize) {
        return;
      }

      if (!this.coprocessorClient) {
        const reconnected = await this.tryReconnect();
        if (!reconnected) {
          console.log('[FheCoordinator] No coprocessor — orders remain pending');
          return;
        }
      }

      // Group orders by trading pair (normalize so buy HYPE-USDC and sell USDC-HYPE
      // end up in the same group — the coprocessor matches both sides together)
      const ordersByPair = new Map<string, EncryptedOrder[]>();
      for (const order of pendingOrders) {
        const pair = `${order.inputMint}-${order.outputMint}`;
        const reversePair = `${order.outputMint}-${order.inputMint}`;

        // Use existing reverse pair group if it exists, otherwise create new
        const targetPair = ordersByPair.has(reversePair) ? reversePair : pair;
        if (!ordersByPair.has(targetPair)) {
          ordersByPair.set(targetPair, []);
        }
        ordersByPair.get(targetPair)!.push(order);
      }

      // Filter to pairs with >= 2 orders
      const allMatchablePairs = [...ordersByPair.entries()].filter(([, orders]) => orders.length >= 2);
      if (allMatchablePairs.length === 0) return;

      // === Phase 1: Submit only NEW orders to coprocessor ===
      // All orders go through batch submit (no async pre-submit).
      // After reset_pair(), orders are wiped so they must be re-submitted.
      const allOrders = allMatchablePairs.flatMap(([, orders]) => orders);
      const unsubmitted = allOrders.filter(o => !this.submittedOrders.has(o.id));
      const submitStart = Date.now();
      if (unsubmitted.length > 0) {
        // Mark all pairs dirty since we're submitting new orders for them
        for (const order of unsubmitted) {
          const pair = `${order.inputMint}-${order.outputMint}`;
          const reversePair = `${order.outputMint}-${order.inputMint}`;
          this.dirtyPairs.add(pair);
          this.dirtyPairs.add(reversePair);
        }
        // Single batch RPC instead of N individual calls
        try {
          await this.submitOrdersBatch(unsubmitted);
        } catch (batchErr) {
          console.warn(`[FheCoordinator] Batch submit failed, falling back to parallel unary:`, batchErr);
          await Promise.all(unsubmitted.map(order =>
            this.submitOrderToCoprocessor(order)
          ));
        }
        // Mark all as submitted so they're not re-sent next cycle
        for (const order of unsubmitted) {
          this.submittedOrders.add(order.id);
        }
      }
      const submitMs = Date.now() - submitStart;
      const skipped = allOrders.length - unsubmitted.length;

      // Only send dirty pairs to the coprocessor for matching.
      // Non-dirty pairs had no new orders since last clearing → redundant GPU work.
      const matchablePairs = allMatchablePairs.filter(([pair]) => {
        const [a, b] = pair.split('-');
        return this.dirtyPairs.has(pair) || this.dirtyPairs.has(`${b}-${a}`);
      });
      const skippedPairs = allMatchablePairs.length - matchablePairs.length;
      console.log(`[FheCoordinator] Submitted ${unsubmitted.length} orders (${skipped} pre-submitted) across ${matchablePairs.length} pairs (${skippedPairs} clean) in ${submitMs}ms`);

      // All matchable pairs are clean (no new orders) — skip matching entirely
      if (matchablePairs.length === 0) return;

      // === Phase 2: Match all pairs via single batch gRPC call ===
      // One RunMatchingBatch call with single lock acquisition on coprocessor.
      // Eliminates per-pair lock contention (854ms → ~700ms for 50 pairs).
      const matchStart = Date.now();
      let allMatches: EncryptedMatch[] = [];
      try {
        if (this.config.thresholdPeekEnabled && this.thresholdClient && !this.config.singleNodeMode) {
          // Frontier 2B: threshold peek path (per-pair, can't batch)
          const peekResults = await Promise.allSettled(
            matchablePairs.map(async ([pair, orders]) => {
              try {
                await this.matchWithPeek(orders[0].inputMint, orders[0].outputMint);
                return [] as EncryptedMatch[];
              } catch {
                return this.runMatching(orders[0].inputMint, orders[0].outputMint);
              }
            })
          );
          for (const r of peekResults) {
            if (r.status === 'fulfilled') allMatches.push(...r.value);
          }
        } else {
          // Standard path: single batch RPC for all pairs
          try {
            allMatches = await this.runMatchingBatch(matchablePairs);
          } catch (batchErr) {
            // Fallback to parallel per-pair if batch fails
            console.warn(`[FheCoordinator] Batch match failed, falling back to parallel unary:`, batchErr);
            const matchResults = await Promise.allSettled(
              matchablePairs.map(async ([, orders]) =>
                this.runMatching(orders[0].inputMint, orders[0].outputMint)
              )
            );
            for (const r of matchResults) {
              if (r.status === 'fulfilled') allMatches.push(...r.value);
            }
          }
        }
      } catch (matchError) {
        console.error(`[FheCoordinator] Matching error:`, matchError);
      }
      const matchMs = Date.now() - matchStart;

      // Update last batch result for UI endpoint
      this.lastBatchResult = {
        batchIntervalMs: this.config.batchIntervalMs,
        lastBatchAt: Date.now(),
        lastBatchOrderCount: allOrders.length,
        lastBatchMatchCount: allMatches.length,
        coprocessorConnected: this.isConnected,
      };

      if (allMatches.length > 0) {
        const processStart = Date.now();
        await Promise.all(allMatches.map(match => this.processMatch(match)));
        const processMs = Date.now() - processStart;
        console.log(`[FheCoordinator] Matched ${allMatches.length} fills in ${matchMs}ms, processed in ${processMs}ms`);
      } else {
        console.log(`[FheCoordinator] No matches found across ${matchablePairs.length} pairs (${matchMs}ms)`);
      }

      // Only clear submitted-orders tracking for pairs that had fills.
      // reset_pair() only runs on pairs with crossings, so non-crossing pairs
      // keep their orders in the coprocessor — no re-submit needed next cycle.
      if (allMatches.length > 0) {
        // Build set of pair keys that were reset (had fills)
        const matchedOrderIds = new Set(allMatches.flatMap(m => [m.bidOrderId, m.askOrderId]));
        // Find which pair keys had matches
        const resetPairKeys = new Set<string>();
        for (const [pair, orders] of matchablePairs) {
          if (orders.some(o => matchedOrderIds.has(o.id))) {
            resetPairKeys.add(pair);
          }
        }
        // Clear submittedOrders only for orders in reset pairs
        for (const orderId of [...this.submittedOrders]) {
          const order = allOrders.find(o => o.id === orderId);
          if (order) {
            const pair1 = `${order.inputMint}-${order.outputMint}`;
            const pair2 = `${order.outputMint}-${order.inputMint}`;
            if (resetPairKeys.has(pair1) || resetPairKeys.has(pair2)) {
              this.submittedOrders.delete(orderId);
            }
          }
        }
      }
      this.inflightSubmits.clear();

      // Only clear dirty flags for pairs that had matches (were reset on the coprocessor).
      // Non-crossing pairs stay dirty so they get retried on the next batch cycle —
      // this handles the race where the batch fires before all orders arrive.
      if (allMatches.length > 0) {
        const matchedOrderIds = new Set(allMatches.flatMap(m => [m.bidOrderId, m.askOrderId]));
        for (const [pair, orders] of matchablePairs) {
          if (orders.some(o => matchedOrderIds.has(o.id))) {
            const [a, b] = pair.split('-');
            this.dirtyPairs.delete(pair);
            this.dirtyPairs.delete(`${b}-${a}`);
          }
        }
      }

      // Frontier 5A: Flush buffered settlements at end of clearing cycle
      await this.flushSettlementBuffer();
    } catch (error) {
      console.error('[FheCoordinator] Batch processing error:', error);
      this.emit('error', error);
    } finally {
      release();
    }
  }

  /**
   * Attempt lazy reconnection to the coprocessor with cooldown.
   */
  private async tryReconnect(): Promise<boolean> {
    const now = Date.now();
    if (now - this.reconnectAttemptAt < FheCoordinator.RECONNECT_COOLDOWN_MS) {
      return false;
    }
    this.reconnectAttemptAt = now;

    try {
      console.log('[FheCoordinator] Attempting coprocessor reconnection...');
      await this.connectToCoprocessor();
      await this.fetchNetworkKey();
      console.log('[FheCoordinator] Reconnected to coprocessor');
      this.emit('reconnected');
      return true;
    } catch (error) {
      console.warn('[FheCoordinator] Reconnection failed:', error);
      return false;
    }
  }

  /**
   * Match orders for a trading pair
   */
  private async matchPair(orders: EncryptedOrder[]): Promise<void> {
    if (!this.coprocessorClient) {
      const reconnected = await this.tryReconnect();
      if (!reconnected) {
        console.log('[FheCoordinator] No coprocessor — orders remain pending');
        return;
      }
    }

    const inputMint = orders[0].inputMint;
    const outputMint = orders[0].outputMint;

    console.log(`[FheCoordinator] Matching ${orders.length} orders for ${inputMint}/${outputMint}`);

    // Submit orders to coprocessor (streaming or sequential)
    if (this.config.useStreamingSubmit && orders.length > 1) {
      await this.submitOrdersViaStream(orders);
    } else {
      for (const order of orders) {
        await this.submitOrderToCoprocessor(order);
      }
    }

    // Frontier 2B: Use threshold peek flow when enabled and threshold client available
    if (this.config.thresholdPeekEnabled && this.thresholdClient && !this.config.singleNodeMode) {
      try {
        await this.matchWithPeek(inputMint, outputMint);
        return;
      } catch (error) {
        console.warn(`[FheCoordinator] Peek flow failed, falling back to standard matching:`, error);
      }
    }

    // Standard matching flow (single-node or threshold decrypt)
    const matches = await this.runMatching(inputMint, outputMint);

    console.log(`[FheCoordinator] Found ${matches.length} matches`);

    // Process each match
    for (const match of matches) {
      await this.processMatch(match);
    }
  }

  /**
   * Submit an order to the coprocessor (fire-and-forget).
   * Called from HTTP handler on order arrival — submits to coprocessor's
   * ingestion queue immediately so it's ready when the batch cycle runs matching.
   */
  submitOrderAsync(order: EncryptedOrder): void {
    if (!this.coprocessorClient) return;
    // Mark this pair dirty so it's included in the next matching cycle
    const pair = `${order.inputMint}-${order.outputMint}`;
    const reversePair = `${order.outputMint}-${order.inputMint}`;
    this.dirtyPairs.add(pair);
    this.dirtyPairs.add(reversePair);
    const promise = this.submitOrderToCoprocessor(order).then(() => {
      this.submittedOrders.add(order.id);
    }).catch(err => {
      console.warn(`[FheCoordinator] Async submit failed for ${order.id}:`, err?.message || err);
    }).finally(() => {
      this.inflightSubmits.delete(order.id);
    });
    this.inflightSubmits.set(order.id, promise);
  }

  /**
   * Submit an order to the coprocessor
   */
  private async submitOrderToCoprocessor(order: EncryptedOrder): Promise<void> {
    return new Promise((resolve, reject) => {
      const request: Parameters<FheCoprocessorClient['submitOrder']>[0] = {
        order_id: order.id,
        encrypted_order: order.ciphertextList,
        input_mint: order.inputMint,
        output_mint: order.outputMint,
        owner: order.owner,
        commitment: order.commitment,
        order_type: order.orderType ?? OrderType.Limit,
      };
      // Pass user's BFV public key for per-user encrypted fills (Gap Step 3)
      if (this.config.perUserEncryptedFills && order.userPublicKey && order.userPublicKey.length > 0) {
        request.user_public_key = order.userPublicKey;
      }
      this.coprocessorClient!.submitOrder(
        request,
        (err, response) => {
          if (err) {
            reject(err);
          } else if (response?.success) {
            resolve();
          } else {
            reject(new Error(response?.message || 'Failed to submit order'));
          }
        }
      );
    });
  }

  /**
   * TPS Tier 2.4: Submit orders via bidirectional streaming gRPC.
   * Sends all orders through a single persistent stream, collecting per-order ACKs.
   * Amortizes gRPC connection overhead (~2ms/order → ~0.1ms/order for large batches).
   */
  private async submitOrdersViaStream(orders: EncryptedOrder[]): Promise<void> {
    return new Promise((resolve, reject) => {
      const stream = this.coprocessorClient!.submitOrderStream();
      const pending = new Set(orders.map(o => o.id));
      const errors: string[] = [];

      stream.on('data', (response: { order_id: string; success: boolean; message: string }) => {
        pending.delete(response.order_id);
        if (!response.success) {
          errors.push(`Order ${response.order_id}: ${response.message}`);
        }
        if (pending.size === 0) {
          stream.end();
        }
      });

      stream.on('error', (err: Error) => {
        reject(err);
      });

      stream.on('end', () => {
        if (errors.length > 0) {
          reject(new Error(`Stream submit errors: ${errors.join('; ')}`));
        } else {
          resolve();
        }
      });

      // Write all orders to the stream
      for (const order of orders) {
        const request: Parameters<FheCoprocessorClient['submitOrder']>[0] = {
          order_id: order.id,
          encrypted_order: order.ciphertextList,
          input_mint: order.inputMint,
          output_mint: order.outputMint,
          owner: order.owner,
          commitment: order.commitment,
          order_type: order.orderType ?? OrderType.Limit,
        };
        if (this.config.perUserEncryptedFills && order.userPublicKey && order.userPublicKey.length > 0) {
          request.user_public_key = order.userPublicKey;
        }
        stream.write(request);
      }
    });
  }

  /**
   * TPS: Submit all orders in a single gRPC call (batch unary).
   * Replaces N individual SubmitOrder round-trips with 1 SubmitOrdersBatch call.
   */
  private async submitOrdersBatch(orders: EncryptedOrder[]): Promise<void> {
    const requests = orders.map(order => {
      const req: Parameters<FheCoprocessorClient['submitOrder']>[0] = {
        order_id: order.id,
        encrypted_order: order.ciphertextList,
        input_mint: order.inputMint,
        output_mint: order.outputMint,
        owner: order.owner,
        commitment: order.commitment,
        order_type: order.orderType ?? OrderType.Limit,
      };
      if (this.config.perUserEncryptedFills && order.userPublicKey && order.userPublicKey.length > 0) {
        req.user_public_key = order.userPublicKey;
      }
      return req;
    });

    return new Promise((resolve, reject) => {
      (this.coprocessorClient as any).submitOrdersBatch(
        { orders: requests },
        (err: Error | null, response: { success: boolean; accepted: number; rejected: number }) => {
          if (err) {
            reject(err);
          } else if (response?.success || response?.accepted > 0) {
            resolve();
          } else {
            reject(new Error(`Batch submit failed: ${response?.rejected} rejected`));
          }
        }
      );
    });
  }

  /**
   * TPS: Run matching for all pairs in a single gRPC call (batch unary).
   * Replaces N individual RunMatching round-trips with 1 RunMatchingBatch call.
   */
  private async runMatchingBatch(
    matchablePairs: [string, EncryptedOrder[]][]
  ): Promise<EncryptedMatch[]> {
    const pairRequests = matchablePairs.map(([, orders]) => ({
      input_mint: orders[0].inputMint,
      output_mint: orders[0].outputMint,
    }));

    return new Promise((resolve, reject) => {
      (this.coprocessorClient as any).runMatchingBatch(
        { pairs: pairRequests },
        (err: Error | null, response: { results: Array<{ matches: ProtoEncryptedMatch[] }> }) => {
          if (err) {
            reject(err);
          } else {
            const allMatches: EncryptedMatch[] = [];
            for (let i = 0; i < (response?.results || []).length; i++) {
              const pairResult = response.results[i];
              const [, orders] = matchablePairs[i];
              const inputMint = orders[0].inputMint;
              const outputMint = orders[0].outputMint;

              for (const m of (pairResult?.matches || [])) {
                const matchId = crypto.createHash('sha256')
                  .update(`${m.bid_order_id}:${m.ask_order_id}`)
                  .digest();

                allMatches.push({
                  id: matchId.toString('hex'),
                  bidOrderId: m.bid_order_id,
                  askOrderId: m.ask_order_id,
                  bidOwner: '' as Address,
                  askOwner: '' as Address,
                  encryptedAmount: m.encrypted_amount,
                  encryptedPrice: m.encrypted_price,
                  inputMint: inputMint as Address,
                  outputMint: outputMint as Address,
                  bidLimitPrice: BigInt(m.bid_limit_price || '0'),
                  askLimitPrice: BigInt(m.ask_limit_price || '0'),
                  bidMinOutput: BigInt(m.bid_min_output || '0'),
                  askMinOutput: BigInt(m.ask_min_output || '0'),
                  bidOrderType: (m.bid_order_type ?? 0) as OrderType,
                  askOrderType: (m.ask_order_type ?? 0) as OrderType,
                  bidFullyFilled: m.bid_fully_filled ?? false,
                  askFullyFilled: m.ask_fully_filled ?? false,
                  bidEncryptedFill: m.bid_encrypted_fill?.length ? m.bid_encrypted_fill : undefined,
                  askEncryptedFill: m.ask_encrypted_fill?.length ? m.ask_encrypted_fill : undefined,
                  matchProof: m.match_proof?.length ? m.match_proof : undefined,
                  bidCommitment: m.bid_commitment?.length ? m.bid_commitment : undefined,
                  askCommitment: m.ask_commitment?.length ? m.ask_commitment : undefined,
                });
              }
            }
            resolve(allMatches);
          }
        }
      );
    });
  }

  /**
   * Run FHE matching on the coprocessor (single pair, used as fallback)
   */
  private async runMatching(inputMint: string, outputMint: string): Promise<EncryptedMatch[]> {
    return new Promise((resolve, reject) => {
      this.coprocessorClient!.runMatching(
        { input_mint: inputMint, output_mint: outputMint },
        (err, response) => {
          if (err) {
            reject(err);
          } else {
            const matches = (response?.matches || []).map((m: ProtoEncryptedMatch) => {
              const matchId = crypto.createHash('sha256')
                .update(`${m.bid_order_id}:${m.ask_order_id}`)
                .digest();

              return {
                id: matchId.toString('hex'),
                bidOrderId: m.bid_order_id,
                askOrderId: m.ask_order_id,
                bidOwner: '' as Address, // Filled from order store
                askOwner: '' as Address,
                encryptedAmount: m.encrypted_amount,
                encryptedPrice: m.encrypted_price,
                inputMint: inputMint as Address,
                outputMint: outputMint as Address,
                bidLimitPrice: BigInt(m.bid_limit_price || '0'),
                askLimitPrice: BigInt(m.ask_limit_price || '0'),
                bidMinOutput: BigInt(m.bid_min_output || '0'),
                askMinOutput: BigInt(m.ask_min_output || '0'),
                bidOrderType: (m.bid_order_type ?? 0) as OrderType,
                askOrderType: (m.ask_order_type ?? 0) as OrderType,
                bidFullyFilled: m.bid_fully_filled ?? false,
                askFullyFilled: m.ask_fully_filled ?? false,
                bidEncryptedFill: m.bid_encrypted_fill?.length ? m.bid_encrypted_fill : undefined,
                askEncryptedFill: m.ask_encrypted_fill?.length ? m.ask_encrypted_fill : undefined,
                matchProof: m.match_proof?.length ? m.match_proof : undefined,
                bidCommitment: m.bid_commitment?.length ? m.bid_commitment : undefined,
                askCommitment: m.ask_commitment?.length ? m.ask_commitment : undefined,
              };
            });
            resolve(matches);
          }
        }
      );
    });
  }

  /**
   * Process a match - decrypt and settle
   */
  private async processMatch(match: EncryptedMatch): Promise<void> {
    console.log(`[FheCoordinator] Processing match ${match.id}`);

    // Get full order details
    const bidOrder = await this.orderStore.getOrder(match.bidOrderId);
    const askOrder = await this.orderStore.getOrder(match.askOrderId);

    if (!bidOrder || !askOrder) {
      console.error(`[FheCoordinator] Orders not found for match ${match.id}`);
      return;
    }

    match.bidOwner = bidOrder.owner;
    match.askOwner = askOrder.owner;

    // Update order status to Matched (include per-user encrypted fills if available)
    const bidUpdate: Partial<EncryptedOrder> = {
      status: OrderStatus.Matched,
      matchId: match.id,
      matchedAt: Date.now(),
    };
    if (match.bidEncryptedFill?.length) {
      bidUpdate.encryptedFill = Buffer.from(match.bidEncryptedFill);
    }
    await this.orderStore.updateOrder(match.bidOrderId, bidUpdate);

    const askUpdate: Partial<EncryptedOrder> = {
      status: OrderStatus.Matched,
      matchId: match.id,
      matchedAt: Date.now(),
    };
    if (match.askEncryptedFill?.length) {
      askUpdate.encryptedFill = Buffer.from(match.askEncryptedFill);
    }
    await this.orderStore.updateOrder(match.askOrderId, askUpdate);

    // Emit match found event
    this.emit('matchFound', {
      matchId: match.id,
      bidOrderId: match.bidOrderId,
      askOrderId: match.askOrderId,
      bidOwner: match.bidOwner,
      askOwner: match.askOwner,
    });

    // Threshold decrypt the matched amounts, then settle on-chain
    await this.decryptAndSettle(match);
  }

  /**
   * Apply order type semantics after decryption.
   *
   * Determines whether each side of a match should be settled, cancelled,
   * or rested on the book based on the order type and fill status.
   *
   * @returns Object indicating which sides to settle and cancel reasons
   */
  private async applyOrderTypeSemantics(
    match: EncryptedMatch,
  ): Promise<{ settleBid: boolean; settleAsk: boolean }> {
    let settleBid = true;
    let settleAsk = true;

    // Handle bid side
    if (!match.bidFullyFilled) {
      switch (match.bidOrderType) {
        case OrderType.Market:
        case OrderType.IOC:
          // Settle what was filled, discard the rest
          await this.orderStore.updateOrder(match.bidOrderId, {
            status: OrderStatus.Cancelled,
            cancelReason: match.bidOrderType === OrderType.Market
              ? 'market_unfilled' : 'ioc_unfilled',
          } as Partial<EncryptedOrder>);
          // Still settle the filled portion if any amount was matched
          break;
        case OrderType.Limit:
        case OrderType.GTC:
          // Settle the filled portion, remainder stays on book (Pending)
          break;
        case OrderType.PostOnly:
          // PostOnly should have been rejected pre-match if it crossed.
          break;
      }
    }

    // Handle ask side
    if (!match.askFullyFilled) {
      switch (match.askOrderType) {
        case OrderType.Market:
        case OrderType.IOC:
          await this.orderStore.updateOrder(match.askOrderId, {
            status: OrderStatus.Cancelled,
            cancelReason: match.askOrderType === OrderType.Market
              ? 'market_unfilled' : 'ioc_unfilled',
          } as Partial<EncryptedOrder>);
          break;
        case OrderType.Limit:
        case OrderType.GTC:
          // Remainder stays on book
          break;
        case OrderType.PostOnly:
          break;
      }
    }

    return { settleBid, settleAsk };
  }

  // ---------------------------------------------------------------------------
  // Frontier 2B: Threshold Peek Flow
  // ---------------------------------------------------------------------------

  /**
   * Match using threshold peek: extract crossing ciphertext, threshold-decrypt
   * only crossing flags (not volumes), then submit peeked flags to coprocessor
   * for selective volume decryption.
   *
   * Flow:
   *   1. GetCrossingFlags → run BSGS SIMD clearing, get encrypted crossing booleans
   *   2. ThresholdClient.requestThresholdPeek → fan out to nodes, combine shares
   *   3. SubmitPeekResult → coprocessor uses peeked flags for selective decryption
   *   4. Process per-order fills → settlement
   */
  private async matchWithPeek(inputMint: string, outputMint: string): Promise<void> {
    if (!this.coprocessorClient || !this.thresholdClient) {
      throw new Error('matchWithPeek requires coprocessor and threshold client');
    }

    console.log(`[FheCoordinator] Threshold peek for ${inputMint}/${outputMint}`);

    // Step 1: Get crossing flags ciphertext from coprocessor
    const flagsResponse = await new Promise<{
      crossing_ciphertext_c0: Buffer; crossing_ciphertext_c1: Buffer;
      poly_degree: number; num_moduli: number; moduli: string[];
      plain_modulus: string; num_buckets: number; peek_id: string;
    }>((resolve, reject) => {
      this.coprocessorClient!.getCrossingFlags(
        { base_mint: inputMint, quote_mint: outputMint },
        (err, response) => {
          if (err) return reject(err);
          if (!response?.success) return reject(new Error(response?.error || 'GetCrossingFlags failed'));
          resolve(response);
        }
      );
    });

    const moduli = flagsResponse.moduli.map(m => BigInt(m));
    const plainModulus = BigInt(flagsResponse.plain_modulus);

    console.log(
      `[FheCoordinator] Got crossing ciphertext: peek_id=${flagsResponse.peek_id}, ` +
      `N=${flagsResponse.poly_degree}, |Q|=${flagsResponse.num_moduli}, buckets=${flagsResponse.num_buckets}`
    );

    // Step 2: Threshold peek — fan out to nodes, combine shares
    const peekResult: PeekResult = await this.thresholdClient!.requestThresholdPeek(
      flagsResponse.peek_id,
      flagsResponse.crossing_ciphertext_c0,
      flagsResponse.crossing_ciphertext_c1,
      flagsResponse.poly_degree,
      flagsResponse.num_moduli,
      moduli,
      plainModulus,
      flagsResponse.num_buckets,
    );

    const crossingCount = peekResult.crossingFlags.filter(Boolean).length;
    console.log(
      `[FheCoordinator] Peek complete: ${crossingCount}/${peekResult.numBuckets} crossing, ` +
      `first=${peekResult.firstCrossing}, contributors=${peekResult.contributors.length}`
    );

    if (crossingCount === 0) {
      console.log(`[FheCoordinator] No crossing detected, skipping fill`);
      return;
    }

    // Step 3: Submit peeked flags → coprocessor selectively decrypts volumes
    const fillResponse = await new Promise<{
      matches: ProtoEncryptedMatch[]; clearing_bucket: number;
      clearing_price: string; matched_volume: string;
    }>((resolve, reject) => {
      this.coprocessorClient!.submitPeekResult(
        {
          peek_id: flagsResponse.peek_id,
          base_mint: inputMint,
          quote_mint: outputMint,
          crossing_flags: peekResult.crossingFlags,
          num_buckets: peekResult.numBuckets,
        },
        (err, response) => {
          if (err) return reject(err);
          if (!response?.success) return reject(new Error(response?.error || 'SubmitPeekResult failed'));
          resolve(response);
        }
      );
    });

    console.log(
      `[FheCoordinator] Peek fill complete: ${fillResponse.matches.length} matches, ` +
      `clearing_bucket=${fillResponse.clearing_bucket}, volume=${fillResponse.matched_volume}`
    );

    // Step 4: Process per-order fills (same as standard matching pipeline)
    for (const m of fillResponse.matches) {
      const matchId = crypto.createHash('sha256')
        .update(`${m.bid_order_id}:${m.ask_order_id}`)
        .digest();

      const match: EncryptedMatch = {
        id: matchId.toString('hex'),
        bidOrderId: m.bid_order_id,
        askOrderId: m.ask_order_id,
        bidOwner: '' as Address,
        askOwner: '' as Address,
        encryptedAmount: m.encrypted_amount,
        encryptedPrice: m.encrypted_price,
        inputMint: inputMint as Address,
        outputMint: outputMint as Address,
        bidLimitPrice: BigInt(m.bid_limit_price || '0'),
        askLimitPrice: BigInt(m.ask_limit_price || '0'),
        bidMinOutput: BigInt(m.bid_min_output || '0'),
        askMinOutput: BigInt(m.ask_min_output || '0'),
        bidOrderType: (m.bid_order_type ?? 0) as OrderType,
        askOrderType: (m.ask_order_type ?? 0) as OrderType,
        bidFullyFilled: m.bid_fully_filled ?? false,
        askFullyFilled: m.ask_fully_filled ?? false,
        bidEncryptedFill: m.bid_encrypted_fill?.length ? m.bid_encrypted_fill : undefined,
        askEncryptedFill: m.ask_encrypted_fill?.length ? m.ask_encrypted_fill : undefined,
        matchProof: m.match_proof?.length ? m.match_proof : undefined,
        bidCommitment: m.bid_commitment?.length ? m.bid_commitment : undefined,
        askCommitment: m.ask_commitment?.length ? m.ask_commitment : undefined,
      };

      await this.processMatch(match);
    }
  }

  /**
   * Threshold-decrypt match results and execute on-chain settlement.
   *
   * Flow:
   *   1. Fan out RequestDecryption to threshold nodes
   *   2. Collect + verify DLEQ proofs on partial shares
   *   3. Combine shares via Lagrange interpolation → plaintext amounts
   *   4. Call VantaVault.settleMatch() on HyperEVM
   */
  private async decryptAndSettle(match: EncryptedMatch): Promise<void> {
    // Prevent duplicate settlement attempts for the same match
    if (this.settlementLocks.has(match.id)) {
      console.warn(`[FheCoordinator] Settlement already in progress for match ${match.id}, skipping`);
      return;
    }
    // C19: Bound settlement locks to prevent memory exhaustion
    if (this.settlementLocks.size >= FheCoordinator.MAX_SETTLEMENT_LOCKS) {
      console.error(`[FheCoordinator] Settlement locks at capacity (${FheCoordinator.MAX_SETTLEMENT_LOCKS}), rejecting match ${match.id}`);
      return;
    }
    this.settlementLocks.add(match.id);

    console.log(`[FheCoordinator] Decrypting and settling match ${match.id}`);

    // Update status to Decrypting
    await this.orderStore.updateOrder(match.bidOrderId, { status: OrderStatus.Decrypting });
    await this.orderStore.updateOrder(match.askOrderId, { status: OrderStatus.Decrypting });

    let amountA: bigint;
    let amountB: bigint;

    try {
      if (this.config.singleNodeMode && match.encryptedAmount.length === 8) {
        // Single-node mode: HEonGPU coprocessor returns plaintext u64 LE bytes
        // in RunMatchingResponse (not FHE ciphertexts, which would be ~500KB+)
        amountA = match.encryptedAmount.readBigUInt64LE(0);
        amountB = match.encryptedPrice.readBigUInt64LE(0);
        console.log(
          `[FheCoordinator] Single-node decryption: amountA=${amountA}, amountB=${amountB}`
        );
        if (amountA === 0n || amountB === 0n) {
          throw new Error(`Zero amounts from clearing: amountA=${amountA}, amountB=${amountB}`);
        }
      } else if (this.thresholdClient) {
        // Production path: threshold decryption across coprocessor nodes
        console.log(`[FheCoordinator] Requesting threshold decryption for match ${match.id}`);

        const result: DecryptionResult = await this.thresholdClient.requestThresholdDecryption(
          match.id,
          match.encryptedAmount,
          match.encryptedPrice,
        );

        amountA = result.amount;
        amountB = result.price;

        console.log(
          `[FheCoordinator] Threshold decryption complete: ` +
          `amountA=${amountA}, amountB=${amountB}, ` +
          `shares=${result.sharesUsed}/${result.contributingNodes.length} nodes`
        );

        // Validate decrypted amounts are nonzero
        if (amountA === 0n || amountB === 0n) {
          throw new Error(`Decrypted zero amounts: amountA=${amountA}, amountB=${amountB}`);
        }
      } else {
        // Development fallback: no threshold client available
        if (this.config.nodeEnv === 'production') {
          throw new Error('Threshold client required in production for settlement');
        }

        console.warn('[FheCoordinator] MOCK DECRYPTION: Using hardcoded demo values');
        console.warn('[FheCoordinator] Settlement amounts: 1 token <-> 100 USDC (not real)');
        amountA = BigInt('1000000000000000000'); // 1 token (mock)
        amountB = BigInt('100000000');           // 100 USDC (mock)
      }
    } catch (error) {
      console.error(`[FheCoordinator] Decryption failed for match ${match.id}:`, error);
      this.emit('error', error);
      await this.orderStore.updateOrder(match.bidOrderId, { status: OrderStatus.Failed });
      await this.orderStore.updateOrder(match.askOrderId, { status: OrderStatus.Failed });
      this.settlementLocks.delete(match.id);
      return;
    }

    // Apply order type semantics (Market/IOC discard, Limit/GTC rest)
    const { settleBid, settleAsk } = await this.applyOrderTypeSemantics(match);

    // Filter settlement based on order type semantics
    // For Market/IOC that had zero fill, the decrypted amounts will be 0,
    // so we skip settlement entirely if both sides have nothing to settle.
    const finalAmountA = settleBid ? amountA : 0n;
    const finalAmountB = settleAsk ? amountB : 0n;

    if (finalAmountA === 0n && finalAmountB === 0n) {
      console.log(`[FheCoordinator] Skipping settlement for match ${match.id} — zero amounts after order type filtering`);
      this.settlementLocks.delete(match.id);
      return;
    }

    // Buffer settlement for batched netting (Frontier 5A)
    await this.bufferSettlement(match, finalAmountA, finalAmountB);
  }

  /**
   * Execute settlement on HyperEVM with decrypted amounts
   */
  private async executeSettlement(
    match: EncryptedMatch,
    amountA: bigint,
    amountB: bigint,
  ): Promise<void> {
    console.log(
      `[FheCoordinator] Settling match ${match.id}: ` +
      `${amountA} tokenA, ${amountB} tokenB`
    );

    // Update status to Settling
    await this.orderStore.updateOrder(match.bidOrderId, { status: OrderStatus.Settling });
    await this.orderStore.updateOrder(match.askOrderId, { status: OrderStatus.Settling });

    try {
      const matchIdBytes = Buffer.from(match.id, 'hex');
      const matchIdHash = keccak256(matchIdBytes) as Hash;

      // Resolve token symbols to EVM addresses (fallback to raw value for direct addresses)
      const tokenA = this.config.tokenAddresses?.[match.inputMint] ?? match.inputMint as Address;
      const tokenB = this.config.tokenAddresses?.[match.outputMint] ?? match.outputMint as Address;

      const settlementParams: SettlementParams = {
        matchId: matchIdHash,
        userA: match.bidOwner,
        userB: match.askOwner,
        tokenA,
        amountA,
        tokenB,
        amountB,
      };

      const txHash = await this.evmClient.settleMatch(settlementParams);
      console.log(`[FheCoordinator] Settlement tx submitted (async): ${txHash}`);

      // TPS Tier 1: Non-blocking — track tx in background
      this.trackSettlement(txHash, [{
        matchId: match.id,
        bidOrderId: match.bidOrderId,
        askOrderId: match.askOrderId,
        bidOwner: match.bidOwner,
        askOwner: match.askOwner,
        tokenA,
        tokenB,
        amountA,
        amountB,
        timestamp: Date.now(),
        bidEncryptedFill: match.bidEncryptedFill,
        askEncryptedFill: match.askEncryptedFill,
        matchProof: match.matchProof,
        bidCommitment: match.bidCommitment,
        askCommitment: match.askCommitment,
      }]);

    } catch (error) {
      console.error(`[FheCoordinator] Settlement submission failed for match ${match.id}:`, error);
      this.emit('error', error);

      // Tx submission failed (not just unconfirmed) — revert immediately
      await this.orderStore.updateOrder(match.bidOrderId, { status: OrderStatus.Failed });
      await this.orderStore.updateOrder(match.askOrderId, { status: OrderStatus.Failed });
      this.settlementLocks.delete(match.id);
    }
    // Note: settlementLocks cleanup on success is handled by the settlement tracker
  }

  // ---------------------------------------------------------------------------
  // Frontier 5A: Settlement Batching & Netting
  // ---------------------------------------------------------------------------

  /**
   * Buffer a settlement for batched netting instead of executing immediately.
   */
  private async bufferSettlement(
    match: EncryptedMatch,
    amountA: bigint,
    amountB: bigint,
  ): Promise<void> {
    const tokenA = this.config.tokenAddresses?.[match.inputMint] ?? match.inputMint as Address;
    const tokenB = this.config.tokenAddresses?.[match.outputMint] ?? match.outputMint as Address;

    this.settlementBuffer.push({
      matchId: match.id,
      bidOrderId: match.bidOrderId,
      askOrderId: match.askOrderId,
      bidOwner: match.bidOwner,
      askOwner: match.askOwner,
      tokenA,
      tokenB,
      amountA,
      amountB,
      timestamp: Date.now(),
      bidEncryptedFill: match.bidEncryptedFill,
      askEncryptedFill: match.askEncryptedFill,
      matchProof: match.matchProof,
      bidCommitment: match.bidCommitment,
      askCommitment: match.askCommitment,
    });

    // Update order status to Settling
    await this.orderStore.updateOrder(match.bidOrderId, { status: OrderStatus.Settling });
    await this.orderStore.updateOrder(match.askOrderId, { status: OrderStatus.Settling });

    console.log(
      `[FheCoordinator] Buffered settlement for match ${match.id} ` +
      `(buffer: ${this.settlementBuffer.length}/${this.config.settlementBufferSize ?? FheCoordinator.DEFAULT_SETTLEMENT_BUFFER_SIZE})`
    );

    // Flush if buffer is full
    const maxSize = this.config.settlementBufferSize ?? FheCoordinator.DEFAULT_SETTLEMENT_BUFFER_SIZE;
    if (this.settlementBuffer.length >= maxSize) {
      await this.flushSettlementBuffer();
    }
  }

  /**
   * Flush the settlement buffer: apply netting then execute on-chain.
   */
  private async flushSettlementBuffer(): Promise<void> {
    if (this.settlementBuffer.length === 0) return;

    const entries = [...this.settlementBuffer];
    this.settlementBuffer = [];

    console.log(`[FheCoordinator] Flushing ${entries.length} settlement(s)`);

    // Apply netting
    const netted = this.netSettlements(entries);

    const reductionPct = entries.length > 0
      ? ((1 - netted.length / entries.length) * 100).toFixed(0)
      : '0';
    console.log(
      `[FheCoordinator] Netted ${entries.length} → ${netted.length} settlement(s) (${reductionPct}% reduction)`
    );

    if (netted.length === 0) {
      // All settlements netted to zero — mark all as settled with zero-hash
      for (const entry of entries) {
        await this.markSettled(entry, '0x0000000000000000000000000000000000000000000000000000000000000000' as Hash);
      }
      return;
    }

    // Level 1 Privacy: delta settlement path
    if (this.config.useDeltaSettlement) {
      const deltaParams = this.computeDeltas(netted, entries);
      console.log(
        `[FheCoordinator] Delta settlement: ${entries.length} trades → ${deltaParams.users.length} net deltas`
      );

      try {
        const txHash = await this.evmClient.applyBalanceDeltas(deltaParams);
        this.trackSettlement(txHash, entries);
        console.log(`[FheCoordinator] Delta settlement submitted (async): ${txHash}`);

        this.emit('batchSettlementSubmitted', {
          txHash,
          nettedCount: deltaParams.users.length,
          originalCount: entries.length,
          reductionPercent: reductionPct,
          mode: 'delta',
        });
      } catch (error) {
        console.error('[FheCoordinator] Delta settlement failed:', error);
        // Fall back to legacy per-trade settlement
        console.log('[FheCoordinator] Falling back to legacy settlement...');
        await this.fallbackIndividualSettlement(entries);
      }
      return;
    }

    // Legacy path: Convert to SettlementParams
    const params: SettlementParams[] = netted.map(n => ({
      matchId: n.nettedId,
      userA: n.userA,
      userB: n.userB,
      tokenA: n.tokenA,
      amountA: n.netAmountA,
      tokenB: n.tokenB,
      amountB: n.netAmountB,
    }));

    try {
      let txHash: Hash;

      // Frontier 4: Use proof-verified settlement for single non-netted entries with proof
      const singleWithProof = params.length === 1
        && netted[0].constituentMatchIds.length === 1
        && entries.length === 1
        && entries[0].matchProof?.length;

      if (singleWithProof && entries[0].matchProof && entries[0].bidCommitment && entries[0].askCommitment) {
        txHash = await this.evmClient.settleMatchWithProof(
          params[0],
          entries[0].matchProof,
          entries[0].bidCommitment,
          entries[0].askCommitment,
        );
      } else if (params.length === 1) {
        txHash = await this.evmClient.settleMatch(params[0]);
      } else {
        txHash = await this.evmClient.batchSettleMatches(params);
      }

      // TPS Tier 1: Non-blocking — track tx in background instead of waiting
      this.trackSettlement(txHash, entries);
      console.log(`[FheCoordinator] Batch settlement submitted (async): ${txHash}`);

      this.emit('batchSettlementSubmitted', {
        txHash,
        nettedCount: netted.length,
        originalCount: entries.length,
        reductionPercent: reductionPct,
      });
    } catch (error) {
      console.error('[FheCoordinator] Batch settlement failed, falling back to individual:', error);
      await this.fallbackIndividualSettlement(entries);
    }
  }

  /**
   * Mark a buffered settlement entry as settled and clean up locks.
   */
  private async markSettled(entry: SettlementBufferEntry, txHash: Hash): Promise<void> {
    await this.orderStore.updateOrder(entry.bidOrderId, {
      status: OrderStatus.Settled,
      settledAt: Date.now(),
      txHash,
      decryptedAmount: entry.amountA,
    });
    await this.orderStore.updateOrder(entry.askOrderId, {
      status: OrderStatus.Settled,
      settledAt: Date.now(),
      txHash,
      decryptedAmount: entry.amountB,
    });
    this.settlementLocks.delete(entry.matchId);

    this.emit('settlementComplete', {
      bidOrderId: entry.bidOrderId,
      askOrderId: entry.askOrderId,
      bidOwner: entry.bidOwner,
      askOwner: entry.askOwner,
      txHash,
      decryptedAmount: entry.amountA.toString(),
      decryptedPrice: entry.amountB > 0n && entry.amountA > 0n
        ? (entry.amountB * BigInt(10**18) / entry.amountA).toString()
        : '0',
      bidEncryptedFill: entry.bidEncryptedFill,
      askEncryptedFill: entry.askEncryptedFill,
    });
  }

  // ---------------------------------------------------------------------------
  // TPS Tier 1: Async Settlement Tracker
  // ---------------------------------------------------------------------------

  /**
   * Track a settlement tx for background confirmation (non-blocking).
   */
  private trackSettlement(txHash: Hash, entries: SettlementBufferEntry[]): void {
    this.pendingSettlementTxs.set(txHash, {
      txHash,
      entries,
      submittedAt: Date.now(),
      retryCount: 0,
    });
    console.log(`[Settlement] Tracking tx ${txHash} (${entries.length} entries, ${this.pendingSettlementTxs.size} pending)`);
  }

  /**
   * Start the background async settlement tx tracker.
   */
  private startAsyncSettlementTracker(): void {
    if (this.settlementMonitorTimer) return;
    this.settlementMonitorTimer = setInterval(async () => {
      await this.checkPendingSettlements();
    }, SETTLEMENT_MONITOR_INTERVAL_MS);
  }

  /**
   * Stop the background async settlement tx tracker.
   */
  private stopAsyncSettlementTracker(): void {
    if (this.settlementMonitorTimer) {
      clearInterval(this.settlementMonitorTimer);
      this.settlementMonitorTimer = null;
    }
  }

  /**
   * Poll all pending settlement txs for confirmation.
   */
  private async checkPendingSettlements(): Promise<void> {
    if (this.pendingSettlementTxs.size === 0) return;

    for (const [txHash, tracked] of this.pendingSettlementTxs) {
      try {
        const receipt = await this.evmClient.getTransactionReceipt(txHash);

        if (receipt) {
          if (receipt.status === 'success') {
            // Confirmed — mark all entries as settled
            for (const entry of tracked.entries) {
              await this.markSettled(entry, txHash);
            }
            this.pendingSettlementTxs.delete(txHash);
            console.log(`[Settlement] Confirmed tx ${txHash} (${tracked.entries.length} entries)`);
          } else {
            // Reverted — retry or fail
            console.warn(`[Settlement] Tx ${txHash} reverted`);
            this.pendingSettlementTxs.delete(txHash);
            await this.retryOrFailSettlement(tracked);
          }
        } else {
          // Still pending — check for timeout
          if (Date.now() - tracked.submittedAt > SETTLEMENT_TIMEOUT_MS) {
            console.warn(`[Settlement] Tx ${txHash} timed out after ${SETTLEMENT_TIMEOUT_MS}ms`);
            this.pendingSettlementTxs.delete(txHash);
            await this.retryOrFailSettlement(tracked);
          }
        }
      } catch (error) {
        console.error(`[Settlement] Error checking tx ${txHash}:`, error);
      }
    }
  }

  /**
   * Retry a failed settlement or mark orders as Failed.
   */
  private async retryOrFailSettlement(tracked: TrackedSettlement): Promise<void> {
    if (tracked.retryCount >= MAX_SETTLEMENT_RETRIES) {
      console.error(`[Settlement] Max retries exceeded for tx ${tracked.txHash}, marking as failed`);
      for (const entry of tracked.entries) {
        await this.orderStore.updateOrder(entry.bidOrderId, { status: OrderStatus.Failed });
        await this.orderStore.updateOrder(entry.askOrderId, { status: OrderStatus.Failed });
        this.settlementLocks.delete(entry.matchId);
      }
      return;
    }

    // Retry: re-submit individual settlements
    console.log(`[Settlement] Retrying ${tracked.entries.length} entries (attempt ${tracked.retryCount + 1}/${MAX_SETTLEMENT_RETRIES})`);
    for (const entry of tracked.entries) {
      try {
        const matchIdHash = keccak256(Buffer.from(entry.matchId, 'hex')) as Hash;
        const params: SettlementParams = {
          matchId: matchIdHash,
          userA: entry.bidOwner,
          userB: entry.askOwner,
          tokenA: entry.tokenA,
          amountA: entry.amountA,
          tokenB: entry.tokenB,
          amountB: entry.amountB,
        };
        const newTxHash = await this.evmClient.settleMatch(params);
        this.pendingSettlementTxs.set(newTxHash, {
          txHash: newTxHash,
          entries: [entry],
          submittedAt: Date.now(),
          retryCount: tracked.retryCount + 1,
        });
      } catch (retryError) {
        console.error(`[Settlement] Retry failed for match ${entry.matchId}:`, retryError);
        await this.orderStore.updateOrder(entry.bidOrderId, { status: OrderStatus.Failed });
        await this.orderStore.updateOrder(entry.askOrderId, { status: OrderStatus.Failed });
        this.settlementLocks.delete(entry.matchId);
      }
    }
  }

  /**
   * Fall back to individual settlements when batch fails.
   */
  private async fallbackIndividualSettlement(entries: SettlementBufferEntry[]): Promise<void> {
    console.log(`[FheCoordinator] Attempting ${entries.length} individual settlement(s) as fallback`);

    for (const entry of entries) {
      try {
        const matchIdHash = keccak256(Buffer.from(entry.matchId, 'hex')) as Hash;
        const params: SettlementParams = {
          matchId: matchIdHash,
          userA: entry.bidOwner,
          userB: entry.askOwner,
          tokenA: entry.tokenA,
          amountA: entry.amountA,
          tokenB: entry.tokenB,
          amountB: entry.amountB,
        };

        const txHash = await this.evmClient.settleMatch(params);
        // TPS Tier 1: Non-blocking — track instead of waiting
        this.trackSettlement(txHash, [entry]);
      } catch (individualError) {
        console.error(
          `[FheCoordinator] Individual settlement failed for match ${entry.matchId}:`,
          individualError
        );
        await this.orderStore.updateOrder(entry.bidOrderId, { status: OrderStatus.Failed });
        await this.orderStore.updateOrder(entry.askOrderId, { status: OrderStatus.Failed });
        this.settlementLocks.delete(entry.matchId);
      }
    }
  }

  /**
   * Netting algorithm: group settlements by (user pair, token pair) and
   * compute net directional flows.
   *
   * Example: Alice→Bob 100 HYPE + Bob→Alice 30 HYPE = net Alice→Bob 70 HYPE
   */
  netSettlements(entries: SettlementBufferEntry[]): NettedSettlement[] {
    // Group by canonical key: sorted users + sorted tokens
    const groups = new Map<string, SettlementBufferEntry[]>();

    for (const entry of entries) {
      const users = [entry.bidOwner.toLowerCase(), entry.askOwner.toLowerCase()].sort();
      const tokens = [entry.tokenA.toLowerCase(), entry.tokenB.toLowerCase()].sort();
      const key = `${users[0]}:${users[1]}:${tokens[0]}:${tokens[1]}`;
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key)!.push(entry);
    }

    const result: NettedSettlement[] = [];

    for (const [, group] of groups) {
      // Track net flows per user per token (positive = receives, negative = pays)
      const flows = new Map<string, Map<string, bigint>>();

      const adjustFlow = (user: string, token: string, delta: bigint) => {
        const userKey = user.toLowerCase();
        const tokenKey = token.toLowerCase();
        if (!flows.has(userKey)) flows.set(userKey, new Map());
        const userFlows = flows.get(userKey)!;
        userFlows.set(tokenKey, (userFlows.get(tokenKey) ?? 0n) + delta);
      };

      for (const entry of group) {
        // bidOwner pays tokenA, receives tokenB
        adjustFlow(entry.bidOwner, entry.tokenA, -entry.amountA);
        adjustFlow(entry.bidOwner, entry.tokenB, entry.amountB);
        // askOwner pays tokenB, receives tokenA
        adjustFlow(entry.askOwner, entry.tokenB, -entry.amountB);
        adjustFlow(entry.askOwner, entry.tokenA, entry.amountA);
      }

      // Extract two users and two tokens from the group
      const userSet = new Set<string>();
      const tokenSet = new Set<string>();
      for (const entry of group) {
        userSet.add(entry.bidOwner.toLowerCase());
        userSet.add(entry.askOwner.toLowerCase());
        tokenSet.add(entry.tokenA.toLowerCase());
        tokenSet.add(entry.tokenB.toLowerCase());
      }
      const users = [...userSet].sort();
      const tokens = [...tokenSet].sort();

      if (users.length !== 2 || tokens.length !== 2) {
        // Multi-user or multi-token group — pass through without netting
        for (const entry of group) {
          const matchIdHash = keccak256(Buffer.from(entry.matchId, 'hex')) as Hash;
          result.push({
            nettedId: matchIdHash,
            userA: entry.bidOwner,
            userB: entry.askOwner,
            tokenA: entry.tokenA,
            tokenB: entry.tokenB,
            netAmountA: entry.amountA,
            netAmountB: entry.amountB,
            constituentMatchIds: [entry.matchId],
          });
        }
        continue;
      }

      // 2-user, 2-token case: compute net
      const user0Flow0 = flows.get(users[0])?.get(tokens[0]) ?? 0n;
      const user0Flow1 = flows.get(users[0])?.get(tokens[1]) ?? 0n;

      // Skip if both flows are zero
      if (user0Flow0 === 0n && user0Flow1 === 0n) continue;

      // Determine direction: the user with net negative on token0 is the payer of token0
      let userA: Address, userB: Address, tA: Address, tB: Address;
      let netA: bigint, netB: bigint;

      if (user0Flow0 <= 0n) {
        // user0 pays token0, receives token1
        userA = users[0] as Address;
        userB = users[1] as Address;
        tA = tokens[0] as Address;
        tB = tokens[1] as Address;
        netA = user0Flow0 < 0n ? -user0Flow0 : 0n;
        netB = user0Flow1 > 0n ? user0Flow1 : 0n;
      } else {
        // user1 pays token0, receives token1
        userA = users[1] as Address;
        userB = users[0] as Address;
        tA = tokens[0] as Address;
        tB = tokens[1] as Address;
        netA = user0Flow0; // user0 receives, so user1 pays this amount
        netB = user0Flow1 < 0n ? -user0Flow1 : 0n;
      }

      // Skip zero net settlements
      if (netA === 0n && netB === 0n) continue;

      // Use original-case addresses from the first entry for contract compatibility
      const firstEntry = group[0];
      const resolveOriginalAddr = (lc: string): Address => {
        for (const e of group) {
          if (e.bidOwner.toLowerCase() === lc) return e.bidOwner;
          if (e.askOwner.toLowerCase() === lc) return e.askOwner;
        }
        return lc as Address;
      };
      const resolveOriginalToken = (lc: string): Address => {
        for (const e of group) {
          if (e.tokenA.toLowerCase() === lc) return e.tokenA;
          if (e.tokenB.toLowerCase() === lc) return e.tokenB;
        }
        return lc as Address;
      };

      userA = resolveOriginalAddr(userA.toLowerCase());
      userB = resolveOriginalAddr(userB.toLowerCase());
      tA = resolveOriginalToken(tA.toLowerCase());
      tB = resolveOriginalToken(tB.toLowerCase());

      const constituentIds = group.map(e => e.matchId);
      const nettedId = keccak256(toHex(constituentIds.join(':'))) as Hash;

      result.push({
        nettedId,
        userA, userB,
        tokenA: tA, tokenB: tB,
        netAmountA: netA, netAmountB: netB,
        constituentMatchIds: constituentIds,
      });
    }

    return result;
  }

  /**
   * Compute net balance deltas from netted settlements (Level 1 Privacy).
   *
   * Transforms per-trade (userA, userB, tokenA, tokenB, amountA, amountB) into
   * per-(user, token) net deltas. No counterparty information survives.
   */
  private computeDeltas(
    netted: NettedSettlement[],
    entries: SettlementBufferEntry[],
  ): DeltaSettlementParams {
    const deltaMap = new Map<string, { user: Address; token: Address; delta: bigint }>();

    const addDelta = (user: Address, token: Address, amount: bigint) => {
      const key = `${user.toLowerCase()}:${token.toLowerCase()}`;
      const existing = deltaMap.get(key);
      if (existing) {
        existing.delta += amount;
      } else {
        deltaMap.set(key, { user, token, delta: amount });
      }
    };

    for (const n of netted) {
      // userA pays amountA of tokenA, receives amountB of tokenB
      addDelta(n.userA, n.tokenA, -n.netAmountA);
      addDelta(n.userA, n.tokenB, n.netAmountB);
      // userB pays amountB of tokenB, receives amountA of tokenA
      addDelta(n.userB, n.tokenB, -n.netAmountB);
      addDelta(n.userB, n.tokenA, n.netAmountA);
    }

    // Filter zero deltas and convert
    const users: Address[] = [];
    const tokens: Address[] = [];
    const amounts: bigint[] = [];
    const isPositive: boolean[] = [];

    for (const [, d] of deltaMap) {
      if (d.delta === 0n) continue;
      users.push(d.user);
      tokens.push(d.token);
      amounts.push(d.delta >= 0n ? d.delta : -d.delta);
      isPositive.push(d.delta >= 0n);
    }

    // Generate batch ID from all constituent match IDs
    const constituentIds = entries.map(e => e.matchId).join(':');
    const batchId = keccak256(toHex(`delta_batch:${constituentIds}`)) as Hash;

    let result: DeltaSettlementParams = { batchId, users, tokens, amounts, isPositive };

    // Level 2: Apply obfuscation if configured
    if (this.config.privacyFixedBatchSize) {
      result = this.obfuscateDeltas(result, this.config.privacyFixedBatchSize);
    }

    return result;
  }

  /**
   * Level 2 Privacy: Shuffle + pad to fixed size with zero-delta noise.
   *
   * - Pad to fixedSize entries with zero-amount random addresses
   * - Fisher-Yates shuffle with cryptographic randomness
   */
  private obfuscateDeltas(
    params: DeltaSettlementParams,
    fixedSize: number,
  ): DeltaSettlementParams {
    const users = [...params.users];
    const tokens = [...params.tokens];
    const amounts = [...params.amounts];
    const isPositive = [...params.isPositive];

    // Pad with zero-amount noise entries
    while (users.length < fixedSize) {
      // Generate random address (not a real depositor)
      const randomBytes = crypto.randomBytes(20);
      const randomAddr = `0x${randomBytes.toString('hex')}` as Address;
      users.push(randomAddr);
      tokens.push(params.tokens[0] || '0x0000000000000000000000000000000000000000' as Address);
      amounts.push(0n);
      isPositive.push(true);
    }

    // Fisher-Yates shuffle with cryptographic randomness
    for (let i = users.length - 1; i > 0; i--) {
      const j = crypto.randomInt(0, i + 1);
      [users[i], users[j]] = [users[j], users[i]];
      [tokens[i], tokens[j]] = [tokens[j], tokens[i]];
      [amounts[i], amounts[j]] = [amounts[j], amounts[i]];
      [isPositive[i], isPositive[j]] = [isPositive[j], isPositive[i]];
    }

    return { batchId: params.batchId, users, tokens, amounts, isPositive };
  }

  /**
   * Handle user signed message (for cooperative settlement)
   */
  async handleUserSigned(matchId: string, userAddress: string): Promise<void> {
    console.log(`[FheCoordinator] User ${userAddress} signed for match ${matchId}`);
    // In cooperative mode, track signatures and execute when both parties sign
  }

  /**
   * Handle settlement cancelled
   */
  async handleSettlementCancelled(matchId: string, userAddress: string): Promise<void> {
    console.log(`[FheCoordinator] Settlement ${matchId} cancelled by ${userAddress}`);
    // Handle refund/cancellation logic
  }

  /**
   * Add a pending settlement with bounded capacity (C19 fix).
   * Evicts the oldest entry if the map is at capacity.
   */
  addPendingSettlement(matchIdHex: string, settlement: PendingSettlement): boolean {
    if (this.pendingSettlements.size >= FheCoordinator.MAX_PENDING_SETTLEMENTS) {
      // Evict oldest entry by createdAt
      let oldestKey: string | null = null;
      let oldestTime = Infinity;
      for (const [key, val] of this.pendingSettlements) {
        if (val.createdAt < oldestTime) {
          oldestTime = val.createdAt;
          oldestKey = key;
        }
      }
      if (oldestKey) {
        console.warn(`[FheCoordinator] Pending settlements at capacity (${FheCoordinator.MAX_PENDING_SETTLEMENTS}), evicting oldest: ${oldestKey}`);
        this.pendingSettlements.delete(oldestKey);
      }
    }
    this.pendingSettlements.set(matchIdHex, settlement);
    return true;
  }

  /**
   * Start monitoring for expired settlements
   */
  startSettlementMonitor(): void {
    if (this.settlementMonitorInterval) {
      return;
    }

    console.log('[FheCoordinator] Starting settlement monitor');

    this.settlementMonitorInterval = setInterval(async () => {
      const now = Date.now();
      const TIMEOUT_MS = 60_000;

      for (const [matchIdHex, settlement] of this.pendingSettlements) {
        if (now - settlement.createdAt > TIMEOUT_MS) {
          console.log(`[FheCoordinator] Settlement ${matchIdHex} timed out`);
          this.pendingSettlements.delete(matchIdHex);
          
          this.emit('settlementRefunded', {
            matchIdHex,
            bidOwner: settlement.bidOwner,
            askOwner: settlement.askOwner,
            reason: 'timeout',
          });
        }
      }
    }, 10_000);
  }

  /**
   * Stop settlement monitor
   */
  stopSettlementMonitor(): void {
    if (this.settlementMonitorInterval) {
      clearInterval(this.settlementMonitorInterval);
      this.settlementMonitorInterval = null;
      console.log('[FheCoordinator] Settlement monitor stopped');
    }
  }

  /**
   * Get pending settlements
   */
  getPendingSettlements(): Map<string, PendingSettlement> {
    return this.pendingSettlements;
  }

  // =========================================================================
  // Frontier 3: CLOB Continuous Matching
  // =========================================================================

  /**
   * Match a single order against the CLOB resting book.
   *
   * Sends the encrypted order to the coprocessor, which decrypts it,
   * matches against the plaintext CLOB, and returns fills + resting status.
   *
   * For fills, the coordinator triggers settlement for each fill.
   */
  async matchSingleOrder(order: EncryptedOrder): Promise<ClobMatchResult> {
    if (!this.coprocessorClient) {
      throw new Error('Coprocessor client not connected');
    }

    const orderTypeMap: Record<string, number> = {
      'Limit': 0, 'Market': 1, 'IOC': 2, 'PostOnly': 3, 'GTC': 4,
    };

    const request: Parameters<FheCoprocessorClient['matchSingleOrder']>[0] = {
      order_id: order.id,
      encrypted_order: Buffer.from(order.ciphertextList),
      input_mint: order.inputMint,
      output_mint: order.outputMint,
      owner: order.owner,
      commitment: Buffer.from(order.commitment || new Uint8Array(32)),
      order_type: orderTypeMap[order.orderType || 'Limit'] ?? 0,
    };
    // Pass user's BFV public key for per-user encrypted fills (Gap Step 3)
    if (this.config.perUserEncryptedFills && order.userPublicKey && order.userPublicKey.length > 0) {
      request.user_public_key = order.userPublicKey;
    }

    return new Promise<ClobMatchResult>((resolve, reject) => {
      this.coprocessorClient!.matchSingleOrder(request, (err: grpc.ServiceError | null, response: any) => {
        if (err) {
          console.error('[FheCoordinator] matchSingleOrder error:', err.message);
          reject(err);
          return;
        }

        if (!response.success) {
          reject(new Error(response.error || 'matchSingleOrder failed'));
          return;
        }

        const fills = (response.fills || []).map((f: ProtoClobOrderFill) => ({
          restingOrderId: f.resting_order_id,
          restingOwner: f.resting_owner,
          price: BigInt(f.price || '0'),
          volume: BigInt(f.volume || '0'),
          encryptedFillVolume: f.encrypted_fill_volume?.length ? f.encrypted_fill_volume : undefined,
        }));

        resolve({
          success: true,
          fills,
          totalFilled: BigInt(response.total_filled || '0'),
          remaining: BigInt(response.remaining || '0'),
          isResting: response.is_resting || false,
          restingOrderId: response.resting_order_id || '',
          rejected: response.rejected || false,
          takerEncryptedTotalFill: response.taker_encrypted_total_fill?.length
            ? response.taker_encrypted_total_fill : undefined,
        });
      });
    });
  }

  /**
   * Match a batch of orders against the CLOB resting book.
   *
   * Sends all orders in a single gRPC call. The coprocessor decrypts in parallel,
   * matches sequentially (price-time priority), and encrypts fills in parallel.
   * Amortizes gRPC + decrypt overhead across the batch.
   */
  async matchOrderBatch(orders: EncryptedOrder[]): Promise<ClobMatchResult[]> {
    if (!this.coprocessorClient) {
      throw new Error('Coprocessor client not connected');
    }

    if (orders.length === 0) return [];

    const orderTypeMap: Record<string, number> = {
      'Limit': 0, 'Market': 1, 'IOC': 2, 'PostOnly': 3, 'GTC': 4,
    };

    const protoOrders = orders.map(order => {
      const req: any = {
        order_id: order.id,
        encrypted_order: Buffer.from(order.ciphertextList),
        input_mint: order.inputMint,
        output_mint: order.outputMint,
        owner: order.owner,
        commitment: Buffer.from(order.commitment || new Uint8Array(32)),
        order_type: orderTypeMap[order.orderType || 'Limit'] ?? 0,
      };
      if (this.config.perUserEncryptedFills && order.userPublicKey && order.userPublicKey.length > 0) {
        req.user_public_key = order.userPublicKey;
      }
      return req;
    });

    return new Promise<ClobMatchResult[]>((resolve, reject) => {
      this.coprocessorClient!.matchOrderBatch({ orders: protoOrders }, (err: grpc.ServiceError | null, response: any) => {
        if (err) {
          console.error('[FheCoordinator] matchOrderBatch error:', err.message);
          reject(err);
          return;
        }

        if (!response.success) {
          reject(new Error(response.error || 'matchOrderBatch failed'));
          return;
        }

        const results: ClobMatchResult[] = (response.results || []).map((r: any) => {
          const fills = (r.fills || []).map((f: ProtoClobOrderFill) => ({
            restingOrderId: f.resting_order_id,
            restingOwner: f.resting_owner,
            price: BigInt(f.price || '0'),
            volume: BigInt(f.volume || '0'),
            encryptedFillVolume: f.encrypted_fill_volume?.length ? f.encrypted_fill_volume : undefined,
          }));

          return {
            success: true,
            fills,
            totalFilled: BigInt(r.total_filled || '0'),
            remaining: BigInt(r.remaining || '0'),
            isResting: r.is_resting || false,
            restingOrderId: r.resting_order_id || '',
            rejected: r.rejected || false,
            takerEncryptedTotalFill: r.taker_encrypted_total_fill?.length
              ? r.taker_encrypted_total_fill : undefined,
          };
        });

        resolve(results);
      });
    });
  }

  /**
   * Cancel a resting order from the CLOB.
   */
  async cancelRestingOrder(orderId: string, baseMint: string, quoteMint: string): Promise<{ success: boolean; cancelledVolume: bigint }> {
    if (!this.coprocessorClient) {
      throw new Error('Coprocessor client not connected');
    }

    return new Promise((resolve, reject) => {
      this.coprocessorClient!.cancelRestingOrder(
        { order_id: orderId, base_mint: baseMint, quote_mint: quoteMint },
        (err: grpc.ServiceError | null, response: any) => {
          if (err) {
            console.error('[FheCoordinator] cancelRestingOrder error:', err.message);
            reject(err);
            return;
          }

          resolve({
            success: response.success || false,
            cancelledVolume: BigInt(response.cancelled_volume || '0'),
          });
        }
      );
    });
  }

  /**
   * Get order book depth from the CLOB.
   */
  async getBookDepth(baseMint: string, quoteMint: string, maxLevels: number = 0): Promise<ClobBookDepth> {
    if (!this.coprocessorClient) {
      throw new Error('Coprocessor client not connected');
    }

    return new Promise((resolve, reject) => {
      this.coprocessorClient!.getBookDepth(
        { base_mint: baseMint, quote_mint: quoteMint, max_levels: maxLevels },
        (err: grpc.ServiceError | null, response: any) => {
          if (err) {
            console.error('[FheCoordinator] getBookDepth error:', err.message);
            reject(err);
            return;
          }

          if (!response.success) {
            reject(new Error(response.error || 'getBookDepth failed'));
            return;
          }

          const mapLevel = (l: ProtoClobBookLevel) => ({
            price: BigInt(l.price || '0'),
            volume: BigInt(l.volume || '0'),
            orderCount: l.order_count || 0,
          });

          resolve({
            bids: (response.bids || []).map(mapLevel),
            asks: (response.asks || []).map(mapLevel),
            bestBid: BigInt(response.best_bid || '0'),
            bestAsk: BigInt(response.best_ask || '0'),
            spread: BigInt(response.spread || '0'),
            totalBidVolume: BigInt(response.total_bid_volume || '0'),
            totalAskVolume: BigInt(response.total_ask_volume || '0'),
            totalOrders: response.total_orders || 0,
          });
        }
      );
    });
  }

  // ============================================================
  // Frontier 6: Perpetual Futures
  // ============================================================

  /**
   * Open a position on the coprocessor
   */
  async openPositionOnCoprocessor(
    positionId: string,
    owner: string,
    market: string,
    side: number,
    size: bigint,
    entryPrice: bigint,
    collateral: bigint,
  ): Promise<{ success: boolean; slotIndex: number; error?: string }> {
    if (!this.coprocessorClient) {
      throw new Error('Coprocessor not connected');
    }

    return new Promise((resolve, reject) => {
      this.coprocessorClient!.openPosition(
        {
          position_id: positionId,
          owner,
          market,
          side,
          size_plaintext: size.toString(),
          entry_price_plaintext: entryPrice.toString(),
          collateral_plaintext: collateral.toString(),
        },
        (err, response) => {
          if (err) return reject(err);
          resolve({
            success: response.success,
            slotIndex: response.slot_index,
            error: response.error || undefined,
          });
        }
      );
    });
  }

  /**
   * Close a position on the coprocessor
   */
  async closePositionOnCoprocessor(
    positionId: string,
    market: string,
  ): Promise<{ success: boolean; pnlAmount: bigint; isProfit: boolean; returnedCollateral: bigint; error?: string }> {
    if (!this.coprocessorClient) {
      throw new Error('Coprocessor not connected');
    }

    return new Promise((resolve, reject) => {
      this.coprocessorClient!.closePosition(
        { position_id: positionId, market },
        (err, response) => {
          if (err) return reject(err);
          resolve({
            success: response.success,
            pnlAmount: BigInt(response.pnl_amount || '0'),
            isProfit: response.is_profit,
            returnedCollateral: BigInt(response.returned_collateral || '0'),
            error: response.error || undefined,
          });
        }
      );
    });
  }

  /**
   * Run margin health check on the coprocessor
   */
  async runMarginCheck(
    market: string,
  ): Promise<{
    success: boolean;
    totalPositions: number;
    healthyCount: number;
    liquidatableCount: number;
    liquidatable: Array<{ positionId: string; owner: string; side: number }>;
    checkDurationMs: number;
  }> {
    if (!this.coprocessorClient) {
      throw new Error('Coprocessor not connected');
    }

    return new Promise((resolve, reject) => {
      this.coprocessorClient!.checkMarginHealth(
        { market },
        (err, response) => {
          if (err) return reject(err);
          resolve({
            success: response.success,
            totalPositions: response.total_positions,
            healthyCount: response.healthy_count,
            liquidatableCount: response.liquidatable_count,
            liquidatable: (response.liquidatable || []).map(l => ({
              positionId: l.position_id,
              owner: l.owner,
              side: l.side,
            })),
            checkDurationMs: parseInt(response.check_duration_ms || '0'),
          });
        }
      );
    });
  }

  /**
   * Update mark price on the coprocessor
   */
  async updateMarkPriceOnCoprocessor(
    market: string,
    markPrice: bigint,
  ): Promise<{ success: boolean; previousPrice: bigint; activePositions: number }> {
    if (!this.coprocessorClient) {
      throw new Error('Coprocessor not connected');
    }

    return new Promise((resolve, reject) => {
      this.coprocessorClient!.updateMarkPrice(
        { market, mark_price: markPrice.toString() },
        (err, response) => {
          if (err) return reject(err);
          resolve({
            success: response.success,
            previousPrice: BigInt(response.previous_price || '0'),
            activePositions: response.active_positions,
          });
        }
      );
    });
  }

  /**
   * Process liquidations for a market.
   * Runs margin check, then liquidates underwater positions on PerpVault.
   */
  async processLiquidations(market: string): Promise<number> {
    const result = await this.runMarginCheck(market);
    if (!result.success || result.liquidatableCount === 0) {
      return 0;
    }

    let liquidated = 0;
    for (const pos of result.liquidatable) {
      try {
        // Close on coprocessor
        const closeResult = await this.closePositionOnCoprocessor(pos.positionId, market);
        if (!closeResult.success) {
          console.warn(`[Perp] Failed to close position ${pos.positionId}: ${closeResult.error}`);
          continue;
        }

        // Liquidate on PerpVault (operator gets incentive)
        const positionIdHash = pos.positionId as `0x${string}`;
        const liquidatorAddr = this.evmClient.operatorAddress;
        if (liquidatorAddr) {
          const txHash = await this.evmClient.liquidatePerpPosition(
            positionIdHash,
            liquidatorAddr,
          );
          // TPS Tier 1: Non-blocking — don't wait for liquidation tx
          console.log(`[Perp] Liquidation submitted ${pos.positionId} tx=${txHash}`);
        }
        liquidated++;
      } catch (error) {
        console.error(`[Perp] Liquidation failed for ${pos.positionId}:`, error);
      }
    }

    return liquidated;
  }

  /**
   * Start periodic margin check loop (every N ms).
   * Checks all configured perp markets for liquidatable positions.
   */
  startMarginCheckLoop(markets: string[], intervalMs: number): NodeJS.Timeout {
    console.log(`[Perp] Starting margin check loop: ${markets.length} markets, every ${intervalMs}ms`);
    return setInterval(async () => {
      for (const market of markets) {
        try {
          const liquidated = await this.processLiquidations(market);
          if (liquidated > 0) {
            console.log(`[Perp] Liquidated ${liquidated} positions in ${market}`);
          }
        } catch (error) {
          console.error(`[Perp] Margin check failed for ${market}:`, error);
        }
      }
    }, intervalMs);
  }
}

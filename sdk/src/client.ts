/**
 * Nexus Client
 *
 * Main client for interacting with the Nexus privacy layer on Hyperliquid.
 */

import {
  type Address,
  type Hash,
  type PublicClient,
  type WalletClient,
  createPublicClient,
  http,
  keccak256,
} from 'viem';
import {
  type NexusConfig,
  type CreateOrderParams,
  type EncryptedOrder,
  type SubmitOrderResult,
  type MatchResult,
  type NetworkKey,
  type OpenPerpPositionParams,
  type PerpPositionInfo,
  type PerpMarketInfo,
  type ConditionalOrderParams,
  type FundingHistoryEntry,
  OrderStatus,
} from './types';
import { encryptOrder, generateCommitment } from './encryption';
import { VantaVault } from './vault';

/** Default HyperEVM RPC URL */
const DEFAULT_RPC_URL = 'https://rpc.hyperliquid.xyz/evm';

// =============================================================================
// Retry Logic with Exponential Backoff
// =============================================================================

/**
 * Configuration for retry behavior
 */
export interface RetryConfig {
  /** Maximum number of retry attempts (default: 3) */
  maxRetries: number;
  /** Initial delay in milliseconds (default: 100) */
  baseDelayMs: number;
  /** Maximum delay in milliseconds (default: 5000) */
  maxDelayMs: number;
  /** Whether to add jitter to delays (default: true) */
  jitter: boolean;
  /** HTTP status codes to retry on (default: [408, 429, 500, 502, 503, 504]) */
  retryableStatuses: number[];
}

const DEFAULT_RETRY_CONFIG: RetryConfig = {
  maxRetries: 3,
  baseDelayMs: 100,
  maxDelayMs: 5000,
  jitter: true,
  retryableStatuses: [408, 429, 500, 502, 503, 504],
};

/**
 * Calculate delay with exponential backoff and optional jitter
 */
function calculateDelay(attempt: number, config: RetryConfig): number {
  const exponentialDelay = config.baseDelayMs * Math.pow(2, attempt);
  const cappedDelay = Math.min(exponentialDelay, config.maxDelayMs);

  if (config.jitter) {
    const jitterAmount = cappedDelay * Math.random() * 0.5;
    return cappedDelay + jitterAmount;
  }

  return cappedDelay;
}

/**
 * Custom error for fetch failures with status code
 */
class FetchError extends Error {
  constructor(
    message: string,
    public status: number,
    public response?: Response
  ) {
    super(message);
    this.name = 'FetchError';
  }
}

/**
 * Check if an error is retryable
 */
function isRetryableError(error: unknown, config: RetryConfig): boolean {
  if (error instanceof TypeError) {
    return true;
  }
  if (error instanceof FetchError) {
    return config.retryableStatuses.includes(error.status);
  }
  return false;
}

/**
 * Execute a function with retry logic and exponential backoff
 */
async function withRetry<T>(
  fn: () => Promise<T>,
  config: Partial<RetryConfig> = {}
): Promise<T> {
  const fullConfig: RetryConfig = { ...DEFAULT_RETRY_CONFIG, ...config };
  let lastError: Error | undefined;

  for (let attempt = 0; attempt <= fullConfig.maxRetries; attempt++) {
    try {
      return await fn();
    } catch (error) {
      lastError = error as Error;

      if (!isRetryableError(error, fullConfig)) {
        throw error;
      }

      if (attempt < fullConfig.maxRetries) {
        const delay = calculateDelay(attempt, fullConfig);
        console.log(
          `[Nexus] Request failed, retrying in ${Math.round(delay)}ms (attempt ${attempt + 1}/${fullConfig.maxRetries}): ${lastError.message}`
        );
        await new Promise((resolve) => setTimeout(resolve, delay));
      }
    }
  }

  throw lastError;
}

/**
 * Fetch with automatic retry on transient failures
 */
async function fetchWithRetry(
  url: string,
  options?: RequestInit,
  retryConfig?: Partial<RetryConfig>
): Promise<Response> {
  return withRetry(async () => {
    const response = await fetch(url, options);

    const config = { ...DEFAULT_RETRY_CONFIG, ...retryConfig };
    if (!response.ok && config.retryableStatuses.includes(response.status)) {
      throw new FetchError(
        `HTTP ${response.status}: ${response.statusText}`,
        response.status,
        response
      );
    }

    return response;
  }, retryConfig);
}

// =============================================================================
// API Response Types
// =============================================================================

interface NetworkKeyResponse {
  success: boolean;
  epoch: number;
  publicKey: string;
  expiresAt: number;
}

interface SubmitOrderResponse {
  success: boolean;
  orderId: string;
  txHash?: string;
  error?: string;
}

interface CancelOrderResponse {
  success: boolean;
  orderId: string;
  error?: string;
}

interface GetOrderResponse {
  success: boolean;
  order: {
    id: string;
    inputMint: string;
    outputMint: string;
    status: OrderStatus;
    createdAt: number;
    matchedAt?: number;
    settledAt?: number;
    txHash?: string;
  };
}

interface GetOrdersResponse {
  success: boolean;
  orders: Array<{
    id: string;
    inputMint: string;
    outputMint: string;
    status: OrderStatus;
    createdAt: number;
    matchedAt?: number;
    settledAt?: number;
  }>;
}

interface StatsResponse {
  success: boolean;
  stats: {
    pendingOrders: number;
    totalMatched: number;
    totalSettled: number;
    mevProtected: string;
    uptime: number;
  };
}

// =============================================================================
// Nexus Client
// =============================================================================

/**
 * Build the message that must be signed for order submission.
 *
 * Wallets should sign this exact UTF-8 string with their EVM wallet.
 * The nonce and expiresAt are bound into the signature to prevent replay.
 *
 * @param orderHashHex Hex-encoded 32-byte order hash
 * @param nonce Unique integer nonce (e.g., Date.now())
 * @param expiresAt Order expiry timestamp in milliseconds
 */
export function buildOrderSignMessage(
  orderHashHex: string,
  nonce: number,
  expiresAt: number
): string {
  return `Nexus Privacy Layer Order\nCommitment: ${orderHashHex}\nNonce: ${nonce}\nExpires: ${expiresAt}`;
}

/**
 * Nexus Client
 *
 * Provides methods for:
 * - Encrypting and submitting orders
 * - Interacting with the VantaVault contract
 * - Checking order status
 * - Retrieving match results
 */
export class NexusClient {
  private serverUrl: string;
  private publicClient: PublicClient;
  private walletClient?: WalletClient;
  private networkKey: NetworkKey | null = null;
  private _vault: VantaVault;

  constructor(config: NexusConfig, walletClient?: WalletClient) {
    this.serverUrl = config.serverUrl;
    this.walletClient = walletClient;

    // Create public client for reading contract state
    this.publicClient = createPublicClient({
      transport: http(config.rpcUrl || DEFAULT_RPC_URL),
    });

    // Create vault client
    this._vault = new VantaVault(
      config.vaultAddress,
      this.publicClient,
      walletClient
    );
  }

  /** Get the vault client for direct contract interactions */
  get vault(): VantaVault {
    return this._vault;
  }

  /** Get the public client */
  get public(): PublicClient {
    return this.publicClient;
  }

  /**
   * Set or update the wallet client
   */
  setWalletClient(walletClient: WalletClient): void {
    this.walletClient = walletClient;
    // Recreate vault with new wallet
    this._vault = new VantaVault(
      this._vault.address,
      this.publicClient,
      walletClient
    );
  }

  /**
   * Fetch the network FHE public key
   *
   * The public key is used to encrypt orders before submission.
   * Keys rotate periodically, so always fetch before encrypting.
   */
  async fetchNetworkKey(): Promise<NetworkKey> {
    const response = await fetchWithRetry(`${this.serverUrl}/fhe/public-key`);
    if (!response.ok) {
      throw new Error(`Failed to fetch network key: ${response.statusText}`);
    }

    const data = (await response.json()) as NetworkKeyResponse;
    if (!data.success) {
      throw new Error('Failed to fetch network key from server');
    }

    this.networkKey = {
      epoch: data.epoch,
      publicKey: new Uint8Array(Buffer.from(data.publicKey, 'base64')),
      evaluationKeyHash: new Uint8Array(32),
      expiresAt: data.expiresAt,
    };

    return this.networkKey;
  }

  /**
   * Create an encrypted order
   *
   * @param params Order parameters
   * @returns Encrypted order ready for submission
   */
  async createOrder(params: CreateOrderParams): Promise<EncryptedOrder> {
    // Ensure we have a network key
    if (!this.networkKey) {
      await this.fetchNetworkKey();
    }

    // Generate unique order ID
    const orderId = this.generateOrderId();

    // Encrypt the order
    const encrypted = await encryptOrder(params, this.networkKey!);

    // Generate commitment for on-chain registration
    const commitment = await generateCommitment(encrypted);

    // Generate order hash (keccak256 of commitment)
    const orderHash = keccak256(commitment) as Hash;

    return {
      id: orderId,
      ciphertextList: encrypted.ciphertextList,
      ciphertextSize: encrypted.totalSize,
      inputMint: params.inputMint,
      outputMint: params.outputMint,
      owner: '0x0000000000000000000000000000000000000000' as Address, // Set by caller
      commitment,
      orderHash,
      expiresAt: params.expiresAt || Date.now() + 60 * 60 * 1000, // 1 hour default
    };
  }

  /**
   * Submit an encrypted order to the intent pool
   *
   * This will:
   * 1. Commit the order hash on-chain
   * 2. Submit the encrypted order to the intent pool server
   *
   * @param order Encrypted order
   * @param signature Hex-encoded signature over the order message
   * @returns Submission result including txHash and order ID
   */
  async submitOrder(
    order: EncryptedOrder,
    signature: `0x${string}`
  ): Promise<SubmitOrderResult> {
    if (!this.walletClient?.account) {
      throw new Error('Wallet client required to submit orders');
    }

    // Update order with owner
    order.owner = this.walletClient.account.address;

    // Step 1: Commit order hash on-chain
    const commitTxHash = await this._vault.commitOrder(order.orderHash);

    // Wait for commitment transaction
    await this.publicClient.waitForTransactionReceipt({ hash: commitTxHash });

    // Step 2: Submit to intent pool server
    const nonce = Date.now();

    const response = await fetchWithRetry(`${this.serverUrl}/order`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        ciphertextList: Buffer.from(order.ciphertextList).toString('base64'),
        ciphertextSize: order.ciphertextSize,
        inputMint: order.inputMint,
        outputMint: order.outputMint,
        owner: order.owner,
        orderHash: order.orderHash,
        commitment: Buffer.from(order.commitment).toString('hex'),
        nonce,
        expiresAt: order.expiresAt,
        signature,
      }),
    });

    if (!response.ok) {
      const error = (await response.json()) as { error?: string; message?: string };
      throw new Error(`Failed to submit order: ${error.error || error.message}`);
    }

    const result = (await response.json()) as SubmitOrderResponse;

    return {
      txHash: commitTxHash,
      orderId: result.orderId,
      orderHash: order.orderHash,
      commitment: order.commitment,
    };
  }

  /**
   * Cancel an order
   *
   * @param orderId Order ID to cancel
   * @param signature Signature proving ownership
   */
  async cancelOrder(orderId: string, signature: `0x${string}`): Promise<string> {
    const response = await fetchWithRetry(`${this.serverUrl}/order/${orderId}`, {
      method: 'DELETE',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        signature,
      }),
    });

    if (!response.ok) {
      const error = (await response.json()) as { error?: string; message?: string };
      throw new Error(`Failed to cancel order: ${error.error || error.message}`);
    }

    const result = (await response.json()) as CancelOrderResponse;
    return result.orderId;
  }

  /**
   * Get order status
   *
   * @param orderId Order ID
   * @returns Order status
   */
  async getOrderStatus(orderId: string): Promise<OrderStatus> {
    const response = await fetchWithRetry(`${this.serverUrl}/order/${orderId}`);
    if (!response.ok) {
      if (response.status === 404) {
        throw new Error(`Order not found: ${orderId}`);
      }
      throw new Error(`Failed to get order status: ${response.statusText}`);
    }

    const data = (await response.json()) as GetOrderResponse;
    return data.order.status;
  }

  /**
   * Get full order details including match info
   *
   * @param orderId Order ID
   * @returns Order details including match result if matched
   */
  async getOrder(orderId: string): Promise<{
    id: string;
    inputMint: string;
    outputMint: string;
    status: OrderStatus;
    createdAt: number;
    matchedAt?: number;
    settledAt?: number;
    txHash?: string;
  } | null> {
    const response = await fetchWithRetry(`${this.serverUrl}/order/${orderId}`);
    if (!response.ok) {
      if (response.status === 404) {
        return null;
      }
      throw new Error(`Failed to get order: ${response.statusText}`);
    }

    const data = (await response.json()) as GetOrderResponse;
    return data.order;
  }

  /**
   * Get match result for a matched order
   *
   * @param orderId Order ID
   * @returns Match result if order was matched
   */
  async getMatchResult(orderId: string): Promise<MatchResult | null> {
    const order = await this.getOrder(orderId);
    if (
      !order ||
      (order.status !== OrderStatus.Matched && order.status !== OrderStatus.Settled)
    ) {
      return null;
    }

    return {
      id: orderId,
      bidOrderId: orderId,
      askOrderId: '',
      amount: BigInt(0),
      price: BigInt(0),
      settlementTxHash: order.txHash as Hash | undefined,
      status: order.status,
    };
  }

  /**
   * Get orders for a user
   *
   * @param userAddress User's wallet address
   * @returns List of user's orders
   */
  async getOrdersByOwner(userAddress: Address): Promise<
    Array<{
      id: string;
      inputMint: string;
      outputMint: string;
      status: OrderStatus;
      createdAt: number;
      matchedAt?: number;
      settledAt?: number;
    }>
  > {
    const response = await fetchWithRetry(`${this.serverUrl}/orders/${userAddress}`);
    if (!response.ok) {
      throw new Error(`Failed to get orders: ${response.statusText}`);
    }

    const data = (await response.json()) as GetOrdersResponse;
    return data.orders;
  }

  /**
   * Get pool statistics
   *
   * @returns Pool stats including order counts and MEV data
   */
  async getStats(): Promise<{
    pendingOrders: number;
    totalMatched: number;
    totalSettled: number;
    mevProtected: string;
    uptime: number;
  }> {
    const response = await fetchWithRetry(`${this.serverUrl}/stats`);
    if (!response.ok) {
      throw new Error(`Failed to get stats: ${response.statusText}`);
    }

    const data = (await response.json()) as StatsResponse;
    return data.stats;
  }

  /**
   * Wait for an order to be matched or settled
   *
   * @param orderId Order ID
   * @param timeout Timeout in milliseconds (default 5 minutes)
   * @returns Final match result
   */
  async waitForMatch(orderId: string, timeout = 300000): Promise<MatchResult> {
    const startTime = Date.now();

    while (Date.now() - startTime < timeout) {
      const status = await this.getOrderStatus(orderId);

      if (status === OrderStatus.Matched || status === OrderStatus.Settled) {
        const result = await this.getMatchResult(orderId);
        if (result) {
          return result;
        }
      }

      if (status === OrderStatus.Cancelled || status === OrderStatus.Expired) {
        throw new Error(`Order ${status}: ${orderId}`);
      }

      // Wait 2 seconds before polling again
      await new Promise((resolve) => setTimeout(resolve, 2000));
    }

    throw new Error(`Timeout waiting for order match: ${orderId}`);
  }

  // ===========================================================================
  // Perpetual Futures
  // ===========================================================================

  /**
   * Open a perpetual position
   */
  async openPerpPosition(params: OpenPerpPositionParams): Promise<{
    positionId: string;
    slotIndex: number;
    txHash: string;
  }> {
    if (!this.walletClient?.account) {
      throw new Error('Wallet client required to open perp position');
    }

    const response = await fetchWithRetry(`${this.serverUrl}/perp/open`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        owner: this.walletClient.account.address,
        ...params,
      }),
    });

    if (!response.ok) {
      const err = (await response.json()) as { error?: string };
      throw new Error(`Failed to open perp position: ${err.error}`);
    }

    return (await response.json()) as { positionId: string; slotIndex: number; txHash: string };
  }

  /**
   * Close a perpetual position
   */
  async closePerpPosition(positionId: string, market: string): Promise<{
    positionId: string;
    pnlAmount: string;
    isProfit: boolean;
    returnedCollateral: string;
    txHash: string;
  }> {
    if (!this.walletClient?.account) {
      throw new Error('Wallet client required to close perp position');
    }

    const response = await fetchWithRetry(`${this.serverUrl}/perp/close`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        positionId,
        market,
        owner: this.walletClient.account.address,
      }),
    });

    if (!response.ok) {
      const err = (await response.json()) as { error?: string };
      throw new Error(`Failed to close perp position: ${err.error}`);
    }

    return (await response.json()) as {
      positionId: string;
      pnlAmount: string;
      isProfit: boolean;
      returnedCollateral: string;
      txHash: string;
    };
  }

  /**
   * Add collateral to an existing position
   */
  async addCollateral(positionId: string, amount: string): Promise<{ newCollateral: string }> {
    const response = await fetchWithRetry(`${this.serverUrl}/perp/add-collateral`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        positionId,
        amount,
        owner: this.walletClient?.account?.address,
      }),
    });

    if (!response.ok) {
      const err = (await response.json()) as { error?: string };
      throw new Error(`Failed to add collateral: ${err.error}`);
    }

    return (await response.json()) as { newCollateral: string };
  }

  /**
   * Get all perpetual positions for the connected wallet (or specified owner)
   */
  async getPerpPositions(owner?: Address): Promise<PerpPositionInfo[]> {
    const addr = owner ?? this.walletClient?.account?.address;
    if (!addr) throw new Error('Owner address required');

    const response = await fetchWithRetry(`${this.serverUrl}/perp/positions/${addr}`);
    if (!response.ok) throw new Error('Failed to get perp positions');

    const data = (await response.json()) as { positions: PerpPositionInfo[] };
    return data.positions;
  }

  /**
   * Get perpetual market info (mark price, OI, funding)
   */
  async getPerpMarket(market: string): Promise<PerpMarketInfo> {
    const response = await fetchWithRetry(`${this.serverUrl}/perp/market/${market}`);
    if (!response.ok) throw new Error('Failed to get perp market info');

    return (await response.json()) as PerpMarketInfo;
  }

  /**
   * Set a stop-loss on a position
   */
  async setStopLoss(params: ConditionalOrderParams): Promise<{ id: string }> {
    const response = await fetchWithRetry(`${this.serverUrl}/perp/stop-loss`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(params),
    });

    if (!response.ok) throw new Error('Failed to set stop-loss');
    return (await response.json()) as { id: string };
  }

  /**
   * Set a take-profit on a position
   */
  async setTakeProfit(params: ConditionalOrderParams): Promise<{ id: string }> {
    const response = await fetchWithRetry(`${this.serverUrl}/perp/take-profit`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(params),
    });

    if (!response.ok) throw new Error('Failed to set take-profit');
    return (await response.json()) as { id: string };
  }

  /**
   * Cancel a conditional order (stop-loss or take-profit)
   */
  async cancelConditionalOrder(id: string): Promise<void> {
    const response = await fetchWithRetry(`${this.serverUrl}/perp/conditional/${id}`, {
      method: 'DELETE',
    });

    if (!response.ok) throw new Error('Failed to cancel conditional order');
  }

  /**
   * Get funding rate history for a market
   */
  async getFundingHistory(market: string, limit = 24): Promise<FundingHistoryEntry[]> {
    const response = await fetchWithRetry(
      `${this.serverUrl}/perp/funding/${market}?limit=${limit}`,
    );
    if (!response.ok) throw new Error('Failed to get funding history');

    const data = (await response.json()) as { history: FundingHistoryEntry[] };
    return data.history;
  }

  /** Generate unique order ID */
  private generateOrderId(): string {
    const timestamp = Date.now().toString(36);
    const random = Math.random().toString(36).substring(2, 10);
    return `order_${timestamp}_${random}`;
  }
}

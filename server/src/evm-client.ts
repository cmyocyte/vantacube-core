/**
 * EVM Client for Hyperliquid
 * 
 * Provides connection to HyperEVM and interaction with VantaVault contract.
 */

import {
  createPublicClient,
  createWalletClient,
  http,
  parseAbi,
  type PublicClient,
  type WalletClient,
  type Address,
  type Hash,
  type Chain,
  type Account,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { config, CHAINS } from './config.js';

// VantaVault ABI — must match contracts/src/VantaVault.sol exactly
const VANTA_VAULT_ABI = parseAbi([
  // Read functions
  'function balances(address user, address token) view returns (uint256)',
  'function orderCommitments(bytes32 orderHash) view returns (bool)',
  'function processedSettlements(bytes32 settlementId) view returns (bool)',
  'function coprocessorAuthority() view returns (address)',
  'function paused() view returns (bool)',
  'function getBalance(address user, address token) view returns (uint256)',
  'function isSettlementProcessed(bytes32 settlementId) view returns (bool)',
  'function sovereignWithdrawalRequests(address user, address token) view returns (uint256)',
  'function sovereignWithdrawalTimeRemaining(address user, address token) view returns (uint256)',

  // Write functions — param order: settlementId, userA, userB, tokenA, tokenB, amountA, amountB
  'function settleMatch(bytes32 settlementId, address userA, address userB, address tokenA, address tokenB, uint256 amountA, uint256 amountB)',
  'function batchSettleMatches(bytes32[] settlementIds, address[] usersA, address[] usersB, address[] tokensA, address[] tokensB, uint256[] amountsA, uint256[] amountsB)',
  // Frontier 4: proof-verified settlement
  'function settleMatchWithProof(bytes32 settlementId, address userA, address userB, address tokenA, address tokenB, uint256 amountA, uint256 amountB, uint256[2] proof_a, uint256[4] proof_b, uint256[2] proof_c, uint256[] publicInputs)',
  // Level 1 Privacy: delta settlement (no counterparty linkage)
  'function applyBalanceDeltas(bytes32 batchId, address[] users, address[] tokens, uint256[] amounts, bool[] isPositive)',
  'function processedBatches(bytes32 batchId) view returns (bool)',

  // Events
  'event Deposited(address indexed user, address indexed token, uint256 amount)',
  'event Withdrawn(address indexed user, address indexed token, uint256 amount)',
  'event OrderCommitted(bytes32 indexed orderHash, address indexed user, uint256 nonce)',
  'event BatchSettled(bytes32 indexed batchId, uint256 count, uint256 timestamp)',
]);

// PerpVault ABI — must match contracts/src/PerpVault.sol exactly
const PERP_VAULT_ABI = parseAbi([
  // Read functions
  'function positionCollateral(bytes32 positionId) view returns (uint256)',
  'function positionOwner(bytes32 positionId) view returns (address)',
  'function positionActive(bytes32 positionId) view returns (bool)',
  'function insuranceFund() view returns (uint256)',
  'function liquidationIncentiveBps() view returns (uint256)',
  'function collateralToken() view returns (address)',
  'function getCollateral(bytes32 positionId) view returns (uint256)',
  'function isPositionActive(bytes32 positionId) view returns (bool)',
  'function getPositionOwner(bytes32 positionId) view returns (address)',

  // Write functions (coprocessor only)
  'function lockCollateral(bytes32 positionId, address owner, uint256 amount)',
  'function settlePosition(bytes32 positionId, uint256 pnlAmount, bool isProfit)',
  'function liquidatePosition(bytes32 positionId, address liquidator)',
  'function applyFunding(bytes32 positionId, uint256 amount, bool isPayment)',

  // Events
  'event CollateralLocked(bytes32 indexed positionId, address indexed owner, uint256 amount)',
  'event PositionSettled(bytes32 indexed positionId, address indexed owner, uint256 pnlAmount, bool isProfit, uint256 returnedCollateral)',
  'event PositionLiquidated(bytes32 indexed positionId, address indexed owner, address indexed liquidator, uint256 collateral, uint256 incentive)',
  'event FundingApplied(bytes32 indexed positionId, uint256 amount, bool isPayment)',
]);

// Chain definition for Hyperliquid
function getChain(): Chain {
  const chainConfig = config.chainId === 999 
    ? CHAINS.hyperliquidMainnet 
    : config.chainId === 998
    ? CHAINS.hyperliquidTestnet
    : CHAINS.anvil;

  return {
    id: chainConfig.id,
    name: chainConfig.name,
    nativeCurrency: {
      decimals: 18,
      name: 'HYPE',
      symbol: 'HYPE',
    },
    rpcUrls: {
      default: { http: [chainConfig.rpcUrl] },
    },
  };
}

export interface EvmClientConfig {
  rpcUrl: string;
  vaultAddress: Address;
  operatorPrivateKey?: string;
}

export interface SettlementParams {
  matchId: Hash;
  userA: Address;
  userB: Address;
  tokenA: Address;
  amountA: bigint;
  tokenB: Address;
  amountB: bigint;
}

/** Level 1 Privacy: net balance deltas (no counterparty linkage) */
export interface DeltaSettlementParams {
  batchId: Hash;
  users: Address[];
  tokens: Address[];
  amounts: bigint[];
  isPositive: boolean[];
}

/**
 * EVM Client for interacting with VantaVault on HyperEVM
 */
export class EvmClient {
  private publicClient: PublicClient;
  private walletClient?: WalletClient;
  private account?: Account;
  private chain: Chain;

  constructor(cfg: EvmClientConfig) {
    this.chain = getChain();

    // Create public client for reading state
    this.publicClient = createPublicClient({
      chain: this.chain,
      transport: http(cfg.rpcUrl),
    });

    // Create wallet client for writing if private key provided
    if (cfg.operatorPrivateKey) {
      this.account = privateKeyToAccount(cfg.operatorPrivateKey as `0x${string}`);
      this.walletClient = createWalletClient({
        account: this.account,
        chain: this.chain,
        transport: http(cfg.rpcUrl),
      });
    }
  }

  get vaultAddress(): Address {
    return config.vaultAddress;
  }

  get operatorAddress(): Address | undefined {
    return this.account?.address;
  }

  /**
   * Check if EVM node is healthy
   */
  async isHealthy(): Promise<boolean> {
    try {
      await this.publicClient.getBlockNumber();
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Get current block number
   */
  async getBlockNumber(): Promise<bigint> {
    return this.publicClient.getBlockNumber();
  }

  /**
   * Check if contract is paused
   */
  async isPaused(): Promise<boolean> {
    return this.publicClient.readContract({
      address: this.vaultAddress,
      abi: VANTA_VAULT_ABI,
      functionName: 'paused',
    });
  }

  /**
   * Get coprocessor authority address
   */
  async getCoprocessorAuthority(): Promise<Address> {
    return this.publicClient.readContract({
      address: this.vaultAddress,
      abi: VANTA_VAULT_ABI,
      functionName: 'coprocessorAuthority',
    });
  }

  /**
   * Get user balance in vault
   */
  async getBalance(user: Address, token: Address): Promise<bigint> {
    return this.publicClient.readContract({
      address: this.vaultAddress,
      abi: VANTA_VAULT_ABI,
      functionName: 'balances',
      args: [user, token],
    });
  }

  /**
   * Check if order commitment exists
   */
  async isOrderCommitted(orderHash: Hash): Promise<boolean> {
    return this.publicClient.readContract({
      address: this.vaultAddress,
      abi: VANTA_VAULT_ABI,
      functionName: 'orderCommitments',
      args: [orderHash],
    });
  }

  /**
   * Settle a single match (called by coprocessor)
   */
  async settleMatch(params: SettlementParams): Promise<Hash> {
    if (!this.walletClient || !this.account) {
      throw new Error('Wallet not configured - cannot settle');
    }

    // Contract param order: settlementId, userA, userB, tokenA, tokenB, amountA, amountB
    const { request } = await this.publicClient.simulateContract({
      account: this.account,
      address: this.vaultAddress,
      abi: VANTA_VAULT_ABI,
      functionName: 'settleMatch',
      args: [
        params.matchId,
        params.userA,
        params.userB,
        params.tokenA,
        params.tokenB,
        params.amountA,
        params.amountB,
      ],
    });

    return this.walletClient.writeContract(request);
  }

  /**
   * Batch settle multiple matches (more gas efficient)
   */
  async batchSettleMatches(settlements: SettlementParams[]): Promise<Hash> {
    if (!this.walletClient || !this.account) {
      throw new Error('Wallet not configured - cannot settle');
    }

    // Contract takes separate arrays, not tuple array
    const { request } = await this.publicClient.simulateContract({
      account: this.account,
      address: this.vaultAddress,
      abi: VANTA_VAULT_ABI,
      functionName: 'batchSettleMatches',
      args: [
        settlements.map(s => s.matchId),
        settlements.map(s => s.userA),
        settlements.map(s => s.userB),
        settlements.map(s => s.tokenA),
        settlements.map(s => s.tokenB),
        settlements.map(s => s.amountA),
        settlements.map(s => s.amountB),
      ],
    });

    return this.walletClient.writeContract(request);
  }

  /**
   * Apply net balance deltas (Level 1 Privacy: no counterparty linkage)
   */
  async applyBalanceDeltas(params: DeltaSettlementParams): Promise<Hash> {
    if (!this.walletClient || !this.account) {
      throw new Error('Wallet not configured - cannot settle');
    }

    const { request } = await this.publicClient.simulateContract({
      account: this.account,
      address: this.vaultAddress,
      abi: VANTA_VAULT_ABI,
      functionName: 'applyBalanceDeltas',
      args: [
        params.batchId,
        params.users,
        params.tokens,
        params.amounts,
        params.isPositive,
      ],
    });

    return this.walletClient.writeContract(request);
  }

  /**
   * Settle a single match with Groth16 proof verification (Frontier 4: Verifiable FHE)
   */
  async settleMatchWithProof(
    params: SettlementParams,
    proofBytes: Buffer,
    bidCommitment: Buffer,
    askCommitment: Buffer,
  ): Promise<Hash> {
    if (!this.walletClient || !this.account) {
      throw new Error('Wallet not configured - cannot settle');
    }

    // Parse 128-byte BN254 Groth16 proof into (A, B, C) points
    // A = G1 (32 bytes: x), B = G2 (64 bytes: x0,x1,y0,y1), C = G1 (32 bytes: x)
    // Arkworks serialization: A (compressed G1), B (compressed G2), C (compressed G1)
    // For EVM: we need uncompressed affine coordinates as uint256 values
    // The coprocessor sends serialized proof — we pass the raw public inputs
    const proof_a: [bigint, bigint] = [0n, 0n]; // Placeholder — actual parsing below
    const proof_b: [bigint, bigint, bigint, bigint] = [0n, 0n, 0n, 0n];
    const proof_c: [bigint, bigint] = [0n, 0n];

    // Parse proof bytes (128 bytes = 32 G1 compressed + 64 G2 compressed + 32 G1 compressed)
    if (proofBytes.length === 128) {
      // G1 compressed: 32 bytes each (A and C)
      // G2 compressed: 64 bytes (B)
      // Note: Full decompression requires BN254 curve ops, done off-chain
      // For now, pass as raw uint256 values — the Rust side will need to
      // serialize in uncompressed EVM-compatible format in production
      proof_a[0] = BigInt('0x' + proofBytes.subarray(0, 32).toString('hex'));
      proof_a[1] = BigInt('0x' + proofBytes.subarray(32, 64).toString('hex'));
      proof_b[0] = BigInt('0x' + proofBytes.subarray(64, 96).toString('hex'));
      proof_b[1] = BigInt('0x' + proofBytes.subarray(96, 128).toString('hex'));
      // In production: decompress + split into proper G1/G2 coordinates
    }

    // Public inputs: [bidCommitment, askCommitment, amountA, clearingPrice]
    const publicInputs: bigint[] = [
      BigInt('0x' + bidCommitment.toString('hex')),
      BigInt('0x' + askCommitment.toString('hex')),
      params.amountA,
      params.amountB,
    ];

    const { request } = await this.publicClient.simulateContract({
      account: this.account,
      address: this.vaultAddress,
      abi: VANTA_VAULT_ABI,
      functionName: 'settleMatchWithProof',
      args: [
        params.matchId,
        params.userA,
        params.userB,
        params.tokenA,
        params.tokenB,
        params.amountA,
        params.amountB,
        proof_a,
        proof_b,
        proof_c,
        publicInputs,
      ],
    });

    return this.walletClient.writeContract(request);
  }

  // ============================================================
  // PerpVault Methods (Frontier 6)
  // ============================================================

  get perpVaultAddress(): Address {
    return config.perpVaultAddress;
  }

  /**
   * Lock collateral for a new perpetual position
   */
  async lockPerpCollateral(
    positionId: Hash,
    owner: Address,
    amount: bigint,
  ): Promise<Hash> {
    if (!this.walletClient || !this.account) {
      throw new Error('Wallet not configured - cannot lock collateral');
    }

    const { request } = await this.publicClient.simulateContract({
      account: this.account,
      address: this.perpVaultAddress,
      abi: PERP_VAULT_ABI,
      functionName: 'lockCollateral',
      args: [positionId, owner, amount],
    });

    return this.walletClient.writeContract(request);
  }

  /**
   * Settle a perpetual position (return collateral ± PnL)
   */
  async settlePerpPosition(
    positionId: Hash,
    pnlAmount: bigint,
    isProfit: boolean,
  ): Promise<Hash> {
    if (!this.walletClient || !this.account) {
      throw new Error('Wallet not configured - cannot settle position');
    }

    const { request } = await this.publicClient.simulateContract({
      account: this.account,
      address: this.perpVaultAddress,
      abi: PERP_VAULT_ABI,
      functionName: 'settlePosition',
      args: [positionId, pnlAmount, isProfit],
    });

    return this.walletClient.writeContract(request);
  }

  /**
   * Liquidate an underwater perpetual position
   */
  async liquidatePerpPosition(
    positionId: Hash,
    liquidator: Address,
  ): Promise<Hash> {
    if (!this.walletClient || !this.account) {
      throw new Error('Wallet not configured - cannot liquidate');
    }

    const { request } = await this.publicClient.simulateContract({
      account: this.account,
      address: this.perpVaultAddress,
      abi: PERP_VAULT_ABI,
      functionName: 'liquidatePosition',
      args: [positionId, liquidator],
    });

    return this.walletClient.writeContract(request);
  }

  /**
   * Apply funding rate payment to a position
   */
  async applyPerpFunding(
    positionId: Hash,
    amount: bigint,
    isPayment: boolean,
  ): Promise<Hash> {
    if (!this.walletClient || !this.account) {
      throw new Error('Wallet not configured - cannot apply funding');
    }

    const { request } = await this.publicClient.simulateContract({
      account: this.account,
      address: this.perpVaultAddress,
      abi: PERP_VAULT_ABI,
      functionName: 'applyFunding',
      args: [positionId, amount, isPayment],
    });

    return this.walletClient.writeContract(request);
  }

  /**
   * Get position collateral amount from PerpVault
   */
  async getPerpCollateral(positionId: Hash): Promise<bigint> {
    return this.publicClient.readContract({
      address: this.perpVaultAddress,
      abi: PERP_VAULT_ABI,
      functionName: 'getCollateral',
      args: [positionId],
    });
  }

  /**
   * Check if a perpetual position is active
   */
  async isPerpPositionActive(positionId: Hash): Promise<boolean> {
    return this.publicClient.readContract({
      address: this.perpVaultAddress,
      abi: PERP_VAULT_ABI,
      functionName: 'isPositionActive',
      args: [positionId],
    });
  }

  /**
   * Wait for transaction confirmation (blocking — use sparingly)
   */
  async waitForTransaction(hash: Hash, confirmations: number = 1): Promise<void> {
    await this.publicClient.waitForTransactionReceipt({
      hash,
      confirmations,
    });
  }

  /**
   * Non-blocking transaction receipt check.
   * Returns receipt if mined, null if still pending.
   */
  async getTransactionReceipt(hash: Hash): Promise<{ status: 'success' | 'reverted'; blockNumber: bigint } | null> {
    try {
      const receipt = await this.publicClient.getTransactionReceipt({ hash });
      return { status: receipt.status, blockNumber: receipt.blockNumber };
    } catch {
      // Transaction not yet mined
      return null;
    }
  }

  /**
   * Watch for Deposited events
   */
  watchDeposits(
    callback: (user: Address, token: Address, amount: bigint) => void
  ): () => void {
    const unwatch = this.publicClient.watchContractEvent({
      address: this.vaultAddress,
      abi: VANTA_VAULT_ABI,
      eventName: 'Deposited',
      onLogs: (logs) => {
        for (const log of logs) {
          const { user, token, amount } = log.args as { user: Address; token: Address; amount: bigint };
          callback(user, token, amount);
        }
      },
    });
    return unwatch;
  }

  /**
   * Watch for OrderCommitted events
   */
  watchOrderCommitments(
    callback: (orderHash: Hash, user: Address) => void
  ): () => void {
    const unwatch = this.publicClient.watchContractEvent({
      address: this.vaultAddress,
      abi: VANTA_VAULT_ABI,
      eventName: 'OrderCommitted',
      onLogs: (logs) => {
        for (const log of logs) {
          const { orderHash, user } = log.args as { orderHash: Hash; user: Address };
          callback(orderHash, user);
        }
      },
    });
    return unwatch;
  }

  /**
   * Watch for BatchSettled events (opaque — count only, no counterparty details)
   */
  watchSettlements(
    callback: (batchId: Hash, count: bigint, timestamp: bigint) => void
  ): () => void {
    const unwatch = this.publicClient.watchContractEvent({
      address: this.vaultAddress,
      abi: VANTA_VAULT_ABI,
      eventName: 'BatchSettled',
      onLogs: (logs) => {
        for (const log of logs) {
          const { batchId, count, timestamp } = log.args as {
            batchId: Hash;
            count: bigint;
            timestamp: bigint;
          };
          callback(batchId, count, timestamp);
        }
      },
    });
    return unwatch;
  }
}

// Singleton instance
let evmClient: EvmClient | null = null;

export function getEvmClient(): EvmClient {
  if (!evmClient) {
    evmClient = new EvmClient({
      rpcUrl: config.rpcUrl,
      vaultAddress: config.vaultAddress,
      operatorPrivateKey: config.operatorPrivateKey,
    });
  }
  return evmClient;
}

export function initEvmClient(cfg: EvmClientConfig): EvmClient {
  evmClient = new EvmClient(cfg);
  return evmClient;
}

// ============================================================
// Level 3 Privacy: ShieldedVault (Merkle Balance Tree)
// ============================================================

const SHIELDED_VAULT_ABI = parseAbi([
  'function stateRoot() view returns (bytes32)',
  'function batchNonce() view returns (uint256)',
  'function coprocessorAuthority() view returns (address)',
  'function processedBatches(bytes32 batchId) view returns (bool)',
  'function pendingDeposits(address user, address token) view returns (uint256)',
  'function updateStateRoot(bytes32 batchId, bytes32 newRoot)',
  'event DepositPending(address indexed user, address indexed token, uint256 amount)',
  'event StateRootUpdated(bytes32 indexed batchId, bytes32 newRoot, uint256 batchNonce)',
  'event WithdrawalExecuted(address indexed user, address indexed token, uint256 amount)',
]);

export { SHIELDED_VAULT_ABI };

/** Client for interacting with ShieldedVault */
export class ShieldedVaultClient {
  private publicClient: PublicClient;
  private walletClient?: WalletClient;
  private account?: Account;
  private shieldedVaultAddress: Address;

  constructor(
    shieldedVaultAddress: Address,
    publicClient: PublicClient,
    walletClient?: WalletClient,
    account?: Account,
  ) {
    this.shieldedVaultAddress = shieldedVaultAddress;
    this.publicClient = publicClient;
    this.walletClient = walletClient;
    this.account = account;
  }

  /** Get current Merkle state root */
  async getStateRoot(): Promise<Hash> {
    return this.publicClient.readContract({
      address: this.shieldedVaultAddress,
      abi: SHIELDED_VAULT_ABI,
      functionName: 'stateRoot',
    });
  }

  /** Get current batch nonce */
  async getBatchNonce(): Promise<bigint> {
    return this.publicClient.readContract({
      address: this.shieldedVaultAddress,
      abi: SHIELDED_VAULT_ABI,
      functionName: 'batchNonce',
    });
  }

  /** Get pending deposit for a user/token */
  async getPendingDeposit(user: Address, token: Address): Promise<bigint> {
    return this.publicClient.readContract({
      address: this.shieldedVaultAddress,
      abi: SHIELDED_VAULT_ABI,
      functionName: 'pendingDeposits',
      args: [user, token],
    });
  }

  /** Update state root (coprocessor only) — 64 bytes calldata */
  async updateStateRoot(batchId: Hash, newRoot: Hash): Promise<Hash> {
    if (!this.walletClient || !this.account) {
      throw new Error('Wallet not configured - cannot update state root');
    }

    const { request } = await this.publicClient.simulateContract({
      account: this.account,
      address: this.shieldedVaultAddress,
      abi: SHIELDED_VAULT_ABI,
      functionName: 'updateStateRoot',
      args: [batchId, newRoot],
    });

    return this.walletClient.writeContract(request);
  }

  /** Watch for DepositPending events */
  watchDeposits(
    callback: (user: Address, token: Address, amount: bigint) => void,
  ): () => void {
    return this.publicClient.watchContractEvent({
      address: this.shieldedVaultAddress,
      abi: SHIELDED_VAULT_ABI,
      eventName: 'DepositPending',
      onLogs: (logs) => {
        for (const log of logs) {
          const { user, token, amount } = log.args as { user: Address; token: Address; amount: bigint };
          callback(user, token, amount);
        }
      },
    });
  }

  /** Watch for StateRootUpdated events */
  watchStateRootUpdates(
    callback: (batchId: Hash, newRoot: Hash, nonce: bigint) => void,
  ): () => void {
    return this.publicClient.watchContractEvent({
      address: this.shieldedVaultAddress,
      abi: SHIELDED_VAULT_ABI,
      eventName: 'StateRootUpdated',
      onLogs: (logs) => {
        for (const log of logs) {
          const { batchId, newRoot, batchNonce } = log.args as {
            batchId: Hash; newRoot: Hash; batchNonce: bigint;
          };
          callback(batchId, newRoot, batchNonce);
        }
      },
    });
  }
}

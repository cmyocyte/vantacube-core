/**
 * VantaVault Contract Bindings
 * 
 * Provides typed interactions with the VantaVault contract on HyperEVM.
 */

import {
  type Address,
  type Hash,
  type PublicClient,
  type WalletClient,
  type Account,
  getContract,
  parseAbi,
  encodeFunctionData,
  keccak256,
} from 'viem';

import type {
  VaultBalance,
  DepositParams,
  WithdrawParams,
  SovereignWithdrawalState,
} from './types';

/** VantaVault ABI - minimal interface for SDK operations */
export const VANTA_VAULT_ABI = parseAbi([
  // Events
  'event Deposited(address indexed user, address indexed token, uint256 amount)',
  'event Withdrawn(address indexed user, address indexed token, uint256 amount)',
  'event OrderCommitted(bytes32 indexed orderHash, address indexed user)',
  'event BatchSettled(bytes32 indexed batchId, uint256 count, uint256 timestamp)',
  'event SovereignWithdrawalInitiated(address indexed user, address indexed token, uint256 amount, uint48 unlockTime)',
  'event SovereignWithdrawalCancelled(address indexed user, address indexed token)',
  'event SovereignWithdrawalExecuted(address indexed user, address indexed token, uint256 amount)',

  // View functions
  'function balances(address user, address token) view returns (uint256)',
  'function orderCommitments(bytes32 orderHash) view returns (bool)',
  'function coprocessorAuthority() view returns (address)',
  'function sovereignWithdrawalAmounts(address user, address token) view returns (uint256)',
  'function sovereignWithdrawalUnlockTimes(address user, address token) view returns (uint48)',
  'function SOVEREIGN_WITHDRAWAL_LOCKUP_PERIOD() view returns (uint48)',

  // User actions
  'function deposit(address token, uint256 amount)',
  'function withdraw(address token, uint256 amount)',
  'function commitOrder(bytes32 orderHash)',
  'function initiateSovereignWithdrawal(address token, uint256 amount)',
  'function cancelSovereignWithdrawal(address token)',
  'function executeSovereignWithdrawal(address token)',
]);

/** ERC20 ABI for approvals */
export const ERC20_ABI = parseAbi([
  'function approve(address spender, uint256 amount) returns (bool)',
  'function allowance(address owner, address spender) view returns (uint256)',
  'function balanceOf(address account) view returns (uint256)',
  'function decimals() view returns (uint8)',
  'function symbol() view returns (string)',
]);

/**
 * VantaVault client for interacting with the privacy layer
 */
export class VantaVault {
  private publicClient: PublicClient;
  private walletClient?: WalletClient;
  private vaultAddress: Address;

  constructor(
    vaultAddress: Address,
    publicClient: PublicClient,
    walletClient?: WalletClient
  ) {
    this.vaultAddress = vaultAddress;
    this.publicClient = publicClient;
    this.walletClient = walletClient;
  }

  /** Get vault contract address */
  get address(): Address {
    return this.vaultAddress;
  }

  // ===========================================================================
  // Read Functions
  // ===========================================================================

  /**
   * Get user's balance in the vault
   */
  async getBalance(user: Address, token: Address): Promise<bigint> {
    return await this.publicClient.readContract({
      address: this.vaultAddress,
      abi: VANTA_VAULT_ABI,
      functionName: 'balances',
      args: [user, token],
    });
  }

  /**
   * Get multiple token balances for a user
   */
  async getBalances(user: Address, tokens: Address[]): Promise<VaultBalance[]> {
    const balances = await Promise.all(
      tokens.map(async (token) => {
        const [amount, pendingAmount, unlockTime] = await Promise.all([
          this.getBalance(user, token),
          this.getSovereignWithdrawalAmount(user, token),
          this.getSovereignWithdrawalUnlockTime(user, token),
        ]);

        return {
          token,
          amount,
          pendingWithdrawal: pendingAmount > 0n ? pendingAmount : undefined,
          withdrawalUnlockTime: unlockTime > 0 ? unlockTime : undefined,
        };
      })
    );

    return balances;
  }

  /**
   * Check if an order hash has been committed
   */
  async isOrderCommitted(orderHash: Hash): Promise<boolean> {
    return await this.publicClient.readContract({
      address: this.vaultAddress,
      abi: VANTA_VAULT_ABI,
      functionName: 'orderCommitments',
      args: [orderHash],
    });
  }

  /**
   * Get the coprocessor authority address
   */
  async getCoprocessorAuthority(): Promise<Address> {
    return await this.publicClient.readContract({
      address: this.vaultAddress,
      abi: VANTA_VAULT_ABI,
      functionName: 'coprocessorAuthority',
    });
  }

  /**
   * Get sovereign withdrawal amount for a user/token
   */
  async getSovereignWithdrawalAmount(user: Address, token: Address): Promise<bigint> {
    return await this.publicClient.readContract({
      address: this.vaultAddress,
      abi: VANTA_VAULT_ABI,
      functionName: 'sovereignWithdrawalAmounts',
      args: [user, token],
    });
  }

  /**
   * Get sovereign withdrawal unlock time for a user/token
   */
  async getSovereignWithdrawalUnlockTime(user: Address, token: Address): Promise<number> {
    const unlockTime = await this.publicClient.readContract({
      address: this.vaultAddress,
      abi: VANTA_VAULT_ABI,
      functionName: 'sovereignWithdrawalUnlockTimes',
      args: [user, token],
    });
    return Number(unlockTime);
  }

  /**
   * Get sovereign withdrawal state
   */
  async getSovereignWithdrawalState(
    user: Address,
    token: Address
  ): Promise<SovereignWithdrawalState | null> {
    const [amount, unlockTime] = await Promise.all([
      this.getSovereignWithdrawalAmount(user, token),
      this.getSovereignWithdrawalUnlockTime(user, token),
    ]);

    if (amount === 0n) {
      return null;
    }

    const now = Math.floor(Date.now() / 1000);
    return {
      token,
      amount,
      unlockTime,
      isReady: now >= unlockTime,
    };
  }

  /**
   * Get lockup period for sovereign withdrawals
   */
  async getLockupPeriod(): Promise<number> {
    const period = await this.publicClient.readContract({
      address: this.vaultAddress,
      abi: VANTA_VAULT_ABI,
      functionName: 'SOVEREIGN_WITHDRAWAL_LOCKUP_PERIOD',
    });
    return Number(period);
  }

  // ===========================================================================
  // Write Functions (require wallet)
  // ===========================================================================

  private requireWallet(): WalletClient & { account: Account } {
    if (!this.walletClient || !this.walletClient.account) {
      throw new Error('Wallet client required for write operations');
    }
    return this.walletClient as WalletClient & { account: Account };
  }

  /**
   * Approve token spending by the vault (required before deposit)
   */
  async approveToken(token: Address, amount: bigint): Promise<Hash> {
    const wallet = this.requireWallet();

    return await wallet.writeContract({
      address: token,
      abi: ERC20_ABI,
      functionName: 'approve',
      args: [this.vaultAddress, amount],
      account: wallet.account,
      chain: wallet.chain,
    });
  }

  /**
   * Check token allowance
   */
  async getAllowance(token: Address, owner: Address): Promise<bigint> {
    return await this.publicClient.readContract({
      address: token,
      abi: ERC20_ABI,
      functionName: 'allowance',
      args: [owner, this.vaultAddress],
    });
  }

  /**
   * Deposit tokens into the vault
   */
  async deposit(params: DepositParams): Promise<Hash> {
    const wallet = this.requireWallet();

    // Check allowance and approve if needed
    const allowance = await this.getAllowance(params.token, wallet.account.address);
    if (allowance < params.amount) {
      const approveTx = await this.approveToken(params.token, params.amount);
      // Wait for approval to be mined
      await this.publicClient.waitForTransactionReceipt({ hash: approveTx });
    }

    return await wallet.writeContract({
      address: this.vaultAddress,
      abi: VANTA_VAULT_ABI,
      functionName: 'deposit',
      args: [params.token, params.amount],
      account: wallet.account,
      chain: wallet.chain,
    });
  }

  /**
   * Withdraw tokens from the vault
   */
  async withdraw(params: WithdrawParams): Promise<Hash> {
    const wallet = this.requireWallet();

    return await wallet.writeContract({
      address: this.vaultAddress,
      abi: VANTA_VAULT_ABI,
      functionName: 'withdraw',
      args: [params.token, params.amount],
      account: wallet.account,
      chain: wallet.chain,
    });
  }

  /**
   * Commit an order hash on-chain
   */
  async commitOrder(orderHash: Hash): Promise<Hash> {
    const wallet = this.requireWallet();

    return await wallet.writeContract({
      address: this.vaultAddress,
      abi: VANTA_VAULT_ABI,
      functionName: 'commitOrder',
      args: [orderHash],
      account: wallet.account,
      chain: wallet.chain,
    });
  }

  /**
   * Initiate a sovereign withdrawal (emergency exit with timelock)
   */
  async initiateSovereignWithdrawal(token: Address, amount: bigint): Promise<Hash> {
    const wallet = this.requireWallet();

    return await wallet.writeContract({
      address: this.vaultAddress,
      abi: VANTA_VAULT_ABI,
      functionName: 'initiateSovereignWithdrawal',
      args: [token, amount],
      account: wallet.account,
      chain: wallet.chain,
    });
  }

  /**
   * Cancel a pending sovereign withdrawal
   */
  async cancelSovereignWithdrawal(token: Address): Promise<Hash> {
    const wallet = this.requireWallet();

    return await wallet.writeContract({
      address: this.vaultAddress,
      abi: VANTA_VAULT_ABI,
      functionName: 'cancelSovereignWithdrawal',
      args: [token],
      account: wallet.account,
      chain: wallet.chain,
    });
  }

  /**
   * Execute a sovereign withdrawal after timelock expires
   */
  async executeSovereignWithdrawal(token: Address): Promise<Hash> {
    const wallet = this.requireWallet();

    return await wallet.writeContract({
      address: this.vaultAddress,
      abi: VANTA_VAULT_ABI,
      functionName: 'executeSovereignWithdrawal',
      args: [token],
      account: wallet.account,
      chain: wallet.chain,
    });
  }

  // ===========================================================================
  // Utility Functions
  // ===========================================================================

  /**
   * Generate order hash from commitment
   */
  static generateOrderHash(commitment: Uint8Array): Hash {
    return keccak256(commitment);
  }

  /**
   * Watch for vault events
   */
  watchDeposits(
    user: Address,
    onDeposit: (token: Address, amount: bigint) => void
  ): () => void {
    const unwatch = this.publicClient.watchContractEvent({
      address: this.vaultAddress,
      abi: VANTA_VAULT_ABI,
      eventName: 'Deposited',
      args: { user },
      onLogs: (logs) => {
        for (const log of logs) {
          const { token, amount } = log.args as { token: Address; amount: bigint };
          onDeposit(token, amount);
        }
      },
    });

    return unwatch;
  }

  /**
   * Watch for batch settlement events (opaque — count only, no counterparty details)
   */
  watchSettlements(
    onSettlement: (batchId: Hash, count: bigint, timestamp: bigint) => void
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
          onSettlement(batchId, count, timestamp);
        }
      },
    });
    return unwatch;
  }
}

import { useState, useCallback, useMemo } from 'react';
import { createPublicClient, createWalletClient, custom, http, formatUnits, parseUnits, type Address, type Hash } from 'viem';
import { mainnet } from 'viem/chains';
import { useWallet } from '../contexts/WalletContext';
import { VANTA_VAULT_ADDRESS, anvilChain } from '../config/wagmi';

// VantaVault ABI (minimal for client operations)
const VANTA_VAULT_ABI = [
  // Read functions
  {
    name: 'balances',
    type: 'function',
    stateMutability: 'view',
    inputs: [
      { name: 'user', type: 'address' },
      { name: 'token', type: 'address' },
    ],
    outputs: [{ type: 'uint256' }],
  },
  {
    name: 'orderCommitments',
    type: 'function',
    stateMutability: 'view',
    inputs: [{ name: 'orderHash', type: 'bytes32' }],
    outputs: [{ type: 'bool' }],
  },
  {
    name: 'sovereignWithdrawalAmounts',
    type: 'function',
    stateMutability: 'view',
    inputs: [
      { name: 'user', type: 'address' },
      { name: 'token', type: 'address' },
    ],
    outputs: [{ type: 'uint256' }],
  },
  {
    name: 'sovereignWithdrawalUnlockTimes',
    type: 'function',
    stateMutability: 'view',
    inputs: [
      { name: 'user', type: 'address' },
      { name: 'token', type: 'address' },
    ],
    outputs: [{ type: 'uint256' }],
  },
  // Write functions
  {
    name: 'deposit',
    type: 'function',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'token', type: 'address' },
      { name: 'amount', type: 'uint256' },
    ],
    outputs: [],
  },
  {
    name: 'withdraw',
    type: 'function',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'token', type: 'address' },
      { name: 'amount', type: 'uint256' },
    ],
    outputs: [],
  },
  {
    name: 'commitOrder',
    type: 'function',
    stateMutability: 'nonpayable',
    inputs: [{ name: 'orderHash', type: 'bytes32' }],
    outputs: [],
  },
  {
    name: 'initiateSovereignWithdrawal',
    type: 'function',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'token', type: 'address' },
      { name: 'amount', type: 'uint256' },
    ],
    outputs: [],
  },
  {
    name: 'cancelSovereignWithdrawal',
    type: 'function',
    stateMutability: 'nonpayable',
    inputs: [{ name: 'token', type: 'address' }],
    outputs: [],
  },
  {
    name: 'executeSovereignWithdrawal',
    type: 'function',
    stateMutability: 'nonpayable',
    inputs: [{ name: 'token', type: 'address' }],
    outputs: [],
  },
  // Events
  {
    name: 'Deposited',
    type: 'event',
    inputs: [
      { name: 'user', type: 'address', indexed: true },
      { name: 'token', type: 'address', indexed: true },
      { name: 'amount', type: 'uint256', indexed: false },
    ],
  },
  {
    name: 'Withdrawn',
    type: 'event',
    inputs: [
      { name: 'user', type: 'address', indexed: true },
      { name: 'token', type: 'address', indexed: true },
      { name: 'amount', type: 'uint256', indexed: false },
    ],
  },
  {
    name: 'OrderCommitted',
    type: 'event',
    inputs: [
      { name: 'orderHash', type: 'bytes32', indexed: true },
      { name: 'user', type: 'address', indexed: true },
    ],
  },
] as const;

// ERC20 ABI for approvals
const ERC20_ABI = [
  {
    name: 'approve',
    type: 'function',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'spender', type: 'address' },
      { name: 'amount', type: 'uint256' },
    ],
    outputs: [{ type: 'bool' }],
  },
  {
    name: 'allowance',
    type: 'function',
    stateMutability: 'view',
    inputs: [
      { name: 'owner', type: 'address' },
      { name: 'spender', type: 'address' },
    ],
    outputs: [{ type: 'uint256' }],
  },
  {
    name: 'balanceOf',
    type: 'function',
    stateMutability: 'view',
    inputs: [{ name: 'account', type: 'address' }],
    outputs: [{ type: 'uint256' }],
  },
] as const;

interface TokenBalance {
  vault: bigint;
  wallet: bigint;
  formatted: {
    vault: string;
    wallet: string;
  };
}

interface SovereignWithdrawal {
  amount: bigint;
  unlockTime: number;
  isActive: boolean;
  canExecute: boolean;
}

/**
 * React hook for interacting with the VantaVault contract
 */
export function useVantaVault() {
  const { address, isConnected, provider, chainId } = useWallet();

  // Public client for reads — use HTTP transport (not wallet provider).
  // Phantom's EVM bridge doesn't support eth_call, so we need a real RPC.
  // Returns null if no RPC endpoint is available (no vault configured = no reads needed).
  const publicClient = useMemo(() => {
    const vaultAddr = VANTA_VAULT_ADDRESS;
    if (vaultAddr === '0x0000000000000000000000000000000000000000') return null;
    // Only create public client when we have a real vault (i.e. connected to Anvil or a real chain)
    const chain = chainId === 31337 ? anvilChain as any : mainnet;
    return createPublicClient({ chain, transport: http() });
  }, [chainId]);

  // Wallet client for writes — uses wallet provider for signing
  const walletClient = useMemo(() => {
    if (!provider || !address) return null;
    return createWalletClient({
      account: address,
      chain: chainId === 31337 ? anvilChain as any : mainnet,
      transport: custom(provider),
    });
  }, [provider, address, chainId]);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const vaultAddress = VANTA_VAULT_ADDRESS;

  /**
   * Get token balance (both vault and wallet)
   */
  const isVaultConfigured = vaultAddress !== '0x0000000000000000000000000000000000000000';

  const getBalance = useCallback(
    async (tokenAddress: Address, decimals: number = 18): Promise<TokenBalance | null> => {
      if (!address || !publicClient) return null;

      try {
        // Skip vault call if vault address not configured (zero address)
        let vaultBalance = 0n;
        if (isVaultConfigured) {
          vaultBalance = await publicClient.readContract({
            address: vaultAddress,
            abi: VANTA_VAULT_ABI,
            functionName: 'balances',
            args: [address, tokenAddress],
          });
        }

        // Get wallet balance
        let walletBalance: bigint;
        if (tokenAddress === '0x0000000000000000000000000000000000000000') {
          // Native token
          walletBalance = await publicClient.getBalance({ address });
        } else {
          walletBalance = await publicClient.readContract({
            address: tokenAddress,
            abi: ERC20_ABI,
            functionName: 'balanceOf',
            args: [address],
          });
        }

        return {
          vault: vaultBalance,
          wallet: walletBalance,
          formatted: {
            vault: formatUnits(vaultBalance, decimals),
            wallet: formatUnits(walletBalance, decimals),
          },
        };
      } catch (err) {
        console.error('Failed to get balance:', err);
        return null;
      }
    },
    [address, publicClient, vaultAddress, isVaultConfigured]
  );

  /**
   * Deposit tokens into the vault
   */
  const deposit = useCallback(
    async (tokenAddress: Address, amount: string, decimals: number = 18): Promise<Hash | null> => {
      if (!address || !walletClient || !publicClient) {
        setError('Wallet not connected');
        return null;
      }

      setLoading(true);
      setError(null);

      try {
        const amountWei = parseUnits(amount, decimals);

        // Check and approve if needed (for ERC20 tokens)
        if (tokenAddress !== '0x0000000000000000000000000000000000000000') {
          const allowance = await publicClient.readContract({
            address: tokenAddress,
            abi: ERC20_ABI,
            functionName: 'allowance',
            args: [address, vaultAddress],
          });

          if (allowance < amountWei) {
            // Approve max
            const approveHash = await walletClient.writeContract({
              chain: null,
              address: tokenAddress,
              abi: ERC20_ABI,
              functionName: 'approve',
              args: [vaultAddress, BigInt('0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff')],
            });
            await publicClient.waitForTransactionReceipt({ hash: approveHash });
          }
        }

        // Deposit
        const hash = await walletClient.writeContract({
          chain: null,
          address: vaultAddress,
          abi: VANTA_VAULT_ABI,
          functionName: 'deposit',
          args: [tokenAddress, amountWei],
        });

        return hash;
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Deposit failed';
        setError(message);
        return null;
      } finally {
        setLoading(false);
      }
    },
    [address, walletClient, publicClient, vaultAddress]
  );

  /**
   * Withdraw tokens from the vault
   */
  const withdraw = useCallback(
    async (tokenAddress: Address, amount: string, decimals: number = 18): Promise<Hash | null> => {
      if (!address || !walletClient) {
        setError('Wallet not connected');
        return null;
      }

      setLoading(true);
      setError(null);

      try {
        const amountWei = parseUnits(amount, decimals);

        const hash = await walletClient.writeContract({
          chain: null,
          address: vaultAddress,
          abi: VANTA_VAULT_ABI,
          functionName: 'withdraw',
          args: [tokenAddress, amountWei],
        });

        return hash;
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Withdraw failed';
        setError(message);
        return null;
      } finally {
        setLoading(false);
      }
    },
    [address, walletClient, vaultAddress]
  );

  /**
   * Commit an order hash on-chain
   */
  const commitOrder = useCallback(
    async (orderHash: Hash): Promise<Hash | null> => {
      if (!address || !walletClient) {
        setError('Wallet not connected');
        return null;
      }

      setLoading(true);
      setError(null);

      try {
        const hash = await walletClient.writeContract({
          chain: null,
          address: vaultAddress,
          abi: VANTA_VAULT_ABI,
          functionName: 'commitOrder',
          args: [orderHash],
        });

        return hash;
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Commit order failed';
        setError(message);
        return null;
      } finally {
        setLoading(false);
      }
    },
    [address, walletClient, vaultAddress]
  );

  /**
   * Get sovereign withdrawal status
   */
  const getSovereignWithdrawal = useCallback(
    async (tokenAddress: Address): Promise<SovereignWithdrawal | null> => {
      if (!address || !publicClient) return null;

      try {
        const [amount, unlockTime] = await Promise.all([
          publicClient.readContract({
            address: vaultAddress,
            abi: VANTA_VAULT_ABI,
            functionName: 'sovereignWithdrawalAmounts',
            args: [address, tokenAddress],
          }),
          publicClient.readContract({
            address: vaultAddress,
            abi: VANTA_VAULT_ABI,
            functionName: 'sovereignWithdrawalUnlockTimes',
            args: [address, tokenAddress],
          }),
        ]);

        const now = Math.floor(Date.now() / 1000);
        return {
          amount,
          unlockTime: Number(unlockTime),
          isActive: amount > 0n,
          canExecute: amount > 0n && Number(unlockTime) <= now,
        };
      } catch (err) {
        console.error('Failed to get sovereign withdrawal:', err);
        return null;
      }
    },
    [address, publicClient, vaultAddress]
  );

  /**
   * Initiate sovereign withdrawal (emergency escape hatch)
   */
  const initiateSovereignWithdrawal = useCallback(
    async (tokenAddress: Address, amount: string, decimals: number = 18): Promise<Hash | null> => {
      if (!address || !walletClient) {
        setError('Wallet not connected');
        return null;
      }

      setLoading(true);
      setError(null);

      try {
        const amountWei = parseUnits(amount, decimals);

        const hash = await walletClient.writeContract({
          chain: null,
          address: vaultAddress,
          abi: VANTA_VAULT_ABI,
          functionName: 'initiateSovereignWithdrawal',
          args: [tokenAddress, amountWei],
        });

        return hash;
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Initiate sovereign withdrawal failed';
        setError(message);
        return null;
      } finally {
        setLoading(false);
      }
    },
    [address, walletClient, vaultAddress]
  );

  /**
   * Execute sovereign withdrawal after lockup period
   */
  const executeSovereignWithdrawal = useCallback(
    async (tokenAddress: Address): Promise<Hash | null> => {
      if (!address || !walletClient) {
        setError('Wallet not connected');
        return null;
      }

      setLoading(true);
      setError(null);

      try {
        const hash = await walletClient.writeContract({
          chain: null,
          address: vaultAddress,
          abi: VANTA_VAULT_ABI,
          functionName: 'executeSovereignWithdrawal',
          args: [tokenAddress],
        });

        return hash;
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Execute sovereign withdrawal failed';
        setError(message);
        return null;
      } finally {
        setLoading(false);
      }
    },
    [address, walletClient, vaultAddress]
  );

  /**
   * Cancel sovereign withdrawal
   */
  const cancelSovereignWithdrawal = useCallback(
    async (tokenAddress: Address): Promise<Hash | null> => {
      if (!address || !walletClient) {
        setError('Wallet not connected');
        return null;
      }

      setLoading(true);
      setError(null);

      try {
        const hash = await walletClient.writeContract({
          chain: null,
          address: vaultAddress,
          abi: VANTA_VAULT_ABI,
          functionName: 'cancelSovereignWithdrawal',
          args: [tokenAddress],
        });

        return hash;
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Cancel sovereign withdrawal failed';
        setError(message);
        return null;
      } finally {
        setLoading(false);
      }
    },
    [address, walletClient, vaultAddress]
  );

  return {
    // State
    isConnected,
    address,
    vaultAddress,
    loading,
    error,

    // Read operations
    getBalance,
    getSovereignWithdrawal,

    // Write operations
    deposit,
    withdraw,
    commitOrder,
    initiateSovereignWithdrawal,
    executeSovereignWithdrawal,
    cancelSovereignWithdrawal,
  };
}

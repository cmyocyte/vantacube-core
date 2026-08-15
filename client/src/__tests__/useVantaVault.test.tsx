/**
 * useVantaVault Hook Tests
 *
 * Tests deposit, withdraw, getBalance, sovereign withdrawal operations,
 * error handling, and wallet connection state.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { renderHook, act, waitFor } from '@testing-library/react';
import { useVantaVault } from '../hooks/useVantaVault';

// Mock wagmi hooks
const mockReadContract = vi.fn();
const mockWriteContract = vi.fn();
const mockGetBalance = vi.fn();
const mockWaitForTransactionReceipt = vi.fn();

let mockAddress: string | undefined = '0x1234567890123456789012345678901234567890';
let mockIsConnected = true;

vi.mock('wagmi', () => ({
  useAccount: () => ({
    address: mockAddress,
    isConnected: mockIsConnected,
  }),
  usePublicClient: () => ({
    readContract: mockReadContract,
    getBalance: mockGetBalance,
    waitForTransactionReceipt: mockWaitForTransactionReceipt,
  }),
  useWalletClient: () => ({
    data: {
      writeContract: mockWriteContract,
    },
  }),
}));

vi.mock('../config/wagmi', () => ({
  VANTA_VAULT_ADDRESS: '0xVAULT' as `0x${string}`,
}));

describe('useVantaVault', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockAddress = '0x1234567890123456789012345678901234567890';
    mockIsConnected = true;
  });

  it('returns connected state', () => {
    const { result } = renderHook(() => useVantaVault());

    expect(result.current.isConnected).toBe(true);
    expect(result.current.address).toBe('0x1234567890123456789012345678901234567890');
    expect(result.current.loading).toBe(false);
    expect(result.current.error).toBeNull();
  });

  it('returns disconnected state', () => {
    mockAddress = undefined;
    mockIsConnected = false;

    const { result } = renderHook(() => useVantaVault());

    expect(result.current.isConnected).toBe(false);
    expect(result.current.address).toBeUndefined();
  });

  describe('getBalance', () => {
    it('returns null when disconnected', async () => {
      mockAddress = undefined;

      const { result } = renderHook(() => useVantaVault());
      const balance = await result.current.getBalance('0xTOKEN' as `0x${string}`);

      expect(balance).toBeNull();
    });

    it('fetches vault and wallet balances', async () => {
      mockReadContract
        .mockResolvedValueOnce(1000000n) // vault balance
        .mockResolvedValueOnce(5000000n); // wallet balance (ERC20)

      const { result } = renderHook(() => useVantaVault());
      const balance = await result.current.getBalance(
        '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48' as `0x${string}`,
        6
      );

      expect(balance).not.toBeNull();
      expect(balance!.vault).toBe(1000000n);
      expect(balance!.wallet).toBe(5000000n);
      expect(balance!.formatted.vault).toBe('1');
      expect(balance!.formatted.wallet).toBe('5');
    });

    it('uses getBalance for native token', async () => {
      mockReadContract.mockResolvedValueOnce(500000000000000000n); // vault balance
      mockGetBalance.mockResolvedValueOnce(1000000000000000000n); // native wallet balance

      const { result } = renderHook(() => useVantaVault());
      const balance = await result.current.getBalance(
        '0x0000000000000000000000000000000000000000' as `0x${string}`,
        18
      );

      expect(balance).not.toBeNull();
      expect(mockGetBalance).toHaveBeenCalled();
    });

    it('returns null on error', async () => {
      mockReadContract.mockRejectedValue(new Error('RPC error'));

      const { result } = renderHook(() => useVantaVault());
      const balance = await result.current.getBalance('0xTOKEN' as `0x${string}`);

      expect(balance).toBeNull();
    });
  });

  describe('deposit', () => {
    it('returns null when wallet not connected', async () => {
      mockAddress = undefined;

      const { result } = renderHook(() => useVantaVault());

      let hash: string | null = null;
      await act(async () => {
        hash = await result.current.deposit('0xTOKEN' as `0x${string}`, '100', 6);
      });

      expect(hash).toBeNull();
      expect(result.current.error).toBe('Wallet not connected');
    });

    it('approves and deposits ERC20 tokens', async () => {
      mockReadContract.mockResolvedValueOnce(0n); // allowance = 0, needs approval
      mockWriteContract
        .mockResolvedValueOnce('0xAPPROVE_HASH') // approve tx
        .mockResolvedValueOnce('0xDEPOSIT_HASH'); // deposit tx
      mockWaitForTransactionReceipt.mockResolvedValue({});

      const { result } = renderHook(() => useVantaVault());

      let hash: string | null = null;
      await act(async () => {
        hash = await result.current.deposit(
          '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48' as `0x${string}`,
          '100',
          6
        );
      });

      expect(hash).toBe('0xDEPOSIT_HASH');
      expect(mockWriteContract).toHaveBeenCalledTimes(2); // approve + deposit
      expect(result.current.loading).toBe(false);
    });

    it('skips approval if allowance sufficient', async () => {
      mockReadContract.mockResolvedValueOnce(BigInt('0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff')); // max allowance
      mockWriteContract.mockResolvedValueOnce('0xDEPOSIT_HASH');

      const { result } = renderHook(() => useVantaVault());

      await act(async () => {
        await result.current.deposit(
          '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48' as `0x${string}`,
          '100',
          6
        );
      });

      expect(mockWriteContract).toHaveBeenCalledTimes(1); // only deposit
    });

    it('sets error on failure', async () => {
      mockReadContract.mockResolvedValueOnce(BigInt('0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff'));
      mockWriteContract.mockRejectedValueOnce(new Error('User rejected'));

      const { result } = renderHook(() => useVantaVault());

      await act(async () => {
        await result.current.deposit('0xTOKEN' as `0x${string}`, '100', 6);
      });

      expect(result.current.error).toBe('User rejected');
      expect(result.current.loading).toBe(false);
    });
  });

  describe('withdraw', () => {
    it('calls writeContract with withdraw', async () => {
      mockWriteContract.mockResolvedValueOnce('0xWITHDRAW_HASH');

      const { result } = renderHook(() => useVantaVault());

      let hash: string | null = null;
      await act(async () => {
        hash = await result.current.withdraw('0xTOKEN' as `0x${string}`, '50', 6);
      });

      expect(hash).toBe('0xWITHDRAW_HASH');
      expect(result.current.loading).toBe(false);
    });

    it('returns null when disconnected', async () => {
      mockAddress = undefined;

      const { result } = renderHook(() => useVantaVault());

      await act(async () => {
        await result.current.withdraw('0xTOKEN' as `0x${string}`, '50', 6);
      });

      expect(result.current.error).toBe('Wallet not connected');
    });
  });

  describe('commitOrder', () => {
    it('commits order hash on-chain', async () => {
      mockWriteContract.mockResolvedValueOnce('0xCOMMIT_HASH');

      const { result } = renderHook(() => useVantaVault());

      let hash: string | null = null;
      await act(async () => {
        hash = await result.current.commitOrder('0xORDER_HASH' as `0x${string}`);
      });

      expect(hash).toBe('0xCOMMIT_HASH');
    });
  });

  describe('getSovereignWithdrawal', () => {
    it('returns withdrawal status', async () => {
      mockReadContract
        .mockResolvedValueOnce(1000000n) // amount
        .mockResolvedValueOnce(BigInt(Math.floor(Date.now() / 1000) - 100)); // unlockTime (past)

      const { result } = renderHook(() => useVantaVault());
      const withdrawal = await result.current.getSovereignWithdrawal('0xTOKEN' as `0x${string}`);

      expect(withdrawal).not.toBeNull();
      expect(withdrawal!.isActive).toBe(true);
      expect(withdrawal!.canExecute).toBe(true);
      expect(withdrawal!.amount).toBe(1000000n);
    });

    it('returns inactive when amount is 0', async () => {
      mockReadContract
        .mockResolvedValueOnce(0n) // amount = 0
        .mockResolvedValueOnce(0n); // unlockTime

      const { result } = renderHook(() => useVantaVault());
      const withdrawal = await result.current.getSovereignWithdrawal('0xTOKEN' as `0x${string}`);

      expect(withdrawal!.isActive).toBe(false);
      expect(withdrawal!.canExecute).toBe(false);
    });
  });
});

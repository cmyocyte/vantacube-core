/**
 * useFheDex Hook Tests (H34)
 *
 * Tests encryption initialization (mock vs real mode), order submission
 * with wallet signing, error handling for wallet disconnection,
 * and server mode detection.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { renderHook, act, waitFor } from '@testing-library/react';

// Mock wallet adapter (wagmi)
const mockSignMessageAsync = vi.fn();
let mockAddress: string | undefined = '0x1234567890123456789012345678901234567890';
let mockIsConnected = true;
vi.mock('wagmi', () => ({
  useAccount: () => ({
    address: mockAddress,
    isConnected: mockIsConnected,
  }),
  useSignMessage: () => ({
    signMessageAsync: mockSignMessageAsync,
  }),
}));

// Mock config
vi.mock('../config/wagmi', () => ({
  VANTA_VAULT_ADDRESS: '0x0000000000000000000000000000000000000000',
}));

// Mock SDK
const mockCreateOrder = vi.fn();
const mockSubmitOrder = vi.fn();
const mockCancelOrder = vi.fn();
const mockGetOrderStatus = vi.fn();
const mockWaitForMatch = vi.fn();
const mockGetStats = vi.fn();
const mockGetOrdersByOwner = vi.fn();
const mockInitializeWasm = vi.fn();
const mockIsWasmAvailable = vi.fn().mockReturnValue(false);
const mockSetEncryptionBackend = vi.fn();

vi.mock('@nexus/sdk', () => ({
  NexusClient: vi.fn().mockImplementation(function () {
    return {
      createOrder: mockCreateOrder,
      submitOrder: mockSubmitOrder,
      cancelOrder: mockCancelOrder,
      getOrderStatus: mockGetOrderStatus,
      waitForMatch: mockWaitForMatch,
      getStats: mockGetStats,
      getOrdersByOwner: mockGetOrdersByOwner,
    };
  }),
  initializeWasm: (...args: unknown[]) => mockInitializeWasm(...args),
  isWasmAvailable: () => mockIsWasmAvailable(),
  setEncryptionBackend: (...args: unknown[]) => mockSetEncryptionBackend(...args),
  EncryptionBackend: { MOCK: 'mock', BFV: 'bfv', TFHE: 'tfhe' },
  OrderStatus: { Pending: 'pending', Matched: 'matched' },
}));

// Mock fetch
const mockFetch = vi.fn();
globalThis.fetch = mockFetch;

// Import AFTER mocks are set up
import { useFheDex } from '../hooks/useFheDex';

describe('useFheDex', () => {
  const serverUrl = 'http://localhost:3003';

  beforeEach(() => {
    vi.clearAllMocks();
    mockAddress = '0x1234567890123456789012345678901234567890';
    mockIsConnected = true;
    // Default: server returns non-mock response
    mockFetch.mockResolvedValue({
      ok: true,
      json: async () => ({ mock: false }),
    });
  });

  it('initializes with default state', () => {
    const { result } = renderHook(() => useFheDex(serverUrl));

    expect(result.current.loading).toBe(false);
    expect(result.current.error).toBe(null);
    expect(result.current.isMockMode).toBe(false);
  });

  it('detects mock mode from server and enables mock encryption', async () => {
    mockFetch.mockResolvedValue({
      ok: true,
      json: async () => ({ mock: true }),
    });

    const { result } = renderHook(() => useFheDex(serverUrl));

    await waitFor(() => {
      expect(result.current.isMockMode).toBe(true);
      expect(result.current.isEncryptionReady).toBe(true);
    });

    expect(mockSetEncryptionBackend).toHaveBeenCalledWith('mock');
  });

  it('checks WASM availability when server returns non-mock', async () => {
    mockIsWasmAvailable.mockReturnValue(true);

    const { result } = renderHook(() => useFheDex(serverUrl));

    await waitFor(() => {
      expect(result.current.isEncryptionReady).toBe(true);
    });
  });

  it('falls back to WASM check when server is unavailable', async () => {
    mockFetch.mockRejectedValue(new Error('ECONNREFUSED'));
    mockIsWasmAvailable.mockReturnValue(false);

    const { result } = renderHook(() => useFheDex(serverUrl));

    await waitFor(() => {
      expect(result.current.isEncryptionReady).toBe(false);
    });
  });

  it('initializeEncryption sets mock mode from server response', async () => {
    mockFetch.mockResolvedValue({
      ok: true,
      json: async () => ({ mock: true }),
    });

    const { result } = renderHook(() => useFheDex(serverUrl));

    await act(async () => {
      await result.current.initializeEncryption();
    });

    expect(result.current.isMockMode).toBe(true);
    expect(result.current.isEncryptionReady).toBe(true);
    expect(mockSetEncryptionBackend).toHaveBeenCalledWith('mock');
  });

  it('initializeEncryption calls initializeWasm for real mode', async () => {
    mockFetch.mockResolvedValue({
      ok: true,
      json: async () => ({ mock: false }),
    });
    mockInitializeWasm.mockResolvedValue(undefined);

    const { result } = renderHook(() => useFheDex(serverUrl));

    await act(async () => {
      await result.current.initializeEncryption();
    });

    expect(mockInitializeWasm).toHaveBeenCalled();
    expect(result.current.isEncryptionReady).toBe(true);
  });

  it('submitOrder throws when wallet not connected', async () => {
    mockAddress = undefined;
    mockIsConnected = false;

    const { result } = renderHook(() => useFheDex(serverUrl));

    let thrownError: unknown = null;
    await act(async () => {
      try {
        await result.current.submitOrder({
          side: 0,
          inputMint: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
          outputMint: '0x0000000000000000000000000000000000000000',
          amount: BigInt(1000),
          price: 100,
          minOutput: BigInt(900),
        });
      } catch (e) {
        thrownError = e;
      }
    });

    expect(thrownError).toBeTruthy();
    expect(result.current.error).toBeTruthy();
  });

  it('submitOrder creates, signs, and submits order', async () => {
    const mockCommitment = new Uint8Array(32).fill(1);
    mockCreateOrder.mockResolvedValue({
      commitment: mockCommitment,
      encryptedOrder: 'encrypted-data',
    });
    mockSignMessageAsync.mockResolvedValue('0x' + 'ab'.repeat(65));
    mockSubmitOrder.mockResolvedValue({ orderId: 'order-123', status: 'pending' });

    const { result } = renderHook(() => useFheDex(serverUrl));

    let submitResult: unknown;
    await act(async () => {
      submitResult = await result.current.submitOrder({
        side: 0,
        inputMint: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
        outputMint: '0x0000000000000000000000000000000000000000',
        amount: BigInt(1000),
        price: 100,
        minOutput: BigInt(900),
      });
    });

    expect(mockCreateOrder).toHaveBeenCalled();
    expect(mockSignMessageAsync).toHaveBeenCalled();
    expect(mockSubmitOrder).toHaveBeenCalled();
    expect(submitResult).toEqual({ orderId: 'order-123', status: 'pending' });
    expect(result.current.loading).toBe(false);
    expect(result.current.error).toBe(null);
  });

  it('cancelOrder propagates errors', async () => {
    mockCancelOrder.mockRejectedValue(new Error('Order not found'));

    const { result } = renderHook(() => useFheDex(serverUrl));

    let thrownError: unknown = null;
    await act(async () => {
      try {
        await result.current.cancelOrder('invalid-id');
      } catch (e) {
        thrownError = e;
      }
    });

    expect(thrownError).toBeInstanceOf(Error);
    expect(result.current.error).toBe('Order not found');
  });

  it('getStats delegates to client', async () => {
    mockGetStats.mockResolvedValue({ totalOrders: 42, matchRate: 0.95 });

    const { result } = renderHook(() => useFheDex(serverUrl));

    let stats: unknown;
    await act(async () => {
      stats = await result.current.getStats();
    });

    expect(stats).toEqual({ totalOrders: 42, matchRate: 0.95 });
  });

  it('getOrdersByOwner delegates to client', async () => {
    mockGetOrdersByOwner.mockResolvedValue([{ id: 'order1' }]);

    const { result } = renderHook(() => useFheDex(serverUrl));

    let orders: unknown;
    await act(async () => {
      orders = await result.current.getOrdersByOwner(
        '0xabcdef1234567890abcdef1234567890abcdef12' as `0x${string}`
      );
    });

    expect(orders).toEqual([{ id: 'order1' }]);
    expect(mockGetOrdersByOwner).toHaveBeenCalledWith(
      '0xabcdef1234567890abcdef1234567890abcdef12'
    );
  });

  it('resets loading state after submitOrder completes', async () => {
    mockCreateOrder.mockResolvedValue({
      commitment: new Uint8Array(32),
      encryptedOrder: 'data',
    });
    mockSignMessageAsync.mockResolvedValue('0x' + '00'.repeat(65));
    mockSubmitOrder.mockResolvedValue({ orderId: 'ok' });

    const { result } = renderHook(() => useFheDex(serverUrl));

    await act(async () => {
      await result.current.submitOrder({
        side: 0,
        inputMint: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
        outputMint: '0x0000000000000000000000000000000000000000',
        amount: BigInt(1000),
        price: 100,
        minOutput: BigInt(900),
      });
    });

    expect(result.current.loading).toBe(false);
    expect(result.current.error).toBe(null);
  });
});

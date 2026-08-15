/**
 * useWebSocket Hook Tests (H34)
 *
 * Tests WebSocket connection management, auto-connect/disconnect with wallet,
 * settlement request handling, event callbacks, and error propagation.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { renderHook, act } from '@testing-library/react';

// Track event listeners registered on the mock WebSocket
type EventHandler = (...args: unknown[]) => void;
const mockEventHandlers: Record<string, EventHandler> = {};
const mockConnect = vi.fn();
const mockDisconnect = vi.fn();
const mockAcknowledgeSettlement = vi.fn();
const mockRemoveAllListeners = vi.fn();

// Mock wallet adapter (wagmi)
let mockAddress: string | undefined = undefined;
let mockIsConnected = false;
vi.mock('wagmi', () => ({
  useAccount: () => ({
    address: mockAddress,
    isConnected: mockIsConnected,
  }),
}));

// Mock SDK
vi.mock('@nexus/sdk', () => ({
  NexusWebSocket: vi.fn().mockImplementation(function () {
    return {
      on: (event: string, handler: EventHandler) => {
        mockEventHandlers[event] = handler;
      },
      connect: mockConnect,
      disconnect: mockDisconnect,
      acknowledgeSettlement: mockAcknowledgeSettlement,
      removeAllListeners: mockRemoveAllListeners,
    };
  }),
  ConnectionState: {
    Connected: 'connected',
    Disconnected: 'disconnected',
    Connecting: 'connecting',
  },
}));

import { useWebSocket } from '../hooks/useWebSocket';

describe('useWebSocket', () => {
  const defaultOptions = {
    serverUrl: 'ws://localhost:3003/ws',
    autoConnect: true,
  };

  beforeEach(() => {
    vi.clearAllMocks();
    mockAddress = undefined;
    mockIsConnected = false;
    // Clear event handlers
    Object.keys(mockEventHandlers).forEach((key) => delete mockEventHandlers[key]);
  });

  it('initializes in disconnected state', () => {
    const { result } = renderHook(() => useWebSocket(defaultOptions));

    expect(result.current.connectionState).toBe('disconnected');
    expect(result.current.isConnected).toBe(false);
    expect(result.current.pendingSettlement).toBe(null);
    expect(result.current.error).toBe(null);
  });

  it('registers event handlers on mount', () => {
    renderHook(() => useWebSocket(defaultOptions));

    expect(mockEventHandlers['connected']).toBeDefined();
    expect(mockEventHandlers['disconnected']).toBeDefined();
    expect(mockEventHandlers['error']).toBeDefined();
    expect(mockEventHandlers['orderSubmitted']).toBeDefined();
    expect(mockEventHandlers['matchFound']).toBeDefined();
    expect(mockEventHandlers['settlementSignRequest']).toBeDefined();
    expect(mockEventHandlers['settlementComplete']).toBeDefined();
    expect(mockEventHandlers['settlementRefunded']).toBeDefined();
  });

  it('auto-connects when wallet is connected', () => {
    mockAddress = '0x1234567890123456789012345678901234567890';
    mockIsConnected = true;

    renderHook(() => useWebSocket(defaultOptions));

    expect(mockConnect).toHaveBeenCalledWith('0x1234567890123456789012345678901234567890');
  });

  it('does not auto-connect when autoConnect is false', () => {
    mockAddress = '0x1234567890123456789012345678901234567890';
    mockIsConnected = true;

    renderHook(() => useWebSocket({ ...defaultOptions, autoConnect: false }));

    expect(mockConnect).not.toHaveBeenCalled();
  });

  it('does not auto-connect when wallet is not connected', () => {
    mockAddress = undefined;
    mockIsConnected = false;

    renderHook(() => useWebSocket(defaultOptions));

    expect(mockConnect).not.toHaveBeenCalled();
  });

  it('updates connection state on connected event', () => {
    const { result } = renderHook(() => useWebSocket(defaultOptions));

    act(() => {
      mockEventHandlers['connected']?.();
    });

    expect(result.current.connectionState).toBe('connected');
    expect(result.current.isConnected).toBe(true);
  });

  it('updates connection state on disconnected event', () => {
    const { result } = renderHook(() => useWebSocket(defaultOptions));

    // First connect
    act(() => {
      mockEventHandlers['connected']?.();
    });
    expect(result.current.isConnected).toBe(true);

    // Then disconnect
    act(() => {
      mockEventHandlers['disconnected']?.();
    });
    expect(result.current.isConnected).toBe(false);
  });

  it('sets error on error event', () => {
    const { result } = renderHook(() => useWebSocket(defaultOptions));

    act(() => {
      mockEventHandlers['error']?.(new Error('Connection refused'));
    });

    expect(result.current.error).toBe('Connection refused');
  });

  it('clears error on successful connection', () => {
    const { result } = renderHook(() => useWebSocket(defaultOptions));

    // Set error
    act(() => {
      mockEventHandlers['error']?.(new Error('Connection refused'));
    });
    expect(result.current.error).toBe('Connection refused');

    // Successful connection clears error
    act(() => {
      mockEventHandlers['connected']?.();
    });
    expect(result.current.error).toBe(null);
  });

  it('sets pending settlement on sign request', () => {
    const { result } = renderHook(() => useWebSocket(defaultOptions));

    const request = {
      matchId: 'match-123',
      amountIn: '1000000000000000000',
      amountOut: '25000000',
      inputMint: '0x0000000000000000000000000000000000000000',
      outputMint: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
      counterparty: '0xabcdef1234567890abcdef1234567890abcdef12',
    };

    act(() => {
      mockEventHandlers['settlementSignRequest']?.(request);
    });

    expect(result.current.pendingSettlement).toEqual(request);
  });

  it('calls onSettlementSignRequest callback', () => {
    const onSettlementSignRequest = vi.fn();

    renderHook(() =>
      useWebSocket({ ...defaultOptions, onSettlementSignRequest })
    );

    const request = {
      matchId: 'match-123',
      amountIn: '1000000000000000000',
      amountOut: '25000000',
      inputMint: '0x0000000000000000000000000000000000000000',
      outputMint: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
      counterparty: '0xabcdef1234567890abcdef1234567890abcdef12',
    };

    act(() => {
      mockEventHandlers['settlementSignRequest']?.(request);
    });

    expect(onSettlementSignRequest).toHaveBeenCalledWith(request);
  });

  it('clears pending settlement on signed ack', () => {
    const { result } = renderHook(() => useWebSocket(defaultOptions));

    // Set a pending settlement
    act(() => {
      mockEventHandlers['settlementSignRequest']?.({
        matchId: 'match-123',
        amountIn: '1000',
        amountOut: '25',
        inputMint: '0x0000000000000000000000000000000000000000',
        outputMint: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
        counterparty: '0xabcdef1234567890abcdef1234567890abcdef12',
      });
    });
    expect(result.current.pendingSettlement).not.toBeNull();

    // Ack clears it
    act(() => {
      mockEventHandlers['settlementSignedAck']?.();
    });
    expect(result.current.pendingSettlement).toBeNull();
  });

  it('sets error on settlement signed error', () => {
    const { result } = renderHook(() => useWebSocket(defaultOptions));

    act(() => {
      mockEventHandlers['settlementSignedError']?.({
        matchId: 'match-123',
        error: 'Insufficient funds',
      });
    });

    expect(result.current.error).toBe('Settlement signing failed: Insufficient funds');
  });

  it('clears pending settlement on settlement complete', () => {
    const onSettlementComplete = vi.fn();

    const { result } = renderHook(() =>
      useWebSocket({ ...defaultOptions, onSettlementComplete })
    );

    // Set pending
    act(() => {
      mockEventHandlers['settlementSignRequest']?.({
        matchId: 'match-123',
        amountIn: '1000',
        amountOut: '25',
        inputMint: '0x0000000000000000000000000000000000000000',
        outputMint: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
        counterparty: '0xabcdef1234567890abcdef1234567890abcdef12',
      });
    });

    // Complete
    act(() => {
      mockEventHandlers['settlementComplete']?.({ matchId: 'match-123', txHash: '0xabc' });
    });

    expect(result.current.pendingSettlement).toBeNull();
    expect(onSettlementComplete).toHaveBeenCalled();
  });

  it('calls onMatchFound callback', () => {
    const onMatchFound = vi.fn();

    renderHook(() => useWebSocket({ ...defaultOptions, onMatchFound }));

    const matchEvent = { matchId: 'match-456', bidId: 'bid1', askId: 'ask1' };
    act(() => {
      mockEventHandlers['matchFound']?.(matchEvent);
    });

    expect(onMatchFound).toHaveBeenCalledWith(matchEvent);
  });

  it('calls onOrderSubmitted callback', () => {
    const onOrderSubmitted = vi.fn();

    renderHook(() => useWebSocket({ ...defaultOptions, onOrderSubmitted }));

    const orderEvent = { orderId: 'order-789', status: 'pending' };
    act(() => {
      mockEventHandlers['orderSubmitted']?.(orderEvent);
    });

    expect(onOrderSubmitted).toHaveBeenCalledWith(orderEvent);
  });

  it('manual connect delegates to WebSocket', () => {
    mockAddress = '0xabcdef1234567890abcdef1234567890abcdef12';
    mockIsConnected = true;

    const { result } = renderHook(() =>
      useWebSocket({ ...defaultOptions, autoConnect: false })
    );

    act(() => {
      result.current.connect();
    });

    expect(mockConnect).toHaveBeenCalledWith('0xabcdef1234567890abcdef1234567890abcdef12');
  });

  it('manual disconnect delegates to WebSocket', () => {
    const { result } = renderHook(() => useWebSocket(defaultOptions));

    act(() => {
      result.current.disconnect();
    });

    expect(mockDisconnect).toHaveBeenCalled();
  });

  it('acknowledgeSettlement delegates to WebSocket', () => {
    const { result } = renderHook(() => useWebSocket(defaultOptions));

    act(() => {
      result.current.acknowledgeSettlement('match-123');
    });

    expect(mockAcknowledgeSettlement).toHaveBeenCalledWith('match-123');
  });

  it('clearPendingSettlement resets state', () => {
    const { result } = renderHook(() => useWebSocket(defaultOptions));

    // Set pending
    act(() => {
      mockEventHandlers['settlementSignRequest']?.({
        matchId: 'match-123',
        amountIn: '1000',
        amountOut: '25',
        inputMint: '0x0000000000000000000000000000000000000000',
        outputMint: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
        counterparty: '0xabcdef1234567890abcdef1234567890abcdef12',
      });
    });
    expect(result.current.pendingSettlement).not.toBeNull();

    // Clear
    act(() => {
      result.current.clearPendingSettlement();
    });
    expect(result.current.pendingSettlement).toBeNull();
  });

  it('cleans up on unmount', () => {
    const { unmount } = renderHook(() => useWebSocket(defaultOptions));

    unmount();

    expect(mockDisconnect).toHaveBeenCalled();
    expect(mockRemoveAllListeners).toHaveBeenCalled();
  });
});

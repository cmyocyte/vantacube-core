/**
 * SDK WebSocket Client Tests
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { NexusWebSocket, ConnectionState } from '../websocket';

// Mock WebSocket that properly simulates the WebSocket API
class MockWebSocket {
  static CONNECTING = 0;
  static OPEN = 1;
  static CLOSING = 2;
  static CLOSED = 3;

  readyState = MockWebSocket.CONNECTING;
  onopen: (() => void) | null = null;
  onclose: ((event: { code: number; reason: string }) => void) | null = null;
  onerror: ((event: unknown) => void) | null = null;
  onmessage: ((event: { data: string }) => void) | null = null;

  sentMessages: string[] = [];

  constructor(public url: string) {
    // Simulate async connection - the key is to set readyState BEFORE calling onopen
    setTimeout(() => {
      this.readyState = MockWebSocket.OPEN;
      if (this.onopen) this.onopen();
    }, 10);
  }

  send(data: string) {
    // Only store if connected (matches real WebSocket behavior)
    if (this.readyState === MockWebSocket.OPEN) {
      this.sentMessages.push(data);
    }
  }

  close() {
    this.readyState = MockWebSocket.CLOSED;
    if (this.onclose) this.onclose({ code: 1000, reason: 'Normal closure' });
  }

  // Test helpers
  simulateMessage(type: string, data: Record<string, unknown>) {
    if (this.onmessage) {
      this.onmessage({ data: JSON.stringify({ type, ...data }) });
    }
  }

  simulateError(error: unknown) {
    if (this.onerror) this.onerror(error);
  }
}

// Track created instances
let mockWsInstance: MockWebSocket | null = null;

// Create a WebSocket constructor mock that has static properties
function createMockWebSocketConstructor() {
  const MockConstructor = function (url: string) {
    mockWsInstance = new MockWebSocket(url);
    return mockWsInstance;
  } as unknown as typeof WebSocket;

  // Add static properties - these are what the code checks against
  (MockConstructor as any).CONNECTING = 0;
  (MockConstructor as any).OPEN = 1;
  (MockConstructor as any).CLOSING = 2;
  (MockConstructor as any).CLOSED = 3;

  return MockConstructor;
}

describe('NexusWebSocket', () => {
  beforeEach(() => {
    mockWsInstance = null;
    // Mock global WebSocket with proper static properties
    vi.stubGlobal('WebSocket', createMockWebSocketConstructor());
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    mockWsInstance = null;
  });

  describe('constructor', () => {
    it('initializes with default config', () => {
      const ws = new NexusWebSocket({ serverUrl: 'ws://localhost:3003/ws' });
      expect(ws.state).toBe(ConnectionState.Disconnected);
      expect(ws.isConnected).toBe(false);
    });
  });

  describe('connect', () => {
    it('connects to server', async () => {
      const ws = new NexusWebSocket({ serverUrl: 'ws://localhost:3003/ws' });
      const connectPromise = new Promise<void>((resolve) => {
        ws.on('connected', () => resolve());
      });

      ws.connect('testPubkey123');

      await connectPromise;
      expect(ws.state).toBe(ConnectionState.Connected);
      expect(ws.isConnected).toBe(true);
    });

    it('subscribes after connection', async () => {
      const ws = new NexusWebSocket({ serverUrl: 'ws://localhost:3003/ws' });
      const connectPromise = new Promise<void>((resolve) => {
        ws.on('connected', () => resolve());
      });

      ws.connect('testPubkey123');
      await connectPromise;

      // Wait for subscribe message
      await new Promise((r) => setTimeout(r, 20));

      expect(mockWsInstance?.sentMessages.length).toBeGreaterThan(0);
      const subscribeMsg = JSON.parse(mockWsInstance!.sentMessages[0]);
      expect(subscribeMsg.type).toBe('subscribe');
      expect(subscribeMsg.userAddress).toBe('testPubkey123');
    });
  });

  describe('disconnect', () => {
    it('disconnects from server', async () => {
      const ws = new NexusWebSocket({ serverUrl: 'ws://localhost:3003/ws' });
      const connectPromise = new Promise<void>((resolve) => {
        ws.on('connected', () => resolve());
      });

      ws.connect('testPubkey123');
      await connectPromise;

      ws.disconnect();
      expect(ws.state).toBe(ConnectionState.Disconnected);
      expect(ws.isConnected).toBe(false);
    });
  });

  describe('events', () => {
    it('emits orderSubmitted event', async () => {
      const ws = new NexusWebSocket({ serverUrl: 'ws://localhost:3003/ws' });
      const connectPromise = new Promise<void>((resolve) => {
        ws.on('connected', () => resolve());
      });

      ws.connect('testPubkey123');
      await connectPromise;

      const eventPromise = new Promise<unknown>((resolve) => {
        ws.on('orderSubmitted', (event) => resolve(event));
      });

      mockWsInstance!.simulateMessage('order_submitted', {
        orderId: 'order123',
        status: 'submitted',
      });

      const event = await eventPromise;
      expect(event).toEqual({
        orderId: 'order123',
        status: 'submitted',
      });
    });

    it('emits matchFound event', async () => {
      const ws = new NexusWebSocket({ serverUrl: 'ws://localhost:3003/ws' });
      const connectPromise = new Promise<void>((resolve) => {
        ws.on('connected', () => resolve());
      });

      ws.connect('testPubkey123');
      await connectPromise;

      const eventPromise = new Promise<unknown>((resolve) => {
        ws.on('matchFound', (event) => resolve(event));
      });

      mockWsInstance!.simulateMessage('match_found', {
        orderId: 'order123',
        counterparty: 'counter456',
      });

      const event = await eventPromise;
      expect(event).toEqual({
        orderId: 'order123',
        counterparty: 'counter456',
      });
    });

    it('emits settlementSignRequest event', async () => {
      const ws = new NexusWebSocket({ serverUrl: 'ws://localhost:3003/ws' });
      const connectPromise = new Promise<void>((resolve) => {
        ws.on('connected', () => resolve());
      });

      ws.connect('testPubkey123');
      await connectPromise;

      const eventPromise = new Promise<unknown>((resolve) => {
        ws.on('settlementSignRequest', (event) => resolve(event));
      });

      mockWsInstance!.simulateMessage('settlement_notification', {
        matchId: 'match123',
        amountIn: '1000000000',
        amountOut: '500000000',
        inputMint: 'mint1',
        outputMint: 'mint2',
        counterparty: '0xabcdef',
      });

      const event = await eventPromise;
      expect(event).toEqual({
        matchId: 'match123',
        amountIn: '1000000000',
        amountOut: '500000000',
        inputMint: 'mint1',
        outputMint: 'mint2',
        counterparty: '0xabcdef',
      });
    });

    it('emits settlementComplete event', async () => {
      const ws = new NexusWebSocket({ serverUrl: 'ws://localhost:3003/ws' });
      const connectPromise = new Promise<void>((resolve) => {
        ws.on('connected', () => resolve());
      });

      ws.connect('testPubkey123');
      await connectPromise;

      const eventPromise = new Promise<unknown>((resolve) => {
        ws.on('settlementComplete', (event) => resolve(event));
      });

      mockWsInstance!.simulateMessage('settlement_complete', {
        orderId: 'order123',
        matchId: '0xmatch123',
        txHash: '0xsig123',
        decryptedAmount: '1000000000',
        decryptedPrice: '100',
      });

      const event = await eventPromise;
      expect(event).toEqual({
        orderId: 'order123',
        matchId: '0xmatch123',
        txHash: '0xsig123',
        decryptedAmount: '1000000000',
        decryptedPrice: '100',
      });
    });
  });

  describe('acknowledgeSettlement', () => {
    it('sends settlement acknowledgement message', async () => {
      const ws = new NexusWebSocket({ serverUrl: 'ws://localhost:3003/ws' });
      const connectPromise = new Promise<void>((resolve) => {
        ws.on('connected', () => resolve());
      });

      ws.connect('testPubkey123');
      await connectPromise;

      // Clear subscribe message
      mockWsInstance!.sentMessages = [];

      ws.acknowledgeSettlement('0xmatch123' as `0x${string}`);

      expect(mockWsInstance!.sentMessages.length).toBe(1);
      const msg = JSON.parse(mockWsInstance!.sentMessages[0]);
      expect(msg.type).toBe('settlement_ack');
      expect(msg.matchId).toBe('0xmatch123');
    });
  });
});

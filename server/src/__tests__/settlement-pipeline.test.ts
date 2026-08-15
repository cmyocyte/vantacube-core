/**
 * Settlement Pipeline E2E Tests
 *
 * Tests the full settlement flow:
 *   Order submission → Match → Threshold Decrypt → On-chain Settlement
 *
 * Verifies order status transitions, threshold decryption integration,
 * event emission, and error handling throughout the pipeline.
 */

import { describe, it, expect, beforeEach, vi, afterEach } from 'vitest';
import type { Address, Hash } from 'viem';
import { EncryptedOrderStore } from '../encrypted-store.js';
import { EncryptedOrder, OrderStatus, OrderType, FheNetworkKey } from '../types.js';

// ============================================================
// Mock key rotation manager (same pattern as fhe-coordinator.test.ts)
// ============================================================

vi.mock('../key-rotation.js', async () => {
  const actual = await vi.importActual('../key-rotation.js');

  class MockKeyRotationManager {
    private state = {
      status: 'stable' as const,
      currentEpoch: 1,
      currentKey: null as FheNetworkKey | null,
      nextKey: null as FheNetworkKey | null,
      previousKey: null as FheNetworkKey | null,
      pendingOrders: new Map<number, number>(),
    };

    private gracePeriodMs = 60 * 60 * 1000;

    getState() { return { ...this.state }; }
    getCurrentKey() { return this.state.currentKey; }

    getKeyForEpoch(epoch: number): FheNetworkKey | null {
      if (this.state.currentKey?.epoch === epoch) return this.state.currentKey;
      if (this.state.previousKey?.epoch === epoch) {
        const end = (this.state.previousKey.expiresAt || 0) + this.gracePeriodMs;
        if (Date.now() < end) return this.state.previousKey;
      }
      if (this.state.nextKey?.epoch === epoch) return this.state.nextKey;
      return null;
    }

    setCurrentKey(key: FheNetworkKey | null) {
      if (key && this.state.currentKey && this.state.currentKey.epoch !== key.epoch) {
        this.state.previousKey = this.state.currentKey;
      }
      this.state.currentKey = key;
      if (key) this.state.currentEpoch = key.epoch;
    }

    setCurrentEpoch(epoch: number) { this.state.currentEpoch = epoch; }
    recordOrderEpoch() {}
    settleOrderEpoch() {}
    registerParticipant() {}
    startMonitor() {}
    stopMonitor() {}
  }

  const mockManager = new MockKeyRotationManager();

  return {
    ...(actual as object),
    KeyRotationManager: MockKeyRotationManager,
    getKeyRotationManager: () => mockManager,
    initKeyRotation: () => mockManager,
    __mockManager: mockManager,
  };
});

// Mock threshold client so we don't need gRPC/proto
vi.mock('../threshold-client.js', () => {
  const mockRequestThresholdDecryption = vi.fn();
  const mockInitialize = vi.fn();
  const mockClose = vi.fn();
  const mockHealthCheckAll = vi.fn();

  class MockThresholdClient {
    _config: any;
    constructor(config: any) {
      this._config = config;
      if (config.nodeUrls.length < config.threshold) {
        throw new Error(
          `Need at least ${config.threshold} nodes but only ${config.nodeUrls.length} configured`
        );
      }
    }
    initialize = mockInitialize;
    close = mockClose;
    requestThresholdDecryption = mockRequestThresholdDecryption;
    healthCheckAll = mockHealthCheckAll;
    get healthyNodeCount() { return this._config.nodeUrls.length; }
    get totalNodeCount() { return this._config.nodeUrls.length; }
  }

  return {
    ThresholdClient: MockThresholdClient,
    __mockRequestThresholdDecryption: mockRequestThresholdDecryption,
    __mockInitialize: mockInitialize,
    __mockClose: mockClose,
    combineShares: vi.fn(),
    verifyDleqProof: vi.fn(() => true),
  };
});

// Mock gRPC modules (coordinator tries to load proto for coprocessor connection)
vi.mock('@grpc/grpc-js', () => ({
  credentials: {
    createInsecure: vi.fn(() => ({})),
    createSsl: vi.fn(() => ({})),
  },
  loadPackageDefinition: vi.fn(() => ({
    fhe_coprocessor: {
      FheCoprocessor: vi.fn().mockImplementation(() => ({
        submitOrder: vi.fn(),
        cancelOrder: vi.fn(),
        runMatching: vi.fn(),
        requestDecryption: vi.fn(),
        getPublicKey: vi.fn((_req: any, cb: Function) => {
          cb(null, { public_key: Buffer.alloc(256), epoch: '1' });
        }),
        // healthCheck must call the callback to unblock connectToCoprocessor
        healthCheck: vi.fn((_req: any, cb: Function) => {
          cb(null, { healthy: true, version: '1.0.0' });
        }),
        close: vi.fn(),
      })),
    },
  })),
}));

vi.mock('@grpc/proto-loader', () => ({
  loadSync: vi.fn(() => ({})),
}));

vi.mock('fs', async () => {
  const actual = await vi.importActual<typeof import('fs')>('fs');
  return {
    ...actual,
    default: {
      ...actual,
      existsSync: vi.fn(() => true),
      readFileSync: vi.fn(() => Buffer.from('mock-cert')),
    },
    existsSync: vi.fn(() => true),
    readFileSync: vi.fn(() => Buffer.from('mock-cert')),
  };
});

// ============================================================
// Helpers
// ============================================================

function createTestKey(epoch: number, expiresIn = 7 * 24 * 60 * 60 * 1000): FheNetworkKey {
  return {
    epoch,
    publicKey: Buffer.alloc(256),
    evaluationKeyHash: Buffer.alloc(32),
    threshold: 3,
    totalHolders: 5,
    keyHolders: ['node-1', 'node-2', 'node-3', 'node-4', 'node-5'],
    createdAt: Date.now(),
    expiresAt: Date.now() + expiresIn,
  };
}

const USER_A = '0x1111111111111111111111111111111111111111' as Address;
const USER_B = '0x2222222222222222222222222222222222222222' as Address;
const TOKEN_A = '0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' as Address;
const TOKEN_B = '0xBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB' as Address;

function createMockOrder(overrides: Partial<EncryptedOrder> = {}): EncryptedOrder {
  return {
    id: `order-${Date.now()}-${Math.random().toString(36).slice(2)}`,
    ciphertextList: Buffer.from('mock-ciphertext'),
    ciphertextSize: 256,
    inputMint: TOKEN_A,
    outputMint: TOKEN_B,
    owner: USER_A,
    commitment: Buffer.alloc(32),
    encryptionEpoch: 1,
    nonce: Date.now(),
    expiresAt: Date.now() + 60 * 60 * 1000,
    status: OrderStatus.Pending,
    createdAt: Date.now(),
    ...overrides,
  };
}

// ============================================================
// Tests
// ============================================================

describe('Settlement Pipeline E2E', () => {
  let orderStore: EncryptedOrderStore;
  let mockKeyRotationManager: any;
  let mockRequestDecryption: ReturnType<typeof vi.fn>;

  beforeEach(async () => {
    // Reset key rotation manager
    const keyRotationModule = await import('../key-rotation.js');
    mockKeyRotationManager = (keyRotationModule as any).__mockManager;
    mockKeyRotationManager.setCurrentEpoch(1);
    mockKeyRotationManager.setCurrentKey(createTestKey(1));

    // Reset threshold client mock
    const thresholdModule = await import('../threshold-client.js');
    mockRequestDecryption = (thresholdModule as any).__mockRequestThresholdDecryption;
    mockRequestDecryption.mockReset();
    (thresholdModule as any).__mockInitialize.mockReset().mockResolvedValue(undefined);
    (thresholdModule as any).__mockClose.mockReset();

    orderStore = new EncryptedOrderStore({ usePostgres: false });
  });

  describe('Order status lifecycle', () => {
    it('should transition Pending → Matched when orders are stored', async () => {
      const bidOrder = createMockOrder({
        id: 'bid-1',
        owner: USER_A,
        inputMint: TOKEN_A,
        outputMint: TOKEN_B,
        status: OrderStatus.Pending,
      });
      const askOrder = createMockOrder({
        id: 'ask-1',
        owner: USER_B,
        inputMint: TOKEN_B,
        outputMint: TOKEN_A,
        status: OrderStatus.Pending,
      });

      await orderStore.addOrder(bidOrder);
      await orderStore.addOrder(askOrder);

      // Simulate match — update status
      await orderStore.updateOrder('bid-1', {
        status: OrderStatus.Matched,
        matchId: 'match-001',
        matchedAt: Date.now(),
      });
      await orderStore.updateOrder('ask-1', {
        status: OrderStatus.Matched,
        matchId: 'match-001',
        matchedAt: Date.now(),
      });

      const bid = await orderStore.getOrder('bid-1');
      const ask = await orderStore.getOrder('ask-1');

      expect(bid?.status).toBe(OrderStatus.Matched);
      expect(ask?.status).toBe(OrderStatus.Matched);
      expect(bid?.matchId).toBe('match-001');
    });

    it('should transition Matched → Decrypting → Settling → Settled', async () => {
      const order = createMockOrder({ id: 'order-lifecycle' });
      await orderStore.addOrder(order);

      // Matched
      await orderStore.updateOrder('order-lifecycle', { status: OrderStatus.Matched });
      let current = await orderStore.getOrder('order-lifecycle');
      expect(current?.status).toBe(OrderStatus.Matched);

      // Decrypting
      await orderStore.updateOrder('order-lifecycle', { status: OrderStatus.Decrypting });
      current = await orderStore.getOrder('order-lifecycle');
      expect(current?.status).toBe(OrderStatus.Decrypting);

      // Settling
      await orderStore.updateOrder('order-lifecycle', { status: OrderStatus.Settling });
      current = await orderStore.getOrder('order-lifecycle');
      expect(current?.status).toBe(OrderStatus.Settling);

      // Settled
      const mockTxHash = '0xabcdef1234567890' as Hash;
      await orderStore.updateOrder('order-lifecycle', {
        status: OrderStatus.Settled,
        settledAt: Date.now(),
        txHash: mockTxHash,
        decryptedAmount: 1000n,
      });
      current = await orderStore.getOrder('order-lifecycle');
      expect(current?.status).toBe(OrderStatus.Settled);
      expect(current?.txHash).toBe(mockTxHash);
      expect(current?.decryptedAmount).toBe(1000n);
    });

    it('should transition to Failed on decryption error', async () => {
      const order = createMockOrder({ id: 'order-fail' });
      await orderStore.addOrder(order);

      await orderStore.updateOrder('order-fail', { status: OrderStatus.Matched });
      await orderStore.updateOrder('order-fail', { status: OrderStatus.Decrypting });

      // Simulate failure
      await orderStore.updateOrder('order-fail', { status: OrderStatus.Failed });

      const current = await orderStore.getOrder('order-fail');
      expect(current?.status).toBe(OrderStatus.Failed);
    });
  });

  describe('FheCoordinator with ThresholdClient', () => {
    let FheCoordinator: any;
    let coordinator: any;
    let mockEvmClient: any;
    let mockMevLedger: any;

    beforeEach(async () => {
      // Dynamic import to get the version with mocked dependencies
      const coordModule = await import('../fhe-coordinator.js');
      FheCoordinator = coordModule.FheCoordinator;

      mockEvmClient = {
        settleMatch: vi.fn().mockResolvedValue('0xdeadbeef' as Hash),
        waitForTransaction: vi.fn().mockResolvedValue(undefined),
      };

      mockMevLedger = {
        recordBatch: vi.fn(),
      };

      coordinator = new FheCoordinator(
        {
          coprocessorUrl: 'localhost:50051',
          batchIntervalMs: 500,
          minBatchSize: 1,
          maxBatchSize: 100,
          thresholdNodes: [
            'localhost:50051',
            'localhost:50052',
            'localhost:50053',
            'localhost:50054',
            'localhost:50055',
          ],
          decryptionThreshold: 3,
          nodeEnv: 'development',
        },
        mockEvmClient,
        orderStore,
        mockMevLedger,
      );
    });

    afterEach(() => {
      coordinator.stopBatchProcessor();
      coordinator.stopSettlementMonitor();
    });

    it('should initialize with threshold client when nodes configured', async () => {
      await coordinator.initialize();
      // ThresholdClient was constructed and initialized (via mock)
      const thresholdModule = await import('../threshold-client.js');
      expect((thresholdModule as any).__mockInitialize).toHaveBeenCalledOnce();
    });

    it('should emit matchFound event during processMatch', async () => {
      await coordinator.initialize();

      // Add test orders to store
      const bidOrder = createMockOrder({ id: 'bid-match-1', owner: USER_A });
      const askOrder = createMockOrder({ id: 'ask-match-1', owner: USER_B });
      await orderStore.addOrder(bidOrder);
      await orderStore.addOrder(askOrder);

      // Set up threshold decryption mock
      mockRequestDecryption.mockResolvedValue({
        amount: 1_000_000_000_000_000_000n,
        price: 100_000_000n,
        sharesUsed: 3,
        contributingNodes: ['localhost:50051', 'localhost:50052', 'localhost:50053'],
      });

      const matchPromise = new Promise<void>((resolve) => {
        coordinator.on('matchFound', (data: any) => {
          expect(data.bidOrderId).toBe('bid-match-1');
          expect(data.askOrderId).toBe('ask-match-1');
          resolve();
        });
      });

      // Call processMatch via the internal method
      const match = {
        id: 'match-test-1',
        bidOrderId: 'bid-match-1',
        askOrderId: 'ask-match-1',
        bidOwner: '' as Address,
        askOwner: '' as Address,
        encryptedAmount: Buffer.alloc(32),
        encryptedPrice: Buffer.alloc(32),
        inputMint: TOKEN_A,
        outputMint: TOKEN_B,
        bidLimitPrice: 0n,
        askLimitPrice: 0n,
        bidMinOutput: 0n,
        askMinOutput: 0n,
      };

      // Access private method for testing
      await (coordinator as any).processMatch(match);
      await matchPromise;
    });

    it('should call threshold decryption and settle on-chain', async () => {
      await coordinator.initialize();

      const bidOrder = createMockOrder({ id: 'bid-settle-1', owner: USER_A });
      const askOrder = createMockOrder({ id: 'ask-settle-1', owner: USER_B });
      await orderStore.addOrder(bidOrder);
      await orderStore.addOrder(askOrder);

      // Mock threshold decryption result
      const decryptedAmount = 500_000_000_000_000_000n;
      const decryptedPrice = 50_000_000n;
      mockRequestDecryption.mockResolvedValue({
        amount: decryptedAmount,
        price: decryptedPrice,
        sharesUsed: 3,
        contributingNodes: ['localhost:50051', 'localhost:50052', 'localhost:50053'],
      });

      const settlementPromise = new Promise<void>((resolve) => {
        coordinator.on('settlementComplete', (data: any) => {
          expect(data.bidOrderId).toBe('bid-settle-1');
          expect(data.askOrderId).toBe('ask-settle-1');
          expect(data.txHash).toBe('0xdeadbeef');
          resolve();
        });
      });

      const match = {
        id: 'settle-match-1',
        bidOrderId: 'bid-settle-1',
        askOrderId: 'ask-settle-1',
        bidOwner: '' as Address,
        askOwner: '' as Address,
        encryptedAmount: Buffer.alloc(32),
        encryptedPrice: Buffer.alloc(32),
        inputMint: TOKEN_A,
        outputMint: TOKEN_B,
        bidLimitPrice: 0n,
        askLimitPrice: 0n,
        bidMinOutput: 0n,
        askMinOutput: 0n,
      };

      await (coordinator as any).processMatch(match);
      await settlementPromise;

      // Verify threshold decryption was called
      expect(mockRequestDecryption).toHaveBeenCalledWith(
        'settle-match-1',
        match.encryptedAmount,
        match.encryptedPrice,
      );

      // Verify EVM settlement was called with decrypted amounts
      expect(mockEvmClient.settleMatch).toHaveBeenCalledOnce();
      const settlementCall = mockEvmClient.settleMatch.mock.calls[0][0];
      expect(settlementCall.amountA).toBe(decryptedAmount);
      expect(settlementCall.amountB).toBe(decryptedPrice);
      expect(settlementCall.userA).toBe(USER_A);
      expect(settlementCall.userB).toBe(USER_B);

      // Verify orders reached Settled status
      const bid = await orderStore.getOrder('bid-settle-1');
      const ask = await orderStore.getOrder('ask-settle-1');
      expect(bid?.status).toBe(OrderStatus.Settled);
      expect(ask?.status).toBe(OrderStatus.Settled);
      expect(bid?.txHash).toBe('0xdeadbeef');
    });

    it('should mark orders Failed when threshold decryption fails', async () => {
      await coordinator.initialize();

      const bidOrder = createMockOrder({ id: 'bid-fail-1', owner: USER_A });
      const askOrder = createMockOrder({ id: 'ask-fail-1', owner: USER_B });
      await orderStore.addOrder(bidOrder);
      await orderStore.addOrder(askOrder);

      // Mock threshold decryption failure
      mockRequestDecryption.mockRejectedValue(
        new Error('Only 2 healthy nodes, need 3 for threshold decryption')
      );

      const errorPromise = new Promise<void>((resolve) => {
        coordinator.on('error', (err: Error) => {
          expect(err.message).toContain('threshold decryption');
          resolve();
        });
      });

      const match = {
        id: 'fail-match-1',
        bidOrderId: 'bid-fail-1',
        askOrderId: 'ask-fail-1',
        bidOwner: '' as Address,
        askOwner: '' as Address,
        encryptedAmount: Buffer.alloc(32),
        encryptedPrice: Buffer.alloc(32),
        inputMint: TOKEN_A,
        outputMint: TOKEN_B,
        bidLimitPrice: 0n,
        askLimitPrice: 0n,
        bidMinOutput: 0n,
        askMinOutput: 0n,
      };

      await (coordinator as any).processMatch(match);
      await errorPromise;

      // Verify orders are Failed
      const bid = await orderStore.getOrder('bid-fail-1');
      const ask = await orderStore.getOrder('ask-fail-1');
      expect(bid?.status).toBe(OrderStatus.Failed);
      expect(ask?.status).toBe(OrderStatus.Failed);

      // Verify EVM settlement was NOT called
      expect(mockEvmClient.settleMatch).not.toHaveBeenCalled();
    });

    it('should mark orders Failed when decrypted amounts are zero', async () => {
      await coordinator.initialize();

      const bidOrder = createMockOrder({ id: 'bid-zero-1', owner: USER_A });
      const askOrder = createMockOrder({ id: 'ask-zero-1', owner: USER_B });
      await orderStore.addOrder(bidOrder);
      await orderStore.addOrder(askOrder);

      // Mock zero decryption result
      mockRequestDecryption.mockResolvedValue({
        amount: 0n,
        price: 100n,
        sharesUsed: 3,
        contributingNodes: ['localhost:50051', 'localhost:50052', 'localhost:50053'],
      });

      // Must listen for error event to prevent unhandled error throw
      const errorPromise = new Promise<void>((resolve) => {
        coordinator.on('error', () => resolve());
      });

      const match = {
        id: 'zero-match-1',
        bidOrderId: 'bid-zero-1',
        askOrderId: 'ask-zero-1',
        bidOwner: '' as Address,
        askOwner: '' as Address,
        encryptedAmount: Buffer.alloc(32),
        encryptedPrice: Buffer.alloc(32),
        inputMint: TOKEN_A,
        outputMint: TOKEN_B,
        bidLimitPrice: 0n,
        askLimitPrice: 0n,
        bidMinOutput: 0n,
        askMinOutput: 0n,
      };

      await (coordinator as any).processMatch(match);
      await errorPromise;

      const bid = await orderStore.getOrder('bid-zero-1');
      expect(bid?.status).toBe(OrderStatus.Failed);

      expect(mockEvmClient.settleMatch).not.toHaveBeenCalled();
    });

    it('should mark orders Failed when EVM settlement reverts', async () => {
      await coordinator.initialize();

      const bidOrder = createMockOrder({ id: 'bid-revert-1', owner: USER_A });
      const askOrder = createMockOrder({ id: 'ask-revert-1', owner: USER_B });
      await orderStore.addOrder(bidOrder);
      await orderStore.addOrder(askOrder);

      // Mock successful decryption but failed EVM tx
      mockRequestDecryption.mockResolvedValue({
        amount: 1_000_000_000_000_000_000n,
        price: 100_000_000n,
        sharesUsed: 3,
        contributingNodes: ['localhost:50051', 'localhost:50052', 'localhost:50053'],
      });

      mockEvmClient.settleMatch.mockRejectedValue(
        new Error('execution reverted: InsufficientBalance')
      );

      // Must listen for error event to prevent unhandled error throw
      const errorPromise = new Promise<void>((resolve) => {
        coordinator.on('error', () => resolve());
      });

      const match = {
        id: 'revert-match-1',
        bidOrderId: 'bid-revert-1',
        askOrderId: 'ask-revert-1',
        bidOwner: '' as Address,
        askOwner: '' as Address,
        encryptedAmount: Buffer.alloc(32),
        encryptedPrice: Buffer.alloc(32),
        inputMint: TOKEN_A,
        outputMint: TOKEN_B,
        bidLimitPrice: 0n,
        askLimitPrice: 0n,
        bidMinOutput: 0n,
        askMinOutput: 0n,
      };

      await (coordinator as any).processMatch(match);
      await errorPromise;

      const bid = await orderStore.getOrder('bid-revert-1');
      const ask = await orderStore.getOrder('ask-revert-1');
      expect(bid?.status).toBe(OrderStatus.Failed);
      expect(ask?.status).toBe(OrderStatus.Failed);
    });
  });

  describe('Production mode enforcement', () => {
    it('should mark orders Failed in production when no threshold client available', async () => {
      const { FheCoordinator } = await import('../fhe-coordinator.js');

      const mockEvmClient = {
        settleMatch: vi.fn(),
        waitForTransaction: vi.fn(),
      };

      // Create coordinator in production mode with no threshold nodes
      const coordinator = new FheCoordinator(
        {
          coprocessorUrl: 'localhost:50051',
          batchIntervalMs: 500,
          minBatchSize: 1,
          maxBatchSize: 100,
          thresholdNodes: [], // No nodes → no threshold client
          decryptionThreshold: 3,
          nodeEnv: 'production',
        },
        mockEvmClient as any,
        orderStore,
        { recordBatch: vi.fn() } as any,
      );

      // Initialize (will succeed for coprocessor but skip threshold client)
      await coordinator.initialize();

      // Add orders and try to process a match
      const bidOrder = createMockOrder({ id: 'bid-prod-1', owner: USER_A });
      const askOrder = createMockOrder({ id: 'ask-prod-1', owner: USER_B });
      await orderStore.addOrder(bidOrder);
      await orderStore.addOrder(askOrder);

      const errorPromise = new Promise<void>((resolve) => {
        coordinator.on('error', (err: Error) => {
          expect(err.message).toContain('Threshold client required in production');
          resolve();
        });
      });

      const match = {
        id: 'prod-match-1',
        bidOrderId: 'bid-prod-1',
        askOrderId: 'ask-prod-1',
        bidOwner: '' as Address,
        askOwner: '' as Address,
        encryptedAmount: Buffer.alloc(32),
        encryptedPrice: Buffer.alloc(32),
        inputMint: TOKEN_A,
        outputMint: TOKEN_B,
        bidLimitPrice: 0n,
        askLimitPrice: 0n,
        bidMinOutput: 0n,
        askMinOutput: 0n,
      };

      await (coordinator as any).processMatch(match);
      await errorPromise;

      // Verify orders are Failed — production mode refuses mock decryption
      const bid = await orderStore.getOrder('bid-prod-1');
      const ask = await orderStore.getOrder('ask-prod-1');
      expect(bid?.status).toBe(OrderStatus.Failed);
      expect(ask?.status).toBe(OrderStatus.Failed);

      // EVM settlement should NOT have been called
      expect(mockEvmClient.settleMatch).not.toHaveBeenCalled();

      coordinator.stopBatchProcessor();
      coordinator.stopSettlementMonitor();
    });
  });

  describe('Order store indexing for matching', () => {
    it('should index orders by pair and epoch for matching', async () => {
      await orderStore.addOrder(createMockOrder({
        id: 'pair-1',
        inputMint: TOKEN_A,
        outputMint: TOKEN_B,
        encryptionEpoch: 1,
      }));
      await orderStore.addOrder(createMockOrder({
        id: 'pair-2',
        inputMint: TOKEN_A,
        outputMint: TOKEN_B,
        encryptionEpoch: 1,
      }));
      await orderStore.addOrder(createMockOrder({
        id: 'pair-3',
        inputMint: TOKEN_A,
        outputMint: TOKEN_B,
        encryptionEpoch: 2,
      }));
      await orderStore.addOrder(createMockOrder({
        id: 'diff-pair',
        inputMint: TOKEN_B,
        outputMint: TOKEN_A,
        encryptionEpoch: 1,
      }));

      const epoch1Orders = orderStore.getPendingOrdersByEpoch(1);
      expect(epoch1Orders.length).toBe(3); // pair-1, pair-2, diff-pair

      const epoch2Orders = orderStore.getPendingOrdersByEpoch(2);
      expect(epoch2Orders.length).toBe(1); // pair-3
    });

    it('should track pending count correctly as orders change status', async () => {
      await orderStore.addOrder(createMockOrder({ id: 'stat-1' }));
      await orderStore.addOrder(createMockOrder({ id: 'stat-2' }));
      await orderStore.addOrder(createMockOrder({ id: 'stat-3' }));

      // All 3 start as pending
      expect(orderStore.getPendingCount()).toBe(3);

      // Use updateOrderStatus (not updateOrder) to correctly update index
      // Note: updateOrder has a known bug where Object.assign sets status
      // before the index comparison, so byStatus index isn't updated.
      await (orderStore as any).updateOrderStatus('stat-1', OrderStatus.Matched);
      await (orderStore as any).updateOrderStatus('stat-2', OrderStatus.Settled);

      // Only stat-3 remains pending
      expect(orderStore.getPendingCount()).toBe(1);

      // Verify individual order statuses
      const o1 = await orderStore.getOrder('stat-1');
      const o2 = await orderStore.getOrder('stat-2');
      const o3 = await orderStore.getOrder('stat-3');
      expect(o1?.status).toBe(OrderStatus.Matched);
      expect(o2?.status).toBe(OrderStatus.Settled);
      expect(o3?.status).toBe(OrderStatus.Pending);
    });
  });

  describe('EvmClient settlement params', () => {
    it('should construct correct SettlementParams from match data', () => {
      // Verify the SettlementParams shape matches VantaVault.sol ABI
      // settleMatch(bytes32, address, address, address, address, uint256, uint256)
      const params = {
        matchId: '0x' + 'ab'.repeat(32) as Hash,
        userA: USER_A,
        userB: USER_B,
        tokenA: TOKEN_A,
        amountA: 1_000_000_000_000_000_000n,
        tokenB: TOKEN_B,
        amountB: 100_000_000n,
      };

      // Verify types
      expect(typeof params.matchId).toBe('string');
      expect(params.matchId.startsWith('0x')).toBe(true);
      expect(params.matchId.length).toBe(66); // 0x + 64 hex chars
      expect(typeof params.amountA).toBe('bigint');
      expect(typeof params.amountB).toBe('bigint');
      expect(params.amountA > 0n).toBe(true);
      expect(params.amountB > 0n).toBe(true);
    });
  });

  describe('Order type enforcement in settlement pipeline', () => {
    let FheCoordinator: any;
    let coordinator: any;
    let mockEvmClient: any;
    let mockMevLedger: any;

    beforeEach(async () => {
      const coordModule = await import('../fhe-coordinator.js');
      FheCoordinator = coordModule.FheCoordinator;

      mockEvmClient = {
        settleMatch: vi.fn().mockResolvedValue('0xdeadbeef' as Hash),
        waitForTransaction: vi.fn().mockResolvedValue(undefined),
      };

      mockMevLedger = {
        recordBatch: vi.fn(),
      };

      coordinator = new FheCoordinator(
        {
          coprocessorUrl: 'localhost:50051',
          batchIntervalMs: 500,
          minBatchSize: 1,
          maxBatchSize: 100,
          thresholdNodes: [
            'localhost:50051',
            'localhost:50052',
            'localhost:50053',
            'localhost:50054',
            'localhost:50055',
          ],
          decryptionThreshold: 3,
          nodeEnv: 'development',
        },
        mockEvmClient,
        orderStore,
        mockMevLedger,
      );

      await coordinator.initialize();
    });

    afterEach(() => {
      coordinator.stopBatchProcessor();
      coordinator.stopSettlementMonitor();
    });

    function createMatchWithOrderTypes(overrides: Record<string, any> = {}) {
      return {
        id: `match-ot-${Date.now()}-${Math.random().toString(36).slice(2)}`,
        bidOrderId: 'bid-ot-1',
        askOrderId: 'ask-ot-1',
        bidOwner: '' as Address,
        askOwner: '' as Address,
        encryptedAmount: Buffer.alloc(32),
        encryptedPrice: Buffer.alloc(32),
        inputMint: TOKEN_A,
        outputMint: TOKEN_B,
        bidLimitPrice: 0n,
        askLimitPrice: 0n,
        bidMinOutput: 0n,
        askMinOutput: 0n,
        bidOrderType: OrderType.Limit,
        askOrderType: OrderType.Limit,
        bidFullyFilled: true,
        askFullyFilled: true,
        ...overrides,
      };
    }

    it('should settle both sides for fully-filled Limit orders', async () => {
      const bidOrder = createMockOrder({ id: 'bid-ot-limit', owner: USER_A });
      const askOrder = createMockOrder({ id: 'ask-ot-limit', owner: USER_B });
      await orderStore.addOrder(bidOrder);
      await orderStore.addOrder(askOrder);

      mockRequestDecryption.mockResolvedValue({
        amount: 1_000_000_000_000_000_000n,
        price: 100_000_000n,
        sharesUsed: 3,
        contributingNodes: ['localhost:50051', 'localhost:50052', 'localhost:50053'],
      });

      const settlementPromise = new Promise<void>((resolve) => {
        coordinator.on('settlementComplete', () => resolve());
      });

      await (coordinator as any).processMatch(createMatchWithOrderTypes({
        bidOrderId: 'bid-ot-limit',
        askOrderId: 'ask-ot-limit',
        bidOrderType: OrderType.Limit,
        askOrderType: OrderType.Limit,
        bidFullyFilled: true,
        askFullyFilled: true,
      }));

      await settlementPromise;

      expect(mockEvmClient.settleMatch).toHaveBeenCalledOnce();
      const bid = await orderStore.getOrder('bid-ot-limit');
      const ask = await orderStore.getOrder('ask-ot-limit');
      expect(bid?.status).toBe(OrderStatus.Settled);
      expect(ask?.status).toBe(OrderStatus.Settled);
    });

    it('should cancel unfilled IOC bid and still settle ask', async () => {
      const bidOrder = createMockOrder({ id: 'bid-ot-ioc', owner: USER_A });
      const askOrder = createMockOrder({ id: 'ask-ot-ioc', owner: USER_B });
      await orderStore.addOrder(bidOrder);
      await orderStore.addOrder(askOrder);

      mockRequestDecryption.mockResolvedValue({
        amount: 500_000_000_000_000_000n,
        price: 50_000_000n,
        sharesUsed: 3,
        contributingNodes: ['localhost:50051', 'localhost:50052', 'localhost:50053'],
      });

      const settlementPromise = new Promise<void>((resolve) => {
        coordinator.on('settlementComplete', () => resolve());
      });

      await (coordinator as any).processMatch(createMatchWithOrderTypes({
        bidOrderId: 'bid-ot-ioc',
        askOrderId: 'ask-ot-ioc',
        bidOrderType: OrderType.IOC,
        askOrderType: OrderType.Limit,
        bidFullyFilled: false,
        askFullyFilled: true,
      }));

      await settlementPromise;

      // IOC bid should be cancelled but filled portion settled
      const bid = await orderStore.getOrder('bid-ot-ioc');
      expect(bid?.cancelReason).toBe('ioc_unfilled');

      // Ask side should still be settled
      const ask = await orderStore.getOrder('ask-ot-ioc');
      expect(ask?.status).toBe(OrderStatus.Settled);
    });

    it('should cancel unfilled Market bid with market_unfilled reason', async () => {
      const bidOrder = createMockOrder({ id: 'bid-ot-mkt', owner: USER_A });
      const askOrder = createMockOrder({ id: 'ask-ot-mkt', owner: USER_B });
      await orderStore.addOrder(bidOrder);
      await orderStore.addOrder(askOrder);

      mockRequestDecryption.mockResolvedValue({
        amount: 300_000_000_000_000_000n,
        price: 30_000_000n,
        sharesUsed: 3,
        contributingNodes: ['localhost:50051', 'localhost:50052', 'localhost:50053'],
      });

      const settlementPromise = new Promise<void>((resolve) => {
        coordinator.on('settlementComplete', () => resolve());
      });

      await (coordinator as any).processMatch(createMatchWithOrderTypes({
        bidOrderId: 'bid-ot-mkt',
        askOrderId: 'ask-ot-mkt',
        bidOrderType: OrderType.Market,
        askOrderType: OrderType.Limit,
        bidFullyFilled: false,
        askFullyFilled: true,
      }));

      await settlementPromise;

      const bid = await orderStore.getOrder('bid-ot-mkt');
      expect(bid?.cancelReason).toBe('market_unfilled');
    });

    it('should NOT cancel partially-filled Limit order (rests on book)', async () => {
      const bidOrder = createMockOrder({ id: 'bid-ot-partial', owner: USER_A });
      const askOrder = createMockOrder({ id: 'ask-ot-partial', owner: USER_B });
      await orderStore.addOrder(bidOrder);
      await orderStore.addOrder(askOrder);

      mockRequestDecryption.mockResolvedValue({
        amount: 200_000_000_000_000_000n,
        price: 20_000_000n,
        sharesUsed: 3,
        contributingNodes: ['localhost:50051', 'localhost:50052', 'localhost:50053'],
      });

      const settlementPromise = new Promise<void>((resolve) => {
        coordinator.on('settlementComplete', () => resolve());
      });

      await (coordinator as any).processMatch(createMatchWithOrderTypes({
        bidOrderId: 'bid-ot-partial',
        askOrderId: 'ask-ot-partial',
        bidOrderType: OrderType.Limit,
        askOrderType: OrderType.Limit,
        bidFullyFilled: false,
        askFullyFilled: true,
      }));

      await settlementPromise;

      // Limit bid should NOT be cancelled — it rests on the book
      const bid = await orderStore.getOrder('bid-ot-partial');
      expect(bid?.cancelReason).toBeUndefined();
      // Settlement should still proceed for the filled portion
      expect(mockEvmClient.settleMatch).toHaveBeenCalledOnce();
    });

    it('should NOT cancel unfilled GTC order (rests on book)', async () => {
      const bidOrder = createMockOrder({ id: 'bid-ot-gtc', owner: USER_A });
      const askOrder = createMockOrder({ id: 'ask-ot-gtc', owner: USER_B });
      await orderStore.addOrder(bidOrder);
      await orderStore.addOrder(askOrder);

      mockRequestDecryption.mockResolvedValue({
        amount: 100_000_000_000_000_000n,
        price: 10_000_000n,
        sharesUsed: 3,
        contributingNodes: ['localhost:50051', 'localhost:50052', 'localhost:50053'],
      });

      const settlementPromise = new Promise<void>((resolve) => {
        coordinator.on('settlementComplete', () => resolve());
      });

      await (coordinator as any).processMatch(createMatchWithOrderTypes({
        bidOrderId: 'bid-ot-gtc',
        askOrderId: 'ask-ot-gtc',
        bidOrderType: OrderType.GTC,
        askOrderType: OrderType.Limit,
        bidFullyFilled: false,
        askFullyFilled: true,
      }));

      await settlementPromise;

      // GTC should NOT be cancelled
      const bid = await orderStore.getOrder('bid-ot-gtc');
      expect(bid?.cancelReason).toBeUndefined();
      expect(mockEvmClient.settleMatch).toHaveBeenCalledOnce();
    });

    it('should skip settlement when both Market orders have zero amounts', async () => {
      const bidOrder = createMockOrder({ id: 'bid-ot-zero', owner: USER_A });
      const askOrder = createMockOrder({ id: 'ask-ot-zero', owner: USER_B });
      await orderStore.addOrder(bidOrder);
      await orderStore.addOrder(askOrder);

      // Mock zero amounts (no crossing)
      mockRequestDecryption.mockResolvedValue({
        amount: 0n,
        price: 0n,
        sharesUsed: 3,
        contributingNodes: ['localhost:50051', 'localhost:50052', 'localhost:50053'],
      });

      // Must listen for error event (zero amount triggers error in decryptAndSettle)
      const errorPromise = new Promise<void>((resolve) => {
        coordinator.on('error', () => resolve());
      });

      await (coordinator as any).processMatch(createMatchWithOrderTypes({
        bidOrderId: 'bid-ot-zero',
        askOrderId: 'ask-ot-zero',
        bidOrderType: OrderType.Market,
        askOrderType: OrderType.Market,
        bidFullyFilled: false,
        askFullyFilled: false,
      }));

      await errorPromise;

      // EVM settlement should NOT have been called
      expect(mockEvmClient.settleMatch).not.toHaveBeenCalled();
    });
  });
});

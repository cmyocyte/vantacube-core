/**
 * FHE Coordinator Tests
 *
 * Tests for epoch validation and order grouping logic.
 * Note: These tests mock external dependencies (gRPC, EVM, etc.)
 */

import { describe, it, expect, beforeEach, vi, afterEach } from 'vitest';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { FheCoordinator, FheCoordinatorConfig } from '../fhe-coordinator.js';
import { EncryptedOrderStore } from '../encrypted-store.js';
import { MEVLedger } from '../mev-ledger.js';
import { EvmClient } from '../evm-client.js';
import { EncryptedOrder, OrderStatus, FheNetworkKey } from '../types.js';
import { KeyRotationManager, initKeyRotation } from '../key-rotation.js';

// Mock the key rotation manager module
vi.mock('../key-rotation.js', async () => {
  const actual = await vi.importActual('../key-rotation.js');

  // Create a mock manager with controllable state
  class MockKeyRotationManager {
    private state = {
      status: 'stable' as const,
      currentEpoch: 1,
      currentKey: null as FheNetworkKey | null,
      nextKey: null as FheNetworkKey | null,
      previousKey: null as FheNetworkKey | null,
      rotationStartedAt: null,
      lastCeremonyAt: null,
      pendingOrders: new Map<number, number>(),
    };

    private gracePeriodMs = 60 * 60 * 1000; // 1 hour

    getState() {
      return { ...this.state };
    }

    getCurrentKey() {
      return this.state.currentKey;
    }

    getKeyForEpoch(epoch: number): FheNetworkKey | null {
      if (this.state.currentKey?.epoch === epoch) {
        return this.state.currentKey;
      }
      if (this.state.previousKey?.epoch === epoch) {
        const gracePeriodEnd = (this.state.previousKey.expiresAt || 0) + this.gracePeriodMs;
        if (Date.now() < gracePeriodEnd) {
          return this.state.previousKey;
        }
      }
      if (this.state.nextKey?.epoch === epoch) {
        return this.state.nextKey;
      }
      return null;
    }

    setCurrentKey(key: FheNetworkKey | null) {
      if (key && this.state.currentKey && this.state.currentKey.epoch !== key.epoch) {
        this.state.previousKey = this.state.currentKey;
      }
      this.state.currentKey = key;
      if (key) {
        this.state.currentEpoch = key.epoch;
      }
    }

    setPreviousKey(key: FheNetworkKey | null) {
      this.state.previousKey = key;
    }

    setNextKey(key: FheNetworkKey | null) {
      this.state.nextKey = key;
    }

    setCurrentEpoch(epoch: number) {
      this.state.currentEpoch = epoch;
    }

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

// Helper to create a mock order
function createMockOrder(overrides: Partial<EncryptedOrder> = {}): EncryptedOrder {
  return {
    id: `order-${Date.now()}-${Math.random().toString(36).slice(2)}`,
    ciphertextList: Buffer.from('mock-ciphertext'),
    ciphertextSize: 256,
    inputMint: '0x1111111111111111111111111111111111111111',
    outputMint: '0x2222222222222222222222222222222222222222',
    owner: privateKeyToAccount(generatePrivateKey()).address,
    commitment: Buffer.alloc(32),
    encryptionEpoch: 1,
    nonce: Date.now(),
    expiresAt: Date.now() + 60 * 60 * 1000,
    status: OrderStatus.Pending,
    createdAt: Date.now(),
    ...overrides,
  };
}

// Helper to create a test key
function createTestKey(epoch: number, expiresIn: number = 7 * 24 * 60 * 60 * 1000): FheNetworkKey {
  return {
    epoch,
    publicKey: Buffer.alloc(256),
    evaluationKeyHash: Buffer.alloc(32),
    threshold: 3,
    totalHolders: 5,
    keyHolders: ['node-1', 'node-2', 'node-3'],
    createdAt: Date.now(),
    expiresAt: Date.now() + expiresIn,
  };
}

describe('FheCoordinator', () => {
  let coordinator: FheCoordinator;
  let orderStore: EncryptedOrderStore;
  let mockKeyRotationManager: any;

  const testConfig: FheCoordinatorConfig = {
    coprocessorUrl: 'localhost:50051',
    batchIntervalMs: 500,
    minBatchSize: 1,
    maxBatchSize: 100,
    thresholdNodes: [],
    decryptionThreshold: 3,
  };

  beforeEach(async () => {
    // Reset mock manager
    const keyRotationModule = await import('../key-rotation.js');
    mockKeyRotationManager = (keyRotationModule as any).__mockManager;
    mockKeyRotationManager.setCurrentEpoch(1);
    mockKeyRotationManager.setCurrentKey(createTestKey(1));
    mockKeyRotationManager.setPreviousKey(null);
    mockKeyRotationManager.setNextKey(null);

    orderStore = new EncryptedOrderStore({ usePostgres: false });

    // Create coordinator with mocked dependencies
    const mockEvmClient = {} as EvmClient;
    const mockMevLedger = {
      recordBatch: vi.fn(),
    } as unknown as MEVLedger;

    coordinator = new FheCoordinator(
      testConfig,
      mockEvmClient,
      orderStore,
      mockMevLedger
    );
  });

  afterEach(() => {
    coordinator.stopBatchProcessor();
    coordinator.stopSettlementMonitor();
  });

  describe('validateOrderEpoch', () => {
    it('should accept current epoch', () => {
      mockKeyRotationManager.setCurrentEpoch(5);
      mockKeyRotationManager.setCurrentKey(createTestKey(5));

      const result = coordinator.validateOrderEpoch(5);
      expect(result.valid).toBe(true);
    });

    it('should accept previous epoch within grace period', () => {
      const previousKey = createTestKey(4, 1000); // Expires in 1 second
      mockKeyRotationManager.setCurrentEpoch(5);
      mockKeyRotationManager.setCurrentKey(createTestKey(5));
      mockKeyRotationManager.setPreviousKey(previousKey);

      const result = coordinator.validateOrderEpoch(4);
      expect(result.valid).toBe(true);
    });

    it('should reject previous epoch after grace period', () => {
      const expiredKey = createTestKey(4, -2 * 60 * 60 * 1000); // Expired 2 hours ago
      mockKeyRotationManager.setCurrentEpoch(5);
      mockKeyRotationManager.setCurrentKey(createTestKey(5));
      mockKeyRotationManager.setPreviousKey(expiredKey);

      const result = coordinator.validateOrderEpoch(4);
      expect(result.valid).toBe(false);
      expect(result.reason).toContain('grace period');
    });

    it('should accept next epoch during rotation', () => {
      const nextKey = createTestKey(6);
      mockKeyRotationManager.setCurrentEpoch(5);
      mockKeyRotationManager.setCurrentKey(createTestKey(5));
      mockKeyRotationManager.setNextKey(nextKey);

      const result = coordinator.validateOrderEpoch(6);
      expect(result.valid).toBe(true);
    });

    it('should reject unknown epoch', () => {
      mockKeyRotationManager.setCurrentEpoch(5);
      mockKeyRotationManager.setCurrentKey(createTestKey(5));

      const result = coordinator.validateOrderEpoch(999);
      expect(result.valid).toBe(false);
      expect(result.reason).toContain('Invalid epoch');
    });

    it('should reject epoch 0', () => {
      mockKeyRotationManager.setCurrentEpoch(1);
      mockKeyRotationManager.setCurrentKey(createTestKey(1));

      const result = coordinator.validateOrderEpoch(0);
      expect(result.valid).toBe(false);
    });
  });

  describe('getValidMatchingEpochs', () => {
    it('should return current epoch', () => {
      mockKeyRotationManager.setCurrentEpoch(5);
      mockKeyRotationManager.setCurrentKey(createTestKey(5));

      const epochs = coordinator.getValidMatchingEpochs();
      expect(epochs).toContain(5);
    });

    it('should include previous epoch if in grace period', () => {
      const previousKey = createTestKey(4, 1000);
      mockKeyRotationManager.setCurrentEpoch(5);
      mockKeyRotationManager.setCurrentKey(createTestKey(5));
      mockKeyRotationManager.setPreviousKey(previousKey);

      const epochs = coordinator.getValidMatchingEpochs();
      expect(epochs).toContain(4);
      expect(epochs).toContain(5);
    });

    it('should not include previous epoch after grace period', () => {
      const expiredKey = createTestKey(4, -2 * 60 * 60 * 1000);
      mockKeyRotationManager.setCurrentEpoch(5);
      mockKeyRotationManager.setCurrentKey(createTestKey(5));
      mockKeyRotationManager.setPreviousKey(expiredKey);

      const epochs = coordinator.getValidMatchingEpochs();
      expect(epochs).not.toContain(4);
      expect(epochs).toContain(5);
    });

    it('should return empty array if no current epoch', () => {
      mockKeyRotationManager.setCurrentEpoch(0);
      mockKeyRotationManager.setCurrentKey(null as any);

      const epochs = coordinator.getValidMatchingEpochs();
      expect(epochs).toEqual([]);
    });
  });

  describe('order grouping', () => {
    it('should group orders by pair and epoch', async () => {
      const hype = '0x0000000000000000000000000000000000000000';
      const usdc = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
      const usdt = '0xdAC17F958D2ee523a2206206994597C13D831ec7';

      // Add orders with different pairs and epochs
      await orderStore.addOrder(createMockOrder({
        inputMint: hype,
        outputMint: usdc,
        encryptionEpoch: 1,
      }));
      await orderStore.addOrder(createMockOrder({
        inputMint: hype,
        outputMint: usdc,
        encryptionEpoch: 1,
      }));
      await orderStore.addOrder(createMockOrder({
        inputMint: hype,
        outputMint: usdc,
        encryptionEpoch: 2,
      }));
      await orderStore.addOrder(createMockOrder({
        inputMint: hype,
        outputMint: usdt,
        encryptionEpoch: 1,
      }));

      // Verify the store indexes correctly
      const epoch1Orders = orderStore.getPendingOrdersByEpoch(1);
      const epoch2Orders = orderStore.getPendingOrdersByEpoch(2);

      expect(epoch1Orders.length).toBe(3);
      expect(epoch2Orders.length).toBe(1);

      const hypeUsdcEpoch1 = orderStore.getOrdersForPairByEpoch(hype, usdc, 1);
      const hypeUsdcEpoch2 = orderStore.getOrdersForPairByEpoch(hype, usdc, 2);

      expect(hypeUsdcEpoch1.length).toBe(2);
      expect(hypeUsdcEpoch2.length).toBe(1);
    });
  });

  describe('coprocessor connection', () => {
    it('should report not connected initially', () => {
      expect(coordinator.isCoprocessorConnected()).toBe(false);
    });
  });

  describe('pending settlements', () => {
    it('should return empty map initially', () => {
      const settlements = coordinator.getPendingSettlements();
      expect(settlements.size).toBe(0);
    });
  });

  describe('batch processor', () => {
    it('should start and stop batch processor', () => {
      coordinator.startBatchProcessor();
      // Starting twice should be idempotent
      coordinator.startBatchProcessor();

      coordinator.stopBatchProcessor();
      // Stopping twice should be idempotent
      coordinator.stopBatchProcessor();
    });
  });

  describe('settlement monitor', () => {
    it('should start and stop settlement monitor', () => {
      coordinator.startSettlementMonitor();
      // Starting twice should be idempotent
      coordinator.startSettlementMonitor();

      coordinator.stopSettlementMonitor();
      // Stopping twice should be idempotent
      coordinator.stopSettlementMonitor();
    });
  });
});

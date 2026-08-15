/**
 * Key Rotation Module Tests
 *
 * Tests for key rotation state management and epoch handling.
 */

import { describe, it, expect, beforeEach, vi, afterEach } from 'vitest';
import { KeyRotationManager, KeyRotationConfig } from '../key-rotation.js';
import { FheNetworkKey } from '../types.js';

// Helper to create a test key
function createTestKey(epoch: number, expiresIn: number = 7 * 24 * 60 * 60 * 1000): FheNetworkKey {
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

describe('KeyRotationManager', () => {
  let manager: KeyRotationManager;
  const testConfig: Partial<KeyRotationConfig> = {
    keyValidityMs: 7 * 24 * 60 * 60 * 1000, // 7 days
    rotationLeadTimeMs: 24 * 60 * 60 * 1000, // 1 day
    gracePeriodMs: 60 * 60 * 1000, // 1 hour
    generationThreshold: 3,
    totalKeyHolders: 5,
    coprocessorEndpoints: [],
  };

  beforeEach(() => {
    manager = new KeyRotationManager(testConfig);
  });

  afterEach(() => {
    manager.stopMonitor();
  });

  describe('initialization', () => {
    it('should initialize with stable status', () => {
      const state = manager.getState();
      expect(state.status).toBe('stable');
    });

    it('should initialize with epoch 0', () => {
      const state = manager.getState();
      expect(state.currentEpoch).toBe(0);
    });

    it('should have no current key initially', () => {
      expect(manager.getCurrentKey()).toBeNull();
    });
  });

  describe('setCurrentKey', () => {
    it('should set the current key and epoch', () => {
      const key = createTestKey(1);
      manager.setCurrentKey(key);

      const state = manager.getState();
      expect(state.currentEpoch).toBe(1);
      expect(state.currentKey).toEqual(key);
    });

    it('should move old key to previousKey when setting new key', () => {
      const key1 = createTestKey(1);
      const key2 = createTestKey(2);

      manager.setCurrentKey(key1);
      manager.setCurrentKey(key2);

      const state = manager.getState();
      expect(state.currentKey?.epoch).toBe(2);
      expect(state.previousKey?.epoch).toBe(1);
    });

    it('should not move to previousKey if same epoch', () => {
      const key1 = createTestKey(1);
      const key1Updated = createTestKey(1);

      manager.setCurrentKey(key1);
      manager.setCurrentKey(key1Updated);

      const state = manager.getState();
      expect(state.currentKey).toEqual(key1Updated);
      expect(state.previousKey).toBeNull();
    });

    it('should set status to stable', () => {
      const key = createTestKey(1);
      manager.setCurrentKey(key);

      expect(manager.getState().status).toBe('stable');
    });
  });

  describe('getKeyForEpoch', () => {
    it('should return current key for current epoch', () => {
      const key = createTestKey(1);
      manager.setCurrentKey(key);

      const retrieved = manager.getKeyForEpoch(1);
      expect(retrieved).toEqual(key);
    });

    it('should return previous key if within grace period', () => {
      const key1 = createTestKey(1, 1000); // Expires in 1 second
      const key2 = createTestKey(2);

      manager.setCurrentKey(key1);
      manager.setCurrentKey(key2);

      // Grace period is 1 hour, so key1 should still be valid
      const retrieved = manager.getKeyForEpoch(1);
      expect(retrieved?.epoch).toBe(1);
    });

    it('should return null for previous key after grace period', () => {
      // Set a key that's already well past expiry
      const expiredKey = createTestKey(1, -2 * 60 * 60 * 1000); // Expired 2 hours ago
      const currentKey = createTestKey(2);

      manager.setCurrentKey(expiredKey);
      manager.setCurrentKey(currentKey);

      const retrieved = manager.getKeyForEpoch(1);
      expect(retrieved).toBeNull();
    });

    it('should return nextKey if it exists', () => {
      const key1 = createTestKey(1);
      manager.setCurrentKey(key1);

      // Manually set nextKey (normally done during ceremony)
      const state = manager.getState();
      const nextKey = createTestKey(2);
      (manager as any).state.nextKey = nextKey;

      const retrieved = manager.getKeyForEpoch(2);
      expect(retrieved?.epoch).toBe(2);
    });

    it('should return null for unknown epoch', () => {
      const key = createTestKey(1);
      manager.setCurrentKey(key);

      const retrieved = manager.getKeyForEpoch(999);
      expect(retrieved).toBeNull();
    });
  });

  describe('pending orders tracking', () => {
    it('should record order epoch', () => {
      manager.recordOrderEpoch(1);
      manager.recordOrderEpoch(1);
      manager.recordOrderEpoch(2);

      const state = manager.getState();
      expect(state.pendingOrders.get(1)).toBe(2);
      expect(state.pendingOrders.get(2)).toBe(1);
    });

    it('should decrement on settle', () => {
      manager.recordOrderEpoch(1);
      manager.recordOrderEpoch(1);
      manager.settleOrderEpoch(1);

      const state = manager.getState();
      expect(state.pendingOrders.get(1)).toBe(1);
    });

    it('should remove epoch from map when count reaches zero', () => {
      manager.recordOrderEpoch(1);
      manager.settleOrderEpoch(1);

      const state = manager.getState();
      expect(state.pendingOrders.has(1)).toBe(false);
    });

    it('should handle settle on empty count gracefully', () => {
      manager.settleOrderEpoch(999);
      // Should not throw
      expect(manager.getState().pendingOrders.has(999)).toBe(false);
    });
  });

  describe('participant management', () => {
    it('should register participants', () => {
      manager.registerParticipant('node-1', 'localhost:50051');
      manager.registerParticipant('node-2', 'localhost:50052');

      const status = manager.getCeremonyStatus();
      expect(status.participants).toBe(2);
    });

    it('should not duplicate participants', () => {
      manager.registerParticipant('node-1', 'localhost:50051');
      manager.registerParticipant('node-1', 'localhost:50051');

      const status = manager.getCeremonyStatus();
      expect(status.participants).toBe(1);
    });

    it('should track heartbeats', () => {
      manager.registerParticipant('node-1', 'localhost:50051');

      // Update heartbeat
      manager.updateParticipantHeartbeat('node-1');

      const status = manager.getCeremonyStatus();
      expect(status.readyNodes).toBe(1);
    });

    it('should count only recent heartbeats as ready', () => {
      // Register participant with old heartbeat (manually)
      (manager as any).participants.set('node-old', {
        nodeId: 'node-old',
        endpoint: 'localhost:50051',
        publicKeyShare: null,
        readyForCeremony: true,
        lastHeartbeat: Date.now() - 120000, // 2 minutes ago (stale)
      });

      const status = manager.getCeremonyStatus();
      expect(status.readyNodes).toBe(0);
    });
  });

  describe('getCeremonyStatus', () => {
    it('should return current status and threshold', () => {
      const status = manager.getCeremonyStatus();

      expect(status.status).toBe('stable');
      expect(status.threshold).toBe(3);
      expect(status.participants).toBe(0);
      expect(status.readyNodes).toBe(0);
    });
  });

  describe('getMetrics', () => {
    it('should return metrics', () => {
      const key = createTestKey(1);
      manager.setCurrentKey(key);
      manager.registerParticipant('node-1', 'localhost:50051');
      manager.recordOrderEpoch(1);

      const metrics = manager.getMetrics();

      expect(metrics.currentEpoch).toBe(1);
      expect(metrics.status).toBe('stable');
      expect(metrics.keyExpiresIn).toBeGreaterThan(0);
      expect(metrics.participantCount).toBe(1);
      expect(metrics.pendingOrdersByEpoch[1]).toBe(1);
    });

    it('should return 0 keyExpiresIn when no key', () => {
      const metrics = manager.getMetrics();
      expect(metrics.keyExpiresIn).toBe(0);
    });
  });

  describe('events', () => {
    it('should emit rotation:started event', async () => {
      const key = createTestKey(1);
      manager.setCurrentKey(key);

      // Register enough participants for ceremony
      for (let i = 1; i <= 3; i++) {
        manager.registerParticipant(`node-${i}`, `localhost:5005${i}`);
      }

      const eventPromise = new Promise<void>((resolve) => {
        manager.on('rotation:started', (data) => {
          expect(data.fromEpoch).toBe(1);
          expect(data.toEpoch).toBe(2);
          resolve();
        });
      });

      // Trigger rotation (will fail due to no coprocessor, but event fires)
      manager.initiateRotation().catch(() => {});

      await eventPromise;
    });
  });

  describe('monitor', () => {
    it('should start and stop monitor', () => {
      manager.startMonitor();
      // Starting twice should be idempotent
      manager.startMonitor();

      manager.stopMonitor();
      // Stopping twice should be idempotent
      manager.stopMonitor();
    });
  });

  describe('M8: Evaluation Key Hash', () => {
    it('should derive hash from real evaluation key', async () => {
      // Mock coprocessor client
      const mockEvaluationKey = Buffer.from('test-evaluation-key-data-12345');
      const mockClient = {
        getEvaluationKey: vi.fn((req, callback) => {
          callback(null, {
            evaluation_key: mockEvaluationKey,
            epoch: 1,
          });
        }),
      };

      // Create manager with mock coprocessor endpoint
      const managerWithCoprocessor = new KeyRotationManager({
        ...testConfig,
        coprocessorEndpoints: ['localhost:50051'],
      });

      // Inject mock client
      (managerWithCoprocessor as any).getClient = () => mockClient;

      // Call private method via type assertion
      const hash = await (managerWithCoprocessor as any).getEvaluationKeyHash();

      // Verify hash is NOT placeholder
      expect(hash).not.toEqual(Buffer.alloc(32));

      // Verify hash is SHA256 of evaluation key
      const crypto = require('crypto');
      const expectedHash = crypto.createHash('sha256')
        .update(mockEvaluationKey)
        .digest();
      expect(hash).toEqual(expectedHash);

      // Verify RPC was called
      expect(mockClient.getEvaluationKey).toHaveBeenCalled();
    });

    it('should try multiple coprocessor endpoints on failure', async () => {
      const mockEvaluationKey = Buffer.from('test-evaluation-key');

      // First endpoint fails, second succeeds
      const mockClient1 = {
        getEvaluationKey: vi.fn((req, callback) => {
          callback(new Error('Connection refused'), null);
        }),
      };
      const mockClient2 = {
        getEvaluationKey: vi.fn((req, callback) => {
          callback(null, {
            evaluation_key: mockEvaluationKey,
            epoch: 1,
          });
        }),
      };

      const managerWithCoprocessor = new KeyRotationManager({
        ...testConfig,
        coprocessorEndpoints: ['localhost:50051', 'localhost:50052'],
      });

      let callCount = 0;
      (managerWithCoprocessor as any).getClient = () => {
        callCount++;
        return callCount === 1 ? mockClient1 : mockClient2;
      };

      const hash = await (managerWithCoprocessor as any).getEvaluationKeyHash();

      // Should have gotten valid hash from second endpoint
      expect(hash).not.toEqual(Buffer.alloc(32));

      // Verify both endpoints were tried
      expect(mockClient1.getEvaluationKey).toHaveBeenCalled();
      expect(mockClient2.getEvaluationKey).toHaveBeenCalled();
    });

    it('should fall back to placeholder if no coprocessor available', async () => {
      // Manager with no endpoints
      const managerNoCoprocessor = new KeyRotationManager({
        ...testConfig,
        coprocessorEndpoints: [],
      });

      const hash = await (managerNoCoprocessor as any).getEvaluationKeyHash();

      // Should return placeholder
      expect(hash).toEqual(Buffer.alloc(32));
    });

    it('should fall back to placeholder if all endpoints fail', async () => {
      const mockClient = {
        getEvaluationKey: vi.fn((req, callback) => {
          callback(new Error('Service unavailable'), null);
        }),
      };

      const managerWithCoprocessor = new KeyRotationManager({
        ...testConfig,
        coprocessorEndpoints: ['localhost:50051'],
      });

      (managerWithCoprocessor as any).getClient = () => mockClient;

      const hash = await (managerWithCoprocessor as any).getEvaluationKeyHash();

      // Should fall back to placeholder
      expect(hash).toEqual(Buffer.alloc(32));
    });

    it('should hash deterministically for same evaluation key', async () => {
      const mockEvaluationKey = Buffer.from('consistent-key-data');
      const mockClient = {
        getEvaluationKey: vi.fn((req, callback) => {
          callback(null, {
            evaluation_key: mockEvaluationKey,
            epoch: 1,
          });
        }),
      };

      const managerWithCoprocessor = new KeyRotationManager({
        ...testConfig,
        coprocessorEndpoints: ['localhost:50051'],
      });

      (managerWithCoprocessor as any).getClient = () => mockClient;

      // Call twice
      const hash1 = await (managerWithCoprocessor as any).getEvaluationKeyHash();
      const hash2 = await (managerWithCoprocessor as any).getEvaluationKeyHash();

      // Hashes should be identical
      expect(hash1).toEqual(hash2);
    });

    it('should produce different hashes for different evaluation keys', async () => {
      const mockKey1 = Buffer.from('evaluation-key-1');
      const mockKey2 = Buffer.from('evaluation-key-2');

      const mockClient1 = {
        getEvaluationKey: vi.fn((req, callback) => {
          callback(null, {
            evaluation_key: mockKey1,
            epoch: 1,
          });
        }),
      };

      const mockClient2 = {
        getEvaluationKey: vi.fn((req, callback) => {
          callback(null, {
            evaluation_key: mockKey2,
            epoch: 2,
          });
        }),
      };

      const manager1 = new KeyRotationManager({
        ...testConfig,
        coprocessorEndpoints: ['localhost:50051'],
      });
      (manager1 as any).getClient = () => mockClient1;

      const manager2 = new KeyRotationManager({
        ...testConfig,
        coprocessorEndpoints: ['localhost:50051'],
      });
      (manager2 as any).getClient = () => mockClient2;

      const hash1 = await (manager1 as any).getEvaluationKeyHash();
      const hash2 = await (manager2 as any).getEvaluationKeyHash();

      // Hashes should be different
      expect(hash1).not.toEqual(hash2);
    });
  });
});

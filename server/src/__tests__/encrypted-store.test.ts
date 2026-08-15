/**
 * Encrypted Order Store Tests
 *
 * Tests for in-memory order storage, indexing, and epoch filtering.
 */

import { describe, it, expect, beforeEach } from 'vitest';
import { EncryptedOrderStore } from '../encrypted-store.js';
import { EncryptedOrder, OrderStatus } from '../types.js';

// Helper to create a mock encrypted order
function createMockOrder(overrides: Partial<EncryptedOrder> = {}): EncryptedOrder {
  return {
    id: `order-${Date.now()}-${Math.random().toString(36).slice(2)}`,
    ciphertextList: Buffer.from('mock-ciphertext'),
    ciphertextSize: 256,
    inputMint: '0x0000000000000000000000000000000000000000', // HYPE (native)
    outputMint: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', // USDC
    owner: '0x0000000000000000000000000000000000000001',
    commitment: Buffer.alloc(32),
    encryptionEpoch: 1,
    nonce: Date.now(),
    expiresAt: Date.now() + 60 * 60 * 1000, // 1 hour from now
    status: OrderStatus.Pending,
    createdAt: Date.now(),
    ...overrides,
  };
}

describe('EncryptedOrderStore', () => {
  let store: EncryptedOrderStore;

  beforeEach(() => {
    // Create a fresh store for each test (in-memory mode)
    store = new EncryptedOrderStore({ usePostgres: false });
  });

  describe('addOrder', () => {
    it('should add an order and return its ID', async () => {
      const order = createMockOrder();
      const orderId = await store.addOrder(order);

      expect(orderId).toBe(order.id);
    });

    it('should store the order retrievable by ID', async () => {
      const order = createMockOrder();
      await store.addOrder(order);

      const retrieved = await store.getOrder(order.id);
      expect(retrieved).toBeDefined();
      expect(retrieved?.id).toBe(order.id);
      expect(retrieved?.owner).toBe(order.owner);
    });

    it('should increment pending count', async () => {
      const initialCount = store.getPendingCount();

      await store.addOrder(createMockOrder());
      await store.addOrder(createMockOrder());

      expect(store.getPendingCount()).toBe(initialCount + 2);
    });
  });

  describe('getOrder', () => {
    it('should return undefined for non-existent order', async () => {
      const order = await store.getOrder('non-existent-id');
      expect(order).toBeUndefined();
    });
  });

  describe('getOrdersForPair', () => {
    it('should return orders matching the trading pair', async () => {
      const sol = '0x0000000000000000000000000000000000000000';
      const usdc = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';

      await store.addOrder(createMockOrder({ inputMint: sol, outputMint: usdc }));
      await store.addOrder(createMockOrder({ inputMint: sol, outputMint: usdc }));
      await store.addOrder(createMockOrder({
        inputMint: '0xdAC17F958D2ee523a2206206994597C13D831ec7',
        outputMint: usdc,
      }));

      const orders = store.getOrdersForPair(sol, usdc);
      expect(orders.length).toBe(2);
    });

    it('should only return pending orders', async () => {
      const sol = '0x0000000000000000000000000000000000000000';
      const usdc = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';

      const order1 = createMockOrder({ inputMint: sol, outputMint: usdc });
      const order2 = createMockOrder({ inputMint: sol, outputMint: usdc });

      await store.addOrder(order1);
      await store.addOrder(order2);

      // Mark one as matched
      await store.updateOrderStatus(order1.id, OrderStatus.Matched);

      const orders = store.getOrdersForPair(sol, usdc);
      expect(orders.length).toBe(1);
      expect(orders[0].id).toBe(order2.id);
    });

    it('should filter out expired orders', async () => {
      const sol = '0x0000000000000000000000000000000000000000';
      const usdc = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';

      // Create an expired order
      await store.addOrder(createMockOrder({
        inputMint: sol,
        outputMint: usdc,
        expiresAt: Date.now() - 1000, // Already expired
      }));

      // Create a valid order
      await store.addOrder(createMockOrder({
        inputMint: sol,
        outputMint: usdc,
      }));

      const orders = store.getOrdersForPair(sol, usdc);
      expect(orders.length).toBe(1);
    });
  });

  describe('getPendingOrdersByEpoch', () => {
    it('should return only orders with matching epoch', async () => {
      await store.addOrder(createMockOrder({ encryptionEpoch: 1 }));
      await store.addOrder(createMockOrder({ encryptionEpoch: 1 }));
      await store.addOrder(createMockOrder({ encryptionEpoch: 2 }));

      const epoch1Orders = store.getPendingOrdersByEpoch(1);
      const epoch2Orders = store.getPendingOrdersByEpoch(2);

      expect(epoch1Orders.length).toBe(2);
      expect(epoch2Orders.length).toBe(1);
    });

    it('should return empty array for non-existent epoch', () => {
      const orders = store.getPendingOrdersByEpoch(999);
      expect(orders).toEqual([]);
    });

    it('should not include non-pending orders', async () => {
      const order = createMockOrder({ encryptionEpoch: 1 });
      await store.addOrder(order);
      await store.updateOrderStatus(order.id, OrderStatus.Matched);

      const orders = store.getPendingOrdersByEpoch(1);
      expect(orders.length).toBe(0);
    });
  });

  describe('getOrdersForPairByEpoch', () => {
    it('should filter by both pair and epoch', async () => {
      const sol = '0x0000000000000000000000000000000000000000';
      const usdc = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
      const bonk = '0xdAC17F958D2ee523a2206206994597C13D831ec7';

      // SOL/USDC epoch 1
      await store.addOrder(createMockOrder({ inputMint: sol, outputMint: usdc, encryptionEpoch: 1 }));
      await store.addOrder(createMockOrder({ inputMint: sol, outputMint: usdc, encryptionEpoch: 1 }));

      // SOL/USDC epoch 2
      await store.addOrder(createMockOrder({ inputMint: sol, outputMint: usdc, encryptionEpoch: 2 }));

      // SOL/BONK epoch 1
      await store.addOrder(createMockOrder({ inputMint: sol, outputMint: bonk, encryptionEpoch: 1 }));

      const solUsdcEpoch1 = store.getOrdersForPairByEpoch(sol, usdc, 1);
      const solUsdcEpoch2 = store.getOrdersForPairByEpoch(sol, usdc, 2);
      const solBonkEpoch1 = store.getOrdersForPairByEpoch(sol, bonk, 1);

      expect(solUsdcEpoch1.length).toBe(2);
      expect(solUsdcEpoch2.length).toBe(1);
      expect(solBonkEpoch1.length).toBe(1);
    });
  });

  describe('getOrderCountByEpoch', () => {
    it('should return correct count for each epoch', async () => {
      await store.addOrder(createMockOrder({ encryptionEpoch: 1 }));
      await store.addOrder(createMockOrder({ encryptionEpoch: 1 }));
      await store.addOrder(createMockOrder({ encryptionEpoch: 2 }));

      expect(store.getOrderCountByEpoch(1)).toBe(2);
      expect(store.getOrderCountByEpoch(2)).toBe(1);
      expect(store.getOrderCountByEpoch(3)).toBe(0);
    });
  });

  describe('updateOrderStatus', () => {
    it('should update order status', async () => {
      const order = createMockOrder();
      await store.addOrder(order);

      await store.updateOrderStatus(order.id, OrderStatus.Matched);

      const updated = await store.getOrder(order.id);
      expect(updated?.status).toBe(OrderStatus.Matched);
    });

    it('should set matchedAt timestamp when matched', async () => {
      const order = createMockOrder();
      await store.addOrder(order);

      const beforeMatch = Date.now();
      await store.updateOrderStatus(order.id, OrderStatus.Matched);

      const updated = await store.getOrder(order.id);
      expect(updated?.matchedAt).toBeDefined();
      expect(updated?.matchedAt).toBeGreaterThanOrEqual(beforeMatch);
    });

    it('should set settledAt and txHash when settled', async () => {
      const order = createMockOrder();
      await store.addOrder(order);

      const txSig = 'mock-tx-signature-123';
      await store.updateOrderStatus(order.id, OrderStatus.Settled, txSig);

      const updated = await store.getOrder(order.id);
      expect(updated?.status).toBe(OrderStatus.Settled);
      expect(updated?.settledAt).toBeDefined();
      expect(updated?.txHash).toBe(txSig);
    });

    it('should throw for non-existent order', async () => {
      await expect(
        store.updateOrderStatus('non-existent', OrderStatus.Matched)
      ).rejects.toThrow('not found');
    });
  });

  describe('cancelOrder', () => {
    it('should set status to Cancelled', async () => {
      const order = createMockOrder();
      await store.addOrder(order);

      await store.cancelOrder(order.id);

      const updated = await store.getOrder(order.id);
      expect(updated?.status).toBe(OrderStatus.Cancelled);
    });
  });

  describe('getOrdersByOwner', () => {
    it('should return all orders for an owner', async () => {
      const owner1 = '0x0000000000000000000000000000000000000001';
      const owner2 = '0x0000000000000000000000000000000000000002';

      await store.addOrder(createMockOrder({ owner: owner1 }));
      await store.addOrder(createMockOrder({ owner: owner1 }));
      await store.addOrder(createMockOrder({ owner: owner2 }));

      const owner1Orders = await store.getOrdersByOwner(owner1);
      const owner2Orders = await store.getOrdersByOwner(owner2);

      expect(owner1Orders.length).toBe(2);
      expect(owner2Orders.length).toBe(1);
    });

    it('should return orders sorted by createdAt descending', async () => {
      const owner = '0x0000000000000000000000000000000000000001';

      const order1 = createMockOrder({ owner, createdAt: 1000 });
      const order2 = createMockOrder({ owner, createdAt: 3000 });
      const order3 = createMockOrder({ owner, createdAt: 2000 });

      await store.addOrder(order1);
      await store.addOrder(order2);
      await store.addOrder(order3);

      const orders = await store.getOrdersByOwner(owner);
      expect(orders[0].createdAt).toBe(3000);
      expect(orders[1].createdAt).toBe(2000);
      expect(orders[2].createdAt).toBe(1000);
    });
  });

  describe('getStats', () => {
    it('should return accurate statistics', async () => {
      const order1 = createMockOrder();
      const order2 = createMockOrder();

      await store.addOrder(order1);
      await store.addOrder(order2);
      await store.updateOrderStatus(order1.id, OrderStatus.Matched);
      await store.updateOrderStatus(order1.id, OrderStatus.Settled, 'tx-sig');

      const stats = store.getStats();
      expect(stats.totalSubmitted).toBe(2);
      expect(stats.totalMatched).toBe(1);
      expect(stats.totalSettled).toBe(1);
      expect(stats.pendingOrders).toBe(1);
    });
  });

  describe('verifyCommitment', () => {
    it('should return false for empty commitment', async () => {
      const order = createMockOrder({ commitment: Buffer.alloc(0) });
      const result = await store.verifyCommitment(order);
      expect(result).toBe(false);
    });

    it('should return true for valid 32-byte commitment', async () => {
      const order = createMockOrder({ commitment: Buffer.alloc(32, 1) });
      const result = await store.verifyCommitment(order);
      expect(result).toBe(true);
    });

    it('should return false for invalid commitment length', async () => {
      const order = createMockOrder({ commitment: Buffer.alloc(16) });
      const result = await store.verifyCommitment(order);
      expect(result).toBe(false);
    });
  });
});

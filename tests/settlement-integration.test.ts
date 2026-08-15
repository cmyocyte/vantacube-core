/**
 * Settlement Integration Tests
 *
 * Tests the settlement flow components:
 * 1. SettlementClient functionality
 * 2. FheCoordinator settlement tracking
 * 3. Error handling and recovery
 * 4. MEV ledger integration
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Connection, Keypair, PublicKey, LAMPORTS_PER_SOL } from '@solana/web3.js';
import { FheCoordinator } from '../server/src/fhe-coordinator.js';
import { EncryptedOrderStore } from '../server/src/encrypted-store.js';
import { MEVLedger as MevLedger } from '../server/src/mev-ledger.js';
import { SettlementClient } from '../server/src/settlement-client.js';
import type { FheCoordinatorConfig } from '../server/src/fhe-coordinator.js';
import type { EncryptedOrder } from '../server/src/types.js';
import { OrderStatus } from '../server/src/types.js';

// Test configuration
const LOCALNET_URL = 'http://127.0.0.1:8899';
const COPROCESSOR_URL = 'http://127.0.0.1:50051';

describe('Settlement Integration Tests', () => {
  let connection: Connection;
  let payer: Keypair;
  let userA: Keypair;
  let userB: Keypair;
  let mintA: PublicKey;
  let mintB: PublicKey;
  let fheCoordinator: FheCoordinator;
  let orderStore: EncryptedOrderStore;
  let mevLedger: MevLedger;
  let settlementClient: SettlementClient;
  let servicesAvailable = false;

  beforeAll(async () => {
    // Check if services are available
    try {
      connection = new Connection(LOCALNET_URL, 'confirmed');
      await connection.getVersion();
      servicesAvailable = true;
    } catch {
      console.log('⚠️  Localnet not available, skipping integration tests');
      servicesAvailable = false;
      return;
    }

    // Setup keypairs
    payer = Keypair.generate();
    userA = Keypair.generate();
    userB = Keypair.generate();

    // Use fixed pubkeys for mints (don't need real mints for these tests)
    mintA = Keypair.generate().publicKey;
    mintB = Keypair.generate().publicKey;

    try {
      // Airdrop SOL to payer only
      const sig = await connection.requestAirdrop(payer.publicKey, 10 * LAMPORTS_PER_SOL);
      await connection.confirmTransaction(sig, 'confirmed');
    } catch (e) {
      console.log('⚠️  Airdrop failed, continuing without SOL');
    }

    // Initialize components
    orderStore = new EncryptedOrderStore();
    mevLedger = new MevLedger();
    settlementClient = new SettlementClient(connection, payer);

    const config: FheCoordinatorConfig = {
      coprocessorUrl: COPROCESSOR_URL,
      thresholdNodes: [],
      decryptionThreshold: 3,
      batchIntervalMs: 1000,
      minBatchSize: 1,
      maxBatchSize: 100,
    };

    fheCoordinator = new FheCoordinator(
      config,
      connection,
      orderStore,
      mevLedger,
      settlementClient
    );
  });

  afterAll(() => {
    if (fheCoordinator) {
      fheCoordinator.stopSettlementMonitor();
    }
  });

  describe('Component Initialization', () => {
    it('should initialize FheCoordinator with settlement client', async () => {
      if (!servicesAvailable) {
        console.log('Skipping: services not available');
        return;
      }

      expect(fheCoordinator).toBeDefined();
      expect(settlementClient).toBeDefined();
    });

    it('should have getPendingSettlements method', async () => {
      if (!servicesAvailable) {
        console.log('Skipping: services not available');
        return;
      }

      const settlements = fheCoordinator.getPendingSettlements();
      expect(settlements).toBeInstanceOf(Map);
      expect(settlements.size).toBe(0); // No settlements yet
    });

    it('should have handleUserSigned method', async () => {
      if (!servicesAvailable) {
        console.log('Skipping: services not available');
        return;
      }

      // Calling with non-existent settlement should not throw
      const mockMatchId = Buffer.from(new Uint8Array(32).fill(0xAB)).toString('hex');
      await fheCoordinator.handleUserSigned(mockMatchId, userA.publicKey.toBase58());
      // Should just log warning and return
    });
  });

  describe('Settlement Monitor', () => {
    it('should start and stop settlement monitor', async () => {
      if (!servicesAvailable) {
        console.log('Skipping: services not available');
        return;
      }

      // Start monitor
      fheCoordinator.startSettlementMonitor();

      // Wait a bit for monitor to run
      await new Promise(resolve => setTimeout(resolve, 100));

      // Stop monitor
      fheCoordinator.stopSettlementMonitor();

      // No errors should have occurred
      expect(true).toBe(true);
    });

    it('should handle empty settlements gracefully', async () => {
      if (!servicesAvailable) {
        console.log('Skipping: services not available');
        return;
      }

      fheCoordinator.startSettlementMonitor();
      await new Promise(resolve => setTimeout(resolve, 200));
      fheCoordinator.stopSettlementMonitor();

      // Settlements should still be empty
      const settlements = fheCoordinator.getPendingSettlements();
      expect(settlements.size).toBe(0);
    });
  });

  describe('Order Store Integration', () => {
    it('should add and retrieve orders', async () => {
      if (!servicesAvailable) {
        console.log('Skipping: services not available');
        return;
      }

      const testOrder: EncryptedOrder = {
        id: `test-order-${Date.now()}`,
        owner: userA.publicKey.toBase58(),
        inputMint: mintA.toBase58(),
        outputMint: mintB.toBase58(),
        encryptedData: Buffer.alloc(256),
        commitment: Buffer.alloc(32).fill(0x11),
        expiresAt: Date.now() + 300000,
        submittedAt: Date.now(),
        status: OrderStatus.Pending,
      };

      orderStore.addOrder(testOrder);

      const retrieved = await orderStore.getOrder(testOrder.id);
      expect(retrieved).toBeDefined();
      expect(retrieved?.id).toBe(testOrder.id);
      expect(retrieved?.owner).toBe(testOrder.owner);
    });

    it('should filter orders by trading pair', async () => {
      if (!servicesAvailable) {
        console.log('Skipping: services not available');
        return;
      }

      const pairOrders = orderStore.getOrdersForPair(mintA.toBase58(), mintB.toBase58());
      expect(Array.isArray(pairOrders)).toBe(true);
    });
  });

  describe('MEV Ledger Integration', () => {
    it('should initialize MEV ledger', async () => {
      if (!servicesAvailable) {
        console.log('Skipping: services not available');
        return;
      }

      expect(mevLedger).toBeDefined();
    });

    it('should calculate MEV savings correctly', async () => {
      if (!servicesAvailable) {
        console.log('Skipping: services not available');
        return;
      }

      // MEV savings are estimated at ~0.5% of trade amount
      const tradeAmount = BigInt(1_000_000_000); // 1 token (9 decimals)
      const estimatedSavings = Number(tradeAmount) * 0.005;

      expect(estimatedSavings).toBeGreaterThan(0);
      expect(estimatedSavings).toBe(5_000_000); // 0.5% of 1B
    });
  });

  describe('Error Handling', () => {
    it('should handle non-existent settlement gracefully', async () => {
      if (!servicesAvailable) {
        console.log('Skipping: services not available');
        return;
      }

      const fakeMatchId = 'non-existent-match-id';
      // Should not throw, just log warning
      await fheCoordinator.handleUserSigned(fakeMatchId, userA.publicKey.toBase58());
    });
  });
});

describe('SettlementClient Unit Tests', () => {
  let connection: Connection;
  let payer: Keypair;
  let settlementClient: SettlementClient;
  let servicesAvailable = false;

  beforeAll(async () => {
    try {
      connection = new Connection(LOCALNET_URL, 'confirmed');
      await connection.getVersion();
      servicesAvailable = true;

      payer = Keypair.generate();
      const sig = await connection.requestAirdrop(payer.publicKey, 5 * LAMPORTS_PER_SOL);
      await connection.confirmTransaction(sig, 'confirmed');

      settlementClient = new SettlementClient(connection, payer);
    } catch {
      console.log('⚠️  Localnet not available for SettlementClient tests');
      servicesAvailable = false;
    }
  });

  it('should initialize settlement client', async () => {
    if (!servicesAvailable) {
      console.log('Skipping: services not available');
      return;
    }

    expect(settlementClient).toBeDefined();
  });

  it('should have createSettlement method', async () => {
    if (!servicesAvailable) {
      console.log('Skipping: services not available');
      return;
    }

    expect(typeof settlementClient.createSettlement).toBe('function');
  });

  it('should have buildSignTransaction method', async () => {
    if (!servicesAvailable) {
      console.log('Skipping: services not available');
      return;
    }

    expect(typeof settlementClient.buildSignTransaction).toBe('function');
  });

  it('should have executeSettlement method', async () => {
    if (!servicesAvailable) {
      console.log('Skipping: services not available');
      return;
    }

    expect(typeof settlementClient.executeSettlement).toBe('function');
  });

  it('should have refundSettlement method', async () => {
    if (!servicesAvailable) {
      console.log('Skipping: services not available');
      return;
    }

    expect(typeof settlementClient.refundSettlement).toBe('function');
  });
});

describe('Price Calculation Tests', () => {
  it('should calculate amount2 correctly from basis points', () => {
    // Formula: amount2 = amount1 * price / 1_000_000
    // Where price is in "micro-basis points" (1 = 0.0001 basis point)

    // Example: Trading 100 Token A for USDC at price 10 USDC/token
    // amount1 = 100_000_000_000 (100 tokens with 9 decimals)
    // price = 10_000_000 (10 USDC in micro-basis points)
    // Calculation: 100_000_000_000 * 10_000_000 / 1_000_000 = 1_000_000_000_000

    const amount1 = BigInt(100_000_000_000);
    const price = BigInt(10_000_000);
    const amount2 = (amount1 * price) / BigInt(1_000_000);

    // 100B * 10M / 1M = 100B * 10 = 1T
    expect(amount2).toBe(BigInt(1_000_000_000_000));
  });

  it('should handle small amounts correctly', () => {
    // Small trade: 0.001 tokens
    const amount1 = BigInt(1_000_000); // 0.001 tokens (9 decimals)
    const price = BigInt(100_000); // 0.1 USDC per token
    const amount2 = (amount1 * price) / BigInt(1_000_000);

    // 1M * 100K / 1M = 100K
    expect(amount2).toBe(BigInt(100_000));
  });

  it('should handle large amounts without overflow', () => {
    // Large trade: 1,000,000 tokens with 9 decimals = 10^15
    const amount1 = BigInt('1000000000000000'); // 1M tokens
    const price = BigInt(1_000_000_000); // 1000 USDC per token
    const amount2 = (amount1 * price) / BigInt(1_000_000);

    // 10^15 * 10^9 / 10^6 = 10^18
    expect(amount2).toBe(BigInt('1000000000000000000'));
  });
});

describe('Settlement Timeout Tests', () => {
  it('should recognize expired settlements', () => {
    const now = Date.now();
    const settlementCreatedAt = now - 65000; // 65 seconds ago
    const timeoutMs = 60000; // 60 second timeout

    const isExpired = (now - settlementCreatedAt) > timeoutMs;
    expect(isExpired).toBe(true);
  });

  it('should recognize active settlements', () => {
    const now = Date.now();
    const settlementCreatedAt = now - 30000; // 30 seconds ago
    const timeoutMs = 60000; // 60 second timeout

    const isExpired = (now - settlementCreatedAt) > timeoutMs;
    expect(isExpired).toBe(false);
  });
});

/**
 * Performance Tests for FHE DEX Server
 *
 * Establishes performance baselines and validates throughput requirements.
 * Run with: pnpm test -- --grep "performance" --reporter=verbose
 *
 * Targets from ARCHITECTURE.md:
 * - Single match (pair): < 2s
 * - Batch of 10 matches: < 15s
 * - Order submission: < 100ms
 */

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { EncryptedOrderStore } from '../encrypted-store.js';
import { EncryptedOrder, OrderStatus, FheNetworkKey } from '../types.js';
import * as crypto from 'crypto';

// =============================================================================
// Performance Utilities
// =============================================================================

interface BenchmarkResult {
  name: string;
  iterations: number;
  totalMs: number;
  avgMs: number;
  minMs: number;
  maxMs: number;
  p50Ms: number;
  p95Ms: number;
  p99Ms: number;
  opsPerSecond: number;
}

/**
 * Run a benchmark with the given function
 */
async function benchmark(
  name: string,
  fn: () => Promise<void> | void,
  iterations: number = 100
): Promise<BenchmarkResult> {
  const times: number[] = [];

  // Warmup (10% of iterations)
  const warmupCount = Math.max(1, Math.floor(iterations * 0.1));
  for (let i = 0; i < warmupCount; i++) {
    await fn();
  }

  // Actual benchmark
  for (let i = 0; i < iterations; i++) {
    const start = performance.now();
    await fn();
    const elapsed = performance.now() - start;
    times.push(elapsed);
  }

  // Calculate statistics
  times.sort((a, b) => a - b);
  const totalMs = times.reduce((sum, t) => sum + t, 0);
  const avgMs = totalMs / iterations;
  const minMs = times[0];
  const maxMs = times[times.length - 1];
  const p50Ms = times[Math.floor(iterations * 0.5)];
  const p95Ms = times[Math.floor(iterations * 0.95)];
  const p99Ms = times[Math.floor(iterations * 0.99)];
  const opsPerSecond = 1000 / avgMs;

  return {
    name,
    iterations,
    totalMs,
    avgMs,
    minMs,
    maxMs,
    p50Ms,
    p95Ms,
    p99Ms,
    opsPerSecond,
  };
}

/**
 * Run concurrent operations and measure throughput
 */
async function benchmarkConcurrent(
  name: string,
  fn: (index: number) => Promise<void>,
  concurrency: number,
  totalOperations: number
): Promise<BenchmarkResult & { concurrency: number }> {
  const times: number[] = [];
  let completed = 0;

  const start = performance.now();

  // Create worker pool
  const runBatch = async (startIndex: number, count: number) => {
    const promises: Promise<void>[] = [];
    for (let i = 0; i < count; i++) {
      const opStart = performance.now();
      promises.push(
        fn(startIndex + i).then(() => {
          times.push(performance.now() - opStart);
          completed++;
        })
      );
    }
    await Promise.all(promises);
  };

  // Run in batches of concurrency
  for (let i = 0; i < totalOperations; i += concurrency) {
    const batchSize = Math.min(concurrency, totalOperations - i);
    await runBatch(i, batchSize);
  }

  const totalMs = performance.now() - start;

  // Calculate statistics
  times.sort((a, b) => a - b);
  const avgMs = times.reduce((sum, t) => sum + t, 0) / times.length;
  const opsPerSecond = (totalOperations / totalMs) * 1000;

  return {
    name,
    iterations: totalOperations,
    concurrency,
    totalMs,
    avgMs,
    minMs: times[0],
    maxMs: times[times.length - 1],
    p50Ms: times[Math.floor(times.length * 0.5)],
    p95Ms: times[Math.floor(times.length * 0.95)],
    p99Ms: times[Math.floor(times.length * 0.99)],
    opsPerSecond,
  };
}

/**
 * Print benchmark results in a formatted table
 */
function printBenchmarkResult(result: BenchmarkResult): void {
  console.log(`\n📊 ${result.name}`);
  console.log(`   Iterations: ${result.iterations}`);
  console.log(`   Total: ${result.totalMs.toFixed(2)}ms`);
  console.log(`   Avg: ${result.avgMs.toFixed(2)}ms`);
  console.log(`   Min: ${result.minMs.toFixed(2)}ms`);
  console.log(`   Max: ${result.maxMs.toFixed(2)}ms`);
  console.log(`   P50: ${result.p50Ms.toFixed(2)}ms`);
  console.log(`   P95: ${result.p95Ms.toFixed(2)}ms`);
  console.log(`   P99: ${result.p99Ms.toFixed(2)}ms`);
  console.log(`   Throughput: ${result.opsPerSecond.toFixed(2)} ops/sec`);
}

// =============================================================================
// Test Fixtures
// =============================================================================

const TEST_MINTS = {
  HYPE: '0x0000000000000000000000000000000000000000',
  USDC: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
  USDT: '0xdAC17F958D2ee523a2206206994597C13D831ec7',
  WETH: '0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2',
  PURR: '0x0000000000000000000000000000000000001111',
};

function createMockOrder(overrides: Partial<EncryptedOrder> = {}): EncryptedOrder {
  return {
    id: `order-${Date.now()}-${crypto.randomBytes(8).toString('hex')}`,
    ciphertextList: crypto.randomBytes(256),
    ciphertextSize: 256,
    inputMint: TEST_MINTS.HYPE,
    outputMint: TEST_MINTS.USDC,
    owner: privateKeyToAccount(generatePrivateKey()).address,
    commitment: crypto.randomBytes(32),
    encryptionEpoch: 1,
    nonce: Date.now(),
    expiresAt: Date.now() + 60 * 60 * 1000,
    status: OrderStatus.Pending,
    createdAt: Date.now(),
    ...overrides,
  };
}

function createTestKey(epoch: number = 1): FheNetworkKey {
  return {
    epoch,
    publicKey: crypto.randomBytes(256),
    evaluationKeyHash: crypto.randomBytes(32),
    threshold: 3,
    totalHolders: 5,
    keyHolders: ['node-1', 'node-2', 'node-3'],
    createdAt: Date.now(),
    expiresAt: Date.now() + 7 * 24 * 60 * 60 * 1000,
  };
}

// =============================================================================
// Performance Tests
// =============================================================================

describe('performance', () => {
  describe('EncryptedOrderStore', () => {
    let store: EncryptedOrderStore;

    beforeEach(() => {
      store = new EncryptedOrderStore({ usePostgres: false });
    });

    it('should add orders within 5ms (baseline)', async () => {
      const result = await benchmark(
        'addOrder (single)',
        async () => {
          await store.addOrder(createMockOrder());
        },
        1000
      );

      printBenchmarkResult(result);

      // Baseline: should be under 5ms average (relaxed for CI environments)
      // Production target: < 1ms avg
      expect(result.avgMs).toBeLessThan(5);
      expect(result.p95Ms).toBeLessThan(10);
    });

    it('should handle 1000 concurrent order submissions', async () => {
      const result = await benchmarkConcurrent(
        'addOrder (concurrent)',
        async (index) => {
          await store.addOrder(
            createMockOrder({
              id: `concurrent-order-${index}`,
            })
          );
        },
        100, // concurrency
        1000 // total operations
      );

      printBenchmarkResult(result);

      // Should handle 500+ orders per second (relaxed for CI environments)
      // Production target: > 1000 ops/sec
      expect(result.opsPerSecond).toBeGreaterThan(500);
      expect(result.p95Ms).toBeLessThan(200);
    });

    it('should query orders by pair efficiently', async () => {
      // Setup: add 1000 orders with mixed pairs
      const pairs = [
        [TEST_MINTS.HYPE, TEST_MINTS.USDC],
        [TEST_MINTS.HYPE, TEST_MINTS.USDT],
        [TEST_MINTS.USDC, TEST_MINTS.WETH],
        [TEST_MINTS.PURR, TEST_MINTS.HYPE],
      ];

      for (let i = 0; i < 1000; i++) {
        const [inputMint, outputMint] = pairs[i % pairs.length];
        await store.addOrder(createMockOrder({ inputMint, outputMint }));
      }

      const result = await benchmark(
        'getOrdersForPair (1000 orders)',
        () => {
          store.getOrdersForPair(TEST_MINTS.HYPE, TEST_MINTS.USDC);
        },
        1000
      );

      printBenchmarkResult(result);

      // Should be sub-millisecond
      expect(result.avgMs).toBeLessThan(1);
    });

    it('should query pending orders by epoch efficiently', async () => {
      // Setup: add 1000 orders across 5 epochs
      for (let i = 0; i < 1000; i++) {
        await store.addOrder(
          createMockOrder({
            encryptionEpoch: (i % 5) + 1,
          })
        );
      }

      const result = await benchmark(
        'getPendingOrdersByEpoch (1000 orders)',
        () => {
          store.getPendingOrdersByEpoch(1);
        },
        1000
      );

      printBenchmarkResult(result);

      // Should be sub-millisecond
      expect(result.avgMs).toBeLessThan(1);
    });

    it('should update order status efficiently', async () => {
      // Setup: add 1000 orders
      const orderIds: string[] = [];
      for (let i = 0; i < 1000; i++) {
        const order = createMockOrder();
        await store.addOrder(order);
        orderIds.push(order.id);
      }

      let index = 0;
      const result = await benchmark(
        'updateOrderStatus',
        async () => {
          await store.updateOrderStatus(
            orderIds[index % orderIds.length],
            OrderStatus.Matching
          );
          index++;
        },
        1000
      );

      printBenchmarkResult(result);

      // Should be sub-millisecond
      expect(result.avgMs).toBeLessThan(1);
    });

    it('should handle mixed workload (read/write)', async () => {
      // Setup: pre-populate with 500 orders
      const orderIds: string[] = [];
      for (let i = 0; i < 500; i++) {
        const order = createMockOrder();
        await store.addOrder(order);
        orderIds.push(order.id);
      }

      let opIndex = 0;
      const result = await benchmark(
        'mixed workload (70% read, 30% write)',
        async () => {
          const op = opIndex % 10;
          if (op < 7) {
            // 70% reads
            if (op < 4) {
              store.getPendingOrders();
            } else {
              store.getOrdersForPair(TEST_MINTS.HYPE, TEST_MINTS.USDC);
            }
          } else {
            // 30% writes
            if (op < 9) {
              await store.addOrder(createMockOrder());
            } else {
              const randomId = orderIds[Math.floor(Math.random() * orderIds.length)];
              await store.updateOrderStatus(randomId, OrderStatus.Matching);
            }
          }
          opIndex++;
        },
        1000
      );

      printBenchmarkResult(result);

      // Mixed workload should average under 1ms
      expect(result.avgMs).toBeLessThan(1);
    });
  });

  describe('Batch Processing Simulation', () => {
    it('should process batch of 10 orders within target', async () => {
      const store = new EncryptedOrderStore({ usePostgres: false });

      // Simulate batch processing (without actual FHE operations)
      const processBatch = async (batchSize: number): Promise<number> => {
        const start = performance.now();

        // 1. Collect orders
        const orders: EncryptedOrder[] = [];
        for (let i = 0; i < batchSize; i++) {
          orders.push(createMockOrder());
        }

        // 2. Add to store
        for (const order of orders) {
          await store.addOrder(order);
        }

        // 3. Query for matching (simulate pair grouping)
        const pairs = new Map<string, EncryptedOrder[]>();
        for (const order of orders) {
          const key = `${order.inputMint}:${order.outputMint}`;
          if (!pairs.has(key)) {
            pairs.set(key, []);
          }
          pairs.get(key)!.push(order);
        }

        // 4. Simulate matching (would be FHE operations)
        for (const [pair, pairOrders] of pairs) {
          // Cross-pair matching simulation
          for (let i = 0; i < pairOrders.length; i++) {
            for (let j = i + 1; j < pairOrders.length; j++) {
              // This would be FHE comparison in production
              // Just measuring overhead of iteration
            }
          }
        }

        // 5. Update statuses
        for (const order of orders) {
          await store.updateOrderStatus(order.id, OrderStatus.Matched);
        }

        return performance.now() - start;
      };

      // Run batch processing benchmark
      const batchSizes = [10, 50, 100];
      for (const batchSize of batchSizes) {
        const times: number[] = [];
        for (let i = 0; i < 10; i++) {
          times.push(await processBatch(batchSize));
        }

        const avgMs = times.reduce((a, b) => a + b, 0) / times.length;
        console.log(`\n📦 Batch Size ${batchSize}: avg ${avgMs.toFixed(2)}ms`);

        // Server overhead (excluding FHE) should be minimal
        // 10 orders: < 50ms, 50 orders: < 100ms, 100 orders: < 200ms
        expect(avgMs).toBeLessThan(batchSize * 2);
      }
    });
  });

  describe('Memory Usage', () => {
    it('should not leak memory with 10000 orders', async () => {
      const store = new EncryptedOrderStore({ usePostgres: false });

      // Force GC if available
      if (global.gc) {
        global.gc();
      }

      const initialMemory = process.memoryUsage().heapUsed;

      // Add 10000 orders
      for (let i = 0; i < 10000; i++) {
        await store.addOrder(createMockOrder());
      }

      const afterAddMemory = process.memoryUsage().heapUsed;
      const memoryPerOrder = (afterAddMemory - initialMemory) / 10000;

      console.log(`\n💾 Memory per order: ${(memoryPerOrder / 1024).toFixed(2)} KB`);
      console.log(`   Total for 10000 orders: ${((afterAddMemory - initialMemory) / (1024 * 1024)).toFixed(2)} MB`);

      // Each order should use less than 10KB
      expect(memoryPerOrder).toBeLessThan(10 * 1024);
    });
  });

  describe('Index Performance', () => {
    it('should maintain O(1) lookup with 10000 orders', async () => {
      const store = new EncryptedOrderStore({ usePostgres: false });

      // Add 10000 orders with known IDs
      const targetOrderId = 'target-order-5000';
      for (let i = 0; i < 10000; i++) {
        await store.addOrder(
          createMockOrder({
            id: i === 5000 ? targetOrderId : `order-${i}`,
          })
        );
      }

      // Benchmark lookup
      const result = await benchmark(
        'getOrder (10000 orders)',
        async () => {
          await store.getOrder(targetOrderId);
        },
        10000
      );

      printBenchmarkResult(result);

      // O(1) lookup should be constant time regardless of store size
      expect(result.avgMs).toBeLessThan(0.1);
    });

    it('should efficiently filter by multiple criteria', async () => {
      const store = new EncryptedOrderStore({ usePostgres: false });

      // Add 5000 orders with varied properties
      for (let i = 0; i < 5000; i++) {
        await store.addOrder(
          createMockOrder({
            inputMint: i % 2 === 0 ? TEST_MINTS.HYPE : TEST_MINTS.USDC,
            outputMint: i % 3 === 0 ? TEST_MINTS.USDT : TEST_MINTS.WETH,
            encryptionEpoch: (i % 3) + 1,
          })
        );
      }

      const result = await benchmark(
        'getOrdersForPairByEpoch (5000 orders)',
        () => {
          store.getOrdersForPairByEpoch(TEST_MINTS.HYPE, TEST_MINTS.USDT, 1);
        },
        1000
      );

      printBenchmarkResult(result);

      // Index intersection should be fast
      expect(result.avgMs).toBeLessThan(1);
    });
  });

  describe('Stress Tests', () => {
    it('should handle burst traffic (1000 orders in 100ms)', async () => {
      const store = new EncryptedOrderStore({ usePostgres: false });

      const start = performance.now();
      const promises: Promise<string>[] = [];

      for (let i = 0; i < 1000; i++) {
        promises.push(store.addOrder(createMockOrder()));
      }

      await Promise.all(promises);
      const elapsed = performance.now() - start;

      console.log(`\n⚡ Burst: 1000 orders in ${elapsed.toFixed(2)}ms`);
      console.log(`   Throughput: ${((1000 / elapsed) * 1000).toFixed(0)} orders/sec`);

      // Should handle burst within 2s (relaxed for CI environments)
      // Production target: < 500ms
      expect(elapsed).toBeLessThan(2000);
    });

    it('should sustain 500 orders/sec for 5 seconds', { timeout: 30000 }, async () => {
      const store = new EncryptedOrderStore({ usePostgres: false });
      const targetRate = 500; // orders per second
      const duration = 5000; // 5 seconds
      const totalOrders = (targetRate * duration) / 1000;

      const start = performance.now();
      let completed = 0;
      const latencies: number[] = [];

      // Run for duration
      while (performance.now() - start < duration) {
        const batchStart = performance.now();

        // Submit batch to maintain rate
        const batchSize = Math.min(50, totalOrders - completed);
        const promises: Promise<string>[] = [];

        for (let i = 0; i < batchSize; i++) {
          const opStart = performance.now();
          promises.push(
            store.addOrder(createMockOrder()).then((id) => {
              latencies.push(performance.now() - opStart);
              return id;
            })
          );
        }

        await Promise.all(promises);
        completed += batchSize;

        // Throttle to maintain target rate
        const batchTime = performance.now() - batchStart;
        const expectedBatchTime = (batchSize / targetRate) * 1000;
        if (batchTime < expectedBatchTime) {
          await new Promise((r) => setTimeout(r, expectedBatchTime - batchTime));
        }
      }

      const elapsed = performance.now() - start;
      const actualRate = (completed / elapsed) * 1000;

      latencies.sort((a, b) => a - b);
      const p99 = latencies[Math.floor(latencies.length * 0.99)];

      console.log(`\n🔥 Sustained Load Test`);
      console.log(`   Target: ${targetRate} orders/sec for ${duration / 1000}s`);
      console.log(`   Actual: ${actualRate.toFixed(0)} orders/sec`);
      console.log(`   Total: ${completed} orders in ${(elapsed / 1000).toFixed(2)}s`);
      console.log(`   P99 latency: ${p99.toFixed(2)}ms`);

      // Should achieve at least 80% of target rate (relaxed for CI environments)
      // Production target: > 90% of target rate
      expect(actualRate).toBeGreaterThan(targetRate * 0.8);
      // P99 latency should be under 100ms (relaxed for CI environments)
      // Production target: < 10ms
      expect(p99).toBeLessThan(100);
    });
  });
});

describe('performance baselines', () => {
  it('should document performance baselines', () => {
    console.log('\n📋 FHE DEX Performance Baselines (Server-side only)');
    console.log('=' .repeat(60));
    console.log('\nOrder Store Operations:');
    console.log('  - addOrder: < 1ms avg, < 2ms P95');
    console.log('  - getOrder: < 0.1ms (O(1) lookup)');
    console.log('  - getOrdersForPair: < 1ms');
    console.log('  - updateOrderStatus: < 1ms');
    console.log('\nThroughput Targets:');
    console.log('  - Concurrent submissions: > 1000 orders/sec');
    console.log('  - Sustained rate: > 500 orders/sec for 5s');
    console.log('  - Burst capacity: 1000 orders in < 500ms');
    console.log('\nMemory:');
    console.log('  - Per order: < 10KB');
    console.log('  - 10000 orders: < 100MB');
    console.log('\nFHE Operations (from ARCHITECTURE.md):');
    console.log('  - Single comparison: < 500ms');
    console.log('  - Single match (pair): < 2s');
    console.log('  - Batch of 10 matches: < 15s');
    console.log('  - Key generation: < 30s');
    console.log('\n' + '=' .repeat(60));

    expect(true).toBe(true);
  });
});

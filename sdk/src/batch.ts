/**
 * Client-Side Order Batching
 *
 * Automatically batches multiple orders for efficient submission.
 * Reduces network overhead and improves throughput.
 */

import type { Address, Hex } from 'viem';
import { NexusClient } from './client';
import type { EncryptedOrder, SubmitOrderResult } from './types';

/**
 * Configuration for order batching
 */
export interface BatchConfig {
  /** Maximum number of orders per batch (default: 50) */
  maxBatchSize: number;
  /** Maximum time to wait before flushing (ms, default: 100) */
  maxWaitMs: number;
  /** Whether to auto-flush on size limit (default: true) */
  autoFlushOnSize: boolean;
}

const DEFAULT_BATCH_CONFIG: BatchConfig = {
  maxBatchSize: 50,
  maxWaitMs: 100,
  autoFlushOnSize: true,
};

/**
 * Pending order in the batch queue
 */
interface PendingOrder {
  order: EncryptedOrder;
  signature: `0x${string}`;
  resolve: (result: SubmitOrderResult) => void;
  reject: (error: Error) => void;
}

/**
 * Order Batcher
 *
 * Collects orders and submits them in batches to reduce overhead.
 * Orders are submitted either when:
 * 1. The batch reaches maxBatchSize
 * 2. maxWaitMs time has elapsed since the first order in the batch
 *
 * @example
 * ```typescript
 * const batcher = new OrderBatcher(client, { maxBatchSize: 20, maxWaitMs: 50 });
 *
 * // Add orders - they'll be batched automatically
 * const result1 = await batcher.addOrder(order1, signature1);
 * const result2 = await batcher.addOrder(order2, signature2);
 *
 * // Or flush manually
 * await batcher.flush();
 *
 * // Clean up when done
 * batcher.stop();
 * ```
 */
export class OrderBatcher {
  private pendingOrders: PendingOrder[] = [];
  private flushTimer: ReturnType<typeof setTimeout> | null = null;
  private config: BatchConfig;
  private isStopped = false;

  constructor(
    private client: NexusClient,
    options: Partial<BatchConfig> = {}
  ) {
    this.config = { ...DEFAULT_BATCH_CONFIG, ...options };
  }

  /**
   * Add an order to the batch queue
   *
   * Returns a promise that resolves when the order is submitted.
   * The order may be batched with other orders before submission.
   *
   * @param order Encrypted order to submit
   * @param signature Hex-encoded signature over the order message
   * @returns Promise that resolves with submission result
   */
  async addOrder(
    order: EncryptedOrder,
    signature: `0x${string}`
  ): Promise<SubmitOrderResult> {
    if (this.isStopped) {
      throw new Error('OrderBatcher has been stopped');
    }

    return new Promise<SubmitOrderResult>((resolve, reject) => {
      this.pendingOrders.push({ order, signature, resolve, reject });

      // Auto-flush if batch is full
      if (
        this.config.autoFlushOnSize &&
        this.pendingOrders.length >= this.config.maxBatchSize
      ) {
        this.flush().catch(console.error);
      } else if (!this.flushTimer) {
        // Start timer for flush
        this.flushTimer = setTimeout(() => {
          this.flush().catch(console.error);
        }, this.config.maxWaitMs);
      }
    });
  }

  /**
   * Flush all pending orders immediately
   *
   * Submits all queued orders and returns when complete.
   */
  async flush(): Promise<void> {
    // Clear timer
    if (this.flushTimer) {
      clearTimeout(this.flushTimer);
      this.flushTimer = null;
    }

    // Take current batch
    const batch = this.pendingOrders;
    this.pendingOrders = [];

    if (batch.length === 0) {
      return;
    }

    console.log(`[OrderBatcher] Flushing ${batch.length} orders`);

    // Submit each order in the batch
    // Note: In the future, this could be optimized with a bulk submission endpoint
    const results = await Promise.allSettled(
      batch.map(async (pending) => {
        try {
          const result = await this.client.submitOrder(
            pending.order,
            pending.signature
          );
          pending.resolve(result);
          return result;
        } catch (error) {
          pending.reject(error as Error);
          throw error;
        }
      })
    );

    // Log any failures
    const failures = results.filter((r) => r.status === 'rejected');
    if (failures.length > 0) {
      console.warn(`[OrderBatcher] ${failures.length}/${batch.length} orders failed`);
    }
  }

  /**
   * Get the number of pending orders in the queue
   */
  get pendingCount(): number {
    return this.pendingOrders.length;
  }

  /**
   * Check if there are pending orders
   */
  get hasPending(): boolean {
    return this.pendingOrders.length > 0;
  }

  /**
   * Stop the batcher and flush any remaining orders
   *
   * After stopping, no new orders can be added.
   */
  async stop(): Promise<void> {
    this.isStopped = true;
    await this.flush();
  }

  /**
   * Update batch configuration
   *
   * Changes take effect for new orders only.
   */
  updateConfig(options: Partial<BatchConfig>): void {
    this.config = { ...this.config, ...options };
  }
}

/**
 * Create a pre-configured order batcher
 *
 * @param client Nexus client
 * @param options Batch configuration
 * @returns OrderBatcher instance
 */
export function createBatcher(
  client: NexusClient,
  options?: Partial<BatchConfig>
): OrderBatcher {
  return new OrderBatcher(client, options);
}

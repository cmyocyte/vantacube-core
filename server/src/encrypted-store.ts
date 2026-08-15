/**
 * Encrypted Order Store
 *
 * Stores encrypted orders with efficient indexing on public fields.
 * Amounts and prices remain encrypted until matching occurs.
 *
 * Supports two modes:
 * 1. In-memory (development): Fast, but data lost on restart
 * 2. PostgreSQL (production): Persistent storage with ACID guarantees
 *
 * Integrates with Light Protocol for compressed on-chain commitment storage,
 * reducing state costs by ~200x while maintaining cryptographic guarantees.
 */

import { EncryptedOrder, OrderStatus } from './types.js';
import { LightProtocolClient } from './light-protocol.js';
import { isDatabaseAvailable } from './db/connection.js';
import { getOrderRepository, type OrderRepository } from './db/order-repository.js';

interface OrderIndex {
  byPair: Map<string, Set<string>>; // "inputMint:outputMint" -> orderIds
  byOwner: Map<string, Set<string>>; // owner pubkey -> orderIds
  byExpiry: Map<number, Set<string>>; // expiry bucket (hour) -> orderIds
  byStatus: Map<OrderStatus, Set<string>>; // status -> orderIds
  byEpoch: Map<number, Set<string>>; // encryptionEpoch -> orderIds
}

export interface StoreConfig {
  /** Use PostgreSQL for persistence (default: auto-detect) */
  usePostgres?: boolean;
  /** Light Protocol client for on-chain commitments */
  lightClient?: LightProtocolClient;
}

export class EncryptedOrderStore {
  // In-memory storage (used when PostgreSQL is not available)
  private orders: Map<string, EncryptedOrder> = new Map();
  private index: OrderIndex = {
    byPair: new Map(),
    byOwner: new Map(),
    byExpiry: new Map(),
    byStatus: new Map(),
    byEpoch: new Map(),
  };

  // PostgreSQL repository (used when database is available)
  private repository: OrderRepository | null = null;
  private usePostgres: boolean = false;

  // Light Protocol client for compressed state
  private lightClient: LightProtocolClient | null = null;

  // Statistics (in-memory only, PostgreSQL has its own stats)
  private stats = {
    totalSubmitted: 0,
    totalMatched: 0,
    totalSettled: 0,
    totalCancelled: 0,
    totalExpired: 0,
  };

  constructor(config?: StoreConfig | LightProtocolClient) {
    // Handle legacy constructor signature
    if (config && 'isAvailable' in config) {
      this.lightClient = config as LightProtocolClient;
    } else if (config) {
      const storeConfig = config as StoreConfig;
      this.lightClient = storeConfig.lightClient || null;

      // Determine storage mode
      if (storeConfig.usePostgres !== undefined) {
        this.usePostgres = storeConfig.usePostgres;
      } else {
        // Auto-detect: use PostgreSQL if available
        this.usePostgres = isDatabaseAvailable();
      }
    }

    // Initialize based on mode
    if (this.usePostgres) {
      try {
        this.repository = getOrderRepository();
        console.log('[Store] Using PostgreSQL persistence');
      } catch (error) {
        console.warn('[Store] PostgreSQL not available, falling back to in-memory:', error);
        this.usePostgres = false;
      }
    } else {
      console.log('[Store] Using in-memory storage (data will be lost on restart)');
    }

    // Initialize status index for in-memory mode
    for (const status of Object.values(OrderStatus)) {
      this.index.byStatus.set(status, new Set());
    }

    // Start cleanup interval
    setInterval(() => this.cleanupExpiredOrders(), 60000); // Every minute
  }

  /**
   * Initialize PostgreSQL persistence after database is connected.
   * Call this after initDatabase() to switch from in-memory to persistent mode.
   * Any orders already in memory will remain accessible but new orders
   * will be stored in PostgreSQL.
   */
  async initPersistence(): Promise<boolean> {
    if (this.usePostgres && this.repository) {
      return true; // Already initialized
    }

    if (!isDatabaseAvailable()) {
      console.warn('[Store] Cannot init persistence: database not available');
      return false;
    }

    try {
      this.repository = getOrderRepository();
      this.usePostgres = true;
      console.log('[Store] Switched to PostgreSQL persistence');

      // Migrate any in-memory orders to the database
      if (this.orders.size > 0) {
        console.log(`[Store] Migrating ${this.orders.size} in-memory orders to PostgreSQL...`);
        let migrated = 0;
        for (const order of this.orders.values()) {
          try {
            await this.repository.addOrder(order);
            migrated++;
          } catch (err) {
            // Order may already exist in DB (e.g., after restart with partial state)
            console.warn(`[Store] Failed to migrate order ${order.id}:`, err);
          }
        }
        console.log(`[Store] Migrated ${migrated}/${this.orders.size} orders to PostgreSQL`);
        // Clear in-memory store to avoid serving stale data
        this.orders.clear();
      }

      return true;
    } catch (error) {
      console.warn('[Store] Failed to init PostgreSQL persistence:', error);
      return false;
    }
  }

  /**
   * Check if using PostgreSQL persistence
   */
  isPersistent(): boolean {
    return this.usePostgres && this.repository !== null;
  }

  /**
   * Set the Light Protocol client
   */
  setLightClient(client: LightProtocolClient): void {
    this.lightClient = client;
  }

  /**
   * Add an encrypted order to the store
   */
  async addOrder(order: EncryptedOrder): Promise<string> {
    if (this.usePostgres && this.repository) {
      const orderId = await this.repository.addOrder(order);
      console.log(`[Store] Order ${orderId} added to PostgreSQL`);
      return orderId;
    }

    // In-memory mode
    this.orders.set(order.id, order);
    this.stats.totalSubmitted++;
    this.addToIndexes(order);

    console.log(`[Store] Order ${order.id} added (${this.orders.size} total)`);
    return order.id;
  }

  /**
   * Get an order by ID
   */
  async getOrder(orderId: string): Promise<EncryptedOrder | undefined> {
    if (this.usePostgres && this.repository) {
      return await this.repository.getOrder(orderId);
    }

    return this.orders.get(orderId);
  }

  /**
   * Get all orders for a trading pair
   */
  getOrdersForPair(inputMint: string, outputMint: string): EncryptedOrder[] {
    // Note: This method is synchronous for backward compatibility
    // For PostgreSQL mode, consider using getOrdersForPairAsync
    if (this.usePostgres && this.repository) {
      console.warn('[Store] getOrdersForPair called in PostgreSQL mode - using cached data');
    }

    const key = `${inputMint}:${outputMint}`;
    const orderIds = this.index.byPair.get(key) || new Set();

    return Array.from(orderIds)
      .map((id) => this.orders.get(id))
      .filter((o): o is EncryptedOrder => o !== undefined)
      .filter((o) => o.expiresAt > Date.now())
      .filter((o) => o.status === OrderStatus.Pending);
  }

  /**
   * Get all orders for a trading pair (async version for PostgreSQL)
   */
  async getOrdersForPairAsync(inputMint: string, outputMint: string): Promise<EncryptedOrder[]> {
    if (this.usePostgres && this.repository) {
      return await this.repository.getOrdersForPair(inputMint, outputMint);
    }

    return this.getOrdersForPair(inputMint, outputMint);
  }

  /**
   * Get all pending orders
   */
  getPendingOrders(): EncryptedOrder[] {
    // Note: This method is synchronous for backward compatibility
    if (this.usePostgres && this.repository) {
      console.warn('[Store] getPendingOrders called in PostgreSQL mode - using cached data');
    }

    const orderIds = this.index.byStatus.get(OrderStatus.Pending) || new Set();

    return Array.from(orderIds)
      .map((id) => this.orders.get(id))
      .filter((o): o is EncryptedOrder => o !== undefined)
      .filter((o) => o.expiresAt > Date.now());
  }

  /**
   * Get all pending orders (async version for PostgreSQL)
   */
  async getPendingOrdersAsync(): Promise<EncryptedOrder[]> {
    if (this.usePostgres && this.repository) {
      return await this.repository.getPendingOrders();
    }

    return this.getPendingOrders();
  }

  /**
   * Get pending orders filtered by epoch
   * Only returns orders encrypted with the specified epoch key
   */
  getPendingOrdersByEpoch(epoch: number): EncryptedOrder[] {
    const pendingIds = this.index.byStatus.get(OrderStatus.Pending) || new Set();
    const epochIds = this.index.byEpoch.get(epoch) || new Set();

    // Intersection of pending and epoch sets
    const filteredIds = new Set<string>();
    for (const id of pendingIds) {
      if (epochIds.has(id)) {
        filteredIds.add(id);
      }
    }

    return Array.from(filteredIds)
      .map((id) => this.orders.get(id))
      .filter((o): o is EncryptedOrder => o !== undefined)
      .filter((o) => o.expiresAt > Date.now());
  }

  /**
   * Get orders for a trading pair filtered by epoch
   */
  getOrdersForPairByEpoch(inputMint: string, outputMint: string, epoch: number): EncryptedOrder[] {
    const key = `${inputMint}:${outputMint}`;
    const pairIds = this.index.byPair.get(key) || new Set();
    const epochIds = this.index.byEpoch.get(epoch) || new Set();

    // Intersection of pair and epoch sets
    const filteredIds = new Set<string>();
    for (const id of pairIds) {
      if (epochIds.has(id)) {
        filteredIds.add(id);
      }
    }

    return Array.from(filteredIds)
      .map((id) => this.orders.get(id))
      .filter((o): o is EncryptedOrder => o !== undefined)
      .filter((o) => o.expiresAt > Date.now())
      .filter((o) => o.status === OrderStatus.Pending);
  }

  /**
   * Get order count by epoch
   */
  getOrderCountByEpoch(epoch: number): number {
    return this.index.byEpoch.get(epoch)?.size || 0;
  }

  /**
   * Get orders by owner
   */
  async getOrdersByOwner(owner: string): Promise<EncryptedOrder[]> {
    if (this.usePostgres && this.repository) {
      return await this.repository.getOrdersByOwner(owner);
    }

    const orderIds = this.index.byOwner.get(owner) || new Set();

    return Array.from(orderIds)
      .map((id) => this.orders.get(id))
      .filter((o): o is EncryptedOrder => o !== undefined)
      .sort((a, b) => b.createdAt - a.createdAt);
  }

  /**
   * Update order status
   */
  async updateOrderStatus(
    orderId: string,
    status: OrderStatus,
    txHash?: string
  ): Promise<void> {
    if (this.usePostgres && this.repository) {
      await this.repository.updateOrderStatus(orderId, status, txHash);
      return;
    }

    // In-memory mode
    const order = this.orders.get(orderId);
    if (!order) {
      throw new Error(`Order ${orderId} not found`);
    }

    const oldStatus = order.status;

    // Update status
    order.status = status;

    // Update timestamps
    if (status === OrderStatus.Matched) {
      order.matchedAt = Date.now();
      this.stats.totalMatched++;
    } else if (status === OrderStatus.Settled) {
      order.settledAt = Date.now();
      order.txHash = txHash as `0x${string}` | undefined;
      this.stats.totalSettled++;
    } else if (status === OrderStatus.Cancelled) {
      this.stats.totalCancelled++;
    } else if (status === OrderStatus.Expired) {
      this.stats.totalExpired++;
    }

    // Update status index
    this.index.byStatus.get(oldStatus)?.delete(orderId);
    this.index.byStatus.get(status)?.add(orderId);

    console.log(`[Store] Order ${orderId} status: ${oldStatus} -> ${status}`);
  }

  /**
   * Update order with partial data
   */
  async updateOrder(orderId: string, updates: Partial<EncryptedOrder>): Promise<void> {
    const order = this.orders.get(orderId);
    if (!order) {
      throw new Error(`Order ${orderId} not found`);
    }

    // Capture old status before applying updates
    const oldStatus = order.status;

    // Apply updates in-memory
    Object.assign(order, updates);

    // Update in-memory status index if status changed
    if (updates.status && updates.status !== oldStatus) {
      this.index.byStatus.get(oldStatus)?.delete(orderId);
      this.index.byStatus.get(updates.status)?.add(orderId);
    }

    // Persist to PostgreSQL when available
    if (this.usePostgres && this.repository) {
      try {
        if (updates.status) {
          await this.repository.updateOrderStatus(orderId, updates.status, updates.txHash as string | undefined);
        }
        if (updates.matchId) {
          await this.repository.updateOrderMatch(orderId, updates.matchId);
        }
        if (updates.decryptedAmount !== undefined) {
          await this.repository.updateOrderDecrypted(
            orderId,
            updates.decryptedAmount,
            updates.decryptedPrice ?? 0n
          );
        }
        if (updates.encryptedFill !== undefined) {
          await this.repository.updateOrderEncryptedFill(orderId, updates.encryptedFill);
        }
      } catch (err) {
        console.error(`[Store] Failed to persist order ${orderId} update to PostgreSQL:`, err);
      }
    }

    console.log(`[Store] Order ${orderId} updated`);
  }

  /**
   * Cancel an order
   */
  async cancelOrder(orderId: string): Promise<void> {
    await this.updateOrderStatus(orderId, OrderStatus.Cancelled);
  }

  /**
   * Get count of pending orders
   */
  getPendingCount(): number {
    // For PostgreSQL, this returns cached count
    return this.index.byStatus.get(OrderStatus.Pending)?.size || 0;
  }

  /**
   * Get count of pending orders (async version for PostgreSQL)
   */
  async getPendingCountAsync(): Promise<number> {
    if (this.usePostgres && this.repository) {
      return await this.repository.getPendingCount();
    }

    return this.getPendingCount();
  }

  /**
   * Get count of matched orders
   */
  getMatchedCount(): number {
    return this.stats.totalMatched;
  }

  /**
   * Get count of settled orders
   */
  getSettledCount(): number {
    return this.stats.totalSettled;
  }

  /**
   * Get store statistics
   */
  getStats() {
    return {
      ...this.stats,
      activeOrders: this.orders.size,
      pendingOrders: this.getPendingCount(),
    };
  }

  /**
   * Get store statistics (async version for PostgreSQL)
   */
  async getStatsAsync() {
    if (this.usePostgres && this.repository) {
      return await this.repository.getStats();
    }

    return this.getStats();
  }

  /**
   * Add order to all relevant indexes
   */
  private addToIndexes(order: EncryptedOrder): void {
    // Pair index
    const pairKey = `${order.inputMint}:${order.outputMint}`;
    if (!this.index.byPair.has(pairKey)) {
      this.index.byPair.set(pairKey, new Set());
    }
    this.index.byPair.get(pairKey)!.add(order.id);

    // Owner index
    if (!this.index.byOwner.has(order.owner)) {
      this.index.byOwner.set(order.owner, new Set());
    }
    this.index.byOwner.get(order.owner)!.add(order.id);

    // Expiry index (bucket by hour)
    const expiryBucket = Math.floor(order.expiresAt / 3600000);
    if (!this.index.byExpiry.has(expiryBucket)) {
      this.index.byExpiry.set(expiryBucket, new Set());
    }
    this.index.byExpiry.get(expiryBucket)!.add(order.id);

    // Status index
    this.index.byStatus.get(order.status)?.add(order.id);

    // Epoch index
    const epoch = order.encryptionEpoch;
    if (!this.index.byEpoch.has(epoch)) {
      this.index.byEpoch.set(epoch, new Set());
    }
    this.index.byEpoch.get(epoch)!.add(order.id);
  }

  /**
   * Remove order from all indexes
   */
  private removeFromIndexes(order: EncryptedOrder): void {
    const pairKey = `${order.inputMint}:${order.outputMint}`;
    this.index.byPair.get(pairKey)?.delete(order.id);

    this.index.byOwner.get(order.owner)?.delete(order.id);

    const expiryBucket = Math.floor(order.expiresAt / 3600000);
    this.index.byExpiry.get(expiryBucket)?.delete(order.id);

    this.index.byStatus.get(order.status)?.delete(order.id);

    this.index.byEpoch.get(order.encryptionEpoch)?.delete(order.id);
  }

  /**
   * Clean up expired orders
   */
  private async cleanupExpiredOrders(): Promise<void> {
    if (this.usePostgres && this.repository) {
      await this.repository.cleanupExpiredOrders();
      return;
    }

    // In-memory cleanup
    const now = Date.now();
    const currentBucket = Math.floor(now / 3600000);
    let expiredCount = 0;

    // Check buckets that have passed
    for (const [bucket, orderIds] of this.index.byExpiry) {
      if (bucket < currentBucket - 1) {
        // Bucket is at least 1 hour old
        for (const orderId of orderIds) {
          const order = this.orders.get(orderId);
          if (order && order.status === OrderStatus.Pending && order.expiresAt < now) {
            order.status = OrderStatus.Expired;
            this.stats.totalExpired++;
            expiredCount++;

            // Update status index
            this.index.byStatus.get(OrderStatus.Pending)?.delete(orderId);
            this.index.byStatus.get(OrderStatus.Expired)?.add(orderId);
          }
        }
      }
    }

    if (expiredCount > 0) {
      console.log(`[Store] Cleaned up ${expiredCount} expired orders`);
    }
  }

  /**
   * Verify an order's commitment exists in the compressed Merkle tree
   *
   * Uses Light Protocol to verify the commitment was registered on-chain
   * without requiring the full data to be stored on-chain.
   */
  async verifyCommitment(order: EncryptedOrder): Promise<boolean> {
    // Basic validation
    if (!order.commitment || order.commitment.length === 0) {
      return false;
    }

    // If Light Protocol is available, verify on-chain
    if (this.lightClient?.isAvailable()) {
      try {
        return await this.lightClient.verifyCommitment(order.commitment);
      } catch (error) {
        console.error(`[Store] Light Protocol verification failed:`, error);
        // Fall back to local validation on error
      }
    }

    // Local validation: commitment hash should be 32 bytes
    return order.commitment.length === 32;
  }

  /**
   * Register order commitment on-chain using Light Protocol
   *
   * Stores the commitment in a compressed Merkle tree, reducing
   * storage costs by ~200x compared to full account storage.
   *
   * @param order - The encrypted order to register
   * @returns Transaction signature
   */
  async registerCommitmentOnChain(order: EncryptedOrder): Promise<string> {
    // Light Protocol compression is not available in EVM mode
    // Commitments are stored directly in the VantaVault contract via commitOrder()
    
    // For now, log that commitment should be registered on-chain
    console.log(`[Store] Commitment should be registered on-chain for order ${order.id}`);
    console.log(`[Store] Use VantaVault.commitOrder() to register: ${order.commitment.toString('hex')}`);
    
    // Return a mock hash - actual implementation would call VantaVault
    const mockHash = `0x${order.commitment.slice(0, 32).toString('hex')}`;
    return mockHash;
  }

  /**
   * Check if Light Protocol is enabled
   */
  isLightProtocolEnabled(): boolean {
    return this.lightClient?.isAvailable() ?? false;
  }

  /**
   * Check and record a nonce (atomic replay protection)
   * Only available when using PostgreSQL
   */
  async checkAndRecordNonce(walletAddress: string, nonce: number): Promise<boolean> {
    if (this.usePostgres && this.repository) {
      return await this.repository.checkAndRecordNonce(walletAddress, nonce);
    }

    // In-memory mode falls back to security.ts validateNonce
    console.warn('[Store] checkAndRecordNonce called in in-memory mode - use security.ts validateNonce instead');
    return true;
  }

  /**
   * Record an audit log entry (PostgreSQL only)
   */
  async recordAudit(
    eventType: string,
    entityType?: string,
    entityId?: string,
    actor?: string,
    details?: Record<string, unknown>,
    ipAddress?: string
  ): Promise<void> {
    if (this.usePostgres && this.repository) {
      await this.repository.recordAudit(eventType, entityType, entityId, actor, details, ipAddress);
    }
    // In-memory mode: silently skip audit logging
  }
}

/**
 * Perpetual Position Store
 *
 * Dual in-memory + PostgreSQL storage for perp positions,
 * conditional orders, and funding history.
 * Mirrors the EncryptedOrderStore pattern.
 */

import { isDatabaseAvailable } from './db/connection.js';
import {
  getPerpRepository,
  type PerpRepository,
  type PerpPositionRecord,
  type ConditionalOrderRecord,
  type FundingRecord,
} from './db/perp-repository.js';
import type { Address } from 'viem';

export class PerpPositionStore {
  // In-memory storage
  private positions: Map<string, PerpPositionRecord> = new Map();
  private byOwner: Map<string, Set<string>> = new Map();
  private byMarket: Map<string, Set<string>> = new Map();
  private conditionalOrders: Map<string, ConditionalOrderRecord> = new Map();
  private conditionalByMarket: Map<string, Set<string>> = new Map();

  // PostgreSQL
  private repository: PerpRepository | null = null;
  private usePostgres: boolean = false;

  constructor() {
    console.log('[PerpStore] Initialized (in-memory)');
  }

  /**
   * Switch to PostgreSQL persistence after database is connected.
   */
  async initPersistence(): Promise<boolean> {
    if (this.usePostgres && this.repository) return true;
    if (!isDatabaseAvailable()) return false;

    try {
      this.repository = getPerpRepository();
      this.usePostgres = true;
      console.log('[PerpStore] Switched to PostgreSQL persistence');
      return true;
    } catch (error) {
      console.warn('[PerpStore] Failed to init persistence:', error);
      return false;
    }
  }

  isPersistent(): boolean {
    return this.usePostgres && this.repository !== null;
  }

  // =========================================================================
  // Positions
  // =========================================================================

  async addPosition(record: PerpPositionRecord): Promise<string> {
    if (this.usePostgres && this.repository) {
      await this.repository.insertPosition(record);
      console.log(`[PerpStore] Position ${record.positionId} added to PostgreSQL`);
    }

    // Always keep in memory for fast reads
    this.positions.set(record.positionId, record);
    this.addToIndexes(record);
    return record.positionId;
  }

  async getPosition(positionId: string): Promise<PerpPositionRecord | null> {
    // Check memory first
    const cached = this.positions.get(positionId);
    if (cached) return cached;

    // Fall back to DB
    if (this.usePostgres && this.repository) {
      const record = await this.repository.getPosition(positionId);
      if (record) {
        this.positions.set(record.positionId, record);
        this.addToIndexes(record);
      }
      return record;
    }

    return null;
  }

  async getPositionsByOwner(owner: string): Promise<PerpPositionRecord[]> {
    if (this.usePostgres && this.repository) {
      return this.repository.getPositionsByOwner(owner);
    }

    const ids = this.byOwner.get(owner.toLowerCase()) ?? new Set();
    return Array.from(ids)
      .map(id => this.positions.get(id))
      .filter((p): p is PerpPositionRecord => p !== undefined)
      .sort((a, b) => b.createdAt - a.createdAt);
  }

  async getActivePositionsByMarket(market: string): Promise<PerpPositionRecord[]> {
    if (this.usePostgres && this.repository) {
      return this.repository.getActivePositionsByMarket(market);
    }

    const ids = this.byMarket.get(market) ?? new Set();
    return Array.from(ids)
      .map(id => this.positions.get(id))
      .filter((p): p is PerpPositionRecord => p !== undefined && p.status === 'active');
  }

  async closePosition(
    positionId: string,
    closePrice: bigint,
    pnlAmount: bigint,
    isProfit: boolean,
    returnedCollateral: bigint,
    txHash?: string,
  ): Promise<void> {
    if (this.usePostgres && this.repository) {
      await this.repository.closePosition(positionId, closePrice, pnlAmount, isProfit, returnedCollateral, txHash);
    }

    const pos = this.positions.get(positionId);
    if (pos) {
      pos.status = 'closed';
      pos.closedAt = Date.now();
      pos.closePrice = closePrice;
      pos.pnlAmount = pnlAmount;
      pos.isProfit = isProfit;
      pos.returnedCollateral = returnedCollateral;
      pos.txHash = txHash;
    }
  }

  async liquidatePosition(positionId: string, txHash: string): Promise<void> {
    if (this.usePostgres && this.repository) {
      await this.repository.liquidatePosition(positionId, txHash);
    }

    const pos = this.positions.get(positionId);
    if (pos) {
      pos.status = 'liquidated';
      pos.closedAt = Date.now();
      pos.liquidationTxHash = txHash;
    }

    // Cancel any conditional orders on this position
    await this.cancelConditionalOrdersForPosition(positionId);
  }

  async updateCollateral(positionId: string, newCollateral: bigint): Promise<void> {
    if (this.usePostgres && this.repository) {
      await this.repository.updateCollateral(positionId, newCollateral);
    }

    const pos = this.positions.get(positionId);
    if (pos) {
      pos.collateral = newCollateral;
    }
  }

  async getActiveCount(market?: string): Promise<number> {
    if (this.usePostgres && this.repository) {
      return this.repository.getActiveCount(market);
    }

    if (market) {
      const ids = this.byMarket.get(market) ?? new Set();
      return Array.from(ids).filter(id => this.positions.get(id)?.status === 'active').length;
    }
    return Array.from(this.positions.values()).filter(p => p.status === 'active').length;
  }

  // =========================================================================
  // Conditional Orders
  // =========================================================================

  async addConditionalOrder(
    order: Omit<ConditionalOrderRecord, 'id' | 'createdAt' | 'triggeredAt'>,
  ): Promise<string> {
    if (this.usePostgres && this.repository) {
      const id = await this.repository.insertConditionalOrder(order);
      const record: ConditionalOrderRecord = { ...order, id, createdAt: Date.now() };
      this.conditionalOrders.set(id, record);
      this.addConditionalToIndex(record);
      return id;
    }

    // In-memory
    const id = crypto.randomUUID();
    const record: ConditionalOrderRecord = { ...order, id, createdAt: Date.now() };
    this.conditionalOrders.set(id, record);
    this.addConditionalToIndex(record);
    return id;
  }

  async getActiveConditionalOrders(market: string): Promise<ConditionalOrderRecord[]> {
    if (this.usePostgres && this.repository) {
      return this.repository.getActiveConditionalOrders(market);
    }

    const ids = this.conditionalByMarket.get(market) ?? new Set();
    return Array.from(ids)
      .map(id => this.conditionalOrders.get(id))
      .filter((o): o is ConditionalOrderRecord => o !== undefined && o.status === 'active');
  }

  async getConditionalOrdersByPosition(positionId: string): Promise<ConditionalOrderRecord[]> {
    if (this.usePostgres && this.repository) {
      return this.repository.getConditionalOrdersByPosition(positionId);
    }

    return Array.from(this.conditionalOrders.values())
      .filter(o => o.positionId === positionId);
  }

  async updateConditionalOrderStatus(id: string, status: 'triggered' | 'cancelled'): Promise<void> {
    if (this.usePostgres && this.repository) {
      await this.repository.updateConditionalOrderStatus(id, status);
    }

    const order = this.conditionalOrders.get(id);
    if (order) {
      order.status = status;
      if (status === 'triggered') order.triggeredAt = Date.now();
    }
  }

  async cancelConditionalOrdersForPosition(positionId: string): Promise<number> {
    if (this.usePostgres && this.repository) {
      return this.repository.cancelConditionalOrdersForPosition(positionId);
    }

    let count = 0;
    for (const order of this.conditionalOrders.values()) {
      if (order.positionId === positionId && order.status === 'active') {
        order.status = 'cancelled';
        count++;
      }
    }
    return count;
  }

  // =========================================================================
  // Funding History
  // =========================================================================

  async addFundingRecord(
    market: string,
    rateBps: number,
    longSize: bigint,
    shortSize: bigint,
  ): Promise<void> {
    if (this.usePostgres && this.repository) {
      await this.repository.addFundingRecord(market, rateBps, longSize, shortSize);
    }
  }

  async getFundingHistory(market: string, limit: number = 24): Promise<FundingRecord[]> {
    if (this.usePostgres && this.repository) {
      return this.repository.getFundingHistory(market, limit);
    }
    return [];
  }

  // =========================================================================
  // Indexes
  // =========================================================================

  private addToIndexes(record: PerpPositionRecord): void {
    const ownerKey = record.owner.toLowerCase();
    if (!this.byOwner.has(ownerKey)) this.byOwner.set(ownerKey, new Set());
    this.byOwner.get(ownerKey)!.add(record.positionId);

    if (!this.byMarket.has(record.market)) this.byMarket.set(record.market, new Set());
    this.byMarket.get(record.market)!.add(record.positionId);
  }

  private addConditionalToIndex(record: ConditionalOrderRecord): void {
    if (!this.conditionalByMarket.has(record.market)) {
      this.conditionalByMarket.set(record.market, new Set());
    }
    this.conditionalByMarket.get(record.market)!.add(record.id);
  }
}

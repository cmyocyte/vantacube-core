/**
 * PostgreSQL Perpetual Position Repository
 *
 * Persistent storage for perpetual positions, conditional orders,
 * and funding rate history.
 */

import { query } from './connection.js';
import type { Address, Hash } from 'viem';

// =============================================================================
// Types
// =============================================================================

export interface PerpPositionRow {
  position_id: string;
  owner: string;
  market: string;
  side: 'long' | 'short';
  size: string;
  entry_price: string;
  collateral: string;
  slot_index: number;
  status: 'active' | 'closed' | 'liquidated';
  created_at: string;
  closed_at: string | null;
  close_price: string | null;
  pnl_amount: string | null;
  is_profit: boolean | null;
  returned_collateral: string | null;
  tx_hash: string | null;
  liquidation_tx_hash: string | null;
}

export interface PerpPositionRecord {
  positionId: string;
  owner: Address;
  market: string;
  side: 'long' | 'short';
  size: bigint;
  entryPrice: bigint;
  collateral: bigint;
  slotIndex: number;
  status: 'active' | 'closed' | 'liquidated';
  createdAt: number;
  closedAt?: number;
  closePrice?: bigint;
  pnlAmount?: bigint;
  isProfit?: boolean;
  returnedCollateral?: bigint;
  txHash?: string;
  liquidationTxHash?: string;
}

export interface ConditionalOrderRow {
  id: string;
  position_id: string;
  owner: string;
  market: string;
  trigger_type: 'stop_loss' | 'take_profit';
  trigger_price: string;
  status: 'active' | 'triggered' | 'cancelled';
  created_at: string;
  triggered_at: string | null;
}

export interface ConditionalOrderRecord {
  id: string;
  positionId: string;
  owner: Address;
  market: string;
  triggerType: 'stop_loss' | 'take_profit';
  triggerPrice: bigint;
  status: 'active' | 'triggered' | 'cancelled';
  createdAt: number;
  triggeredAt?: number;
}

export interface FundingRecord {
  id: number;
  market: string;
  rateBps: number;
  longSize: bigint;
  shortSize: bigint;
  appliedAt: number;
}

// =============================================================================
// Row converters
// =============================================================================

function rowToPosition(row: PerpPositionRow): PerpPositionRecord {
  return {
    positionId: row.position_id,
    owner: row.owner as Address,
    market: row.market,
    side: row.side,
    size: BigInt(row.size),
    entryPrice: BigInt(row.entry_price),
    collateral: BigInt(row.collateral),
    slotIndex: row.slot_index,
    status: row.status,
    createdAt: new Date(row.created_at).getTime(),
    closedAt: row.closed_at ? new Date(row.closed_at).getTime() : undefined,
    closePrice: row.close_price ? BigInt(row.close_price) : undefined,
    pnlAmount: row.pnl_amount ? BigInt(row.pnl_amount) : undefined,
    isProfit: row.is_profit ?? undefined,
    returnedCollateral: row.returned_collateral ? BigInt(row.returned_collateral) : undefined,
    txHash: row.tx_hash ?? undefined,
    liquidationTxHash: row.liquidation_tx_hash ?? undefined,
  };
}

function rowToConditionalOrder(row: ConditionalOrderRow): ConditionalOrderRecord {
  return {
    id: row.id,
    positionId: row.position_id,
    owner: row.owner as Address,
    market: row.market,
    triggerType: row.trigger_type,
    triggerPrice: BigInt(row.trigger_price),
    status: row.status,
    createdAt: new Date(row.created_at).getTime(),
    triggeredAt: row.triggered_at ? new Date(row.triggered_at).getTime() : undefined,
  };
}

// =============================================================================
// Repository
// =============================================================================

export class PerpRepository {
  // --- Positions ---

  async insertPosition(record: PerpPositionRecord): Promise<string> {
    await query(
      `INSERT INTO perp_positions (
        position_id, owner, market, side, size, entry_price,
        collateral, slot_index, status, created_at
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
      [
        record.positionId,
        record.owner,
        record.market,
        record.side,
        record.size.toString(),
        record.entryPrice.toString(),
        record.collateral.toString(),
        record.slotIndex,
        record.status,
        new Date(record.createdAt),
      ]
    );
    return record.positionId;
  }

  async getPosition(positionId: string): Promise<PerpPositionRecord | null> {
    const result = await query<PerpPositionRow>(
      'SELECT * FROM perp_positions WHERE position_id = $1',
      [positionId]
    );
    return result.rows.length > 0 ? rowToPosition(result.rows[0]) : null;
  }

  async getPositionsByOwner(owner: string): Promise<PerpPositionRecord[]> {
    const result = await query<PerpPositionRow>(
      `SELECT * FROM perp_positions
       WHERE owner = $1
       ORDER BY created_at DESC
       LIMIT 100`,
      [owner]
    );
    return result.rows.map(rowToPosition);
  }

  async getActivePositionsByMarket(market: string): Promise<PerpPositionRecord[]> {
    const result = await query<PerpPositionRow>(
      `SELECT * FROM perp_positions
       WHERE market = $1 AND status = 'active'
       ORDER BY created_at ASC`,
      [market]
    );
    return result.rows.map(rowToPosition);
  }

  async closePosition(
    positionId: string,
    closePrice: bigint,
    pnlAmount: bigint,
    isProfit: boolean,
    returnedCollateral: bigint,
    txHash?: string,
  ): Promise<void> {
    const result = await query(
      `UPDATE perp_positions
       SET status = 'closed',
           closed_at = NOW(),
           close_price = $2,
           pnl_amount = $3,
           is_profit = $4,
           returned_collateral = $5,
           tx_hash = $6
       WHERE position_id = $1 AND status = 'active'`,
      [
        positionId,
        closePrice.toString(),
        pnlAmount.toString(),
        isProfit,
        returnedCollateral.toString(),
        txHash ?? null,
      ]
    );
    if (result.rowCount === 0) {
      throw new Error(`Position ${positionId} not found or not active`);
    }
  }

  async liquidatePosition(positionId: string, txHash: string): Promise<void> {
    const result = await query(
      `UPDATE perp_positions
       SET status = 'liquidated',
           closed_at = NOW(),
           liquidation_tx_hash = $2
       WHERE position_id = $1 AND status = 'active'`,
      [positionId, txHash]
    );
    if (result.rowCount === 0) {
      throw new Error(`Position ${positionId} not found or not active`);
    }
  }

  async updateCollateral(positionId: string, newCollateral: bigint): Promise<void> {
    await query(
      `UPDATE perp_positions SET collateral = $2 WHERE position_id = $1`,
      [positionId, newCollateral.toString()]
    );
  }

  async getActiveCount(market?: string): Promise<number> {
    const sql = market
      ? `SELECT COUNT(*) FROM perp_positions WHERE status = 'active' AND market = $1`
      : `SELECT COUNT(*) FROM perp_positions WHERE status = 'active'`;
    const params = market ? [market] : [];
    const result = await query<{ count: string }>(sql, params);
    return parseInt(result.rows[0].count, 10);
  }

  // --- Conditional Orders ---

  async insertConditionalOrder(record: Omit<ConditionalOrderRecord, 'id' | 'createdAt' | 'triggeredAt'>): Promise<string> {
    const result = await query<{ id: string }>(
      `INSERT INTO conditional_orders (position_id, owner, market, trigger_type, trigger_price, status)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING id`,
      [
        record.positionId,
        record.owner,
        record.market,
        record.triggerType,
        record.triggerPrice.toString(),
        record.status,
      ]
    );
    return result.rows[0].id;
  }

  async getActiveConditionalOrders(market: string): Promise<ConditionalOrderRecord[]> {
    const result = await query<ConditionalOrderRow>(
      `SELECT * FROM conditional_orders
       WHERE market = $1 AND status = 'active'
       ORDER BY created_at ASC`,
      [market]
    );
    return result.rows.map(rowToConditionalOrder);
  }

  async getConditionalOrdersByPosition(positionId: string): Promise<ConditionalOrderRecord[]> {
    const result = await query<ConditionalOrderRow>(
      `SELECT * FROM conditional_orders
       WHERE position_id = $1
       ORDER BY created_at ASC`,
      [positionId]
    );
    return result.rows.map(rowToConditionalOrder);
  }

  async updateConditionalOrderStatus(id: string, status: 'triggered' | 'cancelled'): Promise<void> {
    const triggeredAt = status === 'triggered' ? ', triggered_at = NOW()' : '';
    await query(
      `UPDATE conditional_orders SET status = $2${triggeredAt} WHERE id = $1`,
      [id, status]
    );
  }

  async cancelConditionalOrdersForPosition(positionId: string): Promise<number> {
    const result = await query(
      `UPDATE conditional_orders SET status = 'cancelled'
       WHERE position_id = $1 AND status = 'active'`,
      [positionId]
    );
    return result.rowCount ?? 0;
  }

  // --- Funding History ---

  async addFundingRecord(
    market: string,
    rateBps: number,
    longSize: bigint,
    shortSize: bigint,
  ): Promise<void> {
    await query(
      `INSERT INTO funding_history (market, rate_bps, long_size, short_size)
       VALUES ($1, $2, $3, $4)`,
      [market, rateBps, longSize.toString(), shortSize.toString()]
    );
  }

  async getFundingHistory(market: string, limit: number = 24): Promise<FundingRecord[]> {
    const result = await query<{
      id: string;
      market: string;
      rate_bps: number;
      long_size: string;
      short_size: string;
      applied_at: string;
    }>(
      `SELECT * FROM funding_history
       WHERE market = $1
       ORDER BY applied_at DESC
       LIMIT $2`,
      [market, limit]
    );
    return result.rows.map(row => ({
      id: parseInt(row.id, 10),
      market: row.market,
      rateBps: row.rate_bps,
      longSize: BigInt(row.long_size),
      shortSize: BigInt(row.short_size),
      appliedAt: new Date(row.applied_at).getTime(),
    }));
  }
}

// Singleton
let repository: PerpRepository | null = null;

export function getPerpRepository(): PerpRepository {
  if (!repository) {
    repository = new PerpRepository();
  }
  return repository;
}

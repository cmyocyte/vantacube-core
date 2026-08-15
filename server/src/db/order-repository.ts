/**
 * PostgreSQL Order Repository
 *
 * Persistent storage for encrypted orders with the same interface
 * as the in-memory EncryptedOrderStore.
 */

import { query, transaction } from './connection.js';
import { EncryptedOrder, OrderStatus, OrderType } from '../types.js';
import type { Address, Hash } from 'viem';

/**
 * Convert database row to EncryptedOrder
 */
function rowToOrder(row: OrderRow): EncryptedOrder {
  return {
    id: row.id,
    ciphertextList: row.ciphertext_list,
    ciphertextSize: row.ciphertext_size,
    inputMint: row.input_mint as Address,
    outputMint: row.output_mint as Address,
    owner: row.owner as Address,
    commitment: row.commitment,
    commitmentProof: row.commitment_proof || undefined,
    encryptionEpoch: row.encryption_epoch,
    nonce: Number(row.nonce),
    expiresAt: new Date(row.expires_at).getTime(),
    status: row.status as OrderStatus,
    createdAt: new Date(row.created_at).getTime(),
    matchedAt: row.matched_at ? new Date(row.matched_at).getTime() : undefined,
    matchId: row.match_id || undefined,
    settledAt: row.settled_at ? new Date(row.settled_at).getTime() : undefined,
    txHash: row.tx_signature ? (row.tx_signature as Hash) : undefined,
    decryptedAmount: row.decrypted_amount ? BigInt(row.decrypted_amount) : undefined,
    decryptedPrice: row.decrypted_price ? BigInt(row.decrypted_price) : undefined,
    orderType: (row.order_type ?? OrderType.Limit) as OrderType,
    userPublicKey: row.user_public_key || undefined,
    encryptedFill: row.encrypted_fill || undefined,
  };
}

interface OrderRow {
  id: string;
  ciphertext_list: Buffer;
  ciphertext_size: number;
  input_mint: string;
  output_mint: string;
  owner: string;
  commitment: Buffer;
  commitment_proof: string | null;
  encryption_epoch: number;
  nonce: string;
  expires_at: string;
  status: string;
  created_at: string;
  matched_at: string | null;
  match_id: string | null;
  settled_at: string | null;
  tx_signature: string | null;
  decrypted_amount: string | null;
  decrypted_price: string | null;
  order_type: number | null;
  user_public_key: Buffer | null;
  encrypted_fill: Buffer | null;
}

export class OrderRepository {
  /**
   * Add an encrypted order to the database
   */
  async addOrder(order: EncryptedOrder): Promise<string> {
    const result = await query<{ id: string }>(
      `INSERT INTO orders (
        id, ciphertext_list, ciphertext_size,
        input_mint, output_mint, owner,
        commitment, commitment_proof, encryption_epoch,
        nonce, status, expires_at, created_at,
        user_public_key
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
      RETURNING id`,
      [
        order.id,
        order.ciphertextList,
        order.ciphertextSize,
        order.inputMint,
        order.outputMint,
        order.owner,
        order.commitment,
        order.commitmentProof || null,
        order.encryptionEpoch,
        order.nonce,
        order.status,
        new Date(order.expiresAt),
        new Date(order.createdAt),
        order.userPublicKey || null,
      ]
    );

    console.log(`[OrderRepo] Order ${order.id} added`);
    return result.rows[0].id;
  }

  /**
   * Get an order by ID
   */
  async getOrder(orderId: string): Promise<EncryptedOrder | undefined> {
    const result = await query<OrderRow>(
      'SELECT * FROM orders WHERE id = $1',
      [orderId]
    );

    if (result.rows.length === 0) {
      return undefined;
    }

    return rowToOrder(result.rows[0]);
  }

  /**
   * Get all orders for a trading pair (pending only)
   */
  async getOrdersForPair(inputMint: string, outputMint: string): Promise<EncryptedOrder[]> {
    const result = await query<OrderRow>(
      `SELECT * FROM orders
       WHERE input_mint = $1 AND output_mint = $2
         AND status = 'pending'
         AND expires_at > NOW()
       ORDER BY created_at ASC`,
      [inputMint, outputMint]
    );

    return result.rows.map(rowToOrder);
  }

  /**
   * Get all pending orders
   */
  async getPendingOrders(): Promise<EncryptedOrder[]> {
    const result = await query<OrderRow>(
      `SELECT * FROM orders
       WHERE status = 'pending'
         AND expires_at > NOW()
       ORDER BY created_at ASC`
    );

    return result.rows.map(rowToOrder);
  }

  /**
   * Get orders by owner
   */
  async getOrdersByOwner(owner: string): Promise<EncryptedOrder[]> {
    const result = await query<OrderRow>(
      `SELECT * FROM orders
       WHERE owner = $1
       ORDER BY created_at DESC
       LIMIT 100`,
      [owner]
    );

    return result.rows.map(rowToOrder);
  }

  /**
   * Update order status
   */
  async updateOrderStatus(
    orderId: string,
    status: OrderStatus,
    txHash?: string
  ): Promise<void> {
    let sql = 'UPDATE orders SET status = $2';
    const params: unknown[] = [orderId, status];

    // Add timestamp updates based on status
    if (status === OrderStatus.Matched) {
      sql += ', matched_at = NOW()';
    } else if (status === OrderStatus.Settled) {
      sql += ', settled_at = NOW()';
      if (txHash) {
        sql += ', tx_signature = $3';
        params.push(txHash);
      }
    }

    sql += ' WHERE id = $1';

    const result = await query(sql, params);

    if (result.rowCount === 0) {
      throw new Error(`Order ${orderId} not found`);
    }

    console.log(`[OrderRepo] Order ${orderId} status updated to ${status}`);
  }

  /**
   * Update order with match info
   */
  async updateOrderMatch(
    orderId: string,
    matchId: string
  ): Promise<void> {
    await query(
      `UPDATE orders
       SET status = 'matched', matched_at = NOW(), match_id = $2
       WHERE id = $1`,
      [orderId, matchId]
    );
  }

  /**
   * Update order with decrypted values
   */
  async updateOrderDecrypted(
    orderId: string,
    decryptedAmount: bigint,
    decryptedPrice: bigint
  ): Promise<void> {
    await query(
      `UPDATE orders
       SET decrypted_amount = $2, decrypted_price = $3
       WHERE id = $1`,
      [orderId, decryptedAmount.toString(), decryptedPrice.toString()]
    );
  }

  /**
   * Update order with per-user encrypted fill (Gap Step 3)
   */
  async updateOrderEncryptedFill(
    orderId: string,
    encryptedFill: Buffer
  ): Promise<void> {
    await query(
      `UPDATE orders
       SET encrypted_fill = $2
       WHERE id = $1`,
      [orderId, encryptedFill]
    );
  }

  /**
   * Cancel an order
   */
  async cancelOrder(orderId: string): Promise<void> {
    await this.updateOrderStatus(orderId, OrderStatus.Cancelled);
  }

  /**
   * Get count of orders by status
   */
  async getCountByStatus(status: OrderStatus): Promise<number> {
    const result = await query<{ count: string }>(
      'SELECT COUNT(*) FROM orders WHERE status = $1',
      [status]
    );
    return parseInt(result.rows[0].count, 10);
  }

  /**
   * Get count of pending orders (not expired)
   */
  async getPendingCount(): Promise<number> {
    const result = await query<{ count: string }>(
      `SELECT COUNT(*) FROM orders
       WHERE status = 'pending' AND expires_at > NOW()`
    );
    return parseInt(result.rows[0].count, 10);
  }

  /**
   * Cleanup expired orders (mark as expired)
   */
  async cleanupExpiredOrders(): Promise<number> {
    const result = await query<{ cleanup_expired_orders: number }>(
      'SELECT cleanup_expired_orders()'
    );
    const count = result.rows[0]?.cleanup_expired_orders || 0;

    if (count > 0) {
      console.log(`[OrderRepo] Cleaned up ${count} expired orders`);
    }

    return count;
  }

  /**
   * Get store statistics
   */
  async getStats(): Promise<{
    totalSubmitted: number;
    totalMatched: number;
    totalSettled: number;
    totalCancelled: number;
    totalExpired: number;
    pendingOrders: number;
  }> {
    const result = await query<{
      total: string;
      pending: string;
      matched: string;
      settled: string;
      cancelled: string;
      expired: string;
    }>(`
      SELECT
        COUNT(*) as total,
        COUNT(*) FILTER (WHERE status = 'pending' AND expires_at > NOW()) as pending,
        COUNT(*) FILTER (WHERE status = 'matched') as matched,
        COUNT(*) FILTER (WHERE status = 'settled') as settled,
        COUNT(*) FILTER (WHERE status = 'cancelled') as cancelled,
        COUNT(*) FILTER (WHERE status = 'expired') as expired
      FROM orders
    `);

    const row = result.rows[0];
    return {
      totalSubmitted: parseInt(row.total, 10),
      totalMatched: parseInt(row.matched, 10),
      totalSettled: parseInt(row.settled, 10),
      totalCancelled: parseInt(row.cancelled, 10),
      totalExpired: parseInt(row.expired, 10),
      pendingOrders: parseInt(row.pending, 10),
    };
  }

  /**
   * Check if a nonce has been used (atomic check and record)
   */
  async checkAndRecordNonce(walletAddress: string, nonce: number): Promise<boolean> {
    const result = await query<{ check_and_record_nonce: boolean }>(
      'SELECT check_and_record_nonce($1, $2)',
      [walletAddress, nonce]
    );
    return result.rows[0]?.check_and_record_nonce ?? false;
  }

  /**
   * Check if a nonce has been used (without recording)
   */
  async isNonceUsed(walletAddress: string, nonce: number): Promise<boolean> {
    const result = await query<{ exists: boolean }>(
      `SELECT EXISTS(
        SELECT 1 FROM used_nonces
        WHERE wallet_address = $1 AND nonce = $2
      ) as exists`,
      [walletAddress, nonce]
    );
    return result.rows[0]?.exists ?? false;
  }

  /**
   * Cleanup old nonces
   */
  async cleanupOldNonces(): Promise<number> {
    const result = await query<{ cleanup_old_nonces: number }>(
      'SELECT cleanup_old_nonces()'
    );
    return result.rows[0]?.cleanup_old_nonces || 0;
  }

  /**
   * Record an audit log entry
   */
  async recordAudit(
    eventType: string,
    entityType?: string,
    entityId?: string,
    actor?: string,
    details?: Record<string, unknown>,
    ipAddress?: string
  ): Promise<void> {
    await query(
      `INSERT INTO audit_log (event_type, entity_type, entity_id, actor, details, ip_address)
       VALUES ($1, $2, $3, $4, $5, $6::inet)`,
      [eventType, entityType, entityId, actor, details ? JSON.stringify(details) : null, ipAddress]
    );
  }
}

// Singleton instance
let repository: OrderRepository | null = null;

export function getOrderRepository(): OrderRepository {
  if (!repository) {
    repository = new OrderRepository();
  }
  return repository;
}

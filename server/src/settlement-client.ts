/**
 * Settlement Client (Legacy Stub)
 *
 * This file is kept for backwards compatibility.
 * Settlement is now handled by the EvmClient via VantaVault contract.
 * 
 * @deprecated Use EvmClient from './evm-client.js' instead
 */

import type { Address, Hash } from 'viem';
import crypto from 'crypto';

// Settlement state enum (for compatibility)
export enum SettlementState {
  Pending = 0,
  Settled = 1,
  Refunded = 2,
  Cancelled = 3,
}

// Settlement account data structure (for compatibility)
export interface SettlementData {
  matchId: Uint8Array;
  user1: Address;
  user2: Address;
  mint1: Address;
  mint2: Address;
  amount1: bigint;
  amount2: bigint;
  clearingPrice: bigint;
  createdAt: bigint;
  expiresAt: bigint;
  user1Deposited: boolean;
  user2Deposited: boolean;
  state: SettlementState;
}

/**
 * Generate a unique match ID from intent IDs
 */
export function generateMatchId(intentId1: string, intentId2: string): Uint8Array {
  const combined = `${intentId1}:${intentId2}`;
  const hash = crypto.createHash('sha256').update(combined).digest();
  return new Uint8Array(hash);
}

/**
 * Store on-chain settlement reference (stub)
 */
export function storeOnChainSettlement(
  matchIdHex: string,
  matchId: Uint8Array,
  intentId1: string,
  intentId2: string
): void {
  console.log(`[Settlement] Stub: Would store settlement ${matchIdHex}`);
}

/**
 * Get on-chain settlement reference (stub)
 */
export function getOnChainSettlement(matchIdHex: string) {
  return null;
}

/**
 * Remove on-chain settlement reference (stub)
 */
export function removeOnChainSettlement(matchIdHex: string): void {
  console.log(`[Settlement] Stub: Would remove settlement ${matchIdHex}`);
}

/**
 * Legacy Settlement client (stub)
 * @deprecated Use EvmClient instead
 */
export class SettlementClient {
  constructor() {
    console.warn('[SettlementClient] This class is deprecated. Use EvmClient instead.');
  }

  async createSettlement(): Promise<{ matchId: Uint8Array; signature: string }> {
    throw new Error('SettlementClient is deprecated. Use EvmClient.settleMatch() instead.');
  }

  async buildSignTransaction(): Promise<string> {
    throw new Error('SettlementClient is deprecated. User signs via wallet directly.');
  }

  async executeSettlement(): Promise<string> {
    throw new Error('SettlementClient is deprecated. Use EvmClient.settleMatch() instead.');
  }

  async refundSettlement(): Promise<string> {
    throw new Error('SettlementClient is deprecated. Refunds handled by VantaVault contract.');
  }

  async getSettlement(): Promise<SettlementData | null> {
    throw new Error('SettlementClient is deprecated. Query VantaVault contract directly.');
  }
}

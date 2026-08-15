/**
 * Orderbook Client (Stub)
 *
 * This is a stub implementation for the EVM migration.
 * Order commitments are now stored in the VantaVault contract.
 */

import type { Address, Hash } from 'viem';

export interface MatchProof {
  matchId: Hash;
  bidOrderHash: Hash;
  askOrderHash: Hash;
  clearingPrice: bigint;
  clearingAmount: bigint;
  proof: Buffer;
}

/**
 * Orderbook client for on-chain commitment registration (stub)
 */
export class OrderbookClient {
  constructor() {
    console.log('[OrderbookClient] Initialized (stub mode)');
  }

  /**
   * Register an order commitment on-chain
   * In the EVM implementation, this is done via VantaVault.commitOrder()
   */
  async registerCommitment(
    commitment: Buffer,
    owner: Address,
    inputMint: Address,
    outputMint: Address,
    expiresAt: bigint
  ): Promise<Hash | null> {
    console.log(`[OrderbookClient] Stub: Would register commitment`);
    console.log(`  Owner: ${owner}`);
    console.log(`  Input: ${inputMint}`);
    console.log(`  Output: ${outputMint}`);
    console.log(`  Expires: ${expiresAt}`);
    return null;
  }

  /**
   * Verify an order commitment exists on-chain
   */
  async verifyCommitment(
    commitment: Buffer,
    orderbook: Address
  ): Promise<boolean> {
    console.log(`[OrderbookClient] Stub: Would verify commitment`);
    return true; // Stub returns true
  }

  /**
   * Submit a match proof on-chain
   */
  async submitMatchProof(proof: MatchProof): Promise<Hash | null> {
    console.log(`[OrderbookClient] Stub: Would submit match proof ${proof.matchId}`);
    return null;
  }
}

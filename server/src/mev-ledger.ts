/**
 * MEV Ledger
 *
 * Tracks all MEV/surplus captured by the protocol and manages distribution.
 *
 * Distribution Model:
 * - 60% → Users (price improvement refunds)
 * - 25% → Relay operators (privacy infrastructure incentives)
 * - 10% → Protocol treasury (sustainability)
 * - 5%  → Solver fee (execution incentive)
 */

import { BatchSurplus, SurplusResult } from './surplus-calculator.js';

// Distribution percentages (basis points for precision)
const DISTRIBUTION = {
  USERS_BPS: 6000,      // 60%
  RELAYERS_BPS: 2500,   // 25%
  PROTOCOL_BPS: 1000,   // 10%
  SOLVER_BPS: 500,      // 5%
};

// MEV distribution for a single batch
export interface MEVDistribution {
  users: bigint;
  relayers: bigint;
  protocol: bigint;
  solver: bigint;
}

// Recorded batch with distribution
export interface RecordedBatch {
  batchId: string;
  timestamp: number;
  intentsProcessed: number;
  totalSurplus: bigint;
  totalSurplusUsd: number;
  cowMatches: number;
  cowSavings: bigint;
  cowSavingsUsd: number;
  distribution: MEVDistribution;
}

// Pool-wide statistics
export interface MEVPoolStats {
  totalCaptured: bigint;
  totalCapturedUsd: number;
  totalDistributedToUsers: bigint;
  totalDistributedToRelayers: bigint;
  totalDistributedToProtocol: bigint;
  totalCowSavings: bigint;
  totalCowSavingsUsd: number;
  batchCount: number;
  intentsProcessed: number;
  last24h: {
    captured: bigint;
    capturedUsd: number;
    cowMatches: number;
  };
}

// Per-relayer reward tracking
export interface RelayerRewardEntry {
  relayerId: string;
  batchId: string;
  amount: bigint;
  timestamp: number;
}

// Pending rewards per relayer
export interface RelayerPendingRewards {
  relayerId: string;
  pendingAmount: bigint;
  pendingUsd: number;
  entries: RelayerRewardEntry[];
}

/**
 * MEV Ledger - tracks all captured value and distributions
 */
class MEVLedgerStore {
  private batches: RecordedBatch[] = [];
  private relayerRewards: Map<string, RelayerRewardEntry[]> = new Map();
  private claimedRewards: Map<string, bigint> = new Map();

  // Aggregate stats
  private stats: MEVPoolStats = {
    totalCaptured: 0n,
    totalCapturedUsd: 0,
    totalDistributedToUsers: 0n,
    totalDistributedToRelayers: 0n,
    totalDistributedToProtocol: 0n,
    totalCowSavings: 0n,
    totalCowSavingsUsd: 0,
    batchCount: 0,
    intentsProcessed: 0,
    last24h: {
      captured: 0n,
      capturedUsd: 0,
      cowMatches: 0,
    },
  };

  /**
   * Calculate distribution from total surplus
   */
  private calculateDistribution(totalSurplus: bigint): MEVDistribution {
    return {
      users: (totalSurplus * BigInt(DISTRIBUTION.USERS_BPS)) / 10000n,
      relayers: (totalSurplus * BigInt(DISTRIBUTION.RELAYERS_BPS)) / 10000n,
      protocol: (totalSurplus * BigInt(DISTRIBUTION.PROTOCOL_BPS)) / 10000n,
      solver: (totalSurplus * BigInt(DISTRIBUTION.SOLVER_BPS)) / 10000n,
    };
  }

  /**
   * Record a processed batch and its MEV capture
   */
  recordBatch(batchSurplus: BatchSurplus, activeRelayers: string[]): RecordedBatch {
    const distribution = this.calculateDistribution(batchSurplus.totalSurplus);

    const recorded: RecordedBatch = {
      batchId: batchSurplus.batchId,
      timestamp: batchSurplus.timestamp,
      intentsProcessed: batchSurplus.intentsProcessed,
      totalSurplus: batchSurplus.totalSurplus,
      totalSurplusUsd: batchSurplus.totalSurplusUsd,
      cowMatches: batchSurplus.cowMatches,
      cowSavings: batchSurplus.totalCowSavings,
      cowSavingsUsd: batchSurplus.totalCowSavingsUsd,
      distribution,
    };

    this.batches.push(recorded);

    // Update aggregate stats
    this.stats.totalCaptured += batchSurplus.totalSurplus;
    this.stats.totalCapturedUsd += batchSurplus.totalSurplusUsd;
    this.stats.totalDistributedToUsers += distribution.users;
    this.stats.totalDistributedToRelayers += distribution.relayers;
    this.stats.totalDistributedToProtocol += distribution.protocol;
    this.stats.totalCowSavings += batchSurplus.totalCowSavings;
    this.stats.totalCowSavingsUsd += batchSurplus.totalCowSavingsUsd;
    this.stats.batchCount++;
    this.stats.intentsProcessed += batchSurplus.intentsProcessed;

    // Distribute relayer rewards equally among active relayers
    if (activeRelayers.length > 0 && distribution.relayers > 0n) {
      const perRelayer = distribution.relayers / BigInt(activeRelayers.length);

      for (const relayerId of activeRelayers) {
        const entry: RelayerRewardEntry = {
          relayerId,
          batchId: batchSurplus.batchId,
          amount: perRelayer,
          timestamp: batchSurplus.timestamp,
        };

        const existing = this.relayerRewards.get(relayerId) || [];
        existing.push(entry);
        this.relayerRewards.set(relayerId, existing);
      }
    }

    // Cleanup old batches (keep last 1000)
    if (this.batches.length > 1000) {
      this.batches = this.batches.slice(-1000);
    }

    // Update 24h stats
    this.updateLast24hStats();

    console.log(`[MEV Ledger] Recorded batch ${batchSurplus.batchId}: surplus=${batchSurplus.totalSurplusUsd.toFixed(4)} USD, CoW=${batchSurplus.cowMatches}`);

    return recorded;
  }

  /**
   * Get pending rewards for a relayer
   */
  getRelayerPendingRewards(relayerId: string): RelayerPendingRewards {
    const entries = this.relayerRewards.get(relayerId) || [];
    const claimed = this.claimedRewards.get(relayerId) || 0n;

    const totalEarned = entries.reduce((sum, e) => sum + e.amount, 0n);
    const pendingAmount = totalEarned - claimed;

    // Estimate USD (using HYPE price as proxy)
    const HYPE_PRICE = 25;
    const pendingUsd = (Number(pendingAmount) / 1e18) * HYPE_PRICE;

    return {
      relayerId,
      pendingAmount,
      pendingUsd,
      entries,
    };
  }

  /**
   * Mark rewards as claimed for a relayer
   */
  markRewardsClaimed(relayerId: string, amount: bigint, txHash: string): void {
    const current = this.claimedRewards.get(relayerId) || 0n;
    this.claimedRewards.set(relayerId, current + amount);
    console.log(`[MEV Ledger] Relayer ${relayerId} claimed ${amount} (tx: ${txHash})`);
  }

  /**
   * Get pool-wide statistics
   */
  getPoolStats(): MEVPoolStats {
    return { ...this.stats };
  }

  /**
   * Get recent batches
   */
  getRecentBatches(limit: number = 50): RecordedBatch[] {
    return this.batches.slice(-limit);
  }

  /**
   * Get all relayer IDs with pending rewards
   */
  getRelayersWithRewards(): string[] {
    const relayers: string[] = [];

    for (const [relayerId, entries] of this.relayerRewards) {
      const totalEarned = entries.reduce((sum, e) => sum + e.amount, 0n);
      const claimed = this.claimedRewards.get(relayerId) || 0n;

      if (totalEarned > claimed) {
        relayers.push(relayerId);
      }
    }

    return relayers;
  }

  /**
   * Update 24h rolling stats
   */
  private updateLast24hStats(): void {
    const now = Date.now();
    const cutoff = now - 24 * 60 * 60 * 1000;

    let captured = 0n;
    let capturedUsd = 0;
    let cowMatches = 0;

    for (const batch of this.batches) {
      if (batch.timestamp >= cutoff) {
        captured += batch.totalSurplus;
        capturedUsd += batch.totalSurplusUsd;
        cowMatches += batch.cowMatches;
      }
    }

    this.stats.last24h = { captured, capturedUsd, cowMatches };
  }

  /**
   * Export ledger state for persistence
   */
  exportState(): {
    batches: RecordedBatch[];
    relayerRewards: [string, RelayerRewardEntry[]][];
    claimedRewards: [string, string][];
    stats: MEVPoolStats;
  } {
    return {
      batches: this.batches,
      relayerRewards: Array.from(this.relayerRewards.entries()),
      claimedRewards: Array.from(this.claimedRewards.entries()).map(([k, v]) => [k, v.toString()]),
      stats: {
        ...this.stats,
        totalCaptured: this.stats.totalCaptured,
        totalDistributedToUsers: this.stats.totalDistributedToUsers,
        totalDistributedToRelayers: this.stats.totalDistributedToRelayers,
        totalDistributedToProtocol: this.stats.totalDistributedToProtocol,
        totalCowSavings: this.stats.totalCowSavings,
        last24h: {
          ...this.stats.last24h,
          captured: this.stats.last24h.captured,
        },
      },
    };
  }

  /**
   * Get summary for API response
   */
  getSummary(): {
    totalCapturedUsd: number;
    totalDistributedUsd: number;
    cowMatchRate: number;
    avgSurplusPerIntent: number;
    activeRelayers: number;
    last24hCapturedUsd: number;
  } {
    const totalDistributedUsd = this.stats.totalCapturedUsd;
    const cowMatchRate = this.stats.intentsProcessed > 0
      ? (this.stats.last24h.cowMatches / Math.max(1, this.stats.intentsProcessed)) * 100
      : 0;
    const avgSurplusPerIntent = this.stats.intentsProcessed > 0
      ? this.stats.totalCapturedUsd / this.stats.intentsProcessed
      : 0;

    return {
      totalCapturedUsd: this.stats.totalCapturedUsd,
      totalDistributedUsd,
      cowMatchRate,
      avgSurplusPerIntent,
      activeRelayers: this.relayerRewards.size,
      last24hCapturedUsd: this.stats.last24h.capturedUsd,
    };
  }
}

// Singleton instance
export const mevLedger = new MEVLedgerStore();

// Export class for testing
export { MEVLedgerStore };

// Alias for consistency with other modules
export { MEVLedgerStore as MEVLedger };

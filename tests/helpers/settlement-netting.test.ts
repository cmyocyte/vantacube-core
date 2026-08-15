/**
 * Frontier 5A: Settlement Netting Unit Tests
 *
 * Tests the netting algorithm in isolation — no EVM, no Anvil, pure logic.
 */

import { describe, it, expect } from 'vitest';
import { keccak256, toHex, type Address, type Hash } from 'viem';

// ---------------------------------------------------------------------------
// Inline types (mirror fhe-coordinator.ts to avoid import dependency)
// ---------------------------------------------------------------------------

interface SettlementBufferEntry {
  matchId: string;
  bidOrderId: string;
  askOrderId: string;
  bidOwner: Address;
  askOwner: Address;
  tokenA: Address;
  tokenB: Address;
  amountA: bigint;
  amountB: bigint;
  timestamp: number;
}

interface NettedSettlement {
  nettedId: Hash;
  userA: Address;
  userB: Address;
  tokenA: Address;
  tokenB: Address;
  netAmountA: bigint;
  netAmountB: bigint;
  constituentMatchIds: string[];
}

// ---------------------------------------------------------------------------
// Standalone netting function (identical to FheCoordinator.netSettlements)
// ---------------------------------------------------------------------------

function netSettlements(entries: SettlementBufferEntry[]): NettedSettlement[] {
  const groups = new Map<string, SettlementBufferEntry[]>();

  for (const entry of entries) {
    const users = [entry.bidOwner.toLowerCase(), entry.askOwner.toLowerCase()].sort();
    const tokens = [entry.tokenA.toLowerCase(), entry.tokenB.toLowerCase()].sort();
    const key = `${users[0]}:${users[1]}:${tokens[0]}:${tokens[1]}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key)!.push(entry);
  }

  const result: NettedSettlement[] = [];

  for (const [, group] of groups) {
    const flows = new Map<string, Map<string, bigint>>();

    const adjustFlow = (user: string, token: string, delta: bigint) => {
      const userKey = user.toLowerCase();
      const tokenKey = token.toLowerCase();
      if (!flows.has(userKey)) flows.set(userKey, new Map());
      const userFlows = flows.get(userKey)!;
      userFlows.set(tokenKey, (userFlows.get(tokenKey) ?? 0n) + delta);
    };

    for (const entry of group) {
      adjustFlow(entry.bidOwner, entry.tokenA, -entry.amountA);
      adjustFlow(entry.bidOwner, entry.tokenB, entry.amountB);
      adjustFlow(entry.askOwner, entry.tokenB, -entry.amountB);
      adjustFlow(entry.askOwner, entry.tokenA, entry.amountA);
    }

    const userSet = new Set<string>();
    const tokenSet = new Set<string>();
    for (const entry of group) {
      userSet.add(entry.bidOwner.toLowerCase());
      userSet.add(entry.askOwner.toLowerCase());
      tokenSet.add(entry.tokenA.toLowerCase());
      tokenSet.add(entry.tokenB.toLowerCase());
    }
    const users = [...userSet].sort();
    const tokens = [...tokenSet].sort();

    if (users.length !== 2 || tokens.length !== 2) {
      for (const entry of group) {
        const matchIdHash = keccak256(Buffer.from(entry.matchId, 'hex')) as Hash;
        result.push({
          nettedId: matchIdHash,
          userA: entry.bidOwner,
          userB: entry.askOwner,
          tokenA: entry.tokenA,
          tokenB: entry.tokenB,
          netAmountA: entry.amountA,
          netAmountB: entry.amountB,
          constituentMatchIds: [entry.matchId],
        });
      }
      continue;
    }

    const user0Flow0 = flows.get(users[0])?.get(tokens[0]) ?? 0n;
    const user0Flow1 = flows.get(users[0])?.get(tokens[1]) ?? 0n;

    if (user0Flow0 === 0n && user0Flow1 === 0n) continue;

    let userA: Address, userB: Address, tA: Address, tB: Address;
    let netA: bigint, netB: bigint;

    if (user0Flow0 <= 0n) {
      userA = users[0] as Address;
      userB = users[1] as Address;
      tA = tokens[0] as Address;
      tB = tokens[1] as Address;
      netA = user0Flow0 < 0n ? -user0Flow0 : 0n;
      netB = user0Flow1 > 0n ? user0Flow1 : 0n;
    } else {
      userA = users[1] as Address;
      userB = users[0] as Address;
      tA = tokens[0] as Address;
      tB = tokens[1] as Address;
      netA = user0Flow0;
      netB = user0Flow1 < 0n ? -user0Flow1 : 0n;
    }

    if (netA === 0n && netB === 0n) continue;

    const resolveOriginalAddr = (lc: string): Address => {
      for (const e of group) {
        if (e.bidOwner.toLowerCase() === lc) return e.bidOwner;
        if (e.askOwner.toLowerCase() === lc) return e.askOwner;
      }
      return lc as Address;
    };
    const resolveOriginalToken = (lc: string): Address => {
      for (const e of group) {
        if (e.tokenA.toLowerCase() === lc) return e.tokenA;
        if (e.tokenB.toLowerCase() === lc) return e.tokenB;
      }
      return lc as Address;
    };

    userA = resolveOriginalAddr(userA.toLowerCase());
    userB = resolveOriginalAddr(userB.toLowerCase());
    tA = resolveOriginalToken(tA.toLowerCase());
    tB = resolveOriginalToken(tB.toLowerCase());

    const constituentIds = group.map(e => e.matchId);
    const nettedId = keccak256(toHex(constituentIds.join(':'))) as Hash;

    result.push({
      nettedId,
      userA, userB,
      tokenA: tA, tokenB: tB,
      netAmountA: netA, netAmountB: netB,
      constituentMatchIds: constituentIds,
    });
  }

  return result;
}

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

const ALICE = '0xAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAa' as Address;
const BOB = '0xBbBbBbBbBbBbBbBbBbBbBbBbBbBbBbBbBbBbBbBb' as Address;
const CAROL = '0xCcCcCcCcCcCcCcCcCcCcCcCcCcCcCcCcCcCcCcCc' as Address;
const HYPE = '0x1111111111111111111111111111111111111111' as Address;
const USDC = '0x2222222222222222222222222222222222222222' as Address;
const WETH = '0x3333333333333333333333333333333333333333' as Address;

let matchCounter = 0;
function makeEntry(
  bidOwner: Address,
  askOwner: Address,
  tokenA: Address,
  tokenB: Address,
  amountA: bigint,
  amountB: bigint,
): SettlementBufferEntry {
  matchCounter++;
  return {
    matchId: matchCounter.toString(16).padStart(64, '0'),
    bidOrderId: `bid-${matchCounter}`,
    askOrderId: `ask-${matchCounter}`,
    bidOwner,
    askOwner,
    tokenA,
    tokenB,
    amountA,
    amountB,
    timestamp: Date.now(),
  };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('Frontier 5A: Settlement Netting', () => {
  it('single settlement passes through unchanged', () => {
    const entry = makeEntry(ALICE, BOB, HYPE, USDC, 100n, 200n);
    const result = netSettlements([entry]);

    expect(result.length).toBe(1);
    expect(result[0].netAmountA).toBe(100n);
    expect(result[0].netAmountB).toBe(200n);
    expect(result[0].constituentMatchIds).toEqual([entry.matchId]);
  });

  it('two same-direction settlements net into one', () => {
    // Alice buys 100 HYPE for 200 USDC, then 50 HYPE for 100 USDC
    const e1 = makeEntry(ALICE, BOB, HYPE, USDC, 100n, 200n);
    const e2 = makeEntry(ALICE, BOB, HYPE, USDC, 50n, 100n);
    const result = netSettlements([e1, e2]);

    expect(result.length).toBe(1);
    expect(result[0].netAmountA).toBe(150n); // 100 + 50
    expect(result[0].netAmountB).toBe(300n); // 200 + 100
    expect(result[0].constituentMatchIds.length).toBe(2);
  });

  it('cross-direction settlements partially cancel', () => {
    // Alice buys 100 HYPE for 200 USDC from Bob
    const e1 = makeEntry(ALICE, BOB, HYPE, USDC, 100n, 200n);
    // Bob buys 30 HYPE for 60 USDC from Alice (reverse direction)
    const e2 = makeEntry(BOB, ALICE, HYPE, USDC, 30n, 60n);
    const result = netSettlements([e1, e2]);

    expect(result.length).toBe(1);
    // Net: Alice pays 70 HYPE (100 - 30), receives 140 USDC (200 - 60)
    expect(result[0].netAmountA).toBe(70n);
    expect(result[0].netAmountB).toBe(140n);
  });

  it('exactly equal opposing settlements cancel to zero', () => {
    const e1 = makeEntry(ALICE, BOB, HYPE, USDC, 100n, 200n);
    const e2 = makeEntry(BOB, ALICE, HYPE, USDC, 100n, 200n);
    const result = netSettlements([e1, e2]);

    // Zero net flow — dropped entirely
    expect(result.length).toBe(0);
  });

  it('multiple independent pairs net independently', () => {
    // Alice-Bob HYPE/USDC pair
    const e1 = makeEntry(ALICE, BOB, HYPE, USDC, 100n, 200n);
    const e2 = makeEntry(ALICE, BOB, HYPE, USDC, 50n, 100n);
    // Alice-Carol HYPE/USDC pair (different group)
    const e3 = makeEntry(ALICE, CAROL, HYPE, USDC, 80n, 160n);
    const result = netSettlements([e1, e2, e3]);

    expect(result.length).toBe(2); // Two distinct groups
    // Find Alice-Bob group
    const abGroup = result.find(r =>
      r.constituentMatchIds.length === 2
    )!;
    expect(abGroup.netAmountA).toBe(150n);
    // Find Alice-Carol group
    const acGroup = result.find(r =>
      r.constituentMatchIds.length === 1
    )!;
    expect(acGroup.netAmountA).toBe(80n);
  });

  it('three settlements net correctly', () => {
    // Alice→Bob: 100 HYPE for 200 USDC
    const e1 = makeEntry(ALICE, BOB, HYPE, USDC, 100n, 200n);
    // Alice→Bob: 50 HYPE for 100 USDC
    const e2 = makeEntry(ALICE, BOB, HYPE, USDC, 50n, 100n);
    // Bob→Alice: 30 HYPE for 60 USDC
    const e3 = makeEntry(BOB, ALICE, HYPE, USDC, 30n, 60n);
    const result = netSettlements([e1, e2, e3]);

    expect(result.length).toBe(1);
    // Net: Alice pays 120 HYPE (150 - 30), receives 240 USDC (300 - 60)
    expect(result[0].netAmountA).toBe(120n);
    expect(result[0].netAmountB).toBe(240n);
    expect(result[0].constituentMatchIds.length).toBe(3);
  });

  it('different token pairs are kept separate', () => {
    // Alice-Bob HYPE/USDC
    const e1 = makeEntry(ALICE, BOB, HYPE, USDC, 100n, 200n);
    // Alice-Bob WETH/USDC (different token pair)
    const e2 = makeEntry(ALICE, BOB, WETH, USDC, 1n, 3000n);
    const result = netSettlements([e1, e2]);

    expect(result.length).toBe(2); // Separate groups
  });

  it('netting preserves original-case addresses', () => {
    const entry = makeEntry(ALICE, BOB, HYPE, USDC, 100n, 200n);
    const result = netSettlements([entry]);

    expect(result.length).toBe(1);
    // Should preserve checksum-case addresses
    expect(result[0].tokenA).toBe(HYPE);
    expect(result[0].tokenB).toBe(USDC);
  });

  it('nettedId is deterministic for same constituents', () => {
    const e1 = makeEntry(ALICE, BOB, HYPE, USDC, 100n, 200n);
    const e2 = makeEntry(ALICE, BOB, HYPE, USDC, 50n, 100n);

    const result1 = netSettlements([e1, e2]);
    const result2 = netSettlements([e1, e2]);

    expect(result1[0].nettedId).toBe(result2[0].nettedId);
  });

  it('large batch reduces significantly', () => {
    // 20 identical settlements between Alice and Bob
    const entries: SettlementBufferEntry[] = [];
    for (let i = 0; i < 20; i++) {
      entries.push(makeEntry(ALICE, BOB, HYPE, USDC, 10n, 20n));
    }
    const result = netSettlements(entries);

    expect(result.length).toBe(1); // 20 → 1 = 95% reduction
    expect(result[0].netAmountA).toBe(200n); // 20 × 10
    expect(result[0].netAmountB).toBe(400n); // 20 × 20
    expect(result[0].constituentMatchIds.length).toBe(20);
  });

  it('empty input returns empty', () => {
    const result = netSettlements([]);
    expect(result.length).toBe(0);
  });
});

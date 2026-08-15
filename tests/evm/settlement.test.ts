/**
 * Settlement Flow Tests
 * 
 * Tests the match settlement functionality of VantaVault.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import {
  createPublicClient,
  createWalletClient,
  http,
  parseAbi,
  keccak256,
  toHex,
  type Address,
  type Hash,
} from 'viem';
import { foundry } from 'viem/chains';
import { privateKeyToAccount } from 'viem/accounts';
import {
  isAnvilRunning,
  DEPLOYER,
  USER_A,
  USER_B,
  COPROCESSOR,
} from '../helpers/anvil.js';
import {
  createMockSettlement,
  generateMatchId,
  TEST_TOKENS,
} from '../helpers/fixtures.js';

const RPC_URL = 'http://127.0.0.1:8545';
const ANVIL_PORT = 8545;

// VantaVault ABI (settlement functions)
const VANTA_VAULT_ABI = parseAbi([
  'function settleMatch(bytes32 matchId, address userA, address userB, address tokenA, uint256 amountA, address tokenB, uint256 amountB) external',
  'function batchSettleMatches((bytes32 matchId, address userA, address userB, address tokenA, uint256 amountA, address tokenB, uint256 amountB)[] settlements) external',
  'function settledMatches(bytes32 matchId) view returns (bool)',
  'function coprocessorAuthority() view returns (address)',
  'event BatchSettled(bytes32 indexed batchId, uint256 count, uint256 timestamp)',
]);

const describeWithAnvil = process.env.SKIP_ANVIL ? describe.skip : describe;

describeWithAnvil('VantaVault Settlement Tests', () => {
  let vaultAddress: Address;
  let publicClient: ReturnType<typeof createPublicClient>;

  beforeAll(async () => {
    // Wait for Anvil to be ready (may be started by another test file)
    let retries = 10;
    let running = false;
    
    while (retries > 0 && !running) {
      running = await isAnvilRunning(ANVIL_PORT);
      if (!running) {
        await new Promise(resolve => setTimeout(resolve, 500));
        retries--;
      }
    }
    
    if (!running) {
      console.log('[Test] Anvil not running, tests will be skipped');
    }

    publicClient = createPublicClient({
      chain: foundry,
      transport: http(RPC_URL),
    });

    vaultAddress = (process.env.VANTA_VAULT_ADDRESS || process.env.NEXUS_VAULT_ADDRESS || '0x0000000000000000000000000000000000000000') as Address;
  });

  it('should generate valid match IDs', () => {
    const matchId = generateMatchId();
    expect(matchId).toMatch(/^0x[a-f0-9]{64}$/);
    console.log(`[Test] Generated match ID: ${matchId}`);
  });

  it('should create valid settlement params', () => {
    const settlement = createMockSettlement();
    
    expect(settlement.matchId).toBeDefined();
    expect(settlement.userA).toBe(USER_A.address);
    expect(settlement.userB).toBe(USER_B.address);
    expect(settlement.amountA).toBeGreaterThan(0n);
    expect(settlement.amountB).toBeGreaterThan(0n);
    
    console.log('[Test] Settlement params:', {
      matchId: settlement.matchId,
      userA: settlement.userA,
      userB: settlement.userB,
      amountA: settlement.amountA.toString(),
      amountB: settlement.amountB.toString(),
    });
  });

  it.skip('should settle a match (requires deployed vault with coprocessor)', async () => {
    if (vaultAddress === '0x0000000000000000000000000000000000000000') {
      console.log('[Test] Skipping - no vault address configured');
      return;
    }

    // Create wallet client as coprocessor
    const account = privateKeyToAccount(COPROCESSOR.privateKey);
    const walletClient = createWalletClient({
      account,
      chain: foundry,
      transport: http(RPC_URL),
    });

    const settlement = createMockSettlement();

    // This requires:
    // 1. Deployed VantaVault
    // 2. Coprocessor set as authority
    // 3. Users have deposited tokens

    // const hash = await walletClient.writeContract({
    //   address: vaultAddress,
    //   abi: VANTA_VAULT_ABI,
    //   functionName: 'settleMatch',
    //   args: [
    //     settlement.matchId,
    //     settlement.userA,
    //     settlement.userB,
    //     settlement.tokenA,
    //     settlement.amountA,
    //     settlement.tokenB,
    //     settlement.amountB,
    //   ],
    // });

    // const receipt = await publicClient.waitForTransactionReceipt({ hash });
    // expect(receipt.status).toBe('success');
    // console.log(`[Test] Settlement tx: ${hash}`);
  });

  it.skip('should reject settlement from non-coprocessor', async () => {
    if (vaultAddress === '0x0000000000000000000000000000000000000000') {
      console.log('[Test] Skipping - no vault address configured');
      return;
    }

    // Create wallet client as regular user (not coprocessor)
    const account = privateKeyToAccount(USER_A.privateKey);
    const walletClient = createWalletClient({
      account,
      chain: foundry,
      transport: http(RPC_URL),
    });

    const settlement = createMockSettlement();

    // This should revert with "Only coprocessor"
    // await expect(
    //   walletClient.writeContract({
    //     address: vaultAddress,
    //     abi: VANTA_VAULT_ABI,
    //     functionName: 'settleMatch',
    //     args: [
    //       settlement.matchId,
    //       settlement.userA,
    //       settlement.userB,
    //       settlement.tokenA,
    //       settlement.amountA,
    //       settlement.tokenB,
    //       settlement.amountB,
    //     ],
    //   })
    // ).rejects.toThrow();
  });

  it.skip('should batch settle multiple matches', async () => {
    if (vaultAddress === '0x0000000000000000000000000000000000000000') {
      console.log('[Test] Skipping - no vault address configured');
      return;
    }

    // Create multiple settlements
    const settlements = [
      createMockSettlement(),
      createMockSettlement({ matchId: generateMatchId() }),
      createMockSettlement({ matchId: generateMatchId() }),
    ];

    // Batch settlement test
    console.log(`[Test] Batch settling ${settlements.length} matches`);
  });
});

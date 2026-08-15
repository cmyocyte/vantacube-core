/**
 * Deposit Flow Tests
 * 
 * Tests the deposit and withdrawal functionality of VantaVault.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import {
  createPublicClient,
  createWalletClient,
  http,
  parseAbi,
  parseEther,
  formatEther,
  type Address,
} from 'viem';
import { foundry } from 'viem/chains';
import { privateKeyToAccount } from 'viem/accounts';
import {
  startAnvil,
  stopAnvil,
  isAnvilRunning,
  DEPLOYER,
  USER_A,
  USER_B,
} from '../helpers/anvil.js';

// Test configuration
const RPC_URL = 'http://127.0.0.1:8545';
const ANVIL_PORT = 8545;

// VantaVault ABI (for testing)
const VANTA_VAULT_ABI = parseAbi([
  'function deposit(address token, uint256 amount) external',
  'function withdraw(address token, uint256 amount) external',
  'function balances(address user, address token) view returns (uint256)',
  'function owner() view returns (address)',
  'function paused() view returns (bool)',
]);

// Skip tests if Anvil is not available
const describeWithAnvil = process.env.SKIP_ANVIL ? describe.skip : describe;

describeWithAnvil('VantaVault Deposit Tests', () => {
  let vaultAddress: Address;
  let publicClient: ReturnType<typeof createPublicClient>;
  let anvilRunning = false;

  beforeAll(async () => {
    // Check if Anvil is already running
    if (await isAnvilRunning(ANVIL_PORT)) {
      console.log('[Test] Using existing Anvil instance');
      anvilRunning = true;
    } else {
      // Start Anvil for tests
      console.log('[Test] Starting Anvil...');
      await startAnvil({ port: ANVIL_PORT });
      anvilRunning = true;
    }

    // Create public client
    publicClient = createPublicClient({
      chain: foundry,
      transport: http(RPC_URL),
    });

    // In real tests, deploy contracts here
    // For now, skip if no vault address is set
    vaultAddress = (process.env.VANTA_VAULT_ADDRESS || process.env.NEXUS_VAULT_ADDRESS || '0x0000000000000000000000000000000000000000') as Address;
  });

  afterAll(() => {
    // Don't stop Anvil if it was already running
    if (anvilRunning && !process.env.KEEP_ANVIL) {
      // stopAnvil();
    }
  });

  it('should check Anvil connection', async () => {
    const blockNumber = await publicClient.getBlockNumber();
    expect(blockNumber).toBeGreaterThanOrEqual(0n);
    console.log(`[Test] Connected to Anvil at block ${blockNumber}`);
  });

  it('should have test accounts with balance', async () => {
    const balance = await publicClient.getBalance({
      address: USER_A.address,
    });
    
    expect(balance).toBeGreaterThan(0n);
    console.log(`[Test] USER_A balance: ${formatEther(balance)} ETH`);
  });

  it.skip('should deposit tokens to vault', async () => {
    if (vaultAddress === '0x0000000000000000000000000000000000000000') {
      console.log('[Test] Skipping - no vault address configured');
      return;
    }

    const account = privateKeyToAccount(USER_A.privateKey);
    const walletClient = createWalletClient({
      account,
      chain: foundry,
      transport: http(RPC_URL),
    });

    // This test requires deployed MockERC20 tokens
    // const depositAmount = parseEther('100');
    
    // const hash = await walletClient.writeContract({
    //   address: vaultAddress,
    //   abi: VANTA_VAULT_ABI,
    //   functionName: 'deposit',
    //   args: [TEST_TOKENS.USDC, depositAmount],
    // });
    
    // await publicClient.waitForTransactionReceipt({ hash });
    // console.log(`[Test] Deposit tx: ${hash}`);
  });

  it.skip('should query vault balance', async () => {
    if (vaultAddress === '0x0000000000000000000000000000000000000000') {
      console.log('[Test] Skipping - no vault address configured');
      return;
    }

    // const balance = await publicClient.readContract({
    //   address: vaultAddress,
    //   abi: VANTA_VAULT_ABI,
    //   functionName: 'balances',
    //   args: [USER_A.address, TEST_TOKENS.USDC],
    // });
    
    // expect(balance).toBeGreaterThan(0n);
    // console.log(`[Test] Vault balance: ${balance}`);
  });

  it.skip('should withdraw tokens from vault', async () => {
    if (vaultAddress === '0x0000000000000000000000000000000000000000') {
      console.log('[Test] Skipping - no vault address configured');
      return;
    }

    // Similar to deposit test
  });
});

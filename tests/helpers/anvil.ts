/**
 * Anvil Test Helper
 * 
 * Utilities for managing a local Anvil node for testing.
 */

import { spawn, type ChildProcess } from 'child_process';
import { createPublicClient, http, type PublicClient } from 'viem';
import { foundry } from 'viem/chains';

export interface AnvilConfig {
  port: number;
  chainId: number;
  blockTime?: number;
  accounts?: number;
  balance?: number;
}

const DEFAULT_CONFIG: AnvilConfig = {
  port: 8545,
  chainId: 31337,
  blockTime: 1,
  accounts: 10,
  balance: 10000,
};

let anvilProcess: ChildProcess | null = null;

/**
 * Start Anvil local node
 */
export async function startAnvil(config: Partial<AnvilConfig> = {}): Promise<void> {
  const cfg = { ...DEFAULT_CONFIG, ...config };

  if (anvilProcess) {
    console.log('[Anvil] Already running');
    return;
  }

  return new Promise((resolve, reject) => {
    const args = [
      '--port', cfg.port.toString(),
      '--chain-id', cfg.chainId.toString(),
      '--accounts', (cfg.accounts || 10).toString(),
      '--balance', (cfg.balance || 10000).toString(),
    ];

    if (cfg.blockTime) {
      args.push('--block-time', cfg.blockTime.toString());
    }

    anvilProcess = spawn('anvil', args, {
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    let started = false;

    anvilProcess.stdout?.on('data', (data: Buffer) => {
      const output = data.toString();
      if (!started && output.includes('Listening on')) {
        started = true;
        console.log(`[Anvil] Started on port ${cfg.port}`);
        resolve();
      }
    });

    anvilProcess.stderr?.on('data', (data: Buffer) => {
      if (!started) {
        console.error('[Anvil] Error:', data.toString());
      }
    });

    anvilProcess.on('error', (err) => {
      reject(new Error(`Failed to start Anvil: ${err.message}`));
    });

    anvilProcess.on('close', (code) => {
      if (!started) {
        reject(new Error(`Anvil exited with code ${code}`));
      }
      anvilProcess = null;
    });

    // Timeout after 10 seconds
    setTimeout(() => {
      if (!started) {
        stopAnvil();
        reject(new Error('Anvil startup timeout'));
      }
    }, 10000);
  });
}

/**
 * Stop Anvil local node
 */
export function stopAnvil(): void {
  if (anvilProcess) {
    anvilProcess.kill();
    anvilProcess = null;
    console.log('[Anvil] Stopped');
  }
}

/**
 * Check if Anvil is running
 */
export async function isAnvilRunning(port: number = 8545): Promise<boolean> {
  try {
    const client = createPublicClient({
      chain: foundry,
      transport: http(`http://127.0.0.1:${port}`),
    });
    await client.getBlockNumber();
    return true;
  } catch {
    return false;
  }
}

/**
 * Wait for Anvil to be ready
 */
export async function waitForAnvil(port: number = 8545, timeoutMs: number = 30000): Promise<void> {
  const start = Date.now();
  
  while (Date.now() - start < timeoutMs) {
    if (await isAnvilRunning(port)) {
      return;
    }
    await new Promise(resolve => setTimeout(resolve, 500));
  }
  
  throw new Error('Timeout waiting for Anvil to start');
}

/**
 * Get Anvil public client
 */
export function getAnvilClient(port: number = 8545): PublicClient {
  return createPublicClient({
    chain: foundry,
    transport: http(`http://127.0.0.1:${port}`),
  });
}

/**
 * Anvil test accounts (deterministic from mnemonic)
 * Default mnemonic: "test test test test test test test test test test test junk"
 */
export const ANVIL_ACCOUNTS = [
  {
    address: '0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266' as const,
    privateKey: '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80' as const,
  },
  {
    address: '0x70997970C51812dc3A010C7d01b50e0d17dc79C8' as const,
    privateKey: '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d' as const,
  },
  {
    address: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC' as const,
    privateKey: '0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a' as const,
  },
  {
    address: '0x90F79bf6EB2c4f870365E785982E1f101E93b906' as const,
    privateKey: '0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6' as const,
  },
  {
    address: '0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65' as const,
    privateKey: '0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a' as const,
  },
] as const;

export const DEPLOYER = ANVIL_ACCOUNTS[0];
export const USER_A = ANVIL_ACCOUNTS[1];
export const USER_B = ANVIL_ACCOUNTS[2];
export const COPROCESSOR = ANVIL_ACCOUNTS[3];

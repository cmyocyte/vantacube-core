/**
 * Test Fixtures
 * 
 * Common test data and utilities.
 */

import crypto from 'crypto';
import type { Address, Hash, Hex } from 'viem';
import { ANVIL_ACCOUNTS, USER_A, USER_B } from './anvil.js';

/**
 * Generate a random order commitment
 */
export function generateCommitment(): Buffer {
  return crypto.randomBytes(32);
}

/**
 * Generate a random match ID
 */
export function generateMatchId(): Hash {
  return `0x${crypto.randomBytes(32).toString('hex')}` as Hash;
}

/**
 * Generate mock ciphertext (for testing without real FHE)
 */
export function generateMockCiphertext(size: number = 1024): Buffer {
  return crypto.randomBytes(size);
}

/**
 * Mock order data
 */
export interface MockOrder {
  id: string;
  owner: Address;
  inputMint: Address;
  outputMint: Address;
  commitment: Buffer;
  ciphertextList: Buffer;
  ciphertextSize: number;
  nonce: number;
  expiresAt: number;
}

/**
 * Create a mock order for testing
 */
export function createMockOrder(overrides: Partial<MockOrder> = {}): MockOrder {
  const ciphertext = generateMockCiphertext();
  
  return {
    id: crypto.randomUUID(),
    owner: USER_A.address,
    inputMint: '0x0000000000000000000000000000000000001000' as Address, // Mock HYPE
    outputMint: '0x0000000000000000000000000000000000002000' as Address, // Mock USDC
    commitment: generateCommitment(),
    ciphertextList: ciphertext,
    ciphertextSize: ciphertext.length,
    nonce: Date.now(),
    expiresAt: Date.now() + 3600000, // 1 hour
    ...overrides,
  };
}

/**
 * Mock settlement data
 */
export interface MockSettlement {
  matchId: Hash;
  userA: Address;
  userB: Address;
  tokenA: Address;
  amountA: bigint;
  tokenB: Address;
  amountB: bigint;
}

/**
 * Create mock settlement params
 */
export function createMockSettlement(overrides: Partial<MockSettlement> = {}): MockSettlement {
  return {
    matchId: generateMatchId(),
    userA: USER_A.address,
    userB: USER_B.address,
    tokenA: '0x0000000000000000000000000000000000001000' as Address,
    amountA: BigInt('1000000000000000000'), // 1 token
    tokenB: '0x0000000000000000000000000000000000002000' as Address,
    amountB: BigInt('100000000'), // 100 USDC (6 decimals)
    ...overrides,
  };
}

/**
 * Test token addresses
 */
export const TEST_TOKENS = {
  HYPE: '0x0000000000000000000000000000000000001000' as Address,
  USDC: '0x0000000000000000000000000000000000002000' as Address,
  WETH: '0x0000000000000000000000000000000000003000' as Address,
} as const;

/**
 * Sign a message for testing (EIP-191)
 */
export async function signTestMessage(
  message: string,
  privateKey: Hex
): Promise<Hex> {
  const { privateKeyToAccount } = await import('viem/accounts');
  const account = privateKeyToAccount(privateKey);
  return account.signMessage({ message });
}

/**
 * Wait for a specified time
 */
export function delay(ms: number): Promise<void> {
  return new Promise(resolve => setTimeout(resolve, ms));
}

/**
 * Retry a function with exponential backoff
 */
export async function retry<T>(
  fn: () => Promise<T>,
  maxRetries: number = 3,
  baseDelay: number = 1000
): Promise<T> {
  let lastError: Error | undefined;
  
  for (let i = 0; i < maxRetries; i++) {
    try {
      return await fn();
    } catch (error) {
      lastError = error as Error;
      if (i < maxRetries - 1) {
        await delay(baseDelay * Math.pow(2, i));
      }
    }
  }
  
  throw lastError;
}

/**
 * Settlement Utilities
 *
 * Helper functions for settlement-related operations on HyperEVM.
 * 
 * Note: Settlements on HyperEVM are handled by the coprocessor
 * without requiring user signatures. Users only need to:
 * 1. Deposit funds into the VantaVault
 * 2. Commit order hashes on-chain
 * 3. Submit encrypted orders to the intent pool
 * 
 * The coprocessor then:
 * 1. Matches orders using FHE
 * 2. Submits settlement transactions to the vault
 * 3. Updates user balances atomically
 */

import { type Address, type Hash, formatUnits, parseUnits } from 'viem';

/**
 * Format token amount for display
 *
 * @param amount Amount in smallest units
 * @param decimals Token decimals
 * @returns Formatted string
 */
export function formatTokenAmount(amount: bigint | string, decimals: number): string {
  const amountBigInt = typeof amount === 'string' ? BigInt(amount) : amount;
  return formatUnits(amountBigInt, decimals);
}

/**
 * Parse token amount from display string
 *
 * @param amount Amount as string (e.g., "100.5")
 * @param decimals Token decimals
 * @returns Amount in smallest units
 */
export function parseTokenAmount(amount: string, decimals: number): bigint {
  return parseUnits(amount, decimals);
}

/**
 * Calculate expected output amount based on price
 *
 * @param inputAmount Amount being sold
 * @param price Price in basis points (1 = 0.01%)
 * @param inputDecimals Decimals of input token
 * @param outputDecimals Decimals of output token
 * @returns Expected output amount
 */
export function calculateExpectedOutput(
  inputAmount: bigint,
  price: number,
  inputDecimals: number,
  outputDecimals: number
): bigint {
  // Price is in basis points, so divide by 10000
  const priceBigInt = BigInt(price);
  const decimalDiff = outputDecimals - inputDecimals;

  if (decimalDiff >= 0) {
    return (inputAmount * priceBigInt * BigInt(10 ** decimalDiff)) / 10000n;
  } else {
    return (inputAmount * priceBigInt) / (10000n * BigInt(10 ** -decimalDiff));
  }
}

/**
 * Calculate minimum output with slippage tolerance
 *
 * @param expectedOutput Expected output amount
 * @param slippageBps Slippage tolerance in basis points (e.g., 50 = 0.5%)
 * @returns Minimum acceptable output
 */
export function calculateMinOutput(expectedOutput: bigint, slippageBps: number): bigint {
  const slippage = BigInt(slippageBps);
  return (expectedOutput * (10000n - slippage)) / 10000n;
}

/**
 * Settlement result from the coprocessor
 */
export interface SettlementResult {
  /** Settlement ID (match ID) */
  settlementId: Hash;
  /** Transaction hash */
  txHash: Hash;
  /** User A address */
  userA: Address;
  /** User B address */
  userB: Address;
  /** Token A address (what userA sold) */
  tokenA: Address;
  /** Token B address (what userB sold) */
  tokenB: Address;
  /** Amount of token A swapped */
  amountA: bigint;
  /** Amount of token B swapped */
  amountB: bigint;
  /** Block number where settlement was confirmed */
  blockNumber: bigint;
}

/**
 * Common token addresses on HyperEVM
 * Note: Replace with actual addresses after deployment
 */
export const TOKENS = {
  /** USDC on HyperEVM */
  USDC: '0x0000000000000000000000000000000000000000' as Address,
  /** HYPE native token */
  HYPE: '0x0000000000000000000000000000000000000000' as Address,
  /** Wrapped ETH */
  WETH: '0x0000000000000000000000000000000000000000' as Address,
} as const;

/**
 * Token decimals for common tokens
 */
export const TOKEN_DECIMALS: Record<string, number> = {
  USDC: 6,
  HYPE: 18,
  WETH: 18,
};

/**
 * Surplus Calculator
 *
 * Calculates MEV/surplus when trades execute better than user limits.
 * Surplus = actualOutput - minAcceptableOutput
 *
 * This captures value that would otherwise be lost to:
 * - Slippage (user's buffer)
 * - MEV bots (front-running, sandwich attacks)
 * - Price improvement from CoW matching
 */

// Price oracle for USD conversion (simplified - use Chainlink/Pyth in production)
const TOKEN_PRICES_USD: Record<string, number> = {
  // Common EVM addresses
  '0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2': 2500.00,  // WETH
  '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48': 1.00,     // USDC
  '0xdAC17F958D2ee523a2206206994597C13D831ec7': 1.00,     // USDT
  '0x0000000000000000000000000000000000001000': 15.00,    // Mock HYPE
  '0x0000000000000000000000000000000000002000': 1.00,     // Mock USDC on HL
};

// Token decimals
const TOKEN_DECIMALS: Record<string, number> = {
  '0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2': 18,
  '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48': 6,
  '0xdAC17F958D2ee523a2206206994597C13D831ec7': 6,
  '0x0000000000000000000000000000000000001000': 18,
  '0x0000000000000000000000000000000000002000': 6,
};

/**
 * Get token price in USD
 */
export function getTokenPrice(tokenAddress: string): number {
  const address = tokenAddress.toLowerCase();
  return TOKEN_PRICES_USD[address] || TOKEN_PRICES_USD[tokenAddress] || 1.0;
}

/**
 * Get token decimals
 */
export function getTokenDecimals(tokenAddress: string): number {
  const address = tokenAddress.toLowerCase();
  return TOKEN_DECIMALS[address] || TOKEN_DECIMALS[tokenAddress] || 18;
}

/**
 * Surplus result for a single order
 */
export interface SurplusResult {
  orderId: string;
  inputMint: string;
  outputMint: string;
  
  // Amounts
  inputAmount: bigint;
  expectedOutput: bigint;
  actualOutput: bigint;
  
  // Surplus
  surplus: bigint;
  surplusPercent: number;
  surplusUsd: number;
  
  // CoW savings
  cowMatch: boolean;
  cowSavings: bigint;
  cowSavingsUsd: number;
}

/**
 * Batch surplus summary
 */
export interface BatchSurplus {
  batchId: string;
  timestamp: number;
  intentsProcessed: number;
  results: SurplusResult[];
  
  // Totals
  totalSurplus: bigint;
  totalSurplusUsd: number;
  cowMatches: number;
  totalCowSavings: bigint;
  totalCowSavingsUsd: number;
}

/**
 * Calculate surplus for a matched trade
 */
export function calculateTradeSurplus(
  orderId: string,
  inputMint: string,
  outputMint: string,
  inputAmount: bigint,
  limitPrice: bigint,
  clearingPrice: bigint,
  actualAmount: bigint,
  isCowMatch: boolean = false
): SurplusResult {
  // Calculate expected output based on limit price
  const expectedOutput = (inputAmount * clearingPrice) / BigInt(10 ** 18);
  
  // Calculate surplus (actual - expected)
  const surplus = actualAmount > expectedOutput 
    ? actualAmount - expectedOutput 
    : BigInt(0);
  
  // Calculate surplus percentage
  const surplusPercent = expectedOutput > 0 
    ? Number(surplus * BigInt(10000) / expectedOutput) / 100
    : 0;
  
  // Calculate USD values
  const outputDecimals = getTokenDecimals(outputMint);
  const outputPrice = getTokenPrice(outputMint);
  const surplusUsd = Number(surplus) / (10 ** outputDecimals) * outputPrice;
  
  // CoW savings (estimated as 0.3% AMM fee saved)
  const cowSavings = isCowMatch 
    ? (actualAmount * BigInt(30)) / BigInt(10000) 
    : BigInt(0);
  const cowSavingsUsd = Number(cowSavings) / (10 ** outputDecimals) * outputPrice;
  
  return {
    orderId,
    inputMint,
    outputMint,
    inputAmount,
    expectedOutput,
    actualOutput: actualAmount,
    surplus,
    surplusPercent,
    surplusUsd,
    cowMatch: isCowMatch,
    cowSavings,
    cowSavingsUsd,
  };
}

/**
 * Aggregate surplus results into a batch summary
 */
export function aggregateBatchSurplus(
  batchId: string,
  results: SurplusResult[]
): BatchSurplus {
  const totalSurplus = results.reduce((sum, r) => sum + r.surplus, BigInt(0));
  const totalSurplusUsd = results.reduce((sum, r) => sum + r.surplusUsd, 0);
  const cowMatches = results.filter(r => r.cowMatch).length;
  const totalCowSavings = results.reduce((sum, r) => sum + r.cowSavings, BigInt(0));
  const totalCowSavingsUsd = results.reduce((sum, r) => sum + r.cowSavingsUsd, 0);
  
  return {
    batchId,
    timestamp: Date.now(),
    intentsProcessed: results.length,
    results,
    totalSurplus,
    totalSurplusUsd,
    cowMatches,
    totalCowSavings,
    totalCowSavingsUsd,
  };
}

import { useState, useEffect, useCallback } from 'react';
import type { Address } from 'viem';

interface PriceData {
  price: number;
  change24h: number;
  high24h: number;
  low24h: number;
  volume24h: number;
}

/**
 * Hook to fetch price data for a trading pair
 * 
 * In production, this would integrate with Hyperliquid's API
 * For now, returns mock/placeholder data
 */
export function usePrice(
  baseToken: Address,
  _quoteToken: Address,
  refreshInterval: number = 5000
): { price: PriceData | null; loading: boolean; error: string | null; refresh: () => void } {
  const [price, setPrice] = useState<PriceData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const fetchPrice = useCallback(async () => {
    try {
      // In production, fetch from Hyperliquid API
      // For now, generate mock data based on token addresses
      
      // Simulated prices based on token
      let mockPrice = 25.50; // Default HYPE price
      
      if (baseToken === '0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2') {
        mockPrice = 3200.00; // WETH
      }

      // Add some random variation for realism
      const variation = (Math.random() - 0.5) * 0.02;
      const currentPrice = mockPrice * (1 + variation);

      setPrice({
        price: currentPrice,
        change24h: 3.14 + (Math.random() - 0.5) * 2,
        high24h: currentPrice * 1.05,
        low24h: currentPrice * 0.95,
        volume24h: 125000000 + Math.random() * 10000000,
      });
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to fetch price');
    } finally {
      setLoading(false);
    }
  }, [baseToken]);

  useEffect(() => {
    fetchPrice();
    const interval = setInterval(fetchPrice, refreshInterval);
    return () => clearInterval(interval);
  }, [fetchPrice, refreshInterval]);

  return { price, loading, error, refresh: fetchPrice };
}

/**
 * Legacy hook for compatibility - wraps usePrice
 */
export function useJupiterPrice(
  inputMint: string,
  outputMint: string,
  refreshInterval: number = 5000
) {
  const { price, loading, error, refresh } = usePrice(
    inputMint as Address,
    outputMint as Address,
    refreshInterval
  );

  return {
    price: price ? { price: price.price, loading: false } : null,
    loading,
    error,
    refresh,
  };
}

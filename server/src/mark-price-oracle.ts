/**
 * Mark Price Oracle
 *
 * Polls Hyperliquid's public API for mid prices.
 * Feeds mark prices to the coprocessor for PnL and margin calculations.
 */

// Market name mapping: our market names → Hyperliquid asset names
// Hyperliquid uses plain asset names (e.g., "HYPE", "ETH", "BTC")
const MARKET_TO_ASSET: Record<string, string> = {
  'HYPE-PERP': 'HYPE',
  'ETH-PERP': 'ETH',
  'BTC-PERP': 'BTC',
  'SOL-PERP': 'SOL',
  'ARB-PERP': 'ARB',
  'DOGE-PERP': 'DOGE',
};

export class MarkPriceOracle {
  private markets: string[];
  private pollMs: number;
  private onUpdate: (market: string, price: number) => void;
  private timer: ReturnType<typeof setInterval> | null = null;
  private prices: Map<string, number> = new Map();
  private apiUrl: string;

  constructor(
    markets: string[],
    pollMs: number,
    onUpdate: (market: string, price: number) => void,
    apiUrl?: string,
  ) {
    this.markets = markets;
    this.pollMs = pollMs;
    this.onUpdate = onUpdate;
    this.apiUrl = apiUrl ?? 'https://api.hyperliquid.xyz/info';
  }

  start(): void {
    if (this.timer) return;
    console.log(`[Oracle] Starting mark price oracle: ${this.markets.length} markets, poll every ${this.pollMs}ms`);

    // Initial fetch
    this.poll().catch(err => console.error('[Oracle] Initial poll failed:', err));

    this.timer = setInterval(() => {
      this.poll().catch(err => console.error('[Oracle] Poll failed:', err));
    }, this.pollMs);
  }

  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
      console.log('[Oracle] Stopped');
    }
  }

  getPrice(market: string): number | undefined {
    return this.prices.get(market);
  }

  /**
   * Get price quantized to integer ticks for the coprocessor.
   * BFV plaintext modulus is 786,433 so prices must be integers.
   * We represent prices in cents (e.g., $25.47 → 2547).
   */
  getPriceTicks(market: string): bigint | undefined {
    const price = this.prices.get(market);
    if (price === undefined) return undefined;
    // Price in cents (2 decimal places)
    return BigInt(Math.round(price * 100));
  }

  private async poll(): Promise<void> {
    try {
      const response = await fetch(this.apiUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ type: 'allMids' }),
      });

      if (!response.ok) {
        console.warn(`[Oracle] API returned ${response.status}`);
        return;
      }

      const mids: Record<string, string> = await response.json() as Record<string, string>;

      for (const market of this.markets) {
        const asset = MARKET_TO_ASSET[market] ?? market.replace('-PERP', '');
        const midStr = mids[asset];
        if (!midStr) continue;

        const price = parseFloat(midStr);
        if (isNaN(price) || price <= 0) continue;

        const prev = this.prices.get(market);
        this.prices.set(market, price);

        // Only notify on change (or first value)
        if (prev === undefined || Math.abs(prev - price) > 0.001) {
          this.onUpdate(market, price);
        }
      }
    } catch (error) {
      // Network errors during polling are non-fatal
      console.warn('[Oracle] Fetch error:', (error as Error).message);
    }
  }
}

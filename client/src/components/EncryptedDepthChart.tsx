import { useMemo } from 'react';

interface EncryptedDepthChartProps {
  currentPrice: number | null;
  encryptedBids: number;
  encryptedAsks: number;
}

// Generate "hidden liquidity" density data
function generateDensityBands(
  basePrice: number,
  side: 'bid' | 'ask',
  encryptedCount: number
): { priceRange: [number, number]; density: number }[] {
  const bands: { priceRange: [number, number]; density: number }[] = [];
  const bandCount = 8;
  const priceRange = basePrice * 0.05; // 5% range

  for (let i = 0; i < bandCount; i++) {
    const offset = (priceRange / bandCount) * (i + 1);
    const startPrice = side === 'bid' ? basePrice - offset : basePrice + (priceRange / bandCount) * i;
    const endPrice = side === 'bid' ? basePrice - (priceRange / bandCount) * i : basePrice + offset;

    // Density decreases as we move away from mid price
    // But add randomness to simulate "hidden" liquidity
    const baseDensity = Math.max(0.1, 1 - (i / bandCount) * 0.6);
    const randomFactor = 0.7 + Math.random() * 0.6;
    const encryptedFactor = Math.min(1.5, encryptedCount / 20);

    bands.push({
      priceRange: side === 'bid' ? [endPrice, startPrice] : [startPrice, endPrice],
      density: baseDensity * randomFactor * encryptedFactor,
    });
  }

  return bands;
}

export function EncryptedDepthChart({ currentPrice, encryptedBids, encryptedAsks }: EncryptedDepthChartProps) {
  const { bidBands, askBands } = useMemo(() => {
    if (!currentPrice) return { bidBands: [], askBands: [] };

    return {
      bidBands: generateDensityBands(currentPrice, 'bid', encryptedBids),
      askBands: generateDensityBands(currentPrice, 'ask', encryptedAsks),
    };
  }, [currentPrice, encryptedBids, encryptedAsks]);

  if (!currentPrice) {
    return (
      <div className="h-full flex items-center justify-center text-t-text-muted text-xs">
        Waiting for price data...
      </div>
    );
  }

  const maxDensity = Math.max(
    ...bidBands.map(b => b.density),
    ...askBands.map(b => b.density),
    1
  );

  return (
    <div className="h-full flex flex-col">
      {/* Header */}
      <div className="px-3 py-2 border-b border-t-border">
        <div className="flex items-center justify-between">
          <span className="text-2xs text-t-text-muted">Hidden Liquidity</span>
          <div className="flex items-center gap-1">
            <svg className="w-3 h-3 text-t-accent" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M13.875 18.825A10.05 10.05 0 0112 19c-4.478 0-8.268-2.943-9.543-7a9.97 9.97 0 011.563-3.029m5.858.908a3 3 0 114.243 4.243M9.878 9.878l4.242 4.242M9.88 9.88l-3.29-3.29m7.532 7.532l3.29 3.29M3 3l3.59 3.59m0 0A9.953 9.953 0 0112 5c4.478 0 8.268 2.943 9.543 7a10.025 10.025 0 01-4.132 5.411m0 0L21 21" />
            </svg>
            <span className="text-2xs text-t-accent">Encrypted</span>
          </div>
        </div>
      </div>

      {/* Depth Visualization */}
      <div className="flex-1 flex flex-col p-3 gap-1">
        {/* Ask side (sells) - top */}
        <div className="flex-1 flex flex-col-reverse gap-0.5">
          {askBands.map((band, i) => (
            <div key={`ask-${i}`} className="flex items-center gap-2 h-5">
              <span className="w-16 text-2xs font-mono text-t-red/60 text-right">
                {band.priceRange[0].toFixed(2)}
              </span>
              <div className="flex-1 h-full relative">
                <div
                  className="absolute inset-y-0 left-0 rounded-sm transition-all duration-500"
                  style={{
                    width: `${(band.density / maxDensity) * 100}%`,
                    background: `linear-gradient(90deg, rgba(239,68,68,${0.1 + band.density * 0.2}) 0%, rgba(239,68,68,${0.05 + band.density * 0.1}) 100%)`,
                  }}
                />
                {/* Encrypted indicator dots */}
                <div className="absolute inset-0 flex items-center px-1">
                  {Array.from({ length: Math.ceil(band.density * 5) }).map((_, j) => (
                    <div
                      key={j}
                      className="w-1 h-1 rounded-full bg-t-red/30 mx-0.5"
                      style={{ opacity: 0.3 + Math.random() * 0.5 }}
                    />
                  ))}
                </div>
              </div>
            </div>
          ))}
        </div>

        {/* Mid price */}
        <div className="h-8 flex items-center justify-center border-y border-t-border my-1">
          <span className="text-sm font-mono font-medium text-t-text">
            {currentPrice.toFixed(2)}
          </span>
          <span className="ml-2 text-2xs text-t-text-muted">mid</span>
        </div>

        {/* Bid side (buys) - bottom */}
        <div className="flex-1 flex flex-col gap-0.5">
          {bidBands.map((band, i) => (
            <div key={`bid-${i}`} className="flex items-center gap-2 h-5">
              <span className="w-16 text-2xs font-mono text-t-green/60 text-right">
                {band.priceRange[1].toFixed(2)}
              </span>
              <div className="flex-1 h-full relative">
                <div
                  className="absolute inset-y-0 left-0 rounded-sm transition-all duration-500"
                  style={{
                    width: `${(band.density / maxDensity) * 100}%`,
                    background: `linear-gradient(90deg, rgba(0,212,170,${0.1 + band.density * 0.2}) 0%, rgba(0,212,170,${0.05 + band.density * 0.1}) 100%)`,
                  }}
                />
                {/* Encrypted indicator dots */}
                <div className="absolute inset-0 flex items-center px-1">
                  {Array.from({ length: Math.ceil(band.density * 5) }).map((_, j) => (
                    <div
                      key={j}
                      className="w-1 h-1 rounded-full bg-t-green/30 mx-0.5"
                      style={{ opacity: 0.3 + Math.random() * 0.5 }}
                    />
                  ))}
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Legend */}
      <div className="px-3 py-2 border-t border-t-border">
        <div className="flex items-center justify-between text-2xs text-t-text-muted">
          <span>Density indicates hidden order volume</span>
          <div className="flex items-center gap-3">
            <span className="flex items-center gap-1">
              <div className="w-2 h-2 rounded-sm bg-t-green/30" />
              Bids
            </span>
            <span className="flex items-center gap-1">
              <div className="w-2 h-2 rounded-sm bg-t-red/30" />
              Asks
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}

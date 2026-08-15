import { useEffect, useRef, useMemo } from 'react';
import { createChart, IChartApi, ISeriesApi, Time, LineSeries } from 'lightweight-charts';

/**
 * Settlement price data point
 */
export interface SettlementPrice {
  time: Time;
  value: number;
}

interface PriceChartProps {
  /** Array of settlement prices to display */
  settlementPrices: SettlementPrice[];
  /** Trading pair label (e.g., "SOL/USDC") */
  pair: string;
  /** Chart height in pixels */
  height?: number;
}

/**
 * Price chart component for displaying settlement price history
 *
 * Uses lightweight-charts library for TradingView-style charting.
 * Only displays post-settlement prices (due to FHE encryption constraints).
 */
export function PriceChart({ settlementPrices, pair, height = 200 }: PriceChartProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const chartRef = useRef<IChartApi | null>(null);
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const seriesRef = useRef<ISeriesApi<"Line"> | null>(null);

  // Initialize chart
  useEffect(() => {
    if (!containerRef.current) return;

    // Create chart with terminal theme
    const chart = createChart(containerRef.current, {
      layout: {
        background: { color: '#0c0c0c' },
        textColor: '#737373',
      },
      grid: {
        vertLines: { color: '#1e1e1e' },
        horzLines: { color: '#1e1e1e' },
      },
      width: containerRef.current.clientWidth,
      height,
      crosshair: {
        vertLine: { color: '#3b82f6', style: 2, width: 1 },
        horzLine: { color: '#3b82f6', style: 2, width: 1 },
      },
      rightPriceScale: {
        borderColor: '#1e1e1e',
        scaleMargins: {
          top: 0.1,
          bottom: 0.1,
        },
      },
      timeScale: {
        borderColor: '#1e1e1e',
        timeVisible: true,
        secondsVisible: false,
      },
      handleScale: {
        mouseWheel: true,
        pinch: true,
        axisPressedMouseMove: true,
      },
      handleScroll: {
        mouseWheel: true,
        pressedMouseMove: true,
        horzTouchDrag: true,
        vertTouchDrag: false,
      },
    });

    // Create line series for settlement prices (lightweight-charts v5 API)
    const series = chart.addSeries(LineSeries, {
      color: '#00d4aa',
      lineWidth: 2,
      priceLineVisible: true,
      lastValueVisible: true,
      crosshairMarkerVisible: true,
      crosshairMarkerRadius: 4,
      crosshairMarkerBackgroundColor: '#00d4aa',
      crosshairMarkerBorderColor: '#0c0c0c',
    });

    chartRef.current = chart;
    seriesRef.current = series;

    // Handle resize
    const handleResize = () => {
      if (containerRef.current && chartRef.current) {
        chartRef.current.applyOptions({ width: containerRef.current.clientWidth });
      }
    };

    window.addEventListener('resize', handleResize);

    return () => {
      window.removeEventListener('resize', handleResize);
      chart.remove();
      chartRef.current = null;
      seriesRef.current = null;
    };
  }, [height]);

  // Update data when settlementPrices change
  useEffect(() => {
    if (seriesRef.current && settlementPrices.length > 0) {
      // Sort by time and ensure unique timestamps
      const sortedData = [...settlementPrices]
        .sort((a, b) => (a.time as number) - (b.time as number));

      seriesRef.current.setData(sortedData);

      // Fit content to view
      if (chartRef.current) {
        chartRef.current.timeScale().fitContent();
      }
    }
  }, [settlementPrices]);

  // Calculate stats
  const stats = useMemo(() => {
    if (settlementPrices.length === 0) return null;

    const prices = settlementPrices.map(p => p.value);
    const latest = prices[prices.length - 1];
    const first = prices[0];
    const change = ((latest - first) / first) * 100;
    const high = Math.max(...prices);
    const low = Math.min(...prices);

    return { latest, change, high, low };
  }, [settlementPrices]);

  const hasData = settlementPrices.length > 0;

  return (
    <div className="h-full flex flex-col">
      {/* Header */}
      <div className="h-7 bg-t-panel border-b border-t-border px-3 flex items-center gap-2 relative">
        <div className="absolute top-0 left-0 right-0 h-px bg-gradient-to-r from-transparent via-t-green/20 to-transparent" />
        <span className="text-2xs font-medium text-t-text-secondary uppercase tracking-wide">
          Settlement Prices
        </span>
        <span className="text-2xs text-t-text">{pair}</span>
        <div className="flex-1" />
        {stats && (
          <div className="flex items-center gap-3 text-2xs">
            <span className="font-mono text-t-text">{stats.latest.toFixed(4)}</span>
            <span className={`font-mono ${stats.change >= 0 ? 'text-t-green text-glow-green' : 'text-t-red text-glow-red'}`}>
              {stats.change >= 0 ? '+' : ''}{stats.change.toFixed(2)}%
            </span>
          </div>
        )}
      </div>

      {/* Chart container */}
      <div className="flex-1 min-h-0 relative">
        {!hasData && (
          <div className="absolute inset-0 flex items-center justify-center bg-t-bg/80 z-10">
            <div className="text-center">
              <div className="text-t-text-muted text-2xs mb-1">No settlement data yet</div>
              <div className="text-t-text-muted text-2xs opacity-50">
                Prices appear after orders are matched and settled
              </div>
            </div>
          </div>
        )}
        <div ref={containerRef} className="w-full h-full" />
      </div>

      {/* Stats bar */}
      {stats && (
        <div className="h-6 bg-t-panel border-t border-t-border px-3 flex items-center gap-4 text-2xs">
          <div className="flex items-center gap-1">
            <span className="text-t-text-muted">H:</span>
            <span className="font-mono text-t-green">{stats.high.toFixed(4)}</span>
          </div>
          <div className="flex items-center gap-1">
            <span className="text-t-text-muted">L:</span>
            <span className="font-mono text-t-red">{stats.low.toFixed(4)}</span>
          </div>
          <div className="flex-1" />
          <span className="text-t-text-muted">{settlementPrices.length} settlements</span>
        </div>
      )}

      {/* Footer */}
      <div className="h-6 bg-t-panel border-t border-t-border px-3 flex items-center text-2xs text-t-text-muted relative">
        <div className="absolute bottom-0 left-0 right-0 h-px bg-gradient-to-r from-transparent via-t-green/10 to-transparent" />
        <span className="t-encrypted">
          <svg className="w-2.5 h-2.5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" />
          </svg>
          POST-SETTLEMENT ONLY
        </span>
      </div>
    </div>
  );
}

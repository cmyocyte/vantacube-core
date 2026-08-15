import { useEffect, useRef, useState } from 'react';
import {
  createChart,
  IChartApi,
  ISeriesApi,
  CandlestickData,
  Time,
  ColorType,
  CandlestickSeries,
  HistogramSeries,
} from 'lightweight-charts';

type ChartInterval = '1m' | '5m' | '15m' | '1h' | '4h' | '1d';

interface HyperliquidChartProps {
  coin?: string;
  interval?: ChartInterval;
  onIntervalChange?: (interval: ChartInterval) => void;
}

interface HyperliquidCandle {
  t: number;
  T: number;
  o: string;
  h: string;
  l: string;
  c: string;
  v: string;
  s: string;
  i: string;
}

const HYPERLIQUID_API = 'https://api.hyperliquid.xyz/info';

export function HyperliquidChart({ coin = 'HYPE', interval = '1h' }: HyperliquidChartProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const chartRef = useRef<IChartApi | null>(null);
  const candleSeriesRef = useRef<ISeriesApi<'Candlestick'> | null>(null);
  const volumeSeriesRef = useRef<ISeriesApi<'Histogram'> | null>(null);

  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [lastPrice, setLastPrice] = useState<number | null>(null);
  const [priceChange, setPriceChange] = useState<number>(0);

  // Initialize chart ONCE
  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    const width = container.clientWidth || 800;
    const height = container.clientHeight || 400;

    const chart = createChart(container, {
      width,
      height,
      layout: {
        background: { type: ColorType.Solid, color: 'transparent' },
        textColor: '#8a8a9a',
        fontFamily: "'IBM Plex Mono', monospace",
        fontSize: 10,
      },
      grid: {
        vertLines: { color: 'rgba(255, 255, 255, 0.03)' },
        horzLines: { color: 'rgba(255, 255, 255, 0.03)' },
      },
      crosshair: {
        mode: 1,
        vertLine: {
          color: 'rgba(0, 212, 170, 0.3)',
          width: 1,
          style: 2,
          labelBackgroundColor: '#00d4aa',
        },
        horzLine: {
          color: 'rgba(0, 212, 170, 0.3)',
          width: 1,
          style: 2,
          labelBackgroundColor: '#00d4aa',
        },
      },
      timeScale: {
        borderColor: 'rgba(255, 255, 255, 0.06)',
        timeVisible: true,
        secondsVisible: false,
      },
      rightPriceScale: {
        borderColor: 'rgba(255, 255, 255, 0.06)',
        scaleMargins: { top: 0.1, bottom: 0.2 },
      },
      handleScroll: { mouseWheel: true, pressedMouseMove: true, horzTouchDrag: true, vertTouchDrag: false },
      handleScale: { mouseWheel: true, pinch: true, axisPressedMouseMove: true },
    });

    const candleSeries = chart.addSeries(CandlestickSeries, {
      upColor: '#00d4aa',
      downColor: '#ff4d6a',
      borderUpColor: '#00d4aa',
      borderDownColor: '#ff4d6a',
      wickUpColor: '#00d4aa',
      wickDownColor: '#ff4d6a',
    });

    const volumeSeries = chart.addSeries(HistogramSeries, {
      priceFormat: { type: 'volume' },
      priceScaleId: 'volume',
    });

    chart.priceScale('volume').applyOptions({
      scaleMargins: { top: 0.85, bottom: 0 },
    });

    chartRef.current = chart;
    candleSeriesRef.current = candleSeries;
    volumeSeriesRef.current = volumeSeries;

    const resizeObserver = new ResizeObserver((entries) => {
      for (const entry of entries) {
        const { width, height } = entry.contentRect;
        if (width > 0 && height > 0) {
          chart.applyOptions({ width, height });
        }
      }
    });
    resizeObserver.observe(container);

    return () => {
      resizeObserver.disconnect();
      chart.remove();
      chartRef.current = null;
      candleSeriesRef.current = null;
      volumeSeriesRef.current = null;
    };
  }, []); // Empty deps - only create chart once

  // Fetch data when coin/interval changes
  useEffect(() => {
    const abortController = new AbortController();

    async function fetchCandles() {
      // Wait for chart to be ready
      if (!candleSeriesRef.current || !volumeSeriesRef.current) {
        // Retry after a short delay if chart isn't ready
        const timeout = setTimeout(fetchCandles, 100);
        return () => clearTimeout(timeout);
      }

      try {
        setIsLoading(true);
        setError(null);

        const endTime = Date.now();
        const startTime = endTime - getIntervalMs(interval) * 300;

        const response = await fetch(HYPERLIQUID_API, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            type: 'candleSnapshot',
            req: { coin, interval, startTime, endTime },
          }),
          signal: abortController.signal,
        });

        if (!response.ok) {
          throw new Error(`API error: ${response.status}`);
        }

        const data: HyperliquidCandle[] = await response.json();

        if (abortController.signal.aborted) return;

        if (!data || data.length === 0) {
          throw new Error('No candle data available');
        }

        const candles: CandlestickData<Time>[] = data.map((c) => ({
          time: (c.t / 1000) as Time,
          open: parseFloat(c.o),
          high: parseFloat(c.h),
          low: parseFloat(c.l),
          close: parseFloat(c.c),
        }));

        const volumes = data.map((c) => ({
          time: (c.t / 1000) as Time,
          value: parseFloat(c.v),
          color: parseFloat(c.c) >= parseFloat(c.o)
            ? 'rgba(0, 212, 170, 0.3)'
            : 'rgba(255, 77, 106, 0.3)',
        }));

        if (candleSeriesRef.current && !abortController.signal.aborted) {
          candleSeriesRef.current.setData(candles);
        }
        if (volumeSeriesRef.current && !abortController.signal.aborted) {
          volumeSeriesRef.current.setData(volumes);
        }

        const latestCandle = candles[candles.length - 1];
        const firstCandle = candles[0];
        if (latestCandle && firstCandle) {
          setLastPrice(latestCandle.close);
          setPriceChange(((latestCandle.close - firstCandle.open) / firstCandle.open) * 100);
        }

        setIsLoading(false);
      } catch (err) {
        if (abortController.signal.aborted) return;
        console.error('[HyperliquidChart] Fetch error:', err);
        setError(err instanceof Error ? err.message : 'Failed to load chart');
        setIsLoading(false);
      }
    }

    fetchCandles();

    return () => {
      abortController.abort();
    };
  }, [coin, interval]);

  return (
    <div className="h-full w-full relative bg-t-bg">
      {/* Chart Header */}
      <div className="absolute top-2 left-2 z-10 flex items-center gap-3">
        <div className="flex items-center gap-2 px-2 py-1 rounded bg-t-panel/80 backdrop-blur-sm border border-t-border">
          <span className="text-xs font-medium text-t-text">{coin}/USD</span>
          {lastPrice && (
            <>
              <span className="text-sm font-mono font-semibold text-t-text">
                ${lastPrice.toFixed(2)}
              </span>
              <span className={`text-2xs font-mono ${priceChange >= 0 ? 'text-t-green' : 'text-t-red'}`}>
                {priceChange >= 0 ? '+' : ''}{priceChange.toFixed(2)}%
              </span>
            </>
          )}
        </div>

      </div>

      {/* Loading state */}
      {isLoading && (
        <div className="absolute inset-0 flex items-center justify-center bg-t-bg/50 backdrop-blur-sm z-20">
          <div className="flex items-center gap-2 text-t-text-muted text-xs">
            <div className="w-3 h-3 border border-t-accent border-t-transparent rounded-full animate-spin" />
            Loading chart...
          </div>
        </div>
      )}

      {/* Error state */}
      {error && !isLoading && (
        <div className="absolute inset-0 flex items-center justify-center bg-t-bg/50 backdrop-blur-sm z-20">
          <div className="text-center">
            <div className="text-t-red text-xs mb-2">{error}</div>
            <button
              onClick={() => window.location.reload()}
              className="text-2xs text-t-accent hover:underline"
            >
              Reload page
            </button>
          </div>
        </div>
      )}

      {/* Chart Container */}
      <div ref={containerRef} className="h-full w-full" />

      {/* Data Source Badge */}
      <div className="absolute bottom-2 left-2 flex items-center gap-1.5 px-2 py-1 rounded bg-t-panel/80 border border-t-border text-2xs text-t-text-muted backdrop-blur-sm">
        <div className={`w-1.5 h-1.5 rounded-full ${error ? 'bg-t-red' : 'bg-t-green animate-pulse'}`} />
        <span>{error ? 'Disconnected' : 'Live from Hyperliquid'}</span>
      </div>
    </div>
  );
}

function getIntervalMs(interval: string): number {
  const map: Record<string, number> = {
    '1m': 60 * 1000,
    '5m': 5 * 60 * 1000,
    '15m': 15 * 60 * 1000,
    '1h': 60 * 60 * 1000,
    '4h': 4 * 60 * 60 * 1000,
    '1d': 24 * 60 * 60 * 1000,
  };
  return map[interval] || 60 * 60 * 1000;
}

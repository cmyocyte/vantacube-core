/**
 * PerpOrderEntry — Open long/short perpetual positions
 *
 * Features: Market/Limit toggle, side toggle, size input, leverage slider
 * with risk gradient, collateral auto-calc, stop-loss/take-profit with
 * validation, liquidation price, balance check.
 * Styled to match OrderEntry (spot) panel.
 */

import { useState, useMemo, useCallback, useEffect, useRef } from 'react';
import { useWallet } from '../contexts/WalletContext';
import { usePerpDex } from '../hooks/usePerpDex';
import { useVantaVault } from '../hooks/useVantaVault';
import { toast } from 'react-hot-toast';
import type { Address } from 'viem';

interface PerpOrderEntryProps {
  market: string;
  currentPrice: number | null;
  maxLeverage?: number;
  /** Quote token address for balance check */
  quoteToken?: { symbol: string; address: Address; decimals: number };
}

type PerpOrderType = 'market' | 'limit' | 'twap' | 'scaled';

export function PerpOrderEntry({ market, currentPrice, maxLeverage = 50, quoteToken }: PerpOrderEntryProps) {
  const { isConnected } = useWallet();
  const { openPosition, setStopLoss, setTakeProfit, submitTwap, submitScaledOrder, loading, error } = usePerpDex(market);
  const { getBalance } = useVantaVault();

  const [orderType, setOrderType] = useState<PerpOrderType>('market');
  const [side, setSide] = useState<0 | 1>(0); // 0=Long, 1=Short
  const [size, setSize] = useState('');
  const [limitPrice, setLimitPrice] = useState('');
  const [leverage, setLeverage] = useState(5);
  const [slPrice, setSlPrice] = useState('');
  const [tpPrice, setTpPrice] = useState('');
  const [reduceOnly, setReduceOnly] = useState(false);
  // TWAP fields
  const [twapSlices, setTwapSlices] = useState('5');
  const [twapDuration, setTwapDuration] = useState('300'); // seconds
  // Scaled fields
  const [scaledOrders, setScaledOrders] = useState('5');
  const [priceLow, setPriceLow] = useState('');
  const [priceHigh, setPriceHigh] = useState('');
  const [submitStage, setSubmitStage] = useState<'submitting' | 'confirmed' | null>(null);
  const [availableBalance, setAvailableBalance] = useState<string | null>(null);
  const [balanceLoading, setBalanceLoading] = useState(false);
  const confirmTimerRef = useRef<ReturnType<typeof setTimeout>>();

  // Clear confirmed banner after 3s
  useEffect(() => {
    return () => { if (confirmTimerRef.current) clearTimeout(confirmTimerRef.current); };
  }, []);

  // Clamp leverage when maxLeverage changes
  useEffect(() => {
    setLeverage(prev => Math.min(prev, maxLeverage));
  }, [maxLeverage]);

  // Pre-fill limit price from mark when switching to limit
  useEffect(() => {
    if (orderType === 'limit' && currentPrice && !limitPrice) {
      setLimitPrice(currentPrice.toFixed(2));
    }
  }, [orderType, currentPrice, limitPrice]);

  // Fetch vault balance for collateral check
  useEffect(() => {
    if (!isConnected || !quoteToken) {
      setAvailableBalance(null);
      return;
    }
    let cancelled = false;
    const fetchBalance = async () => {
      setBalanceLoading(true);
      try {
        const bal = await getBalance(quoteToken.address, quoteToken.decimals);
        if (!cancelled && bal) setAvailableBalance(bal.formatted.vault);
      } catch { /* silent */ }
      finally { if (!cancelled) setBalanceLoading(false); }
    };
    fetchBalance();
    const interval = setInterval(fetchBalance, 15000);
    return () => { cancelled = true; clearInterval(interval); };
  }, [isConnected, quoteToken, getBalance]);

  // Risk-gradient color: teal → amber → red as leverage increases
  const leverageColor = useMemo(() => {
    const t = (leverage - 1) / Math.max(maxLeverage - 1, 1);
    if (t < 0.5) {
      const s = t * 2;
      const r = Math.round(0 + s * 240);
      const g = Math.round(212 - s * 32);
      const b = Math.round(170 - s * 129);
      return `rgb(${r}, ${g}, ${b})`;
    }
    const s = (t - 0.5) * 2;
    const r = Math.round(240 + s * 15);
    const g = Math.round(180 - s * 103);
    const b = Math.round(41 + s * 65);
    return `rgb(${r}, ${g}, ${b})`;
  }, [leverage, maxLeverage]);

  // Preset leverage buttons
  const leveragePresets = useMemo(() => {
    const max = maxLeverage;
    if (max <= 5) return [1, 2, 3, max];
    if (max <= 10) return [1, 2, 5, max];
    if (max <= 25) return [1, 5, 10, max];
    if (max <= 50) return [1, 5, 10, 25, max];
    return [1, 10, 25, 50, max];
  }, [maxLeverage]);

  // Effective entry price: limit price or current mark
  const effectivePrice = useMemo(() => {
    if (orderType === 'limit' && limitPrice) {
      const p = parseFloat(limitPrice);
      return isNaN(p) || p <= 0 ? null : p;
    }
    return currentPrice;
  }, [orderType, limitPrice, currentPrice]);

  // Entry price in ticks (cents)
  const entryPriceTicks = useMemo(() => {
    if (!effectivePrice) return null;
    return Math.round(effectivePrice * 100);
  }, [effectivePrice]);

  // Collateral = (size * entryPrice) / leverage, in ticks
  const collateral = useMemo(() => {
    if (!size || !entryPriceTicks) return null;
    const sizeNum = parseFloat(size);
    if (isNaN(sizeNum) || sizeNum <= 0) return null;
    return Math.round((sizeNum * entryPriceTicks) / leverage);
  }, [size, entryPriceTicks, leverage]);

  // Order value
  const orderValue = size && effectivePrice
    ? (parseFloat(size) * effectivePrice).toFixed(2)
    : '0.00';

  // Liquidation price
  const liquidationPrice = effectivePrice && leverage > 1
    ? (side === 0
        ? effectivePrice * (1 - 1 / leverage)
        : effectivePrice * (1 + 1 / leverage)
      ).toFixed(2)
    : '--';

  // Collateral in USD for balance check
  const collateralUsd = collateral ? collateral / 100 : 0;
  const insufficientBalance = availableBalance !== null && collateralUsd > 0
    && parseFloat(availableBalance) < collateralUsd;

  // TP/SL validation
  const slWarning = useMemo(() => {
    if (!slPrice || !effectivePrice) return null;
    const sl = parseFloat(slPrice);
    if (isNaN(sl)) return null;
    if (side === 0 && sl >= effectivePrice) return 'SL must be below entry for long';
    if (side === 1 && sl <= effectivePrice) return 'SL must be above entry for short';
    return null;
  }, [slPrice, effectivePrice, side]);

  const tpWarning = useMemo(() => {
    if (!tpPrice || !effectivePrice) return null;
    const tp = parseFloat(tpPrice);
    if (isNaN(tp)) return null;
    if (side === 0 && tp <= effectivePrice) return 'TP must be above entry for long';
    if (side === 1 && tp >= effectivePrice) return 'TP must be below entry for short';
    return null;
  }, [tpPrice, effectivePrice, side]);

  const isFormValid = isConnected && !loading && size && entryPriceTicks && collateral
    && !insufficientBalance && !slWarning && !tpWarning;

  const handleSubmit = useCallback(async () => {
    if (!size) return;

    setSubmitStage('submitting');
    try {
      if (orderType === 'twap') {
        // TWAP: submit time-sliced order
        if (!collateral) return;
        const twapId = await submitTwap({
          market,
          side,
          totalSize: String(Math.round(parseFloat(size))),
          numSlices: parseInt(twapSlices) || 5,
          durationSecs: parseInt(twapDuration) || 300,
          collateral: String(collateral),
        });
        toast.success(`TWAP started: ${twapId.slice(0, 8)}...`);
      } else if (orderType === 'scaled') {
        // Scaled: distribute across price range
        if (!priceLow || !priceHigh) return;
        const ids = await submitScaledOrder({
          market,
          side,
          totalSize: String(Math.round(parseFloat(size))),
          numOrders: parseInt(scaledOrders) || 5,
          priceLow,
          priceHigh,
          collateralPerOrder: collateral ? String(Math.round(collateral / (parseInt(scaledOrders) || 5))) : '0',
        });
        toast.success(`${ids.length} scaled positions opened`);
      } else {
        // Market/Limit: single position with optional bracket TP/SL
        if (!entryPriceTicks || !collateral) return;
        const params: Record<string, unknown> = {
          market,
          side,
          size: String(Math.round(parseFloat(size))),
          entryPrice: String(entryPriceTicks),
          collateral: String(collateral),
        };
        if (reduceOnly) params.reduceOnly = true;
        // Bracket: send TP/SL inline (OCO pair created server-side)
        if (tpPrice && !tpWarning) params.tpPrice = String(Math.round(parseFloat(tpPrice) * 100));
        if (slPrice && !slWarning) params.slPrice = String(Math.round(parseFloat(slPrice) * 100));

        const result = await openPosition(params as any);
        toast.success(`${side === 0 ? 'Long' : 'Short'} opened: ${result.positionId.slice(0, 8)}...`);

        // If bracket params weren't sent (encryption path), fall back to separate calls
        if (slPrice && !slWarning && !params.slPrice) {
          await setStopLoss(result.positionId, String(Math.round(parseFloat(slPrice) * 100)));
          toast.success('Stop-loss set');
        }
        if (tpPrice && !tpWarning && !params.tpPrice) {
          await setTakeProfit(result.positionId, String(Math.round(parseFloat(tpPrice) * 100)));
          toast.success('Take-profit set');
        }
      }

      setSubmitStage('confirmed');
      confirmTimerRef.current = setTimeout(() => setSubmitStage(null), 3000);

      // Reset form
      setSize('');
      setSlPrice('');
      setTpPrice('');
      if (orderType === 'limit') setLimitPrice('');
    } catch (err) {
      setSubmitStage(null);
      toast.error(err instanceof Error ? err.message : 'Failed to open position');
    }
  }, [market, side, size, entryPriceTicks, collateral, slPrice, tpPrice, slWarning, tpWarning, reduceOnly, orderType, twapSlices, twapDuration, scaledOrders, priceLow, priceHigh, openPosition, setStopLoss, setTakeProfit, submitTwap, submitScaledOrder]);

  return (
    <div className="h-full flex flex-col glass">
      {/* Order Type Toggle */}
      <div className="h-7 flex items-center gap-1 px-2 border-b border-t-glass-border">
        {(['market', 'limit', 'twap', 'scaled'] as const).map((ot) => (
          <button
            key={ot}
            onClick={() => setOrderType(ot)}
            className={`px-2 py-0.5 text-2xs font-medium rounded transition-colors ${
              orderType === ot ? 'bg-t-accent/15 text-t-accent' : 'text-t-text-muted hover:text-t-text'
            }`}
          >
            {ot === 'twap' ? 'TWAP' : ot.charAt(0).toUpperCase() + ot.slice(1)}
          </button>
        ))}
        <div className="flex-1" />
        <span className="text-2xs font-mono text-t-text">
          {currentPrice ? `$${currentPrice.toFixed(2)}` : '--'}
        </span>
      </div>

      {/* Long/Short */}
      <div className="flex gap-1 p-2">
        <button
          onClick={() => setSide(0)}
          className={`flex-1 py-2 text-xs font-semibold rounded transition-all ${
            side === 0
              ? 'bg-t-green text-white glow-green'
              : 'bg-t-surface text-t-text-muted hover:text-t-text'
          }`}
        >
          Long
        </button>
        <button
          onClick={() => setSide(1)}
          className={`flex-1 py-2 text-xs font-semibold rounded transition-all ${
            side === 1
              ? 'bg-t-red text-white glow-red'
              : 'bg-t-surface text-t-text-muted hover:text-t-text'
          }`}
        >
          Short
        </button>
      </div>

      {/* Form */}
      <div className="flex-1 px-2 space-y-3 overflow-y-auto">
        {/* Limit Price (only for limit orders) */}
        {orderType === 'limit' && (
          <div>
            <div className="text-2xs text-t-text-muted mb-1">Price</div>
            <div className="relative">
              <input
                type="number"
                value={limitPrice}
                onChange={(e) => setLimitPrice(e.target.value)}
                placeholder="0.00"
                className="w-full px-2 py-1.5 text-xs font-mono bg-t-input border border-t-glass-border rounded text-right pr-10 focus:border-t-accent/60 focus:shadow-[0_0_0_1px_rgba(0,212,170,0.15)] focus:outline-none"
              />
              <span className="absolute right-2 top-1/2 -translate-y-1/2 text-2xs text-t-text-muted">USD</span>
            </div>
          </div>
        )}

        {/* Available Balance */}
        {quoteToken && (
          <div className="flex justify-between items-center text-2xs">
            <span className="text-t-text-muted">Available</span>
            <span className="font-mono text-t-text-secondary">
              {!isConnected
                ? '--'
                : balanceLoading && availableBalance === null
                  ? '...'
                  : `${parseFloat(availableBalance || '0').toFixed(2)} ${quoteToken.symbol}`}
            </span>
          </div>
        )}

        {/* Size */}
        <div>
          <div className="text-2xs text-t-text-muted mb-1">Size (lots)</div>
          <input
            type="number"
            value={size}
            onChange={e => setSize(e.target.value)}
            placeholder="0"
            className="w-full px-2 py-1.5 text-xs font-mono bg-t-input border border-t-glass-border rounded text-right focus:border-t-accent/60 focus:shadow-[0_0_0_1px_rgba(0,212,170,0.15)] focus:outline-none"
          />
        </div>

        {/* Leverage */}
        <div className="pb-2">
          <div className="flex justify-between text-2xs mb-1.5">
            <span className="text-t-text-muted">Leverage</span>
            <span
              className="font-mono font-semibold"
              style={{ color: leverageColor }}
            >
              {leverage}x
            </span>
          </div>

          <div className="px-1">
            <input
              type="range"
              min="1"
              max={maxLeverage}
              value={leverage}
              onChange={(e) => setLeverage(parseInt(e.target.value))}
              className="leverage-slider w-full appearance-none bg-transparent cursor-pointer"
              style={{
                '--fill': `${((leverage - 1) / (maxLeverage - 1)) * 100}%`,
                '--fill-color': leverageColor,
              } as React.CSSProperties}
            />
          </div>

          {/* Preset buttons */}
          <div className="flex gap-1 mt-2">
            {leveragePresets.map((v) => {
              const active = leverage === v;
              return (
                <button
                  key={v}
                  onClick={() => setLeverage(v)}
                  className={`flex-1 py-1 text-2xs font-mono rounded transition-all ${
                    active
                      ? 'text-white border border-white/10'
                      : 'bg-t-surface/50 text-t-text-muted hover:bg-t-surface hover:text-t-text border border-transparent'
                  }`}
                  style={active ? { background: `${leverageColor}30`, borderColor: `${leverageColor}50`, color: leverageColor } : undefined}
                >
                  {v}x
                </button>
              );
            })}
          </div>
        </div>

        {/* Reduce-Only checkbox (market/limit only) */}
        {(orderType === 'market' || orderType === 'limit') && (
          <label className="flex items-center gap-1.5 text-2xs text-t-text-muted cursor-pointer">
            <input
              type="checkbox"
              checked={reduceOnly}
              onChange={e => setReduceOnly(e.target.checked)}
              className="accent-t-accent w-3 h-3"
            />
            Reduce Only
          </label>
        )}

        {/* TWAP fields */}
        {orderType === 'twap' && (
          <div className="grid grid-cols-2 gap-2">
            <div>
              <div className="text-2xs text-t-text-muted mb-1">Slices</div>
              <select
                value={twapSlices}
                onChange={e => setTwapSlices(e.target.value)}
                className="w-full px-2 py-1 text-xs bg-t-input border border-t-glass-border rounded focus:outline-none focus:border-t-accent/60"
              >
                {[3, 5, 10, 20, 50].map(n => (
                  <option key={n} value={n}>{n}</option>
                ))}
              </select>
            </div>
            <div>
              <div className="text-2xs text-t-text-muted mb-1">Duration</div>
              <select
                value={twapDuration}
                onChange={e => setTwapDuration(e.target.value)}
                className="w-full px-2 py-1 text-xs bg-t-input border border-t-glass-border rounded focus:outline-none focus:border-t-accent/60"
              >
                <option value="300">5 min</option>
                <option value="900">15 min</option>
                <option value="1800">30 min</option>
                <option value="3600">1 hour</option>
                <option value="14400">4 hours</option>
              </select>
            </div>
          </div>
        )}

        {/* Scaled fields */}
        {orderType === 'scaled' && (
          <div className="space-y-2">
            <div className="grid grid-cols-2 gap-2">
              <div>
                <div className="text-2xs text-t-text-muted mb-1">Price Low ($)</div>
                <input
                  type="number"
                  value={priceLow}
                  onChange={e => setPriceLow(e.target.value)}
                  placeholder="18.00"
                  className="w-full px-2 py-1 text-xs font-mono bg-t-input border border-t-glass-border rounded text-right focus:outline-none focus:border-t-accent/60"
                />
              </div>
              <div>
                <div className="text-2xs text-t-text-muted mb-1">Price High ($)</div>
                <input
                  type="number"
                  value={priceHigh}
                  onChange={e => setPriceHigh(e.target.value)}
                  placeholder="22.00"
                  className="w-full px-2 py-1 text-xs font-mono bg-t-input border border-t-glass-border rounded text-right focus:outline-none focus:border-t-accent/60"
                />
              </div>
            </div>
            <div>
              <div className="text-2xs text-t-text-muted mb-1">Num Orders</div>
              <select
                value={scaledOrders}
                onChange={e => setScaledOrders(e.target.value)}
                className="w-full px-2 py-1 text-xs bg-t-input border border-t-glass-border rounded focus:outline-none focus:border-t-accent/60"
              >
                {[3, 5, 10, 20].map(n => (
                  <option key={n} value={n}>{n}</option>
                ))}
              </select>
            </div>
          </div>
        )}

        {/* SL / TP (market/limit only) */}
        {(orderType === 'market' || orderType === 'limit') && slPrice && tpPrice && !slWarning && !tpWarning && (
          <div className="text-2xs text-t-accent bg-t-accent/10 px-2 py-1 rounded">
            Bracket (OCO): TP + SL will be linked
          </div>
        )}
        <div className="grid grid-cols-2 gap-2" style={{ display: orderType === 'twap' || orderType === 'scaled' ? 'none' : undefined }}>
          <div>
            <div className="text-2xs text-t-text-muted mb-1">Stop Loss ($)</div>
            <input
              type="number"
              value={slPrice}
              onChange={e => setSlPrice(e.target.value)}
              placeholder="Optional"
              className={`w-full px-2 py-1 text-xs font-mono bg-t-input border rounded text-right focus:outline-none ${
                slWarning ? 'border-t-red/60 focus:border-t-red' : 'border-t-glass-border focus:border-t-red/50'
              }`}
            />
            {slWarning && (
              <div className="text-2xs text-t-red mt-0.5">{slWarning}</div>
            )}
          </div>
          <div>
            <div className="text-2xs text-t-text-muted mb-1">Take Profit ($)</div>
            <input
              type="number"
              value={tpPrice}
              onChange={e => setTpPrice(e.target.value)}
              placeholder="Optional"
              className={`w-full px-2 py-1 text-xs font-mono bg-t-input border rounded text-right focus:outline-none ${
                tpWarning ? 'border-t-red/60 focus:border-t-red' : 'border-t-glass-border focus:border-t-green/50'
              }`}
            />
            {tpWarning && (
              <div className="text-2xs text-t-red mt-0.5">{tpWarning}</div>
            )}
          </div>
        </div>

        {/* Info */}
        <div className="space-y-1 pt-2 border-t border-t-glass-border text-2xs">
          <div className="flex justify-between">
            <span className="text-t-text-muted">Order Value</span>
            <span className="font-mono text-t-text">${orderValue}</span>
          </div>
          <div className="flex justify-between">
            <span className="text-t-text-muted">Collateral</span>
            <span className={`font-mono ${insufficientBalance ? 'text-t-red' : 'text-t-text'}`}>
              {collateral ? `$${(collateral / 100).toFixed(2)}` : '--'}
              {insufficientBalance && ' (insufficient)'}
            </span>
          </div>
          <div className="flex justify-between">
            <span className="text-t-text-muted">Liq. Price</span>
            <span className="font-mono text-t-text-secondary">
              {typeof liquidationPrice === 'string' && liquidationPrice !== '--' ? `$${liquidationPrice}` : '--'}
            </span>
          </div>
          <div className="flex justify-between">
            <span className="text-t-text-muted">Fee</span>
            <span className="font-mono text-t-text-muted">
              {orderType === 'market' ? 'Taker 0.02%' : 'Maker 0.01%'}
            </span>
          </div>
        </div>

        {/* Position confirmed banner */}
        {submitStage === 'confirmed' && (
          <div className="text-2xs text-t-green bg-t-green/10 px-2 py-1.5 rounded border-l-2 border-t-green">
            Position opened successfully
          </div>
        )}

        {insufficientBalance && (
          <div className="text-2xs text-t-yellow bg-t-yellow/10 px-2 py-1.5 rounded border-l-2 border-t-yellow">
            Insufficient vault balance. Deposit more {quoteToken?.symbol ?? 'USDC'} to cover collateral.
          </div>
        )}

        {error && (
          <div className="text-xs text-t-red bg-t-red/10 px-2 py-1.5 rounded border-l-2 border-t-red">{error}</div>
        )}
      </div>

      {/* Submit */}
      <div className="p-2 border-t border-t-glass-border">
        <button
          onClick={handleSubmit}
          disabled={!isFormValid}
          className={`w-full py-2.5 text-xs font-semibold rounded transition-all ${
            !isFormValid
              ? 'bg-t-surface text-t-text-muted cursor-not-allowed'
              : side === 0
                ? 'bg-t-green text-white hover:shadow-[0_0_15px_rgba(0,212,170,0.3)]'
                : 'bg-t-red text-white hover:shadow-[0_0_15px_rgba(255,77,106,0.3)]'
          }`}
        >
          {!isConnected
            ? 'Connect'
            : submitStage === 'submitting'
              ? 'Submitting...'
              : orderType === 'twap'
                ? `TWAP ${side === 0 ? 'Long' : 'Short'} ${market.replace('-PERP', '')}`
                : orderType === 'scaled'
                  ? `Scaled ${side === 0 ? 'Long' : 'Short'} ${market.replace('-PERP', '')}`
                  : `${side === 0 ? 'Long' : 'Short'} ${market.replace('-PERP', '')}`}
        </button>
      </div>
    </div>
  );
}

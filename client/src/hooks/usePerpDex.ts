/**
 * usePerpDex Hook
 *
 * Manages perpetual futures state: positions, market info, and actions.
 * Mirrors useFheDex pattern.
 */

import { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import { useWallet } from '../contexts/WalletContext';
import { SERVER_URL } from '../config/wagmi';

// Types matching server responses
export interface PerpPositionInfo {
  positionId: string;
  owner: string;
  market: string;
  side: 'long' | 'short';
  size: string;
  entryPrice: string;
  collateral: string;
  slotIndex: number;
  status: 'active' | 'closed' | 'liquidated';
  createdAt: number;
  closedAt?: number;
  closePrice?: string;
  pnlAmount?: string;
  isProfit?: boolean;
  returnedCollateral?: string;
  txHash?: string;
}

export interface ConditionalOrderInfo {
  id: string;
  positionId: string;
  triggerType: 'stop_loss' | 'take_profit' | 'trailing_stop';
  triggerPrice: number; // ticks (cents)
  status: 'active' | 'triggered' | 'cancelled';
}

export interface TwapOrderInfo {
  id: string;
  owner: string;
  market: string;
  side: string;
  totalSize: number;
  numSlices: number;
  durationSecs: number;
  status: 'active' | 'completed' | 'cancelled';
  slicesExecuted: number;
  sizeExecuted: number;
  positionIds: string[];
}

export interface PerpMarketInfo {
  market: string;
  markPrice: number | null;
  markPriceTicks: string | null;
  openInterest: number;
  lastFundingRate: {
    rateBps: number;
    longSize: string;
    shortSize: string;
    appliedAt: number;
  } | null;
}

export interface OpenPositionParams {
  market: string;
  side: 0 | 1; // 0=Long, 1=Short
  size: string;
  entryPrice: string;
  collateral: string;
  reduceOnly?: boolean;
  /** Take-profit price in ticks (cents). Bundled as bracket (OCO) with SL. */
  tpPrice?: string;
  /** Stop-loss price in ticks (cents). Bundled as bracket (OCO) with TP. */
  slPrice?: string;
}

/** Compute liquidation price for a position. */
export function calcLiquidationPrice(
  side: 'long' | 'short',
  entryPriceUsd: number,
  collateralUsd: number,
  sizeNum: number,
): number | null {
  if (sizeNum <= 0 || collateralUsd <= 0) return null;
  // Liq when unrealized loss = collateral (maintenance margin aside)
  // Long:  liq = entry - collateral/size
  // Short: liq = entry + collateral/size
  const delta = collateralUsd / sizeNum;
  return side === 'long' ? entryPriceUsd - delta : entryPriceUsd + delta;
}

/** Compute margin health ratio (collateral / required maintenance margin). */
export function calcHealthFactor(
  markPrice: number,
  entryPriceUsd: number,
  collateralUsd: number,
  sizeNum: number,
  side: 'long' | 'short',
): number | null {
  if (sizeNum <= 0 || markPrice <= 0) return null;
  // PnL
  const pnl = side === 'long'
    ? (markPrice - entryPriceUsd) * sizeNum
    : (entryPriceUsd - markPrice) * sizeNum;
  const equity = collateralUsd + pnl;
  // Maintenance margin = 5% of notional
  const notional = markPrice * sizeNum;
  const maintenanceMargin = notional * 0.05;
  if (maintenanceMargin <= 0) return null;
  return equity / maintenanceMargin;
}

interface UsePerpDexReturn {
  positions: PerpPositionInfo[];
  activePositions: PerpPositionInfo[];
  marketInfo: PerpMarketInfo | null;
  /** Map of positionId -> active conditional orders */
  conditionalOrders: Map<string, ConditionalOrderInfo[]>;
  twapOrders: TwapOrderInfo[];
  loading: boolean;
  error: string | null;
  openPosition: (params: OpenPositionParams) => Promise<{ positionId: string; txHash: string }>;
  closePosition: (positionId: string, market: string) => Promise<void>;
  addCollateral: (positionId: string, amount: string) => Promise<void>;
  setStopLoss: (positionId: string, triggerPrice: string) => Promise<string>;
  setTakeProfit: (positionId: string, triggerPrice: string) => Promise<string>;
  setTrailingStop: (positionId: string, trailDistance: string) => Promise<string>;
  submitTwap: (params: { market: string; side: 0 | 1; totalSize: string; numSlices: number; durationSecs: number; collateral: string }) => Promise<string>;
  cancelTwap: (id: string) => Promise<void>;
  submitScaledOrder: (params: { market: string; side: 0 | 1; totalSize: string; numOrders: number; priceLow: string; priceHigh: string; collateralPerOrder: string }) => Promise<string[]>;
  cancelConditionalOrder: (id: string) => Promise<void>;
  refreshPositions: () => Promise<void>;
  refreshMarket: (market: string) => Promise<void>;
  refreshConditionals: () => Promise<void>;
}

// ──── Mock Data for UI Testing ────────────────────────────────
// Shown when no server is running (positions array stays empty after first fetch).
// Remove or set USE_MOCK_DATA = false to disable.
const USE_MOCK_DATA = true;

function getMockPositions(market: string, owner: string): PerpPositionInfo[] {
  return [
    {
      positionId: 'mock-long-1',
      owner,
      market,
      side: 'long',
      size: '50',
      entryPrice: '2100',    // $21.00 — ticks (cents)
      collateral: '10000',   // $100.00
      slotIndex: 0,
      status: 'active',
      createdAt: Date.now() - 3600_000,
    },
    {
      positionId: 'mock-short-1',
      owner,
      market,
      side: 'short',
      size: '120',
      entryPrice: '2200',    // $22.00
      collateral: '5000',    // $50.00 — deliberately low for liq warning
      slotIndex: 1,
      status: 'active',
      createdAt: Date.now() - 7200_000,
    },
    {
      positionId: 'mock-long-2',
      owner,
      market,
      side: 'long',
      size: '30',
      entryPrice: '1800',    // $18.00
      collateral: '8000',    // $80.00
      slotIndex: 2,
      status: 'closed',
      createdAt: Date.now() - 86400_000,
      closedAt: Date.now() - 3600_000,
      closePrice: '2050',
      pnlAmount: '750',
      isProfit: true,
      returnedCollateral: '8750',
    },
  ];
}

function getMockConditionals(): Map<string, ConditionalOrderInfo[]> {
  const map = new Map<string, ConditionalOrderInfo[]>();
  map.set('mock-long-1', [
    { id: 'mock-sl-1', positionId: 'mock-long-1', triggerType: 'stop_loss', triggerPrice: 1900, status: 'active' },
    { id: 'mock-tp-1', positionId: 'mock-long-1', triggerType: 'take_profit', triggerPrice: 2800, status: 'active' },
  ]);
  return map;
}

export function usePerpDex(market: string = 'HYPE-PERP'): UsePerpDexReturn {
  const { address, isConnected } = useWallet();
  const [positions, setPositions] = useState<PerpPositionInfo[]>([]);
  const [marketInfo, setMarketInfo] = useState<PerpMarketInfo | null>(null);
  const [conditionalOrders, setConditionalOrders] = useState<Map<string, ConditionalOrderInfo[]>>(new Map());
  const [twapOrders, setTwapOrders] = useState<TwapOrderInfo[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [serverReachable, setServerReachable] = useState(true);
  const addressRef = useRef(address);
  addressRef.current = address;

  // Fetch positions for connected wallet (falls back to mock data when server unreachable)
  const refreshPositions = useCallback(async () => {
    const addr = addressRef.current;
    if (!addr) return;

    try {
      const res = await fetch(`${SERVER_URL}/perp/positions/${addr}`);
      if (!res.ok) throw new Error('Failed to fetch positions');
      const data = await res.json();
      setPositions(data.positions ?? []);
      setServerReachable(true);
    } catch {
      setServerReachable(false);
      if (USE_MOCK_DATA) {
        setPositions(prev => prev.length === 0 ? getMockPositions(market, addr) : prev);
      }
    }
  }, [market]);

  // Fetch conditional orders for all active positions
  const refreshConditionals = useCallback(async () => {
    const activeIds = positions.filter(p => p.status === 'active').map(p => p.positionId);
    if (activeIds.length === 0) {
      setConditionalOrders(new Map());
      return;
    }

    if (!serverReachable && USE_MOCK_DATA) {
      setConditionalOrders(getMockConditionals());
      return;
    }

    const newMap = new Map<string, ConditionalOrderInfo[]>();
    await Promise.all(activeIds.map(async (posId) => {
      try {
        const res = await fetch(`${SERVER_URL}/perp/conditionals/${posId}`);
        if (res.ok) {
          const data = await res.json();
          if (data.orders?.length > 0) {
            newMap.set(posId, data.orders);
          }
        }
      } catch { /* silent */ }
    }));
    setConditionalOrders(newMap);
  }, [positions, serverReachable]);

  // Fetch market info
  const refreshMarket = useCallback(async (m: string) => {
    try {
      const res = await fetch(`${SERVER_URL}/perp/market/${m}`);
      if (!res.ok) throw new Error('Failed to fetch market');
      const data = await res.json();
      setMarketInfo(data);
    } catch (err) {
      console.error('[usePerpDex] Failed to fetch market:', err);
    }
  }, []);

  // Auto-refresh on wallet connect and periodically
  useEffect(() => {
    if (!isConnected || !address) {
      setPositions([]);
      return;
    }

    refreshPositions();
    refreshMarket(market);

    const interval = setInterval(() => {
      refreshPositions();
      refreshMarket(market);
    }, 5000);

    return () => clearInterval(interval);
  }, [isConnected, address, market, refreshPositions, refreshMarket]);

  // Refresh conditionals when positions change
  useEffect(() => {
    refreshConditionals();
  }, [refreshConditionals]);

  // Open position
  const openPosition = useCallback(async (params: OpenPositionParams) => {
    if (!address) throw new Error('Wallet not connected');
    setLoading(true);
    setError(null);

    try {
      if (!serverReachable && USE_MOCK_DATA) {
        const id = `mock-${Date.now()}`;
        const newPos: PerpPositionInfo = {
          positionId: id,
          owner: address,
          market: params.market,
          side: params.side === 0 ? 'long' : 'short',
          size: params.size,
          entryPrice: params.entryPrice,
          collateral: params.collateral,
          slotIndex: positions.length,
          status: 'active',
          createdAt: Date.now(),
        };
        setPositions(prev => [...prev, newPos]);
        return { positionId: id, txHash: '0xmock' };
      }

      const body: Record<string, unknown> = { owner: address, ...params };
      // Bracket orders: send TP/SL with the open request (OCO pair)
      if (params.tpPrice) body.tpPrice = parseInt(params.tpPrice);
      if (params.slPrice) body.slPrice = parseInt(params.slPrice);
      if (params.reduceOnly) body.reduceOnly = true;

      const res = await fetch(`${SERVER_URL}/perp/open`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });

      if (!res.ok) {
        const data = await res.json();
        throw new Error(data.error || 'Failed to open position');
      }

      const result = await res.json();
      await refreshPositions();
      return { positionId: result.positionId, txHash: result.txHash };
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to open position';
      setError(msg);
      throw err;
    } finally {
      setLoading(false);
    }
  }, [address, refreshPositions, serverReachable, positions.length]);

  // Close position
  const closePosition = useCallback(async (positionId: string, m: string) => {
    if (!address) throw new Error('Wallet not connected');
    setLoading(true);
    setError(null);

    try {
      if (!serverReachable && USE_MOCK_DATA) {
        setPositions(prev => prev.map(p =>
          p.positionId === positionId
            ? { ...p, status: 'closed' as const, closedAt: Date.now() }
            : p
        ));
        return;
      }

      const res = await fetch(`${SERVER_URL}/perp/close`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ positionId, market: m, owner: address }),
      });

      if (!res.ok) {
        const data = await res.json();
        throw new Error(data.error || 'Failed to close position');
      }

      await refreshPositions();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to close position';
      setError(msg);
      throw err;
    } finally {
      setLoading(false);
    }
  }, [address, refreshPositions, serverReachable]);

  // Add collateral
  const addCollateral = useCallback(async (positionId: string, amount: string) => {
    const res = await fetch(`${SERVER_URL}/perp/add-collateral`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ positionId, amount, owner: address }),
    });
    if (!res.ok) throw new Error('Failed to add collateral');
    await refreshPositions();
  }, [address, refreshPositions]);

  // Stop-loss (encrypts trigger price for server-side backup)
  const setStopLoss = useCallback(async (positionId: string, triggerPrice: string) => {
    if (!serverReachable && USE_MOCK_DATA) {
      const id = `mock-sl-${Date.now()}`;
      setConditionalOrders(prev => {
        const next = new Map(prev);
        const existing = next.get(positionId) ?? [];
        const filtered = existing.filter(o => o.triggerType !== 'stop_loss');
        filtered.push({ id, positionId, triggerType: 'stop_loss', triggerPrice: parseFloat(triggerPrice), status: 'active' });
        next.set(positionId, filtered);
        return next;
      });
      return id;
    }

    // Try to encrypt trigger price with BFV (falls back to plaintext if unavailable)
    const priceTicks = Math.round(parseFloat(triggerPrice) * 100);
    const body: Record<string, unknown> = { positionId };
    try {
      const { encryptTriggerPrice } = await import('@nexus/sdk');
      const encryptedBytes = await encryptTriggerPrice(BigInt(priceTicks));
      let binary = '';
      for (let i = 0; i < encryptedBytes.length; i++) binary += String.fromCharCode(encryptedBytes[i]);
      body.encryptedTriggerPrice = btoa(binary);
    } catch {
      body.triggerPrice = priceTicks;
    }

    const res = await fetch(`${SERVER_URL}/perp/stop-loss`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (!res.ok) throw new Error('Failed to set stop-loss');
    const data = await res.json();
    await refreshConditionals();
    return data.id as string;
  }, [refreshConditionals, serverReachable]);

  // Take-profit (encrypts trigger price for server-side backup)
  const setTakeProfit = useCallback(async (positionId: string, triggerPrice: string) => {
    if (!serverReachable && USE_MOCK_DATA) {
      const id = `mock-tp-${Date.now()}`;
      setConditionalOrders(prev => {
        const next = new Map(prev);
        const existing = next.get(positionId) ?? [];
        const filtered = existing.filter(o => o.triggerType !== 'take_profit');
        filtered.push({ id, positionId, triggerType: 'take_profit', triggerPrice: parseFloat(triggerPrice), status: 'active' });
        next.set(positionId, filtered);
        return next;
      });
      return id;
    }

    const priceTicks = Math.round(parseFloat(triggerPrice) * 100);
    const body: Record<string, unknown> = { positionId };
    try {
      const { encryptTriggerPrice } = await import('@nexus/sdk');
      const encryptedBytes = await encryptTriggerPrice(BigInt(priceTicks));
      let binary = '';
      for (let i = 0; i < encryptedBytes.length; i++) binary += String.fromCharCode(encryptedBytes[i]);
      body.encryptedTriggerPrice = btoa(binary);
    } catch {
      body.triggerPrice = priceTicks;
    }

    const res = await fetch(`${SERVER_URL}/perp/take-profit`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (!res.ok) throw new Error('Failed to set take-profit');
    const data = await res.json();
    await refreshConditionals();
    return data.id as string;
  }, [refreshConditionals, serverReachable]);

  // Cancel conditional
  const cancelConditionalOrder = useCallback(async (id: string) => {
    if (!serverReachable && USE_MOCK_DATA) {
      setConditionalOrders(prev => {
        const next = new Map(prev);
        for (const [posId, orders] of next.entries()) {
          const filtered = orders.filter(o => o.id !== id);
          if (filtered.length > 0) next.set(posId, filtered);
          else next.delete(posId);
        }
        return next;
      });
      return;
    }
    const res = await fetch(`${SERVER_URL}/perp/conditional/${id}`, { method: 'DELETE' });
    if (!res.ok) throw new Error('Failed to cancel conditional order');
    await refreshConditionals();
  }, [refreshConditionals, serverReachable]);

  // Trailing stop
  const setTrailingStop = useCallback(async (positionId: string, trailDistance: string) => {
    const distTicks = Math.round(parseFloat(trailDistance) * 100);
    const res = await fetch(`${SERVER_URL}/perp/trailing-stop`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ positionId, trailDistance: distTicks }),
    });
    if (!res.ok) throw new Error('Failed to set trailing stop');
    const data = await res.json();
    await refreshConditionals();
    return data.id as string;
  }, [refreshConditionals]);

  // TWAP
  const submitTwap = useCallback(async (params: {
    market: string; side: 0 | 1; totalSize: string; numSlices: number;
    durationSecs: number; collateral: string;
  }) => {
    if (!address) throw new Error('Wallet not connected');
    const res = await fetch(`${SERVER_URL}/perp/twap`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        owner: address,
        market: params.market,
        side: params.side,
        totalSize: parseInt(params.totalSize),
        numSlices: params.numSlices,
        durationSecs: params.durationSecs,
        collateral: parseInt(params.collateral),
      }),
    });
    if (!res.ok) {
      const data = await res.json();
      throw new Error(data.error || 'Failed to submit TWAP order');
    }
    const data = await res.json();
    return data.twapId as string;
  }, [address]);

  const cancelTwap = useCallback(async (id: string) => {
    const res = await fetch(`${SERVER_URL}/perp/twap/${id}`, { method: 'DELETE' });
    if (!res.ok) throw new Error('Failed to cancel TWAP order');
  }, []);

  // Scaled orders
  const submitScaledOrder = useCallback(async (params: {
    market: string; side: 0 | 1; totalSize: string; numOrders: number;
    priceLow: string; priceHigh: string; collateralPerOrder: string;
  }) => {
    if (!address) throw new Error('Wallet not connected');
    const res = await fetch(`${SERVER_URL}/perp/scaled`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        owner: address,
        market: params.market,
        side: params.side,
        totalSize: parseInt(params.totalSize),
        numOrders: params.numOrders,
        priceLow: Math.round(parseFloat(params.priceLow) * 100),
        priceHigh: Math.round(parseFloat(params.priceHigh) * 100),
        collateralPerOrder: Math.round(parseFloat(params.collateralPerOrder) * 100),
      }),
    });
    if (!res.ok) {
      const data = await res.json();
      throw new Error(data.error || 'Failed to submit scaled order');
    }
    const data = await res.json();
    await refreshPositions();
    return data.positionIds as string[];
  }, [address, refreshPositions]);

  // Refresh TWAP orders
  useEffect(() => {
    if (!address) return;
    const fetchTwap = async () => {
      try {
        const res = await fetch(`${SERVER_URL}/perp/twap/orders/${address}`);
        if (res.ok) {
          const data = await res.json();
          setTwapOrders(data.orders ?? []);
        }
      } catch { /* silent */ }
    };
    fetchTwap();
    const interval = setInterval(fetchTwap, 5000);
    return () => clearInterval(interval);
  }, [address]);

  const activePositions = useMemo(() => positions.filter(p => p.status === 'active'), [positions]);

  return {
    positions,
    activePositions,
    marketInfo,
    conditionalOrders,
    twapOrders,
    loading,
    error,
    openPosition,
    closePosition,
    addCollateral,
    setStopLoss,
    setTakeProfit,
    setTrailingStop,
    submitTwap,
    cancelTwap,
    submitScaledOrder,
    cancelConditionalOrder,
    refreshPositions,
    refreshMarket,
    refreshConditionals,
  };
}

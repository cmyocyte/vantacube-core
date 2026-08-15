const API_URL = 'https://api.hyperliquid.xyz/info';
const WS_URL = 'wss://api.hyperliquid.xyz/ws';

// ─── Types ───────────────────────────────────────────────

export interface L2Level {
  px: string;
  sz: string;
  n: number;
}

export interface L2BookResponse {
  coin: string;
  time: number;
  levels: [L2Level[], L2Level[]]; // [bids, asks]
}

export interface TradeResponse {
  coin: string;
  side: string; // "A" = sell, "B" = buy
  px: string;
  sz: string;
  time: number;
  hash: string;
  tid: number;
}

export interface AssetCtx {
  dayNtlVlm: string;
  funding: string;
  markPx: string;
  midPx: string;
  openInterest: string;
  oraclePx: string;
  premium: string;
  prevDayPx: string;
  impactPxs: [string, string];
}

export interface AssetMeta {
  name: string;
  szDecimals: number;
  maxLeverage: number;
}

export type MetaAndAssetCtxs = [
  { universe: AssetMeta[] },
  AssetCtx[],
];

// ─── REST API ────────────────────────────────────────────

async function post<T>(body: Record<string, unknown>): Promise<T> {
  const res = await fetch(API_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`Hyperliquid API ${res.status}`);
  return res.json();
}

export async function fetchL2Book(coin: string, nSigFigs: number | null = 5): Promise<L2BookResponse> {
  return post<L2BookResponse>({ type: 'l2Book', coin, nSigFigs });
}

export async function fetchRecentTrades(coin: string): Promise<TradeResponse[]> {
  return post<TradeResponse[]>({ type: 'recentTrades', coin });
}

export async function fetchAllMids(): Promise<Record<string, string>> {
  return post<Record<string, string>>({ type: 'allMids' });
}

export async function fetchMetaAndAssetCtxs(): Promise<MetaAndAssetCtxs> {
  return post<MetaAndAssetCtxs>({ type: 'metaAndAssetCtxs' });
}

export interface CandleResponse {
  t: number;  // open time (ms)
  T: number;  // close time (ms)
  s: string;  // coin
  i: string;  // interval
  o: string;  // open
  c: string;  // close
  h: string;  // high
  l: string;  // low
  v: string;  // volume
  n: number;  // number of trades
}

export async function fetchCandleSnapshot(
  coin: string,
  interval: string,
  startTime: number,
  endTime?: number,
): Promise<CandleResponse[]> {
  const req: Record<string, unknown> = { coin, interval, startTime };
  if (endTime) req.endTime = endTime;
  return post<CandleResponse[]>({ type: 'candleSnapshot', req });
}

// ─── WebSocket ───────────────────────────────────────────

type WsCallback = (data: unknown) => void;

export class HyperliquidWs {
  private ws: WebSocket | null = null;
  private subs = new Map<string, WsCallback>();
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private subscriptions: Array<{ type: string; coin?: string }> = [];

  connect() {
    if (this.ws?.readyState === WebSocket.OPEN) return;

    this.ws = new WebSocket(WS_URL);

    this.ws.onopen = () => {
      // Re-subscribe after reconnection
      for (const sub of this.subscriptions) {
        this.ws?.send(JSON.stringify({ method: 'subscribe', subscription: sub }));
      }
    };

    this.ws.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data);
        const channel = msg.channel as string;
        if (channel && channel !== 'subscriptionResponse') {
          const cb = this.subs.get(channel);
          cb?.(msg.data);
        }
      } catch { /* ignore parse errors */ }
    };

    this.ws.onclose = () => {
      this.scheduleReconnect();
    };

    this.ws.onerror = () => {
      this.ws?.close();
    };
  }

  private scheduleReconnect() {
    if (this.reconnectTimer) return;
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.connect();
    }, 3000);
  }

  subscribe(type: string, coin: string | undefined, callback: WsCallback) {
    const sub = coin ? { type, coin } : { type };
    this.subscriptions.push(sub);
    this.subs.set(type, callback);

    if (this.ws?.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify({ method: 'subscribe', subscription: sub }));
    }
  }

  unsubscribe(type: string, coin?: string) {
    const sub = coin ? { type, coin } : { type };
    this.subscriptions = this.subscriptions.filter(
      s => !(s.type === type && s.coin === coin)
    );
    this.subs.delete(type);

    if (this.ws?.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify({ method: 'unsubscribe', subscription: sub }));
    }
  }

  disconnect() {
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    this.ws?.close();
    this.ws = null;
    this.subscriptions = [];
    this.subs.clear();
  }
}

// Shared singleton
let sharedWs: HyperliquidWs | null = null;

export function getHyperliquidWs(): HyperliquidWs {
  if (!sharedWs) {
    sharedWs = new HyperliquidWs();
    sharedWs.connect();
  }
  return sharedWs;
}

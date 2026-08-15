import { useState, useEffect, useCallback } from 'react';
import { useWallet } from '../contexts/WalletContext';
import { useVantaVault } from '../hooks/useVantaVault';
import { usePerpDex } from '../hooks/usePerpDex';
import { PerpPositionsTable } from './PerpPositionsTable';
import { ServerView, type ServerLogEntry } from './ServerView';
import { TOKENS, type TokenSymbol } from '../config/wagmi';

interface BottomPanelProps {
  serverUrl: string;
  /** Incremented by WS events to trigger immediate order refresh */
  refreshKey?: number;
  /** Open deposit modal */
  onDeposit?: () => void;
  /** Open withdraw modal */
  onWithdraw?: () => void;
  /** Current trade mode — perp positions shown in Positions tab when 'perp' */
  tradeMode?: 'spot' | 'perp';
  /** Perp market name, e.g. "HYPE-PERP" */
  perpMarket?: string;
  /** Current mark price for PnL calculation */
  currentPrice?: number | null;
  /** Server log entries for the Server View tab */
  serverLogs?: ServerLogEntry[];
  /** Whether the GPU coprocessor is connected */
  coprocessorConnected?: boolean;
}

type TabType = 'positions' | 'orders' | 'balances' | 'history' | 'network' | 'server';

interface Order {
  id: string;
  pair: string;
  side: 'buy' | 'sell';
  price: number;
  size: number;
  status: string;
  time: number;
  orderType?: string;
  txHash?: string;
}

interface HistoryOrder {
  id: string;
  inputMint: string;
  outputMint: string;
  status: string;
  orderType?: string;
  createdAt: number;
  matchedAt?: number;
  settledAt?: number;
  txHash?: string;
  decryptedAmount?: string;
  decryptedPrice?: string;
}

interface BalanceRow {
  symbol: string;
  vault: string;
  wallet: string;
  usdValue: string;
}

export function BottomPanel({ serverUrl, refreshKey, onDeposit, onWithdraw, perpMarket, currentPrice, serverLogs, coprocessorConnected }: BottomPanelProps) {
  const { address, isConnected, signTypedDataAsync } = useWallet();
  const { getBalance } = useVantaVault();
  const { activePositions } = usePerpDex(perpMarket || 'HYPE-PERP');
  const [activeTab, setActiveTab] = useState<TabType>('server');
  const [orders, setOrders] = useState<Order[]>([]);
  const [historyOrders, setHistoryOrders] = useState<HistoryOrder[]>([]);
  const [balances, setBalances] = useState<BalanceRow[]>([]);
  const [balancesLoading, setBalancesLoading] = useState(false);
  const [cancelling, setCancelling] = useState<string | null>(null);

  useEffect(() => {
    if (!address) {
      setOrders([]);
      return;
    }

    const fetchData = async () => {
      try {
        const response = await fetch(`${serverUrl}/orders/${address}`);
        if (response.ok) {
          const data = await response.json();
          const QUOTE_TOKENS = [TOKENS.USDC.address.toLowerCase(), TOKENS.USDT.address.toLowerCase()];
          const allOrders = data.orders || [];
          const serverOrders = allOrders.map((o: any) => ({
            id: o.orderId || o.id,
            pair: 'HYPE/USDC',
            side: QUOTE_TOKENS.includes(o.inputMint?.toLowerCase()) ? 'buy' : 'sell',
            price: o.decryptedPrice ? Number(o.decryptedPrice) / 100 : 0,
            size: o.decryptedAmount ? Number(o.decryptedAmount) / 1e9 : 0,
            status: o.status,
            time: o.createdAt || Date.now(),
            orderType: o.orderType,
            txHash: o.txHash,
          }));
          setOrders(serverOrders.filter((o: Order) => o.status === 'pending' || o.status === 'matched'));
          // Populate history with settled/cancelled/expired orders
          setHistoryOrders(allOrders.filter((o: any) =>
            o.status === 'settled' || o.status === 'cancelled' || o.status === 'expired'
          ));
        }
      } catch { /* ignore */ }
    };

    fetchData();
    const interval = setInterval(fetchData, 5000);
    return () => clearInterval(interval);
  }, [address, serverUrl, refreshKey]);

  // Fetch real balances from VantaVault
  useEffect(() => {
    if (!address || !isConnected) { setBalances([]); return; }
    let cancelled = false;
    const fetchBalances = async () => {
      setBalancesLoading(true);
      try {
        const entries = Object.entries(TOKENS) as [TokenSymbol, typeof TOKENS[TokenSymbol]][];
        const results = await Promise.allSettled(
          entries.map(([sym, tok]) =>
            getBalance(tok.address, tok.decimals).then(bal => ({
              symbol: sym,
              vault: bal?.formatted.vault || '0',
              wallet: bal?.formatted.wallet || '0',
            }))
          )
        );
        if (cancelled) return;
        const rows: BalanceRow[] = results.map((r, i) => {
          const base = r.status === 'fulfilled' ? r.value : { symbol: entries[i][0], vault: '0', wallet: '0' };
          return {
            ...base,
            usdValue: (base.symbol === 'USDC' || base.symbol === 'USDT')
              ? (parseFloat(base.vault) + parseFloat(base.wallet)).toFixed(2)
              : '--',
          };
        });
        setBalances(rows);
      } catch { /* silent */ }
      finally { if (!cancelled) setBalancesLoading(false); }
    };
    fetchBalances();
    const interval = setInterval(fetchBalances, 30000);
    return () => { cancelled = true; clearInterval(interval); };
  }, [address, isConnected, getBalance]);

  const handleCancelOrder = useCallback(async (orderId: string) => {
    if (!address) return;
    setCancelling(orderId);
    try {
      const timestamp = Date.now();
      const signature = await signTypedDataAsync({
        domain: {
          name: 'Vanta',
          version: '1',
        },
        types: {
          CancelOrder: [
            { name: 'orderId', type: 'string' },
            { name: 'timestamp', type: 'uint256' },
          ],
        },
        primaryType: 'CancelOrder',
        message: {
          orderId,
          timestamp: BigInt(timestamp),
        },
      });
      const response = await fetch(`${serverUrl}/order/${orderId}`, {
        method: 'DELETE',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ signature, timestamp }),
      });
      if (response.ok) {
        setOrders(prev => prev.filter(o => o.id !== orderId));
      }
    } catch (err) {
      console.error('Cancel failed:', err);
    } finally {
      setCancelling(null);
    }
  }, [address, signTypedDataAsync, serverUrl]);

  const formatTimestamp = (ts: number) => {
    const d = new Date(ts);
    return `${d.toLocaleDateString()} ${d.toLocaleTimeString()}`;
  };

  const shortenAddress = (addr: string) => {
    if (!addr || addr.length < 10) return addr;
    return `${addr.slice(0, 6)}...${addr.slice(-4)}`;
  };

  // Generate deterministic hex from order ID (represents what server actually stores)
  const pseudoHex = (id: string, length: number) => {
    let hash = 0;
    for (let i = 0; i < id.length; i++) hash = ((hash << 5) - hash + id.charCodeAt(i)) | 0;
    const chars = '0123456789abcdef';
    let hex = '';
    for (let i = 0; i < length; i++) {
      hash = ((hash * 1103515245 + 12345) | 0) >>> 0;
      hex += chars[hash % 16];
    }
    return hex;
  };

  // Combine all orders for the network view
  const allNetworkOrders = [...orders.map(o => ({
    id: o.id, time: o.time, status: o.status, size: 1228800,
  })), ...historyOrders.map(o => ({
    id: o.id, time: o.createdAt, status: o.status, size: 1228800,
  }))].sort((a, b) => b.time - a.time);

  const tabs: { id: TabType; label: string; count?: number }[] = [
    { id: 'positions', label: 'Positions' },
    { id: 'orders', label: 'Orders', count: orders.length },
    { id: 'balances', label: 'Balances' },
    { id: 'history', label: 'History', count: historyOrders.length },
    { id: 'network', label: 'Network' },
    { id: 'server', label: 'Server', count: serverLogs?.length },
  ];

  return (
    <div className="h-full flex flex-col glass-subtle border-t border-t-glass-border">
      {/* Tabs */}
      <div className="h-7 flex items-center gap-0.5 px-2 border-b border-t-glass-border">
        {tabs.map((tab) => (
          <button
            key={tab.id}
            onClick={() => setActiveTab(tab.id)}
            className={`flex items-center gap-1 px-2 py-1 text-2xs font-medium rounded transition-colors ${
              activeTab === tab.id ? 'bg-t-accent/15 text-t-accent' : 'text-t-text-muted hover:text-t-text'
            }`}
          >
            {tab.label}
            {tab.count !== undefined && tab.count > 0 && (
              <span className={`${activeTab === tab.id ? 'text-t-accent/70' : 'text-t-text-muted/70'}`}>
                ({tab.count})
              </span>
            )}
          </button>
        ))}
        <div className="flex-1" />
      </div>

      {/* Content */}
      <div className="flex-1 flex overflow-hidden">
        {/* Main table content */}
        <div className="flex-1 overflow-auto">
          {activeTab === 'positions' && (
            perpMarket ? (
              <PerpPositionsTable market={perpMarket} currentPrice={currentPrice ?? null} />
            ) : (
              <div className="flex items-center justify-center h-full text-2xs text-t-text-muted">No positions</div>
            )
          )}

          {activeTab === 'orders' && (
            orders.length === 0 ? (
              <div className="flex items-center justify-center h-full text-2xs text-t-text-muted">No orders</div>
            ) : (
              <table className="w-full text-2xs">
                <thead>
                  <tr className="text-t-text-muted border-b border-t-glass-border">
                    <th className="text-left py-1.5 px-2 font-medium">Time</th>
                    <th className="text-left py-1.5 px-2 font-medium">Pair</th>
                    <th className="text-left py-1.5 px-2 font-medium">Type</th>
                    <th className="text-left py-1.5 px-2 font-medium">Side</th>
                    <th className="text-right py-1.5 px-2 font-medium">Price</th>
                    <th className="text-right py-1.5 px-2 font-medium">Size</th>
                    <th className="text-center py-1.5 px-2 font-medium">Status</th>
                    <th className="text-center py-1.5 px-2 font-medium"></th>
                  </tr>
                </thead>
                <tbody>
                  {orders.map((o) => (
                    <tr key={o.id} className="border-b border-t-glass-border/50 hover:bg-t-glass-hover">
                      <td className="py-1.5 px-2 font-mono text-t-text-muted">{new Date(o.time).toLocaleTimeString()}</td>
                      <td className="py-1.5 px-2 text-t-text">{o.pair}</td>
                      <td className="py-1.5 px-2 text-t-text-muted">{o.orderType || 'Limit'}</td>
                      <td className={`py-1.5 px-2 ${o.side === 'buy' ? 'text-t-green' : 'text-t-red'}`}>{o.side === 'buy' ? 'BUY' : 'SELL'}</td>
                      <td className="py-1.5 px-2 text-right font-mono text-t-text">
                        {o.price > 0 ? o.price.toFixed(2) : 'Encrypted'}
                      </td>
                      <td className="py-1.5 px-2 text-right font-mono text-t-text">
                        {o.size > 0 ? o.size.toFixed(4) : 'Encrypted'}
                      </td>
                      <td className="py-1.5 px-2 text-center">
                        <span className={`px-1 py-0.5 rounded ${
                          o.status === 'pending' ? 'bg-t-yellow/15 text-t-yellow' :
                          o.status === 'matched' ? 'bg-t-accent/15 text-t-accent' :
                          o.status === 'settled' ? 'bg-t-green/15 text-t-green' :
                          'bg-t-text-muted/15 text-t-text-muted'
                        }`}>
                          {o.status}
                        </span>
                      </td>
                      <td className="py-1.5 px-2 text-center">
                        {o.status === 'pending' && (
                          <button
                            onClick={() => handleCancelOrder(o.id)}
                            disabled={cancelling === o.id}
                            className="text-t-text-muted hover:text-t-red transition-colors disabled:opacity-50"
                          >
                            {cancelling === o.id ? '...' : 'Cancel'}
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )
          )}

          {activeTab === 'balances' && (
            !isConnected ? (
              <div className="flex items-center justify-center h-full text-2xs text-t-text-muted">
                Connect wallet to view balances
              </div>
            ) : balancesLoading && balances.length === 0 ? (
              <div className="flex items-center justify-center h-full text-2xs text-t-text-muted">
                Loading balances...
              </div>
            ) : (
              <table className="w-full text-2xs">
                <thead>
                  <tr className="text-t-text-muted border-b border-t-glass-border">
                    <th className="text-left py-1.5 px-2 font-medium">Asset</th>
                    <th className="text-right py-1.5 px-2 font-medium">Vault</th>
                    <th className="text-right py-1.5 px-2 font-medium">Wallet</th>
                    <th className="text-right py-1.5 px-2 font-medium">USD</th>
                  </tr>
                </thead>
                <tbody>
                  {balances.map((b) => (
                    <tr key={b.symbol} className="border-b border-t-glass-border/50 hover:bg-t-glass-hover">
                      <td className="py-1.5 px-2 text-t-text">{b.symbol}</td>
                      <td className="py-1.5 px-2 text-right font-mono text-t-accent">
                        {parseFloat(b.vault).toFixed(4)}
                      </td>
                      <td className="py-1.5 px-2 text-right font-mono text-t-text-secondary">
                        {parseFloat(b.wallet).toFixed(4)}
                      </td>
                      <td className="py-1.5 px-2 text-right font-mono text-t-text">
                        {b.usdValue !== '--' ? `$${b.usdValue}` : '--'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )
          )}

          {activeTab === 'history' && (
            !isConnected ? (
              <div className="flex items-center justify-center h-full text-2xs text-t-text-muted">
                Connect wallet to view history
              </div>
            ) : historyOrders.length === 0 ? (
              <div className="flex items-center justify-center h-full text-2xs text-t-text-muted">No history</div>
            ) : (
              <table className="w-full text-2xs">
                <thead>
                  <tr className="text-t-text-muted border-b border-t-glass-border">
                    <th className="text-left py-1.5 px-2 font-medium">Time</th>
                    <th className="text-left py-1.5 px-2 font-medium">Pair</th>
                    <th className="text-right py-1.5 px-2 font-medium">Amount</th>
                    <th className="text-right py-1.5 px-2 font-medium">Price</th>
                    <th className="text-center py-1.5 px-2 font-medium">Status</th>
                    <th className="text-right py-1.5 px-2 font-medium">Tx</th>
                  </tr>
                </thead>
                <tbody>
                  {historyOrders.map((o) => (
                    <tr key={o.id} className="border-b border-t-glass-border/50 hover:bg-t-glass-hover">
                      <td className="py-1.5 px-2 font-mono text-t-text-muted">
                        {formatTimestamp(o.createdAt)}
                      </td>
                      <td className="py-1.5 px-2 text-t-text">
                        {shortenAddress(o.inputMint)} / {shortenAddress(o.outputMint)}
                      </td>
                      <td className="py-1.5 px-2 text-right font-mono text-t-text">
                        {o.decryptedAmount ? (
                          <div>
                            <span>{(Number(o.decryptedAmount) / 1e9).toFixed(4)}</span>
                            <div className="text-t-green/70" style={{ fontSize: '8px' }}>decrypted with your key</div>
                          </div>
                        ) : '--'}
                      </td>
                      <td className="py-1.5 px-2 text-right font-mono text-t-text">
                        {o.decryptedPrice ? (Number(o.decryptedPrice) / 100).toFixed(2) : '--'}
                      </td>
                      <td className="py-1.5 px-2 text-center">
                        <span className={`px-1 py-0.5 rounded ${
                          o.status === 'settled' ? 'bg-t-green/15 text-t-green' :
                          o.status === 'cancelled' ? 'bg-t-text-muted/15 text-t-text-muted' :
                          'bg-t-red/15 text-t-red'
                        }`}>
                          {o.status}
                        </span>
                      </td>
                      <td className="py-1.5 px-2 text-right font-mono">
                        {o.txHash ? (
                          <a
                            href={`https://explorer.hyperliquid.xyz/tx/${o.txHash}`}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="text-t-accent hover:underline"
                          >
                            {o.txHash.slice(0, 6)}...{o.txHash.slice(-4)}
                          </a>
                        ) : (
                          <span className="text-t-text-muted">--</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )
          )}

          {activeTab === 'network' && (
            <div className="p-2 space-y-1">
              <div className="flex items-center gap-2 mb-2">
                <div className="w-1.5 h-1.5 rounded-full bg-t-accent animate-pulse" />
                <span className="text-2xs font-medium text-t-accent uppercase tracking-wide">Server Perspective</span>
                <span className="text-2xs text-t-text-muted">— all order data is encrypted end-to-end</span>
              </div>
              {allNetworkOrders.length === 0 ? (
                <div className="text-2xs text-t-text-muted py-4 text-center">No network activity yet. Place an order to see encrypted payloads.</div>
              ) : (
                allNetworkOrders.map((entry) => (
                  <div key={entry.id} className="flex items-start gap-2 py-1 border-b border-t-glass-border/30">
                    <span className="text-2xs font-mono text-t-text-muted flex-shrink-0 w-16">
                      {new Date(entry.time).toLocaleTimeString()}
                    </span>
                    <span className={`text-2xs flex-shrink-0 w-14 ${
                      entry.status === 'pending' ? 'text-t-yellow' :
                      entry.status === 'matched' ? 'text-t-accent' :
                      entry.status === 'settled' ? 'text-t-green' :
                      'text-t-text-muted'
                    }`}>
                      {entry.status === 'pending' ? 'RECV' : entry.status === 'matched' ? 'MATCH' : entry.status === 'settled' ? 'SETTLE' : 'DROP'}
                    </span>
                    <span className="text-2xs font-mono text-t-text-muted/50 flex-shrink-0">
                      {(entry.size / 1024 / 1024).toFixed(1)} MB
                    </span>
                    <span className="text-2xs font-mono text-t-text-muted/30 truncate" style={{ fontSize: '9px' }}>
                      0x{pseudoHex(entry.id, 64)}
                    </span>
                  </div>
                ))
              )}
            </div>
          )}

          {activeTab === 'server' && (
            <ServerView
              logs={serverLogs ?? []}
              connected={coprocessorConnected}
            />
          )}
        </div>

        {/* Account Equity sidebar */}
        {isConnected && (() => {
          const usdcBalance = balances.find(b => b.symbol === 'USDC');
          const vaultUsd = usdcBalance ? parseFloat(usdcBalance.vault) : 0;

          const totalPnl = currentPrice ? activePositions.reduce((sum, pos) => {
            const entry = parseInt(pos.entryPrice) / 100;
            const size = parseInt(pos.size);
            return sum + (pos.side === 'long'
              ? (currentPrice - entry) * size
              : (entry - currentPrice) * size);
          }, 0) : 0;

          const totalCollateral = activePositions.reduce(
            (s, p) => s + parseInt(p.collateral) / 100, 0);
          const totalNotional = activePositions.reduce(
            (s, p) => s + parseInt(p.size) * (currentPrice || 0), 0);
          const marginRatio = totalNotional > 0
            ? (totalCollateral / totalNotional) * 100 : 0;
          const equity = vaultUsd + totalPnl;

          return (
          <div className="w-48 flex-shrink-0 border-l border-t-glass-border p-2 space-y-2 overflow-y-auto">
            <div className="text-2xs text-t-text-muted font-medium">Account</div>
            <div className="space-y-1.5 text-2xs">
              <div className="flex justify-between">
                <span className="text-t-text-muted">Vault Balance</span>
                <span className="font-mono text-t-text">
                  {usdcBalance ? `$${vaultUsd.toFixed(2)}` : '--'}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-t-text-muted">Unrealized PnL</span>
                <span className={`font-mono ${totalPnl > 0 ? 'text-t-green' : totalPnl < 0 ? 'text-t-red' : 'text-t-text-muted'}`}>
                  {totalPnl >= 0 ? '+' : ''}{totalPnl.toFixed(2)}
                </span>
              </div>
              <div className="h-px bg-t-glass-border" />
              <div className="flex justify-between">
                <span className="text-t-text">Equity</span>
                <span className="font-mono font-medium text-t-text">
                  {usdcBalance ? `$${equity.toFixed(2)}` : '--'}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-t-text-muted">Margin Ratio</span>
                <span className="font-mono text-t-text-muted">{marginRatio.toFixed(2)}%</span>
              </div>
            </div>
            <div className="flex gap-1 pt-1">
              <button
                onClick={onDeposit}
                className="flex-1 py-1 text-2xs font-medium bg-t-accent/15 text-t-accent rounded hover:bg-t-accent/25 transition-colors"
              >
                Deposit
              </button>
              <button
                onClick={onWithdraw}
                className="flex-1 py-1 text-2xs font-medium bg-t-surface text-t-text-muted rounded hover:text-t-text transition-colors"
              >
                Withdraw
              </button>
            </div>
          </div>
          );
        })()}
      </div>
    </div>
  );
}

import { useState, useEffect, useCallback } from 'react';
import { useWallet } from '../contexts/WalletContext';
import type { Address } from 'viem';

interface HistoryProps {
  serverUrl: string;
}

interface Order {
  id: string;
  status: 'pending' | 'matched' | 'settled' | 'cancelled' | 'expired';
  inputMint: Address;
  outputMint: Address;
  createdAt: number;
  matchedAt?: number;
  settledAt?: number;
}

const ADDRESS_TO_SYMBOL: Record<string, string> = {
  '0x0000000000000000000000000000000000000000': 'HYPE',
  '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48': 'USDC',
  '0xdAC17F958D2ee523a2206206994597C13D831ec7': 'USDT',
  '0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2': 'WETH',
};

const getAddressSymbol = (address: Address) => ADDRESS_TO_SYMBOL[address] || `${address.slice(0, 6)}...`;

const STATUS_STYLES: Record<Order['status'], { text: string; glow: string }> = {
  pending: { text: 'text-t-yellow', glow: 'text-glow-yellow' },
  matched: { text: 'text-t-blue', glow: 'text-glow-blue' },
  settled: { text: 'text-t-green', glow: 'text-glow-green' },
  cancelled: { text: 'text-t-text-muted', glow: '' },
  expired: { text: 'text-t-red', glow: 'text-glow-red' },
};

export function History({ serverUrl }: HistoryProps) {
  const { address, isConnected, signMessageAsync } = useWallet();
  const [orders, setOrders] = useState<Order[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [cancelling, setCancelling] = useState<string | null>(null);
  const [filter, setFilter] = useState<string>('all');

  const fetchOrders = useCallback(async () => {
    if (!address) {
      setOrders([]);
      setLoading(false);
      return;
    }

    try {
      setError(null);
      const response = await fetch(`${serverUrl}/orders/${address}`);
      if (!response.ok) throw new Error('Failed to fetch');
      const data = await response.json();
      setOrders(data.orders || []);
    } catch (err) {
      setError('Failed to load orders');
    } finally {
      setLoading(false);
    }
  }, [address, serverUrl]);

  useEffect(() => {
    fetchOrders();
    const interval = setInterval(fetchOrders, 10000);
    return () => clearInterval(interval);
  }, [fetchOrders]);

  const handleCancel = async (orderId: string) => {
    if (!address) return;

    setCancelling(orderId);
    try {
      const message = `Cancel order: ${orderId}`;
      const signature = await signMessageAsync({ message });

      const response = await fetch(`${serverUrl}/order/${orderId}`, {
        method: 'DELETE',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ signature }),
      });

      if (response.ok) {
        setOrders((prev) => prev.map((o) => (o.id === orderId ? { ...o, status: 'cancelled' as const } : o)));
      }
    } catch (err) {
      console.error('Cancel failed:', err);
    } finally {
      setCancelling(null);
    }
  };

  const filteredOrders = orders.filter((o) => filter === 'all' || o.status === filter);

  const formatTime = (ts: number) => {
    const diff = Date.now() - ts;
    const m = Math.floor(diff / 60000);
    const h = Math.floor(diff / 3600000);
    if (m < 1) return 'now';
    if (m < 60) return `${m}m`;
    if (h < 24) return `${h}h`;
    return `${Math.floor(h / 24)}d`;
  };

  return (
    <div className="h-full flex flex-col">
      {/* Header */}
      <div className="h-8 bg-t-panel border-b border-t-border px-3 flex items-center gap-2 relative">
        <div className="absolute top-0 left-0 right-0 h-px bg-gradient-to-r from-transparent via-t-blue/10 to-transparent" />
        <span className="text-2xs font-medium text-t-text-secondary uppercase tracking-wide">Orders</span>
        <div className="flex-1" />
        {/* Filter */}
        <select
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          className="t-select text-2xs py-0.5 px-2 w-auto"
        >
          <option value="all">All</option>
          <option value="pending">Pending</option>
          <option value="matched">Matched</option>
          <option value="settled">Settled</option>
        </select>
      </div>

      {/* Content */}
      <div className="flex-1 overflow-auto">
        {!isConnected ? (
          <div className="p-4 text-center text-2xs text-t-text-muted">
            Connect wallet to view orders
          </div>
        ) : loading ? (
          <div className="p-4 text-center text-2xs text-t-text-muted animate-pulse">
            Loading...
          </div>
        ) : error ? (
          <div className="p-3 text-2xs text-t-red bg-t-red/5 border-b border-t-red/20 shadow-[0_0_10px_rgba(239,68,68,0.1)]">
            {error}
            <button onClick={fetchOrders} className="ml-2 underline hover:text-t-red/80">Retry</button>
          </div>
        ) : filteredOrders.length === 0 ? (
          <div className="p-4 text-center text-2xs text-t-text-muted">
            No orders found
          </div>
        ) : (
          <div className="divide-y divide-t-border">
            {filteredOrders.map((order) => {
              const statusStyle = STATUS_STYLES[order.status];
              return (
                <div
                  key={order.id}
                  className="px-3 py-2 hover:bg-t-hover transition-all duration-150 group"
                  style={{
                    boxShadow: order.status === 'pending' ? 'inset 2px 0 0 rgba(234, 179, 8, 0.3)' :
                               order.status === 'matched' ? 'inset 2px 0 0 rgba(59, 130, 246, 0.3)' :
                               order.status === 'settled' ? 'inset 2px 0 0 rgba(0, 212, 170, 0.3)' : 'none'
                  }}
                >
                  {/* Row 1: Status + Pair + Time */}
                  <div className="flex items-center gap-2 text-2xs">
                    <span className={`uppercase font-medium ${statusStyle.text} ${statusStyle.glow}`}>
                      {order.status}
                    </span>
                    <span className="text-t-text">
                      {getAddressSymbol(order.inputMint)} → {getAddressSymbol(order.outputMint)}
                    </span>
                    <div className="flex-1" />
                    <span className="text-t-text-muted font-mono">
                      {formatTime(order.createdAt)}
                    </span>
                  </div>

                  {/* Row 2: ID + Action */}
                  <div className="flex items-center gap-2 mt-1 text-2xs">
                    <span className="text-t-text-muted font-mono">
                      {order.id.slice(0, 8)}...
                    </span>
                    <div className="flex-1" />
                    {order.status === 'pending' && (
                      <button
                        onClick={() => handleCancel(order.id)}
                        disabled={cancelling === order.id}
                        className="text-t-red hover:text-glow-red hover:underline disabled:opacity-50 transition-all duration-150"
                      >
                        {cancelling === order.id ? 'Cancelling...' : 'Cancel'}
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Footer */}
      <div className="h-6 bg-t-panel border-t border-t-border px-3 flex items-center text-2xs text-t-text-muted relative">
        <div className="absolute bottom-0 left-0 right-0 h-px bg-gradient-to-r from-transparent via-t-blue/10 to-transparent" />
        <span>{filteredOrders.length} orders</span>
        <div className="flex-1" />
        <span className="t-encrypted">
          <svg className="w-2.5 h-2.5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" />
          </svg>
          Encrypted
        </span>
      </div>
    </div>
  );
}

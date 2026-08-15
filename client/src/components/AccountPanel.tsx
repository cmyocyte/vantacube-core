import { useEffect, useState } from 'react';
import { useWallet } from '../contexts/WalletContext';

interface AccountPanelProps {
  serverUrl: string;
}

interface AccountStats {
  totalVolume: string;
  mevSaved: string;
  ordersCount: number;
  settledCount: number;
}

export function AccountPanel({ serverUrl }: AccountPanelProps) {
  const { address, isConnected, disconnect, connect } = useWallet();
  const [stats, setStats] = useState<AccountStats>({
    totalVolume: '0',
    mevSaved: '0',
    ordersCount: 0,
    settledCount: 0,
  });

  // Fetch account stats
  useEffect(() => {
    if (!address) {
      setStats({ totalVolume: '0', mevSaved: '0', ordersCount: 0, settledCount: 0 });
      return;
    }

    const fetchStats = async () => {
      try {
        const response = await fetch(`${serverUrl}/orders/${address}`);
        if (response.ok) {
          const data = await response.json();
          const orders = data.orders || [];
          const settledCount = orders.filter((o: { status: string }) => o.status === 'settled').length;

          setStats({
            totalVolume: data.volume || (settledCount * 150).toString(),
            mevSaved: data.mevSaved || (settledCount * 0.05).toFixed(4),
            ordersCount: orders.length,
            settledCount,
          });
        }
      } catch {
        // Ignore errors
      }
    };

    fetchStats();
    const interval = setInterval(fetchStats, 10000);
    return () => clearInterval(interval);
  }, [address, serverUrl]);

  const formatAddress = (address: string) => {
    return `${address.slice(0, 4)}...${address.slice(-4)}`;
  };

  if (!isConnected || !address) {
    return (
      <div className="h-full flex flex-col bg-t-panel border-l border-t-border">
        <div className="flex-1 flex flex-col items-center justify-center p-4 text-center">
          <div className="w-12 h-12 rounded-full bg-t-accent/10 flex items-center justify-center mb-3">
            <svg className="w-6 h-6 text-t-accent" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" />
            </svg>
          </div>
          <h3 className="text-sm font-medium text-t-text mb-1">Connect Wallet</h3>
          <p className="text-2xs text-t-text-muted mb-4">
            Connect your wallet to start trading with FHE encryption
          </p>
          <button
            onClick={() => connect()}
            className="px-4 py-2 bg-t-accent text-t-bg text-sm font-medium rounded hover:bg-t-accent-dim transition-colors"
          >
            Connect Wallet
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="h-full flex flex-col bg-t-panel border-l border-t-border">
      {/* Header */}
      <div className="h-10 border-b border-t-border flex items-center justify-between px-3">
        <span className="text-xs text-t-text-muted">Account</span>
        <button
          onClick={() => disconnect()}
          className="text-2xs text-t-text-muted hover:text-t-red transition-colors"
        >
          Disconnect
        </button>
      </div>

      <div className="flex-1 overflow-y-auto p-3 space-y-4">
        {/* Wallet Address */}
        <div className="p-3 bg-t-surface rounded border border-t-border">
          <div className="text-2xs text-t-text-muted mb-1">Connected</div>
          <div className="flex items-center gap-2">
            <div className="w-6 h-6 rounded-full bg-gradient-to-br from-t-accent to-t-blue flex items-center justify-center">
              <span className="text-2xs font-bold text-white">
                {address[0]}
              </span>
            </div>
            <span className="font-mono text-sm text-t-text">
              {formatAddress(address)}
            </span>
            <button
              onClick={() => navigator.clipboard.writeText(address)}
              className="ml-auto text-t-text-muted hover:text-t-text"
            >
              <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z" />
              </svg>
            </button>
          </div>
        </div>

        {/* Account Equity */}
        <div>
          <div className="text-2xs text-t-text-muted mb-2">Account Equity</div>
          <div className="space-y-2">
            <div className="flex justify-between items-center">
              <span className="text-xs text-t-text-secondary">Spot</span>
              <span className="text-sm font-mono text-t-text">$0.47</span>
            </div>
            <div className="flex justify-between items-center">
              <span className="text-xs text-t-text-secondary">Perps</span>
              <span className="text-sm font-mono text-t-text">$105.32</span>
            </div>
            <div className="h-px bg-t-border my-2" />
            <div className="flex justify-between items-center">
              <span className="text-xs text-t-text">Total</span>
              <span className="text-sm font-mono font-medium text-t-text">$105.79</span>
            </div>
          </div>
        </div>

        {/* Perps Overview */}
        <div>
          <div className="text-2xs text-t-text-muted mb-2">Perps Overview</div>
          <div className="space-y-2 text-xs">
            <div className="flex justify-between">
              <span className="text-t-text-secondary">Balance</span>
              <span className="font-mono text-t-text">$127.50</span>
            </div>
            <div className="flex justify-between">
              <span className="text-t-text-secondary">Unrealized PnL</span>
              <span className="font-mono text-t-red">-$22.18</span>
            </div>
            <div className="flex justify-between">
              <span className="text-t-text-secondary">Cross Margin Ratio</span>
              <span className="font-mono text-t-text">0.00%</span>
            </div>
            <div className="flex justify-between">
              <span className="text-t-text-secondary">Maintenance Margin</span>
              <span className="font-mono text-t-text">$0.00</span>
            </div>
          </div>
        </div>

        {/* MEV Protection Stats */}
        <div className="p-3 bg-t-accent/5 rounded border border-t-accent/20">
          <div className="flex items-center gap-2 mb-2">
            <svg className="w-4 h-4 text-t-accent" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
            </svg>
            <span className="text-xs text-t-accent font-medium">MEV Protection</span>
          </div>
          <div className="space-y-2 text-xs">
            <div className="flex justify-between">
              <span className="text-t-text-secondary">Total Saved</span>
              <span className="font-mono text-t-accent">{stats.mevSaved} USDC</span>
            </div>
            <div className="flex justify-between">
              <span className="text-t-text-secondary">Protected Orders</span>
              <span className="font-mono text-t-text">{stats.ordersCount}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-t-text-secondary">Settled Trades</span>
              <span className="font-mono text-t-text">{stats.settledCount}</span>
            </div>
          </div>
        </div>

        {/* Quick Actions */}
        <div className="space-y-2">
          <button className="w-full py-2.5 bg-t-accent text-t-bg text-sm font-medium rounded hover:bg-t-accent-dim transition-colors">
            Deposit
          </button>
          <button className="w-full py-2.5 bg-t-hover text-t-text text-sm font-medium rounded border border-t-border hover:border-t-border-strong transition-colors">
            Withdraw
          </button>
        </div>

        {/* Network Badge */}
        <div className="flex items-center justify-center gap-2 py-2">
          <div className="w-2 h-2 rounded-full bg-t-yellow animate-pulse" />
          <span className="text-2xs text-t-yellow font-medium">DEVNET</span>
        </div>
      </div>
    </div>
  );
}

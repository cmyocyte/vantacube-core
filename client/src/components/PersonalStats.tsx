import { useWallet } from '../contexts/WalletContext';

interface PersonalStatsProps {
  serverUrl: string;
  ordersCount?: number;
  matchedCount?: number;
  settledCount?: number;
  mevSaved?: string;
  volume?: string; // in wei (18 decimals)
}

export function PersonalStats({
  ordersCount = 0,
  matchedCount = 0,
  settledCount = 0,
  mevSaved = '0',
  volume = '0',
}: PersonalStatsProps) {
  const { address, isConnected } = useWallet();

  const formatVolume = (wei: string) => {
    const value = parseFloat(wei) / 1e18;
    if (value >= 1000) return `${(value / 1000).toFixed(1)}K`;
    if (value >= 1) return value.toFixed(2);
    return value.toFixed(4);
  };

  if (!isConnected || !address) {
    return (
      <div className="bg-t-panel border border-t-border p-3">
        <div className="text-center text-2xs text-t-text-muted py-2">
          Connect wallet to see your stats
        </div>
      </div>
    );
  }

  const stats = [
    { label: 'ORDERS', value: ordersCount, color: 'text-t-text', glow: '' },
    { label: 'MATCHED', value: matchedCount, color: 'text-t-blue', glow: 'text-glow-blue' },
    { label: 'SETTLED', value: settledCount, color: 'text-t-green', glow: 'text-glow-green' },
  ];

  return (
    <div className="bg-t-panel border border-t-border p-3 relative overflow-hidden">
      {/* Top accent */}
      <div className="absolute top-0 left-0 right-0 h-px bg-gradient-to-r from-transparent via-t-blue/20 to-transparent" />

      {/* Header */}
      <div className="flex items-center gap-2 mb-3">
        <div className="w-6 h-6 rounded bg-t-blue/10 flex items-center justify-center">
          <svg className="w-3.5 h-3.5 text-t-blue" fill="none" viewBox="0 0 24 24" stroke="currentColor">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M16 7a4 4 0 11-8 0 4 4 0 018 0zM12 14a7 7 0 00-7 7h14a7 7 0 00-7-7z" />
          </svg>
        </div>
        <div>
          <div className="text-2xs font-medium text-t-text-secondary uppercase tracking-wide">Your Stats</div>
          <div className="text-2xs text-t-text-muted font-mono">24h</div>
        </div>
        <div className="flex-1" />
        <div className="text-2xs font-mono text-t-text-muted">
          {address.slice(0, 6)}...{address.slice(-4)}
        </div>
      </div>

      {/* Volume - prominent display */}
      <div className="bg-t-input border border-t-border p-2 mb-3 flex items-center justify-between">
        <div className="text-2xs text-t-text-muted">24H VOLUME</div>
        <div className="text-right">
          <span className="text-lg font-mono font-bold text-t-text">
            {formatVolume(volume)}
          </span>
          <span className="text-sm text-t-text-secondary ml-1">USDC</span>
        </div>
      </div>

      {/* Stats grid */}
      <div className="grid grid-cols-3 gap-2 mb-3">
        {stats.map((stat) => (
          <div key={stat.label} className="bg-t-input border border-t-border p-2 text-center">
            <div className={`text-lg font-mono font-bold ${stat.color} ${stat.glow}`}>
              {stat.value}
            </div>
            <div className="text-2xs text-t-text-muted">{stat.label}</div>
          </div>
        ))}
      </div>

      {/* MEV Saved - highlight */}
      <div className="bg-t-green/5 border border-t-green/20 p-2 flex items-center gap-2 relative overflow-hidden">
        <div className="absolute inset-0 bg-gradient-to-r from-t-green/5 to-transparent" />
        <div className="relative flex items-center gap-2 flex-1">
          <svg className="w-4 h-4 text-t-green" fill="none" viewBox="0 0 24 24" stroke="currentColor">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
          </svg>
          <div>
            <div className="text-2xs text-t-text-muted">MEV PROTECTED</div>
            <div className="text-sm font-mono font-bold text-t-green text-glow-green">
              {formatVolume(mevSaved)} USDC
            </div>
          </div>
        </div>
        <div className="text-2xs text-t-green/70">saved</div>
      </div>
    </div>
  );
}

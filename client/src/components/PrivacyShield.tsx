import { useState, useEffect } from 'react';

interface PrivacyShieldProps {
  wsConnected: boolean;
  encryptionReady: boolean;
  batchActive: boolean;
}

type ShieldStatus = 'full' | 'partial' | 'vulnerable';

export function PrivacyShield({ wsConnected, encryptionReady, batchActive }: PrivacyShieldProps) {
  const [status, setStatus] = useState<ShieldStatus>('full');

  useEffect(() => {
    if (wsConnected && encryptionReady && batchActive) {
      setStatus('full');
    } else if (wsConnected && encryptionReady) {
      setStatus('partial');
    } else {
      setStatus('vulnerable');
    }
  }, [wsConnected, encryptionReady, batchActive]);

  const statusConfig = {
    full: {
      color: 'text-t-green',
      bgColor: 'bg-t-green/10',
      borderColor: 'border-t-green/20',
      label: 'Maximum Protection',
      description: 'All privacy layers active',
    },
    partial: {
      color: 'text-t-yellow',
      bgColor: 'bg-t-yellow/10',
      borderColor: 'border-t-yellow/20',
      label: 'Partial Protection',
      description: 'Some features unavailable',
    },
    vulnerable: {
      color: 'text-t-red',
      bgColor: 'bg-t-red/10',
      borderColor: 'border-t-red/20',
      label: 'Limited Protection',
      description: 'Connect to enable privacy',
    },
  };

  const config = statusConfig[status];

  const protectionLayers = [
    {
      name: 'FHE Encryption',
      active: encryptionReady,
      description: 'Order data encrypted',
    },
    {
      name: 'Batch Auction',
      active: batchActive,
      description: 'Prevents front-running',
    },
    {
      name: 'Network Shield',
      active: wsConnected,
      description: 'Secure connection',
    },
  ];

  const activeCount = protectionLayers.filter(l => l.active).length;
  const shieldPercentage = (activeCount / protectionLayers.length) * 100;

  return (
    <div className={`p-3 rounded border ${config.bgColor} ${config.borderColor}`}>
      {/* Header */}
      <div className="flex items-center gap-3">
        {/* Shield Icon with status indicator */}
        <div className="relative">
          <svg className={`w-10 h-10 ${config.color}`} fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
            <path strokeLinecap="round" strokeLinejoin="round" d="M9 12.75L11.25 15 15 9.75m-3-7.036A11.959 11.959 0 013.598 6 11.99 11.99 0 003 9.749c0 5.592 3.824 10.29 9 11.623 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.571-.598-3.751h-.152c-3.196 0-6.1-1.248-8.25-3.285z" />
          </svg>
          {/* Animated ring for full protection */}
          {status === 'full' && (
            <div className="absolute inset-0 rounded-full border-2 border-t-green/30 animate-pulse" />
          )}
        </div>

        <div className="flex-1">
          <div className={`text-sm font-medium ${config.color}`}>{config.label}</div>
          <div className="text-2xs text-t-text-muted">{config.description}</div>
        </div>

        <div className="text-right">
          <div className={`text-lg font-mono font-medium ${config.color}`}>
            {Math.round(shieldPercentage)}%
          </div>
          <div className="text-2xs text-t-text-muted">Shield</div>
        </div>
      </div>

      {/* Progress bar */}
      <div className="mt-3 h-1.5 bg-t-border rounded-full overflow-hidden">
        <div
          className={`h-full rounded-full transition-all duration-500 ${
            status === 'full' ? 'bg-t-green' : status === 'partial' ? 'bg-t-yellow' : 'bg-t-red'
          }`}
          style={{ width: `${shieldPercentage}%` }}
        />
      </div>

      {/* Protection layers */}
      <div className="mt-3 space-y-2">
        {protectionLayers.map((layer) => (
          <div key={layer.name} className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <div className={`w-1.5 h-1.5 rounded-full ${layer.active ? 'bg-t-green' : 'bg-t-red'}`} />
              <span className="text-2xs text-t-text-secondary">{layer.name}</span>
            </div>
            <span className={`text-2xs ${layer.active ? 'text-t-green' : 'text-t-text-muted'}`}>
              {layer.active ? 'Active' : 'Inactive'}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}

// Compact version for header
export function PrivacyShieldCompact({ wsConnected, encryptionReady, batchActive }: PrivacyShieldProps) {
  const activeCount = [wsConnected, encryptionReady, batchActive].filter(Boolean).length;
  const status = activeCount === 3 ? 'full' : activeCount >= 1 ? 'partial' : 'vulnerable';

  const colors = {
    full: 'text-t-green bg-t-green/10 border-t-green/20',
    partial: 'text-t-yellow bg-t-yellow/10 border-t-yellow/20',
    vulnerable: 'text-t-red bg-t-red/10 border-t-red/20',
  };

  return (
    <div className={`flex items-center gap-2 px-2 py-1 rounded border ${colors[status]}`}>
      <svg className="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
        <path strokeLinecap="round" strokeLinejoin="round" d="M9 12.75L11.25 15 15 9.75m-3-7.036A11.959 11.959 0 013.598 6 11.99 11.99 0 003 9.749c0 5.592 3.824 10.29 9 11.623 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.571-.598-3.751h-.152c-3.196 0-6.1-1.248-8.25-3.285z" />
      </svg>
      <span className="text-2xs font-medium">{activeCount}/3</span>
    </div>
  );
}

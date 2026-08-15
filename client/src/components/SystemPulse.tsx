import { useState, useEffect } from 'react';

interface SystemPulseProps {
  isConnected: boolean;
}

export function SystemPulse({ isConnected }: SystemPulseProps) {
  const [pulseData, setPulseData] = useState<number[]>(Array(30).fill(50));
  const [currentValue, setCurrentValue] = useState(50);

  useEffect(() => {
    if (!isConnected) return;

    const interval = setInterval(() => {
      // Simulate heartbeat pattern with random variation
      const newValue = 50 + Math.sin(Date.now() / 200) * 30 + (Math.random() - 0.5) * 20;
      const clamped = Math.max(10, Math.min(90, newValue));

      setCurrentValue(clamped);
      setPulseData(prev => [...prev.slice(1), clamped]);
    }, 100);

    return () => clearInterval(interval);
  }, [isConnected]);

  const pathData = pulseData
    .map((value, i) => {
      const x = (i / (pulseData.length - 1)) * 100;
      const y = 100 - value;
      return `${i === 0 ? 'M' : 'L'} ${x} ${y}`;
    })
    .join(' ');

  return (
    <div className="bg-t-panel border border-t-border p-2 relative overflow-hidden">
      {/* Background glow based on health */}
      {isConnected && (
        <div
          className="absolute inset-0 opacity-20 transition-opacity duration-500"
          style={{
            background: `radial-gradient(ellipse at center, rgba(0, 212, 170, ${currentValue / 200}) 0%, transparent 70%)`,
          }}
        />
      )}

      <div className="relative flex items-center gap-3">
        {/* Pulse visualization */}
        <div className="w-16 h-8 relative">
          <svg
            viewBox="0 0 100 100"
            className="w-full h-full"
            preserveAspectRatio="none"
          >
            {/* Grid lines */}
            <line x1="0" y1="50" x2="100" y2="50" className="stroke-t-border" strokeWidth="1" />

            {/* Pulse line */}
            <path
              d={pathData}
              fill="none"
              className={isConnected ? 'stroke-t-green' : 'stroke-t-text-muted'}
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
              style={{
                filter: isConnected ? 'drop-shadow(0 0 3px rgba(0, 212, 170, 0.5))' : 'none',
              }}
            />

            {/* Current point */}
            {isConnected && (
              <circle
                cx="100"
                cy={100 - currentValue}
                r="3"
                className="fill-t-green"
                style={{
                  filter: 'drop-shadow(0 0 4px rgba(0, 212, 170, 0.8))',
                }}
              />
            )}
          </svg>
        </div>

        {/* Status */}
        <div className="flex-1">
          <div className="flex items-center gap-1.5">
            <div className={isConnected ? 't-status-dot-live' : 't-status-dot-offline'} />
            <span className={`text-2xs font-medium uppercase ${isConnected ? 'text-t-green text-glow-green' : 'text-t-text-muted'}`}>
              {isConnected ? 'SYSTEM ONLINE' : 'OFFLINE'}
            </span>
          </div>
          <div className="text-2xs text-t-text-muted mt-0.5">
            {isConnected ? 'All systems operational' : 'Reconnecting...'}
          </div>
        </div>

        {/* Metrics */}
        {isConnected && (
          <div className="text-right">
            <div className="text-xs font-mono text-t-green">{Math.round(currentValue)}%</div>
            <div className="text-2xs text-t-text-muted">health</div>
          </div>
        )}
      </div>
    </div>
  );
}

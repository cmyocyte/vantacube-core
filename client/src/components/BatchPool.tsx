import { useState, useEffect, useCallback } from 'react';

interface BatchPoolProps {
  intervalMs?: number;
  serverUrl: string;
}

interface PoolStats {
  totalOrders: number;
  bids: number;
  asks: number;
  estimatedVolume: number;
}

export function BatchPool({ intervalMs = 5000, serverUrl }: BatchPoolProps) {
  const [progress, setProgress] = useState(0);
  const [batchNumber, setBatchNumber] = useState(0);
  const [phase, setPhase] = useState<'collecting' | 'matching' | 'settling'>('collecting');
  const [poolStats, setPoolStats] = useState<PoolStats>({ totalOrders: 0, bids: 0, asks: 0, estimatedVolume: 0 });
  const [recentOrders, setRecentOrders] = useState<{ id: string; type: 'bid' | 'ask'; time: number }[]>([]);

  // Fetch pool stats
  useEffect(() => {
    const fetchStats = async () => {
      try {
        const response = await fetch(`${serverUrl}/pool/stats`);
        if (response.ok) {
          const data = await response.json();
          setPoolStats({
            totalOrders: data.pending || 0,
            bids: Math.floor((data.pending || 0) * 0.45),
            asks: Math.ceil((data.pending || 0) * 0.55),
            estimatedVolume: (data.pending || 0) * 150, // Rough estimate
          });
        }
      } catch {
        // Simulate data
        setPoolStats(prev => ({
          totalOrders: prev.totalOrders + Math.floor(Math.random() * 2),
          bids: prev.bids + (Math.random() > 0.5 ? 1 : 0),
          asks: prev.asks + (Math.random() > 0.5 ? 1 : 0),
          estimatedVolume: prev.estimatedVolume + Math.random() * 100,
        }));
      }
    };

    fetchStats();
    const interval = setInterval(fetchStats, 3000);
    return () => clearInterval(interval);
  }, [serverUrl]);

  // Simulate new orders entering pool
  useEffect(() => {
    if (phase !== 'collecting') return;

    const interval = setInterval(() => {
      if (Math.random() > 0.6) {
        const newOrder = {
          id: Math.random().toString(36).substr(2, 6),
          type: (Math.random() > 0.5 ? 'bid' : 'ask') as 'bid' | 'ask',
          time: Date.now(),
        };
        setRecentOrders(prev => [newOrder, ...prev].slice(0, 8));
      }
    }, 800);

    return () => clearInterval(interval);
  }, [phase]);

  const startNewBatch = useCallback(() => {
    setBatchNumber(prev => prev + 1);
    setRecentOrders([]);
  }, []);

  // Progress timer
  useEffect(() => {
    const updateProgress = () => {
      const now = Date.now();
      const batchStart = Math.floor(now / intervalMs) * intervalMs;
      const elapsed = now - batchStart;
      const newProgress = (elapsed % intervalMs) / intervalMs;
      setProgress(newProgress);

      if (newProgress < 0.7) setPhase('collecting');
      else if (newProgress < 0.9) setPhase('matching');
      else setPhase('settling');

      const newBatchNumber = Math.floor(now / intervalMs);
      if (newBatchNumber !== batchNumber && batchNumber !== 0) {
        startNewBatch();
      }
      setBatchNumber(newBatchNumber);
    };

    updateProgress();
    const interval = setInterval(updateProgress, 100);
    return () => clearInterval(interval);
  }, [intervalMs, batchNumber, startNewBatch]);

  const timeRemaining = Math.max(0, Math.ceil((1 - progress) * intervalMs / 1000));

  return (
    <div className="bg-t-panel rounded border border-t-border overflow-hidden">
      {/* Header */}
      <div className="px-4 py-3 border-b border-t-border flex items-center justify-between">
        <div className="flex items-center gap-2">
          <div className="w-2 h-2 rounded-full bg-t-accent animate-pulse" />
          <span className="text-sm font-medium text-t-text">Batch Auction</span>
          <span className="text-2xs text-t-text-muted font-mono">#{batchNumber}</span>
        </div>
        <div className="flex items-center gap-2">
          <span className={`text-2xs font-medium ${
            phase === 'collecting' ? 'text-t-accent' :
            phase === 'matching' ? 'text-t-purple' : 'text-t-green'
          }`}>
            {phase === 'collecting' ? 'Collecting' : phase === 'matching' ? 'Matching' : 'Settling'}
          </span>
        </div>
      </div>

      {/* Timer and progress */}
      <div className="px-4 py-3 bg-t-surface">
        <div className="flex items-center justify-between mb-2">
          <span className="text-2xs text-t-text-muted">Next batch in</span>
          <span className="text-lg font-mono font-medium text-t-text">{timeRemaining}s</span>
        </div>
        <div className="h-1.5 bg-t-border rounded-full overflow-hidden">
          <div
            className={`h-full rounded-full transition-all duration-100 ${
              phase === 'collecting' ? 'bg-t-accent' :
              phase === 'matching' ? 'bg-t-purple' : 'bg-t-green'
            }`}
            style={{ width: `${progress * 100}%` }}
          />
        </div>
        {/* Phase markers */}
        <div className="flex mt-1">
          <div className="w-[70%] text-left text-2xs text-t-text-muted">Collect</div>
          <div className="w-[20%] text-center text-2xs text-t-text-muted">Match</div>
          <div className="w-[10%] text-right text-2xs text-t-text-muted">Settle</div>
        </div>
      </div>

      {/* Pool visualization */}
      <div className="px-4 py-3">
        <div className="text-2xs text-t-text-muted mb-2">Encrypted Order Pool</div>

        {/* Order pool visual */}
        <div className="h-24 bg-t-bg rounded border border-t-border relative overflow-hidden">
          {/* Pool "water" level */}
          <div
            className="absolute bottom-0 left-0 right-0 bg-gradient-to-t from-t-accent/20 to-t-accent/5 transition-all duration-500"
            style={{ height: `${Math.min(90, poolStats.totalOrders * 3)}%` }}
          />

          {/* Floating orders */}
          <div className="absolute inset-0 p-2">
            <div className="flex flex-wrap gap-1 items-end h-full">
              {recentOrders.map((order) => (
                <div
                  key={order.id}
                  className={`w-2 h-2 rounded-sm animate-pulse ${
                    order.type === 'bid' ? 'bg-t-green/60' : 'bg-t-red/60'
                  }`}
                  style={{
                    animationDelay: `${Math.random() * 1000}ms`,
                    transform: `translateY(${-Math.random() * 40}px)`,
                  }}
                />
              ))}
            </div>
          </div>

          {/* Lock overlay */}
          <div className="absolute inset-0 flex items-center justify-center pointer-events-none">
            <div className="flex items-center gap-2 px-3 py-1.5 bg-t-panel/80 rounded border border-t-accent/20">
              <svg className="w-3 h-3 text-t-accent" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" />
              </svg>
              <span className="text-2xs text-t-accent">Hidden until match</span>
            </div>
          </div>
        </div>
      </div>

      {/* Stats */}
      <div className="px-4 py-3 border-t border-t-border grid grid-cols-3 gap-3">
        <div>
          <div className="text-2xs text-t-text-muted">Orders</div>
          <div className="text-sm font-mono text-t-text">{poolStats.totalOrders}</div>
        </div>
        <div>
          <div className="text-2xs text-t-text-muted">Bids / Asks</div>
          <div className="text-sm font-mono">
            <span className="text-t-green">{poolStats.bids}</span>
            <span className="text-t-text-muted"> / </span>
            <span className="text-t-red">{poolStats.asks}</span>
          </div>
        </div>
        <div>
          <div className="text-2xs text-t-text-muted">Est. Volume</div>
          <div className="text-sm font-mono text-t-text">${poolStats.estimatedVolume.toFixed(0)}</div>
        </div>
      </div>
    </div>
  );
}

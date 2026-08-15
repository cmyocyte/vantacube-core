import { useState, useEffect } from 'react';
import type { BatchStats } from '../hooks/useBatchStats';

interface BatchCountdownProps {
  batchStats: BatchStats | null;
}

export function BatchCountdown({ batchStats }: BatchCountdownProps) {
  const [timeLeft, setTimeLeft] = useState(0);
  const [isProcessing, setIsProcessing] = useState(false);

  const intervalMs = batchStats?.batchIntervalMs || 5000;
  const batchNumber = batchStats?.totalMatched ?? 0;
  const pending = batchStats?.pendingOrders ?? 0;
  const justCleared = batchStats?.justCleared ?? false;
  const serverUp = batchStats?.serverConnected ?? false;

  // Detect batch clear → show processing flash
  useEffect(() => {
    if (justCleared) {
      setIsProcessing(true);
      const timer = setTimeout(() => setIsProcessing(false), 1200);
      return () => clearTimeout(timer);
    }
  }, [justCleared]);

  // Approximate countdown from last batch time
  useEffect(() => {
    if (!batchStats?.lastBatchAt) return;
    const tick = () => {
      const elapsed = Date.now() - batchStats.lastBatchAt;
      const remaining = Math.max(0, intervalMs - elapsed);
      setTimeLeft(remaining);
    };
    tick();
    const interval = setInterval(tick, 50);
    return () => clearInterval(interval);
  }, [batchStats?.lastBatchAt, intervalMs]);

  const seconds = Math.floor(timeLeft / 1000);
  const ms = Math.floor((timeLeft % 1000) / 10);
  const progress = ((intervalMs - timeLeft) / intervalMs) * 100;

  return (
    <div className="bg-t-panel border border-t-border p-3 relative overflow-hidden">
      {/* Progress bar background */}
      <div
        className="absolute inset-0 bg-t-blue/5 transition-all duration-100"
        style={{ width: `${progress}%` }}
      />

      {isProcessing && (
        <div className="absolute inset-0 bg-t-green/10 animate-pulse" />
      )}

      <div className="relative flex items-center gap-3">
        {/* Pulse indicator */}
        <div className="relative">
          <div className={`w-3 h-3 rounded-full ${isProcessing ? 'bg-t-green' : serverUp ? 'bg-t-blue' : 'bg-t-text-muted/30'} transition-colors`} />
          {serverUp && (
            <div
              className={`absolute inset-0 w-3 h-3 rounded-full ${isProcessing ? 'bg-t-green' : 'bg-t-blue'} animate-ping opacity-75`}
            />
          )}
        </div>

        {/* Label */}
        <div className="flex-1">
          <div className="text-2xs text-t-text-muted uppercase tracking-wide">
            {isProcessing
              ? (batchStats?.lastBatchClearingMs
                ? `BATCH CLEARED — ${batchStats.lastBatchClearingMs.toFixed(1)}ms encrypted matching`
                : 'BATCH CLEARED — encrypted matching')
              : serverUp ? 'NEXT BATCH' : 'OFFLINE'}
          </div>
          <div className="text-xs text-t-text-secondary font-mono">
            #{batchNumber}{pending > 0 && <span className="text-t-text-muted ml-1">({pending} pending)</span>}
          </div>
        </div>

        {/* Countdown */}
        <div className={`text-right h-[42px] flex flex-col justify-center ${isProcessing ? 'text-t-green text-glow-green' : ''}`}>
          <div className="text-lg font-mono font-bold tabular-nums leading-tight">
            {!serverUp ? (
              <span className="text-t-text-muted">--</span>
            ) : isProcessing ? (
              'MATCHED'
            ) : (
              <>
                ~{seconds}.<span className="text-t-text-secondary">{ms.toString().padStart(2, '0')}</span>
              </>
            )}
          </div>
          <div className="text-2xs text-t-text-muted h-[14px]">
            {!serverUp ? '' : isProcessing ? `${batchStats?.lastBatchMatchCount ?? 0} orders matched · FHE on GPU` : 'seconds'}
          </div>
        </div>
      </div>

      {/* Progress bar */}
      <div className="mt-2 h-1 bg-t-border rounded-full overflow-hidden relative">
        <div
          className={`h-full transition-all duration-100 ${isProcessing ? 'bg-t-green' : 'bg-t-blue'}`}
          style={{ width: `${serverUp ? progress : 0}%` }}
        />
        {isProcessing && (
          <div className="absolute inset-0 bg-gradient-to-r from-transparent via-white/20 to-transparent animate-shimmer" />
        )}
      </div>
    </div>
  );
}

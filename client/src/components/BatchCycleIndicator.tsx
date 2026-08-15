import { useState, useEffect, useRef } from 'react';
import type { BatchStats } from '../hooks/useBatchStats';

interface BatchCycleIndicatorProps {
  batchStats: BatchStats | null;
  className?: string;
}

type Phase = 'collecting' | 'matching' | 'settling';

export function BatchCycleIndicator({
  batchStats,
  className = '',
}: BatchCycleIndicatorProps) {
  const [phase, setPhase] = useState<Phase>('collecting');
  const [progress, setProgress] = useState(0);
  const phaseTimerRef = useRef<ReturnType<typeof setTimeout>>();

  const pending = batchStats?.pendingOrders ?? 0;
  const justCleared = batchStats?.justCleared ?? false;
  const batchNumber = batchStats?.totalMatched ?? 0;
  const intervalMs = batchStats?.batchIntervalMs || 5000;

  // Phase detection from batch stats
  useEffect(() => {
    if (justCleared) {
      setPhase('matching');
      if (phaseTimerRef.current) clearTimeout(phaseTimerRef.current);
      phaseTimerRef.current = setTimeout(() => {
        setPhase('settling');
        phaseTimerRef.current = setTimeout(() => {
          setPhase('collecting');
        }, 500);
      }, 800);
    }
    return () => { if (phaseTimerRef.current) clearTimeout(phaseTimerRef.current); };
  }, [justCleared]);

  // Approximate progress based on time since last batch
  useEffect(() => {
    if (!batchStats?.lastBatchAt) return;
    const update = () => {
      const elapsed = Date.now() - batchStats.lastBatchAt;
      setProgress(Math.min(1, elapsed / intervalMs));
    };
    update();
    const interval = setInterval(update, 100);
    return () => clearInterval(interval);
  }, [batchStats?.lastBatchAt, intervalMs]);

  const timeRemaining = Math.max(0, Math.ceil((1 - progress) * intervalMs / 1000 * 10) / 10);
  const circumference = 2 * Math.PI * 36;
  const strokeDashoffset = circumference * (1 - progress);

  const phaseColors: Record<Phase, string> = {
    collecting: 'text-t-accent',
    matching: 'text-t-purple',
    settling: 'text-t-green',
  };

  const phaseLabels: Record<Phase, string> = {
    collecting: 'Collecting Orders',
    matching: 'FHE Matching',
    settling: 'Settling',
  };

  const serverUp = batchStats?.serverConnected ?? false;

  return (
    <div className={`flex items-center gap-4 ${className}`}>
      {/* Circular Progress */}
      <div className="relative w-20 h-20">
        <svg className="w-full h-full -rotate-90" viewBox="0 0 80 80">
          <circle
            cx="40" cy="40" r="36"
            fill="none" stroke="currentColor" strokeWidth="3"
            className="text-t-border"
          />
          <circle
            cx="40" cy="40" r="36"
            fill="none"
            stroke={justCleared ? '#00d4aa' : 'url(#batchGradient)'}
            strokeWidth="3" strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={strokeDashoffset}
            className="transition-all duration-100"
          />
          <defs>
            <linearGradient id="batchGradient" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stopColor="#3b82f6" />
              <stop offset="100%" stopColor="#2563eb" />
            </linearGradient>
          </defs>
        </svg>

        <div className="absolute inset-0 flex flex-col items-center justify-center">
          {serverUp ? (
            <>
              <span className="text-lg font-mono font-bold text-t-text">
                {justCleared ? '0.0' : timeRemaining.toFixed(1)}s
              </span>
              <span className="text-2xs text-t-text-muted">
                {justCleared ? 'cleared' : '~remaining'}
              </span>
            </>
          ) : (
            <>
              <span className="text-xs font-mono text-t-text-muted">--</span>
              <span className="text-2xs text-t-text-muted">offline</span>
            </>
          )}
        </div>
      </div>

      {/* Batch Info */}
      <div className="flex-1">
        <div className="flex items-center gap-2 mb-2">
          <span className="text-xs text-t-text-muted">Batch</span>
          <span className="font-mono text-sm text-t-text">#{batchNumber}</span>
          <div className={`w-2 h-2 rounded-full ${phaseColors[phase]} ${phase !== 'collecting' ? 'animate-pulse' : ''}`} />
        </div>

        <div className="flex items-center gap-2 mb-2">
          <span className={`text-xs font-medium ${phaseColors[phase]}`}>
            {phaseLabels[phase]}
          </span>
        </div>

        <div className="flex items-center gap-3 text-2xs">
          <div className="flex items-center gap-1">
            <svg className="w-3 h-3 text-t-purple" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" />
            </svg>
            <span className="text-t-text-secondary">
              <span className="text-t-purple font-mono">{pending}</span> encrypted orders
            </span>
          </div>
        </div>

        {/* Mini phase progress */}
        <div className="flex gap-1 mt-2">
          <div className={`h-1 flex-1 rounded-full ${phase === 'collecting' ? 'bg-t-accent' : 'bg-t-accent/30'}`} />
          <div className={`h-1 flex-1 rounded-full ${phase === 'matching' ? 'bg-t-purple' : 'bg-t-purple/30'}`} />
          <div className={`h-1 flex-1 rounded-full ${phase === 'settling' ? 'bg-t-green' : 'bg-t-green/30'}`} />
        </div>
      </div>
    </div>
  );
}

// Compact version for status bar
export function BatchCycleCompact({ batchStats }: { batchStats: BatchStats | null }) {
  const [progress, setProgress] = useState(0);

  const intervalMs = batchStats?.batchIntervalMs || 5000;
  const pending = batchStats?.pendingOrders ?? 0;
  const justCleared = batchStats?.justCleared ?? false;

  useEffect(() => {
    if (!batchStats?.lastBatchAt) return;
    const update = () => {
      const elapsed = Date.now() - batchStats.lastBatchAt;
      setProgress(Math.min(1, elapsed / intervalMs));
    };
    update();
    const interval = setInterval(update, 100);
    return () => clearInterval(interval);
  }, [batchStats?.lastBatchAt, intervalMs]);

  const timeRemaining = Math.max(0, Math.ceil((1 - progress) * intervalMs / 1000));

  return (
    <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-t-surface border border-t-border">
      <div className="relative w-5 h-5">
        <svg className="w-full h-full -rotate-90" viewBox="0 0 20 20">
          <circle cx="10" cy="10" r="8" fill="none" stroke="currentColor" strokeWidth="2" className="text-t-border" />
          <circle
            cx="10" cy="10" r="8"
            fill="none"
            stroke={justCleared ? '#00d4aa' : 'url(#miniGradient)'}
            strokeWidth="2" strokeLinecap="round"
            strokeDasharray={50.27}
            strokeDashoffset={50.27 * (1 - progress)}
          />
          <defs>
            <linearGradient id="miniGradient" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stopColor="#3b82f6" />
              <stop offset="100%" stopColor="#2563eb" />
            </linearGradient>
          </defs>
        </svg>
      </div>
      <div className="text-xs">
        <span className="text-t-text-muted">Batch </span>
        <span className="font-mono text-t-accent">
          {justCleared ? 'cleared' : `~${timeRemaining}s`}
        </span>
        {pending > 0 && (
          <span className="text-t-text-muted/60 ml-1">({pending})</span>
        )}
      </div>
    </div>
  );
}

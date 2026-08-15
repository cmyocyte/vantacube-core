import { useState, useEffect, useRef, useCallback } from 'react';

export interface Activity {
  id: string;
  type: 'match' | 'settle' | 'order';
  pair: string;
  time: number;
  amount?: string;
}

interface ActivityTickerProps {
  /** External activities from WebSocket - when provided, simulated data is disabled */
  externalActivities?: Activity[];
  /** Whether to simulate activities (for demo mode) */
  simulateActivity?: boolean;
}

// Simulated activity for demo - in production, this comes from WebSocket
const PAIRS = ['SOL/USDC', 'SOL/USDT', 'USDC/USDT'];
const TYPES: Activity['type'][] = ['match', 'settle', 'order'];

function generateActivity(): Activity {
  return {
    id: Math.random().toString(36).slice(2, 10),
    type: TYPES[Math.floor(Math.random() * TYPES.length)],
    pair: PAIRS[Math.floor(Math.random() * PAIRS.length)],
    time: Date.now(),
  };
}

const TYPE_STYLES = {
  match: { label: 'MATCH', color: 'text-t-green', glow: 'text-glow-green' },
  settle: { label: 'SETTLE', color: 'text-t-blue', glow: 'text-glow-blue' },
  order: { label: 'ORDER', color: 'text-t-yellow', glow: 'text-glow-yellow' },
};

export function ActivityTicker({ externalActivities, simulateActivity = true }: ActivityTickerProps) {
  const [activities, setActivities] = useState<Activity[]>([]);
  const [isPaused, setIsPaused] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null);

  // Add external activity
  const addActivity = useCallback((activity: Activity) => {
    setActivities(prev => [activity, ...prev.slice(0, 49)]);
  }, []);

  // Merge external activities when they change
  useEffect(() => {
    if (externalActivities && externalActivities.length > 0) {
      setActivities(prev => {
        const existingIds = new Set(prev.map(a => a.id));
        const newActivities = externalActivities.filter(a => !existingIds.has(a.id));
        if (newActivities.length === 0) return prev;
        return [...newActivities, ...prev].slice(0, 50);
      });
    }
  }, [externalActivities]);

  // Generate initial activities (demo mode)
  useEffect(() => {
    if (!externalActivities && simulateActivity) {
      const initial = Array.from({ length: 20 }, generateActivity);
      setActivities(initial);
    }
  }, [externalActivities, simulateActivity]);

  // Add new activity periodically (demo mode)
  useEffect(() => {
    if (isPaused || externalActivities || !simulateActivity) return;

    const interval = setInterval(() => {
      addActivity(generateActivity());
    }, 2000 + Math.random() * 3000);

    return () => clearInterval(interval);
  }, [isPaused, externalActivities, simulateActivity, addActivity]);

  const formatTime = (ts: number) => {
    const diff = Date.now() - ts;
    const s = Math.floor(diff / 1000);
    if (s < 60) return `${s}s`;
    return `${Math.floor(s / 60)}m`;
  };

  // Expose addActivity for external use (dev mode only)
  useEffect(() => {
    if (import.meta.env.DEV) {
      // @ts-expect-error - expose for debugging/manual testing in dev mode only
      window.__addActivity = addActivity;
      return () => {
        // @ts-expect-error - cleanup on unmount
        delete window.__addActivity;
      };
    }
  }, [addActivity]);

  const isLive = externalActivities !== undefined || simulateActivity;

  return (
    <div
      className="h-full flex flex-col"
      onMouseEnter={() => setIsPaused(true)}
      onMouseLeave={() => setIsPaused(false)}
    >
      {/* Header */}
      <div className="h-7 bg-t-panel border-b border-t-border px-3 flex items-center gap-2 relative">
        <div className="absolute top-0 left-0 right-0 h-px bg-gradient-to-r from-transparent via-t-green/20 to-transparent" />
        {isLive ? (
          <div className="t-status-dot-live" style={{ width: '6px', height: '6px' }} />
        ) : (
          <div className="t-status-dot-offline" style={{ width: '6px', height: '6px' }} />
        )}
        <span className="text-2xs font-medium text-t-text-secondary uppercase tracking-wide">
          {isLive ? 'Live Feed' : 'Activity'}
        </span>
        <div className="flex-1" />
        <span className="text-2xs text-t-text-muted font-mono">{activities.length} events</span>
      </div>

      {/* Ticker */}
      <div
        ref={containerRef}
        className="flex-1 overflow-hidden relative"
      >
        {/* Gradient fade top */}
        <div className="absolute top-0 left-0 right-0 h-4 bg-gradient-to-b from-t-bg to-transparent z-10 pointer-events-none" />

        {/* Gradient fade bottom */}
        <div className="absolute bottom-0 left-0 right-0 h-4 bg-gradient-to-t from-t-bg to-transparent z-10 pointer-events-none" />

        <div className="h-full overflow-y-auto scrollbar-hide">
          {activities.length === 0 ? (
            <div className="p-3 text-center text-2xs text-t-text-muted">
              No activity yet
            </div>
          ) : (
            activities.map((activity, i) => {
              const style = TYPE_STYLES[activity.type];
              const isNew = i === 0 && Date.now() - activity.time < 1000;

              return (
                <div
                  key={activity.id}
                  className={`px-3 py-1.5 border-b border-t-border/50 flex items-center gap-2 text-2xs transition-all duration-300 ${
                    isNew ? 'bg-t-hover' : ''
                  }`}
                  style={{
                    opacity: Math.max(0.3, 1 - i * 0.03),
                  }}
                >
                  <span className={`font-medium uppercase ${style.color} ${isNew ? style.glow : ''}`}>
                    {style.label}
                  </span>
                  <span className="text-t-text">{activity.pair}</span>
                  {activity.amount && (
                    <span className="text-t-text-secondary font-mono">{activity.amount}</span>
                  )}
                  <div className="flex-1" />
                  <span className="text-t-text-muted font-mono">{formatTime(activity.time)}</span>
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}

import { useState, useEffect, useRef, useCallback } from 'react';

export interface ServerLogEntry {
  id: string;
  timestamp: number;
  type: 'recv' | 'staged' | 'batch' | 'clearing' | 'match' | 'settlement' | 'info' | 'encrypt';
  message: string;
}

interface ServerViewProps {
  /** Log entries to display */
  logs: ServerLogEntry[];
  /** Whether the coprocessor is connected */
  connected?: boolean;
}

const TYPE_COLORS: Record<ServerLogEntry['type'], string> = {
  recv: 'text-[#4ec9b0]',       // teal — received
  staged: 'text-[#569cd6]',     // blue — staged
  batch: 'text-[#dcdcaa]',      // yellow — batch cycle
  clearing: 'text-[#4fc1ff]',   // bright blue — FHE clearing
  match: 'text-[#4ec9b0]',      // teal — match
  settlement: 'text-[#c586c0]', // purple — settlement
  info: 'text-[#6a9955]',       // muted green — info
  encrypt: 'text-[#ce9178]',    // orange — encryption
};

const TYPE_LABELS: Record<ServerLogEntry['type'], string> = {
  recv: 'RECV',
  staged: 'STAGE',
  batch: 'BATCH',
  clearing: 'FHE',
  match: 'MATCH',
  settlement: 'SETTLE',
  info: 'INFO',
  encrypt: 'ENCRYPT',
};

function formatTime(ts: number): string {
  const d = new Date(ts);
  const h = d.getHours().toString().padStart(2, '0');
  const m = d.getMinutes().toString().padStart(2, '0');
  const s = d.getSeconds().toString().padStart(2, '0');
  const ms = d.getMilliseconds().toString().padStart(3, '0');
  return `${h}:${m}:${s}.${ms}`;
}

export function ServerView({ logs, connected }: ServerViewProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [autoScroll, setAutoScroll] = useState(true);

  // Auto-scroll to bottom when new entries arrive
  useEffect(() => {
    if (autoScroll && containerRef.current) {
      containerRef.current.scrollTop = containerRef.current.scrollHeight;
    }
  }, [logs, autoScroll]);

  // Detect manual scroll-up to disable auto-scroll
  const handleScroll = useCallback(() => {
    const el = containerRef.current;
    if (!el) return;
    const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
    setAutoScroll(atBottom);
  }, []);

  return (
    <div className="h-full flex flex-col bg-[#0d0d14] font-mono text-[11px] leading-[1.6]">
      {/* Header bar */}
      <div className="flex items-center gap-2 px-3 py-1.5 border-b border-[#1e1e2e] bg-[#0a0a12]">
        <div className={`w-1.5 h-1.5 rounded-full ${connected ? 'bg-[#4ec9b0] shadow-[0_0_4px_rgba(78,201,176,0.5)]' : 'bg-red-500'}`} />
        <span className="text-[10px] text-[#6a9955] uppercase tracking-[0.15em] font-semibold">Server Perspective</span>
        <span className="text-[10px] text-[#555568]">
          {connected ? 'GPU coprocessor connected' : 'disconnected'}
        </span>
        <div className="flex-1" />
        <span className="text-[10px] text-[#555568]">
          {logs.length} events
        </span>
      </div>

      {/* Log entries */}
      <div
        ref={containerRef}
        onScroll={handleScroll}
        className="flex-1 overflow-y-auto overflow-x-hidden px-3 py-1 scrollbar-thin"
      >
        {logs.length === 0 ? (
          <div className="flex items-center justify-center h-full text-[#555568] text-[10px]">
            Waiting for encrypted orders...
          </div>
        ) : (
          logs.map((entry, i) => (
            <div
              key={entry.id}
              className={`flex gap-2 py-[1px] ${
                i === logs.length - 1 ? 'animate-[fadeIn_0.3s_ease-out]' : ''
              }`}
            >
              {/* Timestamp */}
              <span className="text-[#555568] shrink-0 select-none">
                [{formatTime(entry.timestamp)}]
              </span>
              {/* Type badge */}
              <span className={`shrink-0 w-[52px] text-right ${TYPE_COLORS[entry.type]}`}>
                {TYPE_LABELS[entry.type]}
              </span>
              {/* Message */}
              <span className="text-[#b0b0c8] break-all">
                {entry.message}
              </span>
            </div>
          ))
        )}
      </div>

      {/* Bottom bar — the key privacy message */}
      <div className="flex items-center gap-2 px-3 py-1 border-t border-[#1e1e2e] bg-[#0a0a12]">
        <svg className="w-3 h-3 text-[#4ec9b0] shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
          <path strokeLinecap="round" strokeLinejoin="round" d="M16.5 10.5V6.75a4.5 4.5 0 10-9 0v3.75m-.75 11.25h10.5a2.25 2.25 0 002.25-2.25v-6.75a2.25 2.25 0 00-2.25-2.25H6.75a2.25 2.25 0 00-2.25 2.25v6.75a2.25 2.25 0 002.25 2.25z" />
        </svg>
        <span className="text-[10px] text-[#4ec9b0]/80">
          No price, size, side, or identity visible. The server processes encrypted data it cannot read.
        </span>
      </div>
    </div>
  );
}

// ── Hook: builds server log entries from app events ──

export interface UseServerLogsOptions {
  maxEntries?: number;
}

export function useServerLogs(opts?: UseServerLogsOptions) {
  const maxEntries = opts?.maxEntries ?? 200;
  const [logs, setLogs] = useState<ServerLogEntry[]>([]);
  const idRef = useRef(0);

  const addLog = useCallback((type: ServerLogEntry['type'], message: string) => {
    const entry: ServerLogEntry = {
      id: `log-${++idRef.current}`,
      timestamp: Date.now(),
      type,
      message,
    };
    setLogs(prev => {
      const next = [...prev, entry];
      return next.length > maxEntries ? next.slice(-maxEntries) : next;
    });
  }, [maxEntries]);

  const clearLogs = useCallback(() => setLogs([]), []);

  return { logs, addLog, clearLogs };
}

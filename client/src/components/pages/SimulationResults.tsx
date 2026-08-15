import { useState, useRef, useEffect } from 'react';
import { motion, useInView, type Variants } from 'framer-motion';

// ── Data (from simulation results) ──

const LAYER_DECOMPOSITION = {
  baseline: -7.81,
  batchEffect: 14.23,
  encryptionEffect: -0.59,
  combined: 5.83,
};

const MARKOUT_CURVES = {
  horizons: [1, 5, 20, 100],
  clob: [5.37, -7.81, -7.93, -10.18],
  batch: [12.32, 6.42, 5.42, 5.31],
  encrypted: [11.86, 5.83, 4.72, 4.50],
};

const HEATMAP_DATA = [
  // [arbIntensity, informedFraction, cohenD]
  [0, 0, 0.48], [0, 0.1, 1.05], [0, 0.2, 1.26], [0, 0.3, 1.23], [0, 0.5, 1.80],
  [0.25, 0, 0.46], [0.25, 0.1, 1.05], [0.25, 0.2, 1.24], [0.25, 0.3, 1.26], [0.25, 0.5, 1.82],
  [0.5, 0, 0.47], [0.5, 0.1, 1.03], [0.5, 0.2, 1.25], [0.5, 0.3, 1.25], [0.5, 0.5, 1.80],
  [1, 0, 0.51], [1, 0.1, 0.99], [1, 0.2, 1.23], [1, 0.3, 1.23], [1, 0.5, 1.79],
  [2, 0, 0.51], [2, 0.1, 0.93], [2, 0.2, 1.20], [2, 0.3, 1.17], [2, 0.5, 1.79],
  [4, 0, 0.40], [4, 0.1, 0.74], [4, 0.2, 0.97], [4, 0.3, 1.04], [4, 0.5, 1.69],
] as const;

const ARB_LABELS = ['0', '0.25', '0.5', '1', '2', '4'];
const INF_LABELS = ['0%', '10%', '20%', '30%', '50%'];

// ── Animation variants ──

const fadeUp: Variants = {
  hidden: { opacity: 0, y: 30 },
  visible: { opacity: 1, y: 0, transition: { duration: 0.7, ease: 'easeOut' } },
};

const staggerContainer: Variants = {
  hidden: {},
  visible: { transition: { staggerChildren: 0.1 } },
};

const viewport = { once: true, amount: 0.1, margin: '0px 0px -50px 0px' };

// ── Animated counter ──

function AnimatedNumber({ value, suffix = '', prefix = '', decimals = 0, duration = 1.5 }: {
  value: number; suffix?: string; prefix?: string; decimals?: number; duration?: number;
}) {
  const ref = useRef<HTMLSpanElement>(null);
  const isInView = useInView(ref, { once: true, amount: 0.5 });
  const [display, setDisplay] = useState('0');

  useEffect(() => {
    if (!isInView) return;
    const start = performance.now();
    const end = start + duration * 1000;
    const tick = () => {
      const now = performance.now();
      const t = Math.min((now - start) / (end - start), 1);
      const eased = 1 - Math.pow(1 - t, 3); // ease-out cubic
      setDisplay((value * eased).toFixed(decimals));
      if (t < 1) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  }, [isInView, value, decimals, duration]);

  return <span ref={ref}>{prefix}{display}{suffix}</span>;
}

// ── Waterfall Chart ──

function WaterfallChart() {
  const ref = useRef<HTMLDivElement>(null);
  const isInView = useInView(ref, { once: true, amount: 0.3 });
  const { baseline, batchEffect, encryptionEffect, combined } = LAYER_DECOMPOSITION;

  // Chart dimensions
  const W = 480, H = 240;
  const padL = 50, padR = 20, padT = 20, padB = 40;
  const chartW = W - padL - padR;
  const chartH = H - padT - padB;

  // Scale: range of values determines y-axis
  const allVals = [baseline, baseline + batchEffect, baseline + batchEffect + encryptionEffect, combined, 0];
  const yMin = Math.min(...allVals) - 2;
  const yMax = Math.max(...allVals) + 2;
  const yScale = (v: number) => padT + chartH * (1 - (v - yMin) / (yMax - yMin));
  const zeroY = yScale(0);

  const barW = chartW / 6; // spacing between bars
  const bars = [
    { label: 'CLOB', value: baseline, x: padL + barW * 0.5, bottom: zeroY, color: '#ff4d6a' },
    { label: '+Batch', value: batchEffect, x: padL + barW * 2, bottom: yScale(baseline), color: '#00d4aa' },
    { label: '+Encrypt', value: encryptionEffect, x: padL + barW * 3.5, bottom: yScale(baseline + batchEffect), color: '#4da6ff' },
    { label: 'Combined', value: combined, x: padL + barW * 5, bottom: zeroY, color: '#ffffff' },
  ];

  return (
    <div ref={ref} className="w-full">
      <div className="text-xs font-mono text-t-text-muted/60 uppercase tracking-[0.15em] mb-3">Layer Decomposition (mm-alpha, bps)</div>
      <svg viewBox={`0 0 ${W} ${H}`} className="w-full max-w-[480px]" style={{ overflow: 'visible' }}>
        {/* Zero line */}
        <line x1={padL} y1={zeroY} x2={W - padR} y2={zeroY} stroke="rgba(255,255,255,0.15)" strokeWidth="1" strokeDasharray="4,4" />
        <text x={padL - 6} y={zeroY + 3} textAnchor="end" fill="rgba(255,255,255,0.4)" fontSize="9" fontFamily="monospace">0</text>

        {/* Bars */}
        {bars.map((bar, i) => {
          const barHeight = Math.abs(bar.value) * (chartH / (yMax - yMin));
          const y = bar.value >= 0 ? bar.bottom - barHeight : bar.bottom;
          return (
            <g key={bar.label}>
              <motion.rect
                x={bar.x - barW * 0.35}
                y={y}
                width={barW * 0.7}
                height={barHeight}
                fill={bar.color}
                opacity={0.85}
                rx={2}
                initial={{ scaleY: 0 }}
                animate={isInView ? { scaleY: 1 } : { scaleY: 0 }}
                transition={{ duration: 0.6, delay: i * 0.15, ease: 'easeOut' }}
                style={{ transformOrigin: `${bar.x}px ${bar.bottom}px` }}
              />
              {/* Value label */}
              <motion.text
                x={bar.x}
                y={bar.value >= 0 ? y - 6 : y + barHeight + 12}
                textAnchor="middle"
                fill={bar.color}
                fontSize="10"
                fontWeight="600"
                fontFamily="monospace"
                initial={{ opacity: 0 }}
                animate={isInView ? { opacity: 1 } : { opacity: 0 }}
                transition={{ duration: 0.4, delay: i * 0.15 + 0.4 }}
              >
                {bar.value > 0 ? '+' : ''}{bar.value.toFixed(1)}
              </motion.text>
              {/* Label */}
              <text x={bar.x} y={H - 8} textAnchor="middle" fill="rgba(255,255,255,0.5)" fontSize="9" fontFamily="monospace">
                {bar.label}
              </text>
            </g>
          );
        })}

        {/* Connector lines */}
        {isInView && (
          <>
            <line x1={bars[0].x + barW * 0.35} y1={yScale(baseline)} x2={bars[1].x - barW * 0.35} y2={yScale(baseline)} stroke="rgba(255,255,255,0.12)" strokeWidth="1" strokeDasharray="2,2" />
            <line x1={bars[1].x + barW * 0.35} y1={yScale(baseline + batchEffect)} x2={bars[2].x - barW * 0.35} y2={yScale(baseline + batchEffect)} stroke="rgba(255,255,255,0.12)" strokeWidth="1" strokeDasharray="2,2" />
          </>
        )}
      </svg>
    </div>
  );
}

// ── Markout Curve Chart ──

function MarkoutChart() {
  const ref = useRef<HTMLDivElement>(null);
  const isInView = useInView(ref, { once: true, amount: 0.3 });
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);

  const W = 480, H = 240;
  const padL = 50, padR = 30, padT = 20, padB = 40;
  const chartW = W - padL - padR;
  const chartH = H - padT - padB;

  const { horizons, clob, batch, encrypted } = MARKOUT_CURVES;
  const allVals = [...clob, ...batch, ...encrypted];
  const yMin = Math.min(...allVals) - 2;
  const yMax = Math.max(...allVals) + 2;

  const xScale = (i: number) => padL + (i / (horizons.length - 1)) * chartW;
  const yScale = (v: number) => padT + chartH * (1 - (v - yMin) / (yMax - yMin));
  const zeroY = yScale(0);

  const makePath = (vals: number[]) =>
    vals.map((v, i) => `${i === 0 ? 'M' : 'L'}${xScale(i).toFixed(1)},${yScale(v).toFixed(1)}`).join(' ');

  const lines = [
    { data: clob, color: '#ff4d6a', label: 'Transparent CLOB' },
    { data: batch, color: '#00d4aa', label: 'Transparent Batch' },
    { data: encrypted, color: '#ffffff', label: 'Encrypted Batch' },
  ];

  return (
    <div ref={ref} className="w-full">
      <div className="text-xs font-mono text-t-text-muted/60 uppercase tracking-[0.15em] mb-3">Markout Curves (mm-alpha, bps)</div>
      <svg viewBox={`0 0 ${W} ${H}`} className="w-full max-w-[480px]" style={{ overflow: 'visible' }}>
        {/* Zero line */}
        <line x1={padL} y1={zeroY} x2={W - padR} y2={zeroY} stroke="rgba(255,255,255,0.15)" strokeWidth="1" strokeDasharray="4,4" />
        <text x={padL - 6} y={zeroY + 3} textAnchor="end" fill="rgba(255,255,255,0.4)" fontSize="9" fontFamily="monospace">0</text>

        {/* Lines */}
        {lines.map((line, li) => (
          <motion.path
            key={line.label}
            d={makePath(line.data)}
            fill="none"
            stroke={line.color}
            strokeWidth={line.label === 'Encrypted Batch' ? 2.5 : 1.5}
            strokeLinecap="round"
            strokeLinejoin="round"
            initial={{ pathLength: 0, opacity: 0 }}
            animate={isInView ? { pathLength: 1, opacity: line.label === 'Encrypted Batch' ? 1 : 0.7 } : { pathLength: 0, opacity: 0 }}
            transition={{ duration: 1.2, delay: li * 0.2, ease: 'easeOut' }}
          />
        ))}

        {/* Dots */}
        {lines.map((line) =>
          line.data.map((v, i) => (
            <motion.circle
              key={`${line.label}-${i}`}
              cx={xScale(i)}
              cy={yScale(v)}
              r={hoveredIdx === i ? 4 : 3}
              fill={line.color}
              opacity={line.label === 'Encrypted Batch' ? 1 : 0.7}
              initial={{ opacity: 0 }}
              animate={isInView ? { opacity: line.label === 'Encrypted Batch' ? 1 : 0.7 } : { opacity: 0 }}
              transition={{ duration: 0.3, delay: 0.8 + i * 0.1 }}
            />
          ))
        )}

        {/* X-axis labels */}
        {horizons.map((h, i) => (
          <g key={h}>
            <text x={xScale(i)} y={H - 8} textAnchor="middle" fill="rgba(255,255,255,0.4)" fontSize="9" fontFamily="monospace">
              T+{h}
            </text>
            {/* Hover target */}
            <rect
              x={xScale(i) - 20} y={padT} width={40} height={chartH}
              fill="transparent"
              onMouseEnter={() => setHoveredIdx(i)}
              onMouseLeave={() => setHoveredIdx(null)}
              style={{ cursor: 'crosshair' }}
            />
          </g>
        ))}

        {/* Hover tooltip */}
        {hoveredIdx !== null && (
          <g>
            <line x1={xScale(hoveredIdx)} y1={padT} x2={xScale(hoveredIdx)} y2={H - padB} stroke="rgba(255,255,255,0.2)" strokeWidth="1" />
            <rect x={xScale(hoveredIdx) + 8} y={padT} width={120} height={52} rx={4} fill="rgba(8,8,12,0.95)" stroke="rgba(255,255,255,0.1)" />
            <text x={xScale(hoveredIdx) + 16} y={padT + 14} fill="#ff4d6a" fontSize="9" fontFamily="monospace">CLOB: {clob[hoveredIdx].toFixed(1)} bps</text>
            <text x={xScale(hoveredIdx) + 16} y={padT + 28} fill="#00d4aa" fontSize="9" fontFamily="monospace">Batch: {batch[hoveredIdx].toFixed(1)} bps</text>
            <text x={xScale(hoveredIdx) + 16} y={padT + 42} fill="#ffffff" fontSize="9" fontFamily="monospace">Encrypted: {encrypted[hoveredIdx].toFixed(1)} bps</text>
          </g>
        )}

        {/* Legend */}
        {lines.map((line, i) => (
          <g key={`legend-${line.label}`}>
            <line x1={W - padR - 130} y1={padT + 10 + i * 14} x2={W - padR - 118} y2={padT + 10 + i * 14} stroke={line.color} strokeWidth={line.label === 'Encrypted Batch' ? 2.5 : 1.5} />
            <text x={W - padR - 114} y={padT + 13 + i * 14} fill={line.color} fontSize="8" fontFamily="monospace" opacity={line.label === 'Encrypted Batch' ? 1 : 0.7}>
              {line.label}
            </text>
          </g>
        ))}
      </svg>
    </div>
  );
}

// ── Heatmap ──

function HeatmapChart() {
  const ref = useRef<HTMLDivElement>(null);
  const isInView = useInView(ref, { once: true, amount: 0.3 });
  const [hovered, setHovered] = useState<{ arb: number; inf: number; d: number } | null>(null);

  const cellW = 56, cellH = 36;
  const padL = 70, padT = 30, padB = 40, padR = 20;
  const W = padL + ARB_LABELS.length * cellW + padR;
  const H = padT + INF_LABELS.length * cellH + padB;

  const maxD = 1.82;
  const colorScale = (d: number) => {
    const t = Math.min(d / maxD, 1);
    // Blue gradient: darker for lower, brighter for higher
    const r = Math.round(20 + t * 30);
    const g = Math.round(60 + t * 140);
    const b = Math.round(120 + t * 135);
    return `rgb(${r},${g},${b})`;
  };

  return (
    <div ref={ref} className="w-full">
      <div className="text-xs font-mono text-t-text-muted/60 uppercase tracking-[0.15em] mb-3">
        Parameter Sweep: Cohen&apos;s d across 30 Market Regimes
      </div>
      <div className="text-xs text-t-text-muted mb-4">All 30/30 regimes favor the encrypted venue (all cells positive)</div>
      <svg viewBox={`0 0 ${W} ${H}`} className="w-full max-w-[500px]" style={{ overflow: 'visible' }}>
        {/* Y-axis label */}
        <text
          x={12} y={padT + (INF_LABELS.length * cellH) / 2}
          textAnchor="middle" fill="rgba(255,255,255,0.5)" fontSize="9" fontFamily="monospace"
          transform={`rotate(-90, 12, ${padT + (INF_LABELS.length * cellH) / 2})`}
        >
          Informed Flow %
        </text>

        {/* X-axis label */}
        <text
          x={padL + (ARB_LABELS.length * cellW) / 2} y={H - 4}
          textAnchor="middle" fill="rgba(255,255,255,0.5)" fontSize="9" fontFamily="monospace"
        >
          Arb Intensity
        </text>

        {/* Cells */}
        {HEATMAP_DATA.map(([arb, inf, d], idx) => {
          const col = ARB_LABELS.indexOf(String(arb));
          const row = INF_LABELS.indexOf(inf === 0 ? '0%' : `${Math.round(inf * 100)}%`);
          if (col === -1 || row === -1) return null;
          const x = padL + col * cellW;
          const y = padT + (INF_LABELS.length - 1 - row) * cellH; // flip so 50% is top
          const isHovered = hovered?.arb === arb && hovered?.inf === inf;

          return (
            <g key={idx}>
              <motion.rect
                x={x + 1} y={y + 1}
                width={cellW - 2} height={cellH - 2}
                rx={3}
                fill={colorScale(d)}
                stroke={isHovered ? 'rgba(255,255,255,0.6)' : 'rgba(255,255,255,0.08)'}
                strokeWidth={isHovered ? 1.5 : 0.5}
                initial={{ opacity: 0 }}
                animate={isInView ? { opacity: 1 } : { opacity: 0 }}
                transition={{ duration: 0.4, delay: idx * 0.02 }}
                onMouseEnter={() => setHovered({ arb, inf, d })}
                onMouseLeave={() => setHovered(null)}
                style={{ cursor: 'crosshair' }}
              />
              <motion.text
                x={x + cellW / 2} y={y + cellH / 2 + 3}
                textAnchor="middle" fill="rgba(255,255,255,0.9)" fontSize="9" fontWeight="600" fontFamily="monospace"
                initial={{ opacity: 0 }}
                animate={isInView ? { opacity: 1 } : { opacity: 0 }}
                transition={{ duration: 0.3, delay: idx * 0.02 + 0.2 }}
                style={{ pointerEvents: 'none' }}
              >
                {d.toFixed(2)}
              </motion.text>
            </g>
          );
        })}

        {/* Y-axis tick labels */}
        {INF_LABELS.map((label, i) => (
          <text key={label} x={padL - 6} y={padT + (INF_LABELS.length - 1 - i) * cellH + cellH / 2 + 3}
            textAnchor="end" fill="rgba(255,255,255,0.5)" fontSize="9" fontFamily="monospace">
            {label}
          </text>
        ))}

        {/* X-axis tick labels */}
        {ARB_LABELS.map((label, i) => (
          <text key={label} x={padL + i * cellW + cellW / 2} y={padT + INF_LABELS.length * cellH + 14}
            textAnchor="middle" fill="rgba(255,255,255,0.5)" fontSize="9" fontFamily="monospace">
            {label}
          </text>
        ))}

        {/* Hover tooltip */}
        {hovered && (
          <g>
            <rect x={W - padR - 150} y={padT - 5} width={145} height={48} rx={4}
              fill="rgba(8,8,12,0.95)" stroke="rgba(255,255,255,0.15)" />
            <text x={W - padR - 142} y={padT + 10} fill="#ffffff" fontSize="9" fontWeight="600" fontFamily="monospace">
              Cohen&apos;s d = {hovered.d.toFixed(2)}
            </text>
            <text x={W - padR - 142} y={padT + 23} fill="rgba(255,255,255,0.6)" fontSize="8" fontFamily="monospace">
              Arb: {hovered.arb} | Informed: {Math.round(hovered.inf * 100)}%
            </text>
            <text x={W - padR - 142} y={padT + 35} fill="#00d4aa" fontSize="8" fontFamily="monospace">
              {hovered.d > 0.8 ? 'Large effect' : hovered.d > 0.5 ? 'Medium effect' : 'Small effect'}
            </text>
          </g>
        )}
      </svg>
    </div>
  );
}

// ── Dollar Impact Slider ──

function DollarImpact() {
  const [volume, setVolume] = useState(100); // $M/day
  const markoutBps = 13.6; // combined improvement
  const dailySavings = (markoutBps / 10000) * volume * 1_000_000;
  const annualSavings = dailySavings * 365;

  const formatDollars = (n: number) => {
    if (n >= 1_000_000_000) return `$${(n / 1_000_000_000).toFixed(1)}B`;
    if (n >= 1_000_000) return `$${(n / 1_000_000).toFixed(1)}M`;
    if (n >= 1_000) return `$${(n / 1_000).toFixed(0)}K`;
    return `$${n.toFixed(0)}`;
  };

  const volumeSteps = [10, 25, 50, 100, 250, 500, 1000, 5000];
  const closestStep = volumeSteps.reduce((prev, curr) =>
    Math.abs(curr - volume) < Math.abs(prev - volume) ? curr : prev
  );

  return (
    <div className="w-full">
      <div className="text-xs font-mono text-t-text-muted/60 uppercase tracking-[0.15em] mb-6">Annual MM Savings by Daily Volume</div>

      {/* Volume slider */}
      <div className="mb-8">
        <div className="flex items-center justify-between mb-3">
          <span className="text-xs text-t-text-muted">Daily Volume</span>
          <span className="text-lg font-mono font-semibold text-t-accent">${volume >= 1000 ? `${(volume / 1000).toFixed(1)}B` : `${volume}M`}/day</span>
        </div>
        <input
          type="range"
          min={10}
          max={5000}
          step={10}
          value={volume}
          onChange={(e) => setVolume(Number(e.target.value))}
          className="w-full h-1 rounded-full appearance-none cursor-pointer"
          style={{
            background: `linear-gradient(to right, #ffffff ${((volume - 10) / 4990) * 100}%, rgba(255,255,255,0.1) ${((volume - 10) / 4990) * 100}%)`,
          }}
        />
        <div className="flex justify-between mt-2">
          {[10, 100, 500, 1000, 5000].map((v) => (
            <button
              key={v}
              onClick={() => setVolume(v)}
              className={`text-2xs font-mono px-2 py-0.5 rounded transition-colors ${
                closestStep === v ? 'text-t-accent bg-t-accent/10' : 'text-t-text-muted hover:text-t-text'
              }`}
            >
              {v >= 1000 ? `$${v / 1000}B` : `$${v}M`}
            </button>
          ))}
        </div>
      </div>

      {/* Results */}
      <div className="grid grid-cols-2 gap-4">
        <div className="glass rounded-xl p-5 text-center">
          <div className="text-2xs font-mono text-t-text-muted/60 uppercase tracking-[0.15em] mb-2">Daily Savings</div>
          <div className="font-display text-3xl font-bold text-t-green">{formatDollars(dailySavings)}</div>
          <div className="text-xs text-t-text-muted mt-1">per day</div>
        </div>
        <div className="glass rounded-xl p-5 text-center">
          <div className="text-2xs font-mono text-t-text-muted/60 uppercase tracking-[0.15em] mb-2">Annual Savings</div>
          <div className="font-display text-3xl font-bold text-t-accent">{formatDollars(annualSavings)}</div>
          <div className="text-xs text-t-text-muted mt-1">per year</div>
        </div>
      </div>

      <div className="mt-4 text-center">
        <span className="text-xs text-t-text-muted">Based on +13.6 bps markout improvement (Alpha-tier MM)</span>
      </div>
    </div>
  );
}

// ── Spread Comparison ──

function SpreadComparison() {
  const ref = useRef<HTMLDivElement>(null);
  const isInView = useInView(ref, { once: true, amount: 0.3 });

  const spreads = [
    { label: 'Transparent CLOB', value: 30.5, color: '#ff4d6a' },
    { label: 'Transparent Batch', value: 16.8, color: '#00d4aa' },
    { label: 'Encrypted Batch', value: 16.6, color: '#ffffff' },
  ];
  const maxSpread = 35;

  return (
    <div ref={ref} className="w-full">
      <div className="text-xs font-mono text-t-text-muted/60 uppercase tracking-[0.15em] mb-4">Effective Spread (bps)</div>
      <div className="space-y-4">
        {spreads.map((s, i) => (
          <div key={s.label}>
            <div className="flex justify-between items-center mb-1.5">
              <span className="text-xs text-t-text-secondary">{s.label}</span>
              <span className="text-sm font-mono font-semibold" style={{ color: s.color }}>{s.value} bps</span>
            </div>
            <div className="h-3 rounded-full bg-t-surface overflow-hidden">
              <motion.div
                className="h-full rounded-full"
                style={{ backgroundColor: s.color, opacity: s.label === 'Encrypted Batch' ? 1 : 0.7 }}
                initial={{ width: 0 }}
                animate={isInView ? { width: `${(s.value / maxSpread) * 100}%` } : { width: 0 }}
                transition={{ duration: 0.8, delay: i * 0.15, ease: 'easeOut' }}
              />
            </div>
          </div>
        ))}
      </div>
      <div className="mt-4 flex items-center gap-2">
        <div className="w-5 h-[2px] bg-t-green" />
        <span className="text-xs text-t-green font-mono font-semibold">45% tighter spreads</span>
        <span className="text-xs text-t-text-muted">with batch clearing</span>
      </div>
    </div>
  );
}

// ── Main Component ──

export function SimulationResults() {
  return (
    <section id="simulation" className="py-16 md:py-32 border-t border-t-glass-border">
      <div className="max-w-landing mx-auto px-6">
        {/* Header */}
        <motion.div
          className="text-center mb-12 md:mb-20"
          variants={fadeUp}
          initial="hidden"
          whileInView="visible"
          viewport={viewport}
        >
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-t-green/10 border border-t-green/20 mb-6">
            <div className="w-1.5 h-1.5 rounded-full bg-t-green" />
            <span className="text-2xs font-mono text-t-green uppercase tracking-[0.15em]">Simulation Complete</span>
          </div>
          <h2 className="font-display text-3xl md:text-5xl font-bold text-t-text mb-5">Encrypted Venue Performance</h2>
          <p className="text-xl text-t-text-secondary max-w-[680px] mx-auto leading-[1.8]">
            50-seed Monte Carlo simulation. 50,000 ticks per seed. Three MM archetypes. Three venue types.
            BCa bootstrap confidence intervals. The encrypted venue wins in <span className="text-t-accent font-semibold">every regime we tested</span>.
          </p>
        </motion.div>

        {/* Headline Stats */}
        <motion.div
          className="grid grid-cols-2 md:grid-cols-4 gap-6 md:gap-8 mb-16 md:mb-24"
          variants={staggerContainer}
          initial="hidden"
          whileInView="visible"
          viewport={viewport}
        >
          {[
            { value: 2.60, label: "Cohen's d", sub: 'Very large effect size', suffix: '', decimals: 2, color: 'text-t-accent' },
            { value: 45, label: 'Tighter Spreads', sub: '30.5 bps CLOB \u2192 16.6 bps encrypted', suffix: '%', decimals: 0, color: 'text-t-green' },
            { value: 0.6, label: 'Encryption Cost', sub: 'Negligible \u2014 within noise', suffix: ' bps', decimals: 1, prefix: '-', color: 'text-t-blue' },
            { value: 30, label: 'of 30 Regimes', sub: 'Encrypted venue superior', suffix: '', decimals: 0, color: 'text-t-accent' },
          ].map((stat) => (
            <motion.div key={stat.label} variants={fadeUp} className="text-center">
              <div className={`font-display text-4xl font-bold mb-2 ${stat.color}`}>
                <AnimatedNumber value={stat.value} suffix={stat.suffix} prefix={stat.prefix || ''} decimals={stat.decimals} />
              </div>
              <div className="text-lg text-t-text font-medium">{stat.label}</div>
              <div className="text-sm text-t-text-muted mt-1">{stat.sub}</div>
            </motion.div>
          ))}
        </motion.div>

        {/* Charts Grid */}
        <motion.div
          className="grid md:grid-cols-2 gap-8 md:gap-10 mb-16"
          variants={staggerContainer}
          initial="hidden"
          whileInView="visible"
          viewport={viewport}
        >
          <motion.div variants={fadeUp} className="glass rounded-xl p-6 md:p-8">
            <WaterfallChart />
          </motion.div>

          <motion.div variants={fadeUp} className="glass rounded-xl p-6 md:p-8">
            <MarkoutChart />
          </motion.div>

          <motion.div variants={fadeUp} className="glass rounded-xl p-6 md:p-8">
            <SpreadComparison />
          </motion.div>

          <motion.div variants={fadeUp} className="glass rounded-xl p-6 md:p-8">
            <HeatmapChart />
          </motion.div>
        </motion.div>

        {/* Dollar Impact — full width */}
        <motion.div
          className="max-w-[640px] mx-auto mb-16"
          variants={fadeUp}
          initial="hidden"
          whileInView="visible"
          viewport={viewport}
        >
          <div className="glass rounded-xl p-6 md:p-8">
            <DollarImpact />
          </div>
        </motion.div>

        {/* Methodology note */}
        <motion.div
          className="text-center"
          variants={fadeUp}
          initial="hidden"
          whileInView="visible"
          viewport={viewport}
        >
          <p className="text-lg text-t-text-secondary max-w-[640px] mx-auto leading-[1.8]">
            Encryption adds <span className="text-t-accent font-semibold">zero measurable cost</span> to market quality.
            The entire improvement comes from batch clearing &mdash; consistent with the mechanism described by Budish, Cramton &amp; Shim (2015).
            We swept 30 market regimes varying arb intensity and informed flow fraction. The encrypted venue wins in every one.
          </p>
        </motion.div>
      </div>
    </section>
  );
}

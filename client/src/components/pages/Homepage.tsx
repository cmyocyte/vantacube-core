import { useEffect, useRef, useState } from 'react';
import { motion, useMotionValue, useTransform, type Variants } from 'framer-motion';
import { SimulationResults } from './SimulationResults';

interface HomepageProps {
  onLaunchApp: () => void;
}

// Cycling hex cipher text — each instance runs at a slightly different interval
function useCipherText(len: number, intervalMs = 3000) {
  const [text, setText] = useState(() => {
    const c = '0123456789abcdef';
    let r = '0x';
    for (let i = 0; i < len; i++) r += c[(Math.random() * 16) | 0];
    return r;
  });

  useEffect(() => {
    const c = '0123456789abcdef';
    const id = setInterval(() => {
      let r = '0x';
      for (let i = 0; i < len; i++) r += c[(Math.random() * 16) | 0];
      setText(r);
    }, intervalMs);
    return () => clearInterval(id);
  }, [len, intervalMs]);

  return text;
}

// Each row of the encrypted card manages its own cycling state
function CipherRow({ label, interval }: { label: string; interval: number }) {
  const cipher = useCipherText(16, interval);
  return (
    <div className="flex justify-between items-center">
      <span className="text-xs text-t-text-muted/40">{label}</span>
      <span className="text-xs font-mono text-t-accent/60 truncate ml-2">{cipher}</span>
    </div>
  );
}

// Particle constellation network — canvas-based, mouse-reactive
function ParticleNetwork({ mouseRef }: { mouseRef: { current: { x: number; y: number } } }) {
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let w = 0, h = 0;
    const resize = () => {
      const dpr = window.devicePixelRatio || 1;
      w = canvas.offsetWidth;
      h = canvas.offsetHeight;
      canvas.width = w * dpr;
      canvas.height = h * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    resize();
    window.addEventListener('resize', resize);

    const N = 30;
    const CONNECT = 140;
    const particles: { x: number; y: number; vx: number; vy: number; bvx: number; bvy: number }[] = [];

    for (let i = 0; i < N; i++) {
      const vx = (Math.random() - 0.5) * 0.3;
      const vy = (Math.random() - 0.5) * 0.3;
      particles.push({ x: Math.random() * w, y: Math.random() * h, vx, vy, bvx: vx, bvy: vy });
    }

    let animId: number;
    const draw = () => {
      ctx.clearRect(0, 0, w, h);
      const mx = mouseRef.current.x * w;
      const my = mouseRef.current.y * h;

      for (const p of particles) {
        // Slight attraction toward cursor
        const dx = mx - p.x;
        const dy = my - p.y;
        const dist = Math.sqrt(dx * dx + dy * dy);
        if (dist < 200 && dist > 0) {
          const force = (1 - dist / 200) * 0.012;
          p.vx += (dx / dist) * force;
          p.vy += (dy / dist) * force;
        }
        // Dampen back to base velocity
        p.vx += (p.bvx - p.vx) * 0.02;
        p.vy += (p.bvy - p.vy) * 0.02;
        p.x += p.vx;
        p.y += p.vy;

        if (p.x < 0 || p.x > w) p.vx *= -1;
        if (p.y < 0 || p.y > h) p.vy *= -1;
        p.x = Math.max(0, Math.min(w, p.x));
        p.y = Math.max(0, Math.min(h, p.y));

        ctx.beginPath();
        ctx.arc(p.x, p.y, 1.5, 0, Math.PI * 2);
        ctx.fillStyle = 'rgba(255, 255, 255, 0.2)';
        ctx.fill();
      }

      // Connection lines between nearby particles
      for (let i = 0; i < particles.length; i++) {
        for (let j = i + 1; j < particles.length; j++) {
          const dx = particles[i].x - particles[j].x;
          const dy = particles[i].y - particles[j].y;
          const dist = Math.sqrt(dx * dx + dy * dy);
          if (dist < CONNECT) {
            ctx.beginPath();
            ctx.moveTo(particles[i].x, particles[i].y);
            ctx.lineTo(particles[j].x, particles[j].y);
            ctx.strokeStyle = `rgba(255, 255, 255, ${(1 - dist / CONNECT) * 0.07})`;
            ctx.lineWidth = 0.5;
            ctx.stroke();
          }
        }
      }

      animId = requestAnimationFrame(draw);
    };
    draw();

    return () => {
      cancelAnimationFrame(animId);
      window.removeEventListener('resize', resize);
    };
  }, [mouseRef]);

  return <canvas ref={canvasRef} className="absolute inset-0 w-full h-full" />;
}

// ── Framer Motion Variants ──

const fadeUp: Variants = {
  hidden: { opacity: 0, y: 30 },
  visible: { opacity: 1, y: 0, transition: { duration: 0.7, ease: 'easeOut' } },
};

const heroContainer: Variants = {
  hidden: {},
  visible: {
    transition: { staggerChildren: 0.2, delayChildren: 0.1 },
  },
};

const heroChild: Variants = {
  hidden: { opacity: 0, y: 28 },
  visible: { opacity: 1, y: 0, transition: { duration: 0.85, ease: [0.22, 1, 0.36, 1] } },
};

const wordContainer: Variants = {
  hidden: {},
  visible: { transition: { staggerChildren: 0.12, delayChildren: 0.08 } },
};

const wordItem: Variants = {
  hidden: { opacity: 0, y: 28 },
  visible: { opacity: 1, y: 0, transition: { duration: 0.6, ease: 'easeOut' } },
};

const wordLine2Container: Variants = {
  hidden: {},
  visible: { transition: { staggerChildren: 0.12, delayChildren: 0.32 } },
};

const wordLine2Item: Variants = {
  hidden: { opacity: 0, y: 28 },
  visible: { opacity: 1, y: 0, transition: { duration: 0.7, ease: 'easeOut' } },
};

const staggerContainer: Variants = {
  hidden: {},
  visible: { transition: { staggerChildren: 0.1 } },
};

// Glow pulse stays as CSS — Framer Motion can't smoothly interpolate multi-value box-shadow

const floatingIcon = (delay: number) => ({
  animate: {
    y: [0, -10, 0],
    transition: { duration: 4, ease: 'easeInOut' as const, repeat: Infinity, delay },
  },
});

const floatingPrism = (delay: number, duration: number) => ({
  animate: {
    y: [0, -20, 0],
    rotate: [0, 8, 0],
    transition: { duration, ease: 'easeInOut' as const, repeat: Infinity, delay },
  },
});

const viewport = { once: true, amount: 0.1, margin: '0px 0px -50px 0px' };

export function Homepage({ onLaunchApp }: HomepageProps) {
  const heroRef = useRef<HTMLElement>(null);
  const mouseRef = useRef({ x: 0.5, y: 0.5 });
  const parallaxRef = useRef<HTMLDivElement>(null);
  const cipherReadout = useCipherText(20, 2000);

  // Mouse tracking — no re-renders, direct DOM manipulation for parallax
  useEffect(() => {
    const el = heroRef.current;
    if (!el) return;
    const handle = (e: MouseEvent) => {
      const rect = el.getBoundingClientRect();
      mouseRef.current = {
        x: (e.clientX - rect.left) / rect.width,
        y: (e.clientY - rect.top) / rect.height,
      };
      // Move background layer with cursor
      if (parallaxRef.current) {
        const ox = (mouseRef.current.x - 0.5) * 15;
        const oy = (mouseRef.current.y - 0.5) * 10;
        parallaxRef.current.style.transform = `translate(${ox}px, ${oy}px)`;
      }
    };
    el.addEventListener('mousemove', handle);
    return () => el.removeEventListener('mousemove', handle);
  }, []);

  // 3D card tilt via motion values
  const cardX = useMotionValue(0.5);
  const cardY = useMotionValue(0.5);
  const rotateX = useTransform(cardY, [0, 1], [4, -4]);
  const rotateY = useTransform(cardX, [0, 1], [-4, 4]);

  const handleCardMove = (e: React.MouseEvent<HTMLDivElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    cardX.set((e.clientX - rect.left) / rect.width);
    cardY.set((e.clientY - rect.top) / rect.height);
  };

  const handleCardLeave = () => {
    cardX.set(0.5);
    cardY.set(0.5);
  };

  return (
    <>
      {/* ── Top Nav ── */}
      <nav className="fixed top-0 left-0 right-0 z-50 h-14 flex items-center px-6 bg-t-bg/80 backdrop-blur-glass border-b border-t-glass-border">
        <div className="flex items-center gap-3">
          <svg className="w-7 h-7" viewBox="0 0 32 32" fill="none">
            <rect width="32" height="32" rx="8" fill="#0b0b10"/>
            <defs><linearGradient id="nav-g" x1="4" y1="4" x2="28" y2="28"><stop offset="0%" stopColor="#ffffff"/><stop offset="100%" stopColor="#a0a0b8"/></linearGradient></defs>
            <path d="M16 5L26 16L16 16Z" fill="url(#nav-g)" opacity="0.85"/>
            <path d="M16 5L6 16L16 16Z" fill="url(#nav-g)" opacity="0.55"/>
            <path d="M26 16L16 27L16 16Z" fill="url(#nav-g)" opacity="0.65"/>
            <path d="M6 16L16 27L16 16Z" fill="url(#nav-g)" opacity="0.35"/>
          </svg>
          <span className="font-display-condensed text-base tracking-[0.25em] uppercase text-t-text font-semibold">Vantacube</span>
        </div>
        <div className="flex-1" />
        <div className="flex items-center gap-6">
          <a href="/vantacube/fhe.html" className="text-sm text-t-text-muted hover:text-t-accent transition-colors">What is FHE?</a>
          <a
            href="https://t.me/BACON_BURG"
            target="_blank"
            rel="noopener noreferrer"
            className="px-4 py-1.5 text-xs font-semibold bg-t-accent text-t-bg rounded hover:bg-t-accent-bright transition-colors"
          >
            Request Early Access
          </a>
        </div>
      </nav>

      {/* ── Hero ── */}
      <section ref={heroRef} className="relative min-h-screen flex items-center justify-center pt-14 overflow-hidden">
        {/* Vignette overlay — soft */}
        <div className="absolute inset-0 pointer-events-none" style={{ background: 'radial-gradient(ellipse at center, transparent 50%, rgba(8,8,12,0.35) 100%)' }} />

        {/* Noise texture overlay */}
        <svg className="absolute inset-0 w-full h-full pointer-events-none opacity-[0.03]" xmlns="http://www.w3.org/2000/svg">
          <filter id="noise">
            <feTurbulence type="fractalNoise" baseFrequency="0.8" numOctaves="4" stitchTiles="stitch" />
            <feColorMatrix type="saturate" values="0" />
          </filter>
          <rect width="100%" height="100%" filter="url(#noise)" />
        </svg>

        {/* Ambient glow — centered, with subtle blue-violet tint */}
        <div className="absolute inset-0 pointer-events-none">
          <div className="absolute top-[28%] left-1/2 -translate-x-1/2 w-[900px] h-[900px] rounded-full blur-[200px]" style={{ background: 'radial-gradient(circle, rgba(130,120,255,0.045) 0%, rgba(255,255,255,0.035) 35%, transparent 65%)' }} />
        </div>

        <motion.div
          className="relative z-10 max-w-landing mx-auto px-6 w-full text-center"
          variants={heroContainer}
          initial="hidden"
          animate="visible"
        >
          {/* Status badge — flat monospaced subline */}
          <motion.p variants={heroChild} className="font-mono text-[13px] tracking-[0.08em] text-t-text-secondary uppercase mb-10 md:mb-14">
            29,000 TPS — Full Encrypted Payloads on GPU
          </motion.p>

          {/* Animated heading — above cube */}
          <motion.h1
            variants={heroChild}
            className="font-display text-[52px] md:text-[80px] lg:text-[96px] font-extrabold text-t-text leading-[0.92] mb-12 md:mb-16 tracking-[-0.03em]"
          >
            <motion.span className="inline-block" variants={wordContainer} initial="hidden" animate="visible">
              <motion.span className="inline-block" variants={wordItem}>Trust?</motion.span>
            </motion.span>
            <br />
            <motion.span className="inline-block" variants={wordLine2Container} initial="hidden" animate="visible">
              <motion.span className="inline-block mr-[0.3em] text-gradient-line2" variants={wordLine2Item}>Who </motion.span>
              <motion.span className="inline-block mr-[0.3em] text-gradient-line2" variants={wordLine2Item}>Needs </motion.span>
              <motion.span className="inline-block text-gradient-line2" variants={wordLine2Item}>That.</motion.span>
            </motion.span>
          </motion.h1>

          {/* Cube — centered, scaled up, strong glow */}
          <motion.div variants={heroChild} className="relative flex justify-center mb-6 md:mb-8" style={{ minHeight: '280px' }}>
            {/* Parallax glow — moves with mouse, tinted */}
            <div
              ref={parallaxRef}
              className="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[500px] h-[500px] rounded-full pointer-events-none transition-transform duration-300 ease-out"
              style={{ background: 'radial-gradient(ellipse, rgba(140,130,255,0.06) 0%, rgba(255,255,255,0.10) 25%, rgba(255,255,255,0.02) 55%, transparent 70%)', filter: 'blur(40px)' }}
            />
            {/* The cube — scaled 1.3x */}
            <div className="hero-float" style={{ transform: 'scale(1.3)' }}>
              <div className="cube-wrapper">
                <div className="cube-scene">
                  <div className="cube">
                    <div className="cube-face cube-face--front" />
                    <div className="cube-face cube-face--back" />
                    <div className="cube-face cube-face--right" />
                    <div className="cube-face cube-face--left" />
                    <div className="cube-face cube-face--top" />
                    <div className="cube-face cube-face--bottom" />
                  </div>
                </div>
              </div>
            </div>
          </motion.div>

          {/* Cipher readout */}
          <motion.p variants={heroChild} className="font-mono text-[11px] text-t-text-muted/50 tracking-widest -mt-2 mb-8 md:mb-10">{cipherReadout}</motion.p>

          {/* Descriptive paragraph */}
          <motion.p variants={heroChild} className="text-xl md:text-2xl text-t-text-secondary max-w-[620px] mx-auto mb-10 md:mb-14 leading-[1.8]">
            Orders are encrypted before they leave your browser. The matching engine runs on ciphertext it cannot read. No operator, no broadcaster, no validator ever sees your price or size.
          </motion.p>

          {/* CTAs */}
          <motion.div variants={heroChild} className="flex flex-col sm:flex-row items-center justify-center gap-4 sm:gap-5 mb-12 md:mb-20">
            <a
              href="https://t.me/BACON_BURG"
              target="_blank"
              rel="noopener noreferrer"
              className="w-full sm:w-auto text-center px-8 py-3.5 bg-t-accent text-t-bg text-lg font-semibold rounded-lg hover:bg-t-accent-bright transition-colors"
              style={{ boxShadow: '0 0 30px rgba(255,255,255,0.08)', borderTop: '1px solid rgba(255,255,255,0.15)' }}
            >
              Request Early Access
            </a>
            <a
              href="#benchmarks"
              className="w-full sm:w-auto text-center px-8 py-3.5 text-lg font-medium text-t-text-secondary rounded-lg glass-border hover:text-t-text hover:bg-t-glass-hover transition-all"
            >
              See the Benchmarks
            </a>
          </motion.div>
        </motion.div>
      </section>

      {/* ── Stats Bar ── */}
      <section className="py-12 md:py-20 border-t border-b border-t-glass-border">
        <div className="max-w-landing mx-auto px-6">
          <motion.div
            className="grid grid-cols-2 md:grid-cols-4 gap-8 md:gap-12"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            {[
              { value: '2.6ms', label: 'Encrypted Clearing', sub: 'SIMD FHE on GH200 GPU' },
              { value: '29K', label: 'Orders Per Second', sub: 'Full 1.2MB encrypted payloads' },
              { value: '200+', label: 'Integration Tests', sub: 'Full pipeline on GPU hardware' },
              { value: '0', label: 'Trust Assumptions', sub: 'Pure cryptographic guarantee' },
            ].map((stat) => (
              <div key={stat.label} className="text-center">
                <div className="font-display text-4xl font-bold text-t-accent mb-2">{stat.value}</div>
                <div className="text-lg text-t-text font-medium">{stat.label}</div>
                <div className="text-sm text-t-text-muted mt-1">{stat.sub}</div>
              </div>
            ))}
          </motion.div>
        </div>
      </section>

      {/* ── The Problem ── */}
      <section className="py-16 md:py-32">
        <div className="max-w-landing mx-auto px-6">
          <motion.div
            className="text-center mb-16"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            <h2 className="font-display text-3xl md:text-5xl font-bold text-t-text mb-5">Every Exchange Asks You to Trust It</h2>
            <p className="text-xl text-t-text-secondary max-w-[640px] mx-auto leading-[1.8]">
              Centralized exchanges see everything. DEXs still expose your orders to sequencers, validators, and privileged operators.
            </p>
          </motion.div>

          <motion.div
            className="grid md:grid-cols-3 gap-8 mb-16"
            variants={staggerContainer}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            <motion.div variants={fadeUp} className="glass rounded-xl p-8 text-center">
              <div className="font-display text-5xl font-bold text-t-red mb-3">100%</div>
              <div className="text-lg text-t-text font-medium mb-2">Order Visibility</div>
              <div className="text-sm text-t-text-muted">Operators and validators see every order before execution</div>
            </motion.div>

            <motion.div variants={fadeUp} className="glass rounded-xl p-8 text-center">
              <div className="font-display text-5xl font-bold text-t-yellow mb-3">100%</div>
              <div className="text-lg text-t-text font-medium mb-2">Position Visibility</div>
              <div className="text-sm text-t-text-muted">Every position can be copied, hunted, or front-run</div>
            </motion.div>

            <motion.div variants={fadeUp} className="glass rounded-xl p-8 text-center">
              <div className="font-display text-5xl font-bold text-t-accent mb-3">0</div>
              <div className="text-lg text-t-text font-medium mb-2">With FHE</div>
              <div className="text-sm text-t-text-muted">No one reads your orders &mdash; not even the matching engine</div>
            </motion.div>
          </motion.div>

          <motion.p
            className="text-center text-xl text-t-text-secondary max-w-[680px] mx-auto leading-[1.8]"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            TEEs can be breached. Private mempools still trust the operator. Order flow auctions just <span className="text-t-text">choose who profits</span>. FHE makes the question irrelevant &mdash; the operator <span className="text-t-accent font-semibold">can&rsquo;t read</span> your orders.
          </motion.p>
        </div>
      </section>

      {/* ── Features ── */}
      <section id="features" className="py-16 md:py-32">
        <div className="max-w-landing mx-auto px-6">
          <motion.div
            className="text-center mb-12 md:mb-20"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            <h2 className="font-display text-3xl md:text-5xl font-bold text-t-text mb-5">How We Remove Trust</h2>
            <p className="text-xl text-t-text-secondary max-w-[580px] mx-auto leading-[1.8]">
              Fully Homomorphic Encryption lets us match orders without ever decrypting them. The server holds data it mathematically cannot read.
            </p>
          </motion.div>

          <motion.div
            className="grid md:grid-cols-2 gap-6 md:gap-8"
            variants={staggerContainer}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            {/* FHE Encryption */}
            <motion.div variants={fadeUp} className="glass rounded-xl p-6 md:p-10 hover:border-t-accent/20 transition-all group relative overflow-hidden">
              <div className="absolute top-0 left-0 right-0 h-[2px] bg-gradient-to-r from-transparent via-t-accent/40 to-transparent" />
              <div className="w-12 h-12 rounded-lg bg-t-accent/10 flex items-center justify-center mb-6 group-hover:shadow-glow-sm transition-all">
                <svg className="w-6 h-6 text-t-accent" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
                  <path strokeLinecap="round" strokeLinejoin="round" d="M16.5 10.5V6.75a4.5 4.5 0 10-9 0v3.75m-.75 11.25h10.5a2.25 2.25 0 002.25-2.25v-6.75a2.25 2.25 0 00-2.25-2.25H6.75a2.25 2.25 0 00-2.25 2.25v6.75a2.25 2.25 0 002.25 2.25z" />
                </svg>
              </div>
              <h3 className="font-display text-2xl font-semibold text-t-text mb-3">FHE-Encrypted Orders</h3>
              <p className="text-lg text-t-text-secondary leading-[1.8]">
                Your order is encrypted in your browser before it leaves. The matching engine
                computes the match without ever seeing your price, amount, or identity.
                Post-quantum secure &mdash; based on lattice cryptography (RLWE), which has no known quantum attack.
              </p>
            </motion.div>

            {/* MEV Protection */}
            <motion.div variants={fadeUp} className="glass rounded-xl p-6 md:p-10 hover:border-t-accent/20 transition-all group relative overflow-hidden">
              <div className="absolute top-0 left-0 right-0 h-[2px] bg-gradient-to-r from-transparent via-t-accent/40 to-transparent" />
              <div className="w-12 h-12 rounded-lg bg-t-accent/10 flex items-center justify-center mb-6 group-hover:shadow-glow-sm transition-all">
                <svg className="w-6 h-6 text-t-accent" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
                  <path strokeLinecap="round" strokeLinejoin="round" d="M9 12.75L11.25 15 15 9.75m-3-7.036A11.959 11.959 0 013.598 6 11.99 11.99 0 003 9.749c0 5.592 3.824 10.29 9 11.623 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.571-.598-3.751h-.152c-3.196 0-6.1-1.248-8.25-3.285z" />
                </svg>
              </div>
              <h3 className="font-display text-2xl font-semibold text-t-text mb-3">Operator Blindness</h3>
              <p className="text-lg text-t-text-secondary leading-[1.8]">
                The matching engine processes your orders without being able to read them.
                No operator, broadcaster, or validator sees your price, size, or strategy.
                Settlement reveals net transfers on-chain &mdash; but only after execution. There is nothing left to front-run.
              </p>
            </motion.div>

            {/* Encrypted Perpetuals */}
            <motion.div variants={fadeUp} className="glass rounded-xl p-6 md:p-10 hover:border-t-accent/20 transition-all group relative overflow-hidden">
              <div className="absolute top-0 left-0 right-0 h-[2px] bg-gradient-to-r from-transparent via-t-accent/40 to-transparent" />
              <div className="w-12 h-12 rounded-lg bg-t-accent/10 flex items-center justify-center mb-6 group-hover:shadow-glow-sm transition-all">
                <svg className="w-6 h-6 text-t-accent" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
                  <path strokeLinecap="round" strokeLinejoin="round" d="M3 13.125C3 12.504 3.504 12 4.125 12h2.25c.621 0 1.125.504 1.125 1.125v6.75C7.5 20.496 6.996 21 6.375 21h-2.25A1.125 1.125 0 013 19.875v-6.75zM9.75 8.625c0-.621.504-1.125 1.125-1.125h2.25c.621 0 1.125.504 1.125 1.125v11.25c0 .621-.504 1.125-1.125 1.125h-2.25a1.125 1.125 0 01-1.125-1.125V8.625zM16.5 4.125c0-.621.504-1.125 1.125-1.125h2.25C20.496 3 21 3.504 21 4.125v15.75c0 .621-.504 1.125-1.125 1.125h-2.25a1.125 1.125 0 01-1.125-1.125V4.125z" />
                </svg>
              </div>
              <h3 className="font-display text-2xl font-semibold text-t-text mb-3">Encrypted Perpetuals</h3>
              <p className="text-lg text-t-text-secondary leading-[1.8]">
                Position size, collateral, and margin are all encrypted.
                Liquidation checks happen on encrypted data in milliseconds &mdash; only
                a single yes/no flag is ever revealed.
              </p>
            </motion.div>

            {/* On-Chain Settlement */}
            <motion.div variants={fadeUp} className="glass rounded-xl p-6 md:p-10 hover:border-t-accent/20 transition-all group relative overflow-hidden">
              <div className="absolute top-0 left-0 right-0 h-[2px] bg-gradient-to-r from-transparent via-t-accent/40 to-transparent" />
              <div className="w-12 h-12 rounded-lg bg-t-accent/10 flex items-center justify-center mb-6 group-hover:shadow-glow-sm transition-all">
                <svg className="w-6 h-6 text-t-accent" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
                  <path strokeLinecap="round" strokeLinejoin="round" d="M13.19 8.688a4.5 4.5 0 011.242 7.244l-4.5 4.5a4.5 4.5 0 01-6.364-6.364l1.757-1.757m13.35-.622l1.757-1.757a4.5 4.5 0 00-6.364-6.364l-4.5 4.5a4.5 4.5 0 001.242 7.244" />
                </svg>
              </div>
              <h3 className="font-display text-2xl font-semibold text-t-text mb-3">Verifiable Settlement</h3>
              <p className="text-lg text-t-text-secondary leading-[1.8]">
                Matches can be accompanied by a zero-knowledge proof that the computation
                was done correctly on encrypted data. Settlement is atomic and on-chain.
              </p>
            </motion.div>
          </motion.div>
        </div>
      </section>

      {/* ── How It Works ── */}
      <section id="how-it-works" className="py-16 md:py-32 bg-t-panel/30">
        <div className="max-w-landing mx-auto px-6">
          <motion.div
            className="text-center mb-12 md:mb-20"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            <h2 className="font-display text-3xl md:text-5xl font-bold text-t-text mb-5">How It Works</h2>
            <p className="text-xl text-t-text-secondary leading-[1.8]">Four stages from order to settlement, fully encrypted</p>
          </motion.div>

          <motion.div
            className="grid grid-cols-1 md:grid-cols-4 gap-8 md:gap-6"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            {/* Step 1 */}
            <div className="text-center relative">
              <motion.div
                className="w-16 h-16 rounded-xl bg-t-accent/10 border border-t-accent/20 flex items-center justify-center mx-auto mb-4"
                {...floatingIcon(0)}
              >
                <svg className="w-8 h-8 text-t-accent" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
                  <path strokeLinecap="round" strokeLinejoin="round" d="M16.5 10.5V6.75a4.5 4.5 0 10-9 0v3.75m-.75 11.25h10.5a2.25 2.25 0 002.25-2.25v-6.75a2.25 2.25 0 00-2.25-2.25H6.75a2.25 2.25 0 00-2.25 2.25v6.75a2.25 2.25 0 002.25 2.25z" />
                </svg>
              </motion.div>
              <div className="text-sm font-mono text-t-accent mb-2">01</div>
              <h3 className="font-display text-2xl font-semibold text-t-text mb-3">Encrypt</h3>
              <p className="text-lg text-t-text-secondary max-w-[280px] mx-auto leading-[1.8]">
                Encryption happens in your browser. Your order leaves as unreadable ciphertext.
              </p>
              <div className="hidden md:block absolute top-8 -right-3 w-6">
                <div className="glow-line w-full" />
              </div>
            </div>

            {/* Step 2 */}
            <div className="text-center relative">
              <motion.div
                className="w-16 h-16 rounded-xl bg-t-accent/10 border border-t-accent/20 flex items-center justify-center mx-auto mb-4"
                {...floatingIcon(0.9)}
              >
                <svg className="w-8 h-8 text-t-accent" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
                  <path strokeLinecap="round" strokeLinejoin="round" d="M8.25 3v1.5M4.5 8.25H3m18 0h-1.5M4.5 12H3m18 0h-1.5m-15 3.75H3m18 0h-1.5M8.25 19.5V21M12 3v1.5m0 15V21m3.75-18v1.5m0 15V21m-9-1.5h10.5a2.25 2.25 0 002.25-2.25V6.75a2.25 2.25 0 00-2.25-2.25H6.75A2.25 2.25 0 004.5 6.75v10.5a2.25 2.25 0 002.25 2.25z" />
                </svg>
              </motion.div>
              <div className="text-sm font-mono text-t-accent mb-2">02</div>
              <h3 className="font-display text-2xl font-semibold text-t-text mb-3">GPU Match</h3>
              <p className="text-lg text-t-text-secondary max-w-[280px] mx-auto leading-[1.8]">
                A GPU coprocessor matches orders on encrypted data in milliseconds. Nothing is ever decrypted.
              </p>
              <div className="hidden md:block absolute top-8 -right-3 w-6">
                <div className="glow-line w-full" />
              </div>
            </div>

            {/* Step 3 */}
            <div className="text-center relative">
              <motion.div
                className="w-16 h-16 rounded-xl bg-t-accent/10 border border-t-accent/20 flex items-center justify-center mx-auto mb-4"
                {...floatingIcon(1.8)}
              >
                <svg className="w-8 h-8 text-t-accent" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
                  <path strokeLinecap="round" strokeLinejoin="round" d="M15.75 5.25a3 3 0 013 3m3 0a6 6 0 01-7.029 5.912c-.563-.097-1.159.026-1.563.43L10.5 17.25H8.25v2.25H6v2.25H2.25v-2.818c0-.597.237-1.17.659-1.591l6.499-6.499c.404-.404.527-1 .43-1.563A6 6 0 1121.75 8.25z" />
                </svg>
              </motion.div>
              <div className="text-sm font-mono text-t-accent mb-2">03</div>
              <h3 className="font-display text-2xl font-semibold text-t-text mb-3">Threshold Reveal</h3>
              <p className="text-lg text-t-text-secondary max-w-[280px] mx-auto leading-[1.8]">
                Only a single yes/no crossing signal is revealed. Your fill amount is encrypted with your personal key.
              </p>
              <div className="hidden md:block absolute top-8 -right-3 w-6">
                <div className="glow-line w-full" />
              </div>
            </div>

            {/* Step 4 */}
            <div className="text-center">
              <motion.div
                className="w-16 h-16 rounded-xl bg-t-accent/10 border border-t-accent/20 flex items-center justify-center mx-auto mb-4"
                {...floatingIcon(2.7)}
              >
                <svg className="w-8 h-8 text-t-accent" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
                  <path strokeLinecap="round" strokeLinejoin="round" d="M9 12.75L11.25 15 15 9.75M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
                </svg>
              </motion.div>
              <div className="text-sm font-mono text-t-accent mb-2">04</div>
              <h3 className="font-display text-2xl font-semibold text-t-text mb-3">Settle</h3>
              <p className="text-lg text-t-text-secondary max-w-[280px] mx-auto leading-[1.8]">
                Settlement happens atomically on-chain. Optional ZK proofs verify computation correctness.
              </p>
            </div>
          </motion.div>

          {/* Pipeline Diagram */}
          <motion.div
            className="mt-20 max-w-[960px] mx-auto"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            <div className="glass rounded-xl p-6 md:p-8">
              <div className="text-2xs font-mono text-t-text-muted/60 uppercase tracking-[0.2em] mb-6 text-center">Data Flow</div>
              <div className="flex flex-col md:flex-row items-stretch gap-3 md:gap-0">
                {/* Browser */}
                <div className="flex-1 text-center px-3">
                  <div className="w-10 h-10 rounded-lg bg-t-accent/10 border border-t-accent/20 flex items-center justify-center mx-auto mb-2">
                    <svg className="w-5 h-5 text-t-accent" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}><path strokeLinecap="round" strokeLinejoin="round" d="M9 17.25v1.007a3 3 0 01-.879 2.122L7.5 21h9l-.621-.621A3 3 0 0115 18.257V17.25m6-12V15a2.25 2.25 0 01-2.25 2.25H5.25A2.25 2.25 0 013 15V5.25m18 0A2.25 2.25 0 0018.75 3H5.25A2.25 2.25 0 003 5.25m18 0V12a2.25 2.25 0 01-2.25 2.25H5.25A2.25 2.25 0 013 12V5.25" /></svg>
                  </div>
                  <div className="text-xs font-medium text-t-text mb-1">Your Browser</div>
                  <div className="text-2xs text-t-text-muted">Order encrypted locally</div>
                  <div className="mt-2 inline-flex items-center gap-1 px-2 py-0.5 rounded bg-t-accent/10 whitespace-nowrap">
                    <div className="w-1 h-1 rounded-full bg-t-accent shrink-0" />
                    <span className="text-2xs font-mono text-t-accent">plaintext here only</span>
                  </div>
                </div>

                {/* Arrow */}
                <div className="hidden md:flex items-center justify-center shrink-0 w-8 self-center">
                  <svg className="w-5 h-5 text-t-accent/40" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}><path strokeLinecap="round" strokeLinejoin="round" d="M13 7l5 5m0 0l-5 5m5-5H6" /></svg>
                </div>
                <div className="md:hidden flex justify-center"><svg className="w-5 h-5 text-t-accent/40" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}><path strokeLinecap="round" strokeLinejoin="round" d="M12 5v14m0 0l-5-5m5 5l5-5" /></svg></div>

                {/* Encrypted Transit */}
                <div className="flex-1 text-center px-3">
                  <div className="w-10 h-10 rounded-lg bg-t-red/10 border border-t-red/20 flex items-center justify-center mx-auto mb-2">
                    <svg className="w-5 h-5 text-t-red" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}><path strokeLinecap="round" strokeLinejoin="round" d="M16.5 10.5V6.75a4.5 4.5 0 10-9 0v3.75m-.75 11.25h10.5a2.25 2.25 0 002.25-2.25v-6.75a2.25 2.25 0 00-2.25-2.25H6.75a2.25 2.25 0 00-2.25 2.25v6.75a2.25 2.25 0 002.25 2.25z" /></svg>
                  </div>
                  <div className="text-xs font-medium text-t-text mb-1">Encrypted Ciphertext</div>
                  <div className="text-2xs text-t-text-muted">Unreadable in transit</div>
                  <div className="mt-2 inline-flex items-center gap-1 px-2 py-0.5 rounded bg-t-red/10 whitespace-nowrap">
                    <div className="w-1 h-1 rounded-full bg-t-red shrink-0" />
                    <span className="text-2xs font-mono text-t-red">unreadable</span>
                  </div>
                </div>

                {/* Arrow */}
                <div className="hidden md:flex items-center justify-center shrink-0 w-8 self-center">
                  <svg className="w-5 h-5 text-t-accent/40" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}><path strokeLinecap="round" strokeLinejoin="round" d="M13 7l5 5m0 0l-5 5m5-5H6" /></svg>
                </div>
                <div className="md:hidden flex justify-center"><svg className="w-5 h-5 text-t-accent/40" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}><path strokeLinecap="round" strokeLinejoin="round" d="M12 5v14m0 0l-5-5m5 5l5-5" /></svg></div>

                {/* GPU */}
                <div className="flex-1 text-center px-3">
                  <div className="w-10 h-10 rounded-lg bg-t-red/10 border border-t-red/20 flex items-center justify-center mx-auto mb-2">
                    <svg className="w-5 h-5 text-t-red" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}><path strokeLinecap="round" strokeLinejoin="round" d="M8.25 3v1.5M4.5 8.25H3m18 0h-1.5M4.5 12H3m18 0h-1.5m-15 3.75H3m18 0h-1.5M8.25 19.5V21M12 3v1.5m0 15V21m3.75-18v1.5m0 15V21m-9-1.5h10.5a2.25 2.25 0 002.25-2.25V6.75a2.25 2.25 0 00-2.25-2.25H6.75A2.25 2.25 0 004.5 6.75v10.5a2.25 2.25 0 002.25 2.25z" /></svg>
                  </div>
                  <div className="text-xs font-medium text-t-text mb-1">GPU Coprocessor</div>
                  <div className="text-2xs text-t-text-muted">Matches on ciphertext</div>
                  <div className="mt-2 inline-flex items-center gap-1 px-2 py-0.5 rounded bg-t-red/10 whitespace-nowrap">
                    <div className="w-1 h-1 rounded-full bg-t-red shrink-0" />
                    <span className="text-2xs font-mono text-t-red">still encrypted</span>
                  </div>
                </div>

                {/* Arrow */}
                <div className="hidden md:flex items-center justify-center shrink-0 w-8 self-center">
                  <svg className="w-5 h-5 text-t-accent/40" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}><path strokeLinecap="round" strokeLinejoin="round" d="M13 7l5 5m0 0l-5 5m5-5H6" /></svg>
                </div>
                <div className="md:hidden flex justify-center"><svg className="w-5 h-5 text-t-accent/40" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}><path strokeLinecap="round" strokeLinejoin="round" d="M12 5v14m0 0l-5-5m5 5l5-5" /></svg></div>

                {/* Settlement */}
                <div className="flex-1 text-center px-3">
                  <div className="w-10 h-10 rounded-lg bg-t-accent/10 border border-t-accent/20 flex items-center justify-center mx-auto mb-2">
                    <svg className="w-5 h-5 text-t-accent" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}><path strokeLinecap="round" strokeLinejoin="round" d="M9 12.75L11.25 15 15 9.75M21 12a9 9 0 11-18 0 9 9 0 0118 0z" /></svg>
                  </div>
                  <div className="text-xs font-medium text-t-text mb-1">On-Chain Settlement</div>
                  <div className="text-2xs text-t-text-muted">Atomic settlement on-chain</div>
                  <div className="mt-2 inline-flex items-center gap-1 px-2 py-0.5 rounded bg-t-accent/10 whitespace-nowrap">
                    <div className="w-1 h-1 rounded-full bg-t-accent shrink-0" />
                    <span className="text-2xs font-mono text-t-accent">net balances only</span>
                  </div>
                </div>
              </div>
            </div>
          </motion.div>
        </div>
      </section>

      {/* ── Zama Benchmark ── */}
      <section id="benchmarks" className="py-16 md:py-32 bg-t-panel/30">
        <div className="max-w-landing mx-auto px-6">
          <motion.div
            className="text-center mb-16"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            <h2 className="font-display text-3xl md:text-5xl font-bold text-t-text mb-5">Faster Than Hardware That Doesn&rsquo;t Exist Yet</h2>
            <p className="text-xl text-t-text-secondary max-w-[680px] mx-auto leading-[1.8]">
              Zama &mdash; the leading FHE company ($1B valuation, $150M raised) &mdash; projects needing custom ASICs in 2028 to reach 100K TPS.
            </p>
          </motion.div>

          <motion.div
            className="max-w-[720px] mx-auto mb-16"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            <div className="glass rounded-xl overflow-hidden overflow-x-auto">
              <table className="w-full min-w-[480px]">
                <thead>
                  <tr className="border-b border-t-glass-border">
                    <th className="text-left text-sm font-mono text-t-text-muted px-3 md:px-6 py-3 md:py-4">Year</th>
                    <th className="text-left text-sm font-mono text-t-text-muted px-3 md:px-6 py-3 md:py-4">Hardware</th>
                    <th className="text-right text-sm font-mono text-t-text-muted px-3 md:px-6 py-3 md:py-4 whitespace-nowrap">Zama&rsquo;s TPS</th>
                    <th className="text-right text-sm font-mono text-t-accent px-3 md:px-6 py-3 md:py-4 whitespace-nowrap">Our TPS</th>
                  </tr>
                </thead>
                <tbody>
                  {[
                    { year: '2024', hw: 'GPU', zama: '10', ours: '\u2014' },
                    { year: '2025', hw: 'GPU', zama: '20', ours: '\u2014' },
                    { year: '2026', hw: 'GPU', zama: '1,000', ours: '29,000', highlight: true, note: 'today' },
                    { year: '2028', hw: 'ASIC', zama: '100,000', ours: '100,000+', highlight: true, note: 'roadmap' },
                  ].map((row) => (
                    <tr key={row.year} className={`border-b border-t-glass-border/50 ${row.highlight ? 'bg-t-accent/[0.04]' : ''}`}>
                      <td className="text-sm font-mono text-t-text px-3 md:px-6 py-3 md:py-4">{row.year}</td>
                      <td className="text-sm text-t-text-secondary px-3 md:px-6 py-3 md:py-4">{row.hw}</td>
                      <td className="text-right text-sm font-mono text-t-text-muted px-3 md:px-6 py-3 md:py-4">{row.zama}</td>
                      <td className="text-right text-sm font-mono font-bold px-3 md:px-6 py-3 md:py-4">
                        {row.highlight ? (
                          <span className="text-t-accent">{row.ours}{row.note && <span className="text-t-text-muted font-normal ml-1">({row.note})</span>}</span>
                        ) : (
                          <span className="text-t-text-muted">{row.ours}</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </motion.div>

          <motion.p
            className="text-center text-lg text-t-text-secondary max-w-[640px] mx-auto leading-[1.8]"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            The difference is approach, not hardware. Zama builds a <span className="text-t-text">general-purpose</span> encrypted VM.
            We built an <span className="text-t-accent font-semibold">application-specific</span> engine optimized for one task: order matching.
            When FHE ASICs ship, our engine gets even faster.
          </motion.p>
        </div>
      </section>

      {/* ── Simulation Results ── */}
      <SimulationResults />

      {/* ── Trust Problem ── */}
      <section className="py-16 md:py-32">
        <div className="max-w-landing mx-auto px-6">
          <motion.div
            className="text-center mb-16"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            <h2 className="font-display text-3xl md:text-5xl font-bold text-t-text mb-5">Every Exchange Has the Same Problem</h2>
            <p className="text-xl text-t-text-secondary max-w-[600px] mx-auto leading-[1.8]">
              DEXs handle $50B+ daily volume. Every one requires trusting the operator with your order data.
            </p>
          </motion.div>

          <motion.div
            className="max-w-[800px] mx-auto space-y-4 mb-16"
            variants={staggerContainer}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            {[
              {
                problem: 'Sequencers and operators see every order',
                solution: 'Orders are encrypted \u2014 the matching engine sees nothing',
              },
              {
                problem: 'Visible positions enable liquidation hunting',
                solution: 'Positions are ciphertext \u2014 no one can target your levels',
              },
              {
                problem: 'Open positions get copied, hunted, and front-run',
                solution: 'Position data never exists in plaintext',
              },
            ].map((row) => (
              <motion.div key={row.problem} variants={fadeUp} className="flex flex-col md:flex-row gap-3 md:gap-4">
                <div className="flex-1 glass rounded-xl p-5 border-l-2 border-t-red/30">
                  <div className="text-2xs font-mono text-t-red/60 uppercase tracking-[0.15em] mb-2">Vulnerability</div>
                  <div className="text-lg text-t-text">{row.problem}</div>
                </div>
                <div className="hidden md:flex items-center justify-center shrink-0 w-8">
                  <svg className="w-5 h-5 text-t-accent" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                    <path strokeLinecap="round" strokeLinejoin="round" d="M13 7l5 5m0 0l-5 5m5-5H6" />
                  </svg>
                </div>
                <div className="flex-1 glass rounded-xl p-5 border-l-2 border-t-accent/30">
                  <div className="text-2xs font-mono text-t-accent/60 uppercase tracking-[0.15em] mb-2">FHE Solution</div>
                  <div className="text-lg text-t-text">{row.solution}</div>
                </div>
              </motion.div>
            ))}
          </motion.div>

          <motion.p
            className="text-center text-lg text-t-text-secondary max-w-[580px] mx-auto leading-[1.8]"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            We&rsquo;re not competing with exchanges &mdash; we&rsquo;re adding the layer they&rsquo;re all missing.
            Same speed, same markets, <span className="text-t-accent font-semibold">zero trust in the operator</span>.
          </motion.p>
        </div>
      </section>

      {/* ── Privacy Spectrum ── */}
      <section className="py-16 md:py-32 border-t border-t-glass-border">
        <div className="max-w-landing mx-auto px-6">
          <motion.div
            className="text-center mb-16"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            <h2 className="font-display text-3xl md:text-5xl font-bold text-t-text mb-5">Not All &ldquo;Privacy&rdquo; Is Equal</h2>
            <p className="text-xl text-t-text-secondary max-w-[640px] mx-auto leading-[1.8]">
              Every competitor uses the word. They mean fundamentally different things.
            </p>
          </motion.div>

          <motion.div
            className="max-w-[820px] mx-auto mb-16"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            <div className="space-y-3">
              {[
                {
                  level: 'Level 1',
                  label: 'Hide Identity',
                  desc: 'Orders execute in plaintext on a public book. Privacy = anonymizing who placed the order.',
                  who: 'Omnibus wallets, agent accounts',
                  breaks: 'Volume drops or operator is subpoenaed',
                  color: 'text-t-red',
                  borderColor: 'border-t-red/20',
                  bgColor: 'bg-t-red/[0.03]',
                },
                {
                  level: 'Level 2',
                  label: 'Hide Data at Rest',
                  desc: 'Data encrypted in storage and transit. The operator sees everything in plaintext during execution.',
                  who: 'Most "private" DEXs, ZK-rollup sequencers',
                  breaks: 'The operator is the adversary (always true in crypto)',
                  color: 'text-t-yellow',
                  borderColor: 'border-t-yellow/20',
                  bgColor: 'bg-t-yellow/[0.03]',
                },
                {
                  level: 'Level 3',
                  label: 'Hide in Hardware',
                  desc: 'Data decrypted inside a hardware enclave (TEE). Software can\'t see it, but hardware attacks break it.',
                  who: 'TEE-based systems, SGX enclaves',
                  breaks: 'Hardware is compromised (Foreshadow, Plundervolt, AEPIC Leak \u2014 all real)',
                  color: 'text-t-yellow',
                  borderColor: 'border-t-yellow/20',
                  bgColor: 'bg-t-yellow/[0.03]',
                },
                {
                  level: 'Level 4',
                  label: 'Hide from Everyone',
                  desc: 'Data is never decrypted during computation. The operator mathematically cannot see it.',
                  who: 'Vantacube',
                  breaks: 'Lattice cryptography is fundamentally wrong (post-quantum secure)',
                  color: 'text-t-accent',
                  borderColor: 'border-t-accent/20',
                  bgColor: 'bg-t-accent/[0.04]',
                },
              ].map((tier) => (
                <motion.div key={tier.level} variants={fadeUp} className={`glass rounded-xl p-6 border-l-2 ${tier.borderColor} ${tier.bgColor}`}>
                  <div className="flex flex-col md:flex-row md:items-start gap-4">
                    <div className="shrink-0 w-24">
                      <div className={`text-2xs font-mono ${tier.color} uppercase tracking-[0.15em] mb-1`}>{tier.level}</div>
                      <div className={`text-lg font-semibold ${tier.color}`}>{tier.label}</div>
                    </div>
                    <div className="flex-1 space-y-1.5">
                      <div className="text-sm text-t-text">{tier.desc}</div>
                      <div className="text-xs text-t-text-muted">
                        <span className="text-t-text-muted/60">Who: </span>{tier.who}
                      </div>
                      <div className="text-xs text-t-text-muted">
                        <span className="text-t-text-muted/60">Breaks when: </span>{tier.breaks}
                      </div>
                    </div>
                  </div>
                </motion.div>
              ))}
            </div>
          </motion.div>

          <motion.p
            className="text-center text-lg text-t-text-secondary max-w-[580px] mx-auto leading-[1.8]"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            Levels 1&ndash;3 protect you from <span className="text-t-text">outsiders</span>.
            Level 4 protects you from <span className="text-t-accent font-semibold">everyone &mdash; including the operator</span>.
          </motion.p>
        </div>
      </section>

      {/* ── Competitive Comparison ── */}
      <section className="py-16 md:py-32 bg-t-panel/30">
        <div className="max-w-landing mx-auto px-6">
          <motion.div
            className="text-center mb-16"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            <h2 className="font-display text-3xl md:text-5xl font-bold text-t-text mb-5">How We Compare</h2>
            <p className="text-xl text-t-text-secondary max-w-[640px] mx-auto leading-[1.8]">
              Every project claims privacy. Here&rsquo;s what each one actually delivers.
            </p>
          </motion.div>

          <motion.div
            className="max-w-[900px] mx-auto"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            <div className="glass rounded-xl overflow-hidden overflow-x-auto">
              <table className="w-full min-w-[700px]">
                <thead>
                  <tr className="border-b border-t-glass-border">
                    <th className="text-left text-xs font-mono text-t-text-muted px-3 md:px-5 py-3 md:py-4 w-[140px]">Project</th>
                    <th className="text-left text-xs font-mono text-t-text-muted px-3 md:px-5 py-3 md:py-4">Approach</th>
                    <th className="text-center text-xs font-mono text-t-text-muted px-2 md:px-4 py-3 md:py-4 whitespace-nowrap">Encrypted Matching</th>
                    <th className="text-center text-xs font-mono text-t-text-muted px-2 md:px-4 py-3 md:py-4 whitespace-nowrap">Encrypted Perps</th>
                    <th className="text-center text-xs font-mono text-t-text-muted px-2 md:px-4 py-3 md:py-4">Throughput</th>
                  </tr>
                </thead>
                <tbody>
                  {[
                    { name: 'Vantacube', approach: 'FHE on GPU', matching: true, perps: true, tps: '29K TPS', highlight: true },
                    { name: 'Aster', approach: 'Hidden orders (plaintext matching)', matching: false, perps: false, tps: 'Undisclosed', highlight: false },
                    { name: 'Paradex', approach: 'ZK-rollup (plaintext sequencer)', matching: false, perps: false, tps: '~1K TPS', highlight: false },
                    { name: 'Perpl', approach: 'On-chain CLOB (all orders public)', matching: false, perps: false, tps: '~10K TPS', highlight: false },
                    { name: 'Silhouette', approach: 'Omnibus wallet (identity only)', matching: false, perps: false, tps: 'Near-native', highlight: false },
                    { name: 'Renegade', approach: 'MPC (2-party)', matching: true, perps: false, tps: '~100 TPS', highlight: false },
                    { name: 'GRVT', approach: 'Validium (operator sees all)', matching: false, perps: false, tps: 'Varies', highlight: false },
                    { name: 'Fhenix', approach: 'General FHE VM', matching: true, perps: false, tps: '~10 TPS', highlight: false },
                  ].map((row) => (
                    <tr key={row.name} className={`border-b border-t-glass-border/50 ${row.highlight ? 'bg-t-accent/[0.04]' : ''}`}>
                      <td className={`text-sm font-medium px-3 md:px-5 py-3 md:py-3.5 ${row.highlight ? 'text-t-accent' : 'text-t-text'}`}>{row.name}</td>
                      <td className="text-xs text-t-text-secondary px-3 md:px-5 py-3 md:py-3.5">{row.approach}</td>
                      <td className="text-center px-2 md:px-4 py-3 md:py-3.5">
                        {row.matching
                          ? <span className="text-t-accent text-sm">&#10003;</span>
                          : <span className="text-t-text-muted/40 text-sm">&mdash;</span>}
                      </td>
                      <td className="text-center px-2 md:px-4 py-3 md:py-3.5">
                        {row.perps
                          ? <span className="text-t-accent text-sm">&#10003;</span>
                          : <span className="text-t-text-muted/40 text-sm">&mdash;</span>}
                      </td>
                      <td className={`text-center text-xs font-mono px-2 md:px-4 py-3 md:py-3.5 ${row.highlight ? 'text-t-accent font-semibold' : 'text-t-text-muted'}`}>{row.tps}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </motion.div>
        </div>
      </section>

      {/* ── Institutional ── */}
      <section className="py-16 md:py-32 border-t border-t-glass-border">
        <div className="max-w-landing mx-auto px-6">
          <motion.div
            className="text-center mb-16"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            <h2 className="font-display text-3xl md:text-5xl font-bold text-t-text mb-5">The Institutional Privacy Gap</h2>
            <p className="text-xl text-t-text-secondary max-w-[640px] mx-auto leading-[1.8]">
              Dark pools handle 40&ndash;50% of U.S. equity volume because information leakage has quantifiable cost. On-chain markets have no equivalent &mdash; until now.
            </p>
          </motion.div>

          <motion.div
            className="grid md:grid-cols-2 gap-8 mb-16"
            variants={staggerContainer}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            {[
              {
                title: 'Institutions',
                pain: 'On-chain execution leaks strategy to competitors',
                solve: 'Encrypted batch matching \u2014 no operator sees your flow',
              },
              {
                title: 'Whales & Large Traders',
                pain: 'Every position is tracked and copy-traded',
                solve: 'Encrypted orders with per-user fill privacy',
              },
              {
                title: 'Market Makers',
                pain: 'Resting orders reveal depth and skew',
                solve: 'Encrypted CLOB with invisible resting orders',
              },
              {
                title: 'DAOs & Treasuries',
                pain: 'Large swaps signal to the entire market',
                solve: 'Batch privacy pool with settlement netting',
              },
            ].map((seg) => (
              <motion.div key={seg.title} variants={fadeUp} className="glass rounded-xl p-8">
                <div className="font-display text-xl font-semibold text-t-text mb-4">{seg.title}</div>
                <div className="flex items-baseline gap-3 mb-3">
                  <div className="w-1.5 h-1.5 rounded-full bg-t-red shrink-0 translate-y-[-1px]" />
                  <div className="text-sm text-t-text-secondary">{seg.pain}</div>
                </div>
                <div className="flex items-baseline gap-3">
                  <div className="w-1.5 h-1.5 rounded-full bg-t-accent shrink-0 translate-y-[-1px]" />
                  <div className="text-sm text-t-text">{seg.solve}</div>
                </div>
              </motion.div>
            ))}
          </motion.div>

          <motion.p
            className="text-center text-lg text-t-text-secondary max-w-[580px] mx-auto leading-[1.8]"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            Every privacy solution today relies on the operator choosing not to look &mdash; trusted sequencers, omnibus wallets, gated APIs.
            Vantacube makes looking <span className="text-t-accent font-semibold">mathematically impossible</span>.
          </motion.p>
        </div>
      </section>

      {/* ── $591M Validation ── */}
      <section className="py-24 border-t border-b border-t-glass-border">
        <div className="max-w-landing mx-auto px-6">
          <motion.div
            className="text-center"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            <h2 className="font-display text-3xl md:text-4xl font-bold text-t-text mb-8">$542M Says FHE Is Real</h2>
            <div className="flex flex-wrap items-center justify-center gap-x-8 gap-y-4 mb-8">
              {[
                { name: 'Cornami', amount: '$212M' },
                { name: 'Zama', amount: '$150M' },
                { name: 'Chain Reaction', amount: '$115M' },
                { name: 'Optalysys', amount: '$37M' },
                { name: 'Niobium', amount: '$28M' },
              ].map((company) => (
                <div key={company.name} className="flex items-center gap-2">
                  <span className="text-lg text-t-text font-medium">{company.name}</span>
                  <span className="text-sm font-mono text-t-text-muted">{company.amount}</span>
                </div>
              ))}
            </div>
            <p className="text-lg text-t-text-secondary max-w-[600px] mx-auto leading-[1.8]">
              The market already believes FHE is the next major cryptographic primitive.
              We&rsquo;re the only team that&rsquo;s shipped a working product.
            </p>
          </motion.div>
        </div>
      </section>

      {/* ── Beyond Trading ── */}
      <section className="py-16 md:py-32">
        <div className="max-w-landing mx-auto px-6">
          <motion.div
            className="text-center mb-16"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            <h2 className="font-display text-3xl md:text-5xl font-bold text-t-text mb-5">Same Engine, Larger Markets</h2>
            <p className="text-xl text-t-text-secondary max-w-[640px] mx-auto leading-[1.8]">
              Trading is the beachhead. The same encrypted comparison, settlement, and health-check primitives generalize to markets measured in trillions.
            </p>
          </motion.div>

          <motion.div
            className="grid md:grid-cols-3 gap-8 mb-16"
            variants={staggerContainer}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            {[
              {
                title: 'Private Stablecoin Payments',
                stat: '$33T',
                statLabel: 'stablecoin volume in 2025',
                desc: 'A $10M USDC transfer is indistinguishable on-chain from a $10 transfer. No amount, no counterparty, no frequency leaked.',
                status: 'ShieldedVault built',
              },
              {
                title: 'Encrypted Proof of Reserves',
                stat: '$170B+',
                statLabel: 'in stablecoin reserves',
                desc: 'Continuous solvency attestation without disclosing reserve breakdown. The verifier sees one bit: solvent or insolvent.',
                status: 'Primitive built',
              },
              {
                title: 'Encrypted Lending',
                stat: '$30B+',
                statLabel: 'DeFi lending TVL',
                desc: 'Collateral ratios and liquidation thresholds as ciphertext. Liquidation MEV eliminated by construction.',
                status: 'Health check primitive built',
              },
            ].map((item) => (
              <motion.div key={item.title} variants={fadeUp} className="glass rounded-xl p-8 hover:border-t-accent/20 transition-all relative overflow-hidden">
                <div className="absolute top-0 left-0 right-0 h-[2px] bg-gradient-to-r from-transparent via-t-accent/20 to-transparent" />
                <div className="font-display text-3xl font-bold text-t-accent mb-1">{item.stat}</div>
                <div className="text-xs text-t-text-muted mb-5">{item.statLabel}</div>
                <h3 className="font-display text-xl font-semibold text-t-text mb-3">{item.title}</h3>
                <p className="text-sm text-t-text-secondary leading-[1.7] mb-4">{item.desc}</p>
                <div className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-t-accent/10 border border-t-accent/15">
                  <div className="w-1.5 h-1.5 rounded-full bg-t-accent" />
                  <span className="text-2xs font-mono text-t-accent">{item.status}</span>
                </div>
              </motion.div>
            ))}
          </motion.div>

          <motion.p
            className="text-center text-lg text-t-text-secondary max-w-[600px] mx-auto leading-[1.8]"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            Every dollar being invested in FHE hardware ($542M and counting) makes our engine faster.
            We&rsquo;re the application layer that benefits from the infrastructure everyone else is building.
          </motion.p>
        </div>
      </section>

      {/* ── Final CTA ── */}
      <section className="py-16 md:py-32 relative overflow-hidden">
        <div className="absolute inset-0 pointer-events-none">
          <div className="absolute bottom-0 left-1/2 -translate-x-1/2 w-[600px] h-[300px] rounded-full bg-t-accent/[0.04] blur-[140px]" />
        </div>

        <motion.div
          className="relative z-10 max-w-landing mx-auto px-6 text-center"
          variants={fadeUp}
          initial="hidden"
          whileInView="visible"
          viewport={viewport}
        >
          <h2 className="font-display text-3xl md:text-5xl font-bold text-t-text mb-8">
            Trade Without Trusting Anyone
          </h2>
          <p className="text-xl text-t-text-secondary mb-12 max-w-[520px] mx-auto leading-[1.8]">
            Encrypted spot and perpetual trading. 2.6ms clearing on GPU. The operator never sees your orders. Settled on-chain.
          </p>
          <a
            href="https://t.me/BACON_BURG"
            target="_blank"
            rel="noopener noreferrer"
            className="inline-block px-10 py-4 bg-t-accent text-t-bg text-lg font-semibold rounded-lg hover:bg-t-accent-bright transition-colors glow-pulse"
          >
            Request Early Access
          </a>
        </motion.div>
      </section>

      {/* ── Footer ── */}
      <footer className="py-16 border-t border-t-glass-border">
        <div className="max-w-landing mx-auto px-6">
          <div className="flex flex-col md:flex-row items-center justify-between gap-6">
            {/* Logo */}
            <div className="flex items-center gap-2">
              <svg className="w-6 h-6" viewBox="0 0 32 32" fill="none">
                <defs>
                  <linearGradient id="vfg" x1="4" y1="4" x2="28" y2="28">
                    <stop offset="0%" stopColor="#ffffff"/>
                    <stop offset="100%" stopColor="#888898"/>
                  </linearGradient>
                </defs>
                <path d="M16 5L26 16L16 16Z" fill="url(#vfg)" opacity="0.85"/>
                <path d="M16 5L6 16L16 16Z" fill="url(#vfg)" opacity="0.55"/>
                <path d="M26 16L16 27L16 16Z" fill="url(#vfg)" opacity="0.65"/>
                <path d="M6 16L16 27L16 16Z" fill="url(#vfg)" opacity="0.35"/>
              </svg>
              <span className="text-lg font-bold text-t-text tracking-[0.08em] font-display-condensed uppercase">VANTACUBE</span>
            </div>

            {/* Links */}
            <div className="flex items-center gap-8">
              <a href="#features" className="text-sm text-t-text-muted hover:text-t-accent transition-colors">Features</a>
              <a href="#how-it-works" className="text-sm text-t-text-muted hover:text-t-accent transition-colors">How It Works</a>
              <a href="#benchmarks" className="text-sm text-t-text-muted hover:text-t-accent transition-colors">Benchmarks</a>
              <a href="#simulation" className="text-sm text-t-text-muted hover:text-t-accent transition-colors">Simulation</a>
              <a href="/vantacube/fhe.html" className="text-sm text-t-text-muted hover:text-t-accent transition-colors">What is FHE?</a>
            </div>

            {/* Socials */}
            <div className="flex items-center gap-5">
              <a href="https://github.com/cmyocyte" target="_blank" rel="noopener noreferrer" className="text-t-text-muted hover:text-t-accent transition-colors" title="GitHub">
                <svg className="w-5 h-5" fill="currentColor" viewBox="0 0 24 24"><path d="M12 0C5.37 0 0 5.37 0 12c0 5.31 3.435 9.795 8.205 11.385.6.105.825-.255.825-.57 0-.285-.015-1.23-.015-2.235-3.015.555-3.795-.735-4.035-1.41-.135-.345-.72-1.41-1.23-1.695-.42-.225-1.02-.78-.015-.795.945-.015 1.62.87 1.845 1.23 1.08 1.815 2.805 1.305 3.495.99.105-.78.42-1.305.765-1.605-2.67-.3-5.46-1.335-5.46-5.925 0-1.305.465-2.385 1.23-3.225-.12-.3-.54-1.53.12-3.18 0 0 1.005-.315 3.3 1.23.96-.27 1.98-.405 3-.405s2.04.135 3 .405c2.295-1.56 3.3-1.23 3.3-1.23.66 1.65.24 2.88.12 3.18.765.84 1.23 1.905 1.23 3.225 0 4.605-2.805 5.625-5.475 5.925.435.375.81 1.095.81 2.22 0 1.605-.015 2.895-.015 3.3 0 .315.225.69.825.57A12.02 12.02 0 0024 12c0-6.63-5.37-12-12-12z"/></svg>
              </a>
              <a href="https://x.com/vantacubexyz" target="_blank" rel="noopener noreferrer" className="text-t-text-muted hover:text-t-accent transition-colors" title="X / Twitter">
                <svg className="w-5 h-5" fill="currentColor" viewBox="0 0 24 24"><path d="M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-5.214-6.817L4.99 21.75H1.68l7.73-8.835L1.254 2.25H8.08l4.713 6.231zm-1.161 17.52h1.833L7.084 4.126H5.117z"/></svg>
              </a>
              <a href="https://t.me/BACON_BURG" target="_blank" rel="noopener noreferrer" className="text-t-text-muted hover:text-t-accent transition-colors" title="Telegram">
                <svg className="w-5 h-5" fill="currentColor" viewBox="0 0 24 24"><path d="M11.944 0A12 12 0 0 0 0 12a12 12 0 0 0 12 12 12 12 0 0 0 12-12A12 12 0 0 0 12 0a12 12 0 0 0-.056 0zm4.962 7.224c.1-.002.321.023.465.14a.506.506 0 0 1 .171.325c.016.093.036.306.02.472-.18 1.898-.962 6.502-1.36 8.627-.168.9-.499 1.201-.82 1.23-.696.065-1.225-.46-1.9-.902-1.056-.693-1.653-1.124-2.678-1.8-1.185-.78-.417-1.21.258-1.91.177-.184 3.247-2.977 3.307-3.23.007-.032.014-.15-.056-.212s-.174-.041-.249-.024c-.106.024-1.793 1.14-5.061 3.345-.48.33-.913.49-1.302.48-.428-.008-1.252-.241-1.865-.44-.752-.245-1.349-.374-1.297-.789.027-.216.325-.437.893-.663 3.498-1.524 5.83-2.529 6.998-3.014 3.332-1.386 4.025-1.627 4.476-1.635z"/></svg>
              </a>
            </div>
          </div>
        </div>
      </footer>

    </>
  );
}

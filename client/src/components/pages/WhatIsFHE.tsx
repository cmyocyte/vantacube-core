import { useEffect, useRef, useState } from 'react';
import { motion, type Variants } from 'framer-motion';

const fadeUp: Variants = {
  hidden: { opacity: 0, y: 30 },
  visible: { opacity: 1, y: 0, transition: { duration: 0.7, ease: 'easeOut' } },
};

const staggerContainer: Variants = {
  hidden: {},
  visible: { transition: { staggerChildren: 0.12 } },
};

const viewport = { once: true, amount: 0.1, margin: '0px 0px -50px 0px' };

// Animated cipher text for the glovebox demo
function AnimatedCipher({ text, encrypted }: { text: string; encrypted: boolean }) {
  const [display, setDisplay] = useState(text);
  const intervalRef = useRef<ReturnType<typeof setInterval>>();

  useEffect(() => {
    if (encrypted) {
      const hex = '0123456789abcdef';
      intervalRef.current = setInterval(() => {
        let r = '0x';
        for (let i = 0; i < 12; i++) r += hex[(Math.random() * 16) | 0];
        setDisplay(r);
      }, 150);
    } else {
      if (intervalRef.current) clearInterval(intervalRef.current);
      setDisplay(text);
    }
    return () => { if (intervalRef.current) clearInterval(intervalRef.current); };
  }, [encrypted, text]);

  return (
    <span className={`font-mono text-sm transition-colors duration-300 ${encrypted ? 'text-t-red' : 'text-t-accent'}`}>
      {display}
    </span>
  );
}

// Noise meter visualization
function NoiseMeter({ depth, maxDepth }: { depth: number; maxDepth: number }) {
  const pct = Math.min((depth / maxDepth) * 100, 100);
  const color = pct < 60 ? 'bg-t-accent' : pct < 85 ? 'bg-t-yellow' : 'bg-t-red';
  return (
    <div className="w-full">
      <div className="flex justify-between text-xs font-mono text-t-text-muted mb-1">
        <span>Noise: {depth}/{maxDepth} levels</span>
        <span>{pct < 85 ? 'Correct' : 'Garbled'}</span>
      </div>
      <div className="h-2 rounded-full bg-t-glass-border overflow-hidden">
        <motion.div
          className={`h-full rounded-full ${color}`}
          initial={{ width: 0 }}
          animate={{ width: `${pct}%` }}
          transition={{ duration: 0.8, ease: 'easeOut' }}
        />
      </div>
    </div>
  );
}

// Interactive SIMD slot visualization
function SimdSlots({ slotCount, highlightSlots }: { slotCount: number; highlightSlots: number[] }) {
  return (
    <div className="flex gap-[2px] flex-wrap">
      {Array.from({ length: slotCount }, (_, i) => (
        <div
          key={i}
          className={`w-3 h-6 rounded-sm transition-colors duration-300 ${
            highlightSlots.includes(i) ? 'bg-t-accent' : 'bg-t-glass-border'
          }`}
          title={highlightSlots.includes(i) ? `Slot ${i}: has data` : `Slot ${i}: empty`}
        />
      ))}
    </div>
  );
}

export function WhatIsFHE() {
  const [gloveboxOpen, setGloveboxOpen] = useState(false);
  const [noiseDepth, setNoiseDepth] = useState(0);
  const [activeSimdSlots, setActiveSimdSlots] = useState<number[]>([3, 7, 15, 42]);

  return (
    <>
      {/* ── Nav ── */}
      <nav className="fixed top-0 left-0 right-0 z-50 h-14 flex items-center px-6 bg-t-bg/80 backdrop-blur-glass border-b border-t-glass-border">
        <div className="flex items-center gap-3">
          <a href="/vantacube/" className="flex items-center gap-3 hover:opacity-80 transition-opacity">
            <svg className="w-7 h-7" viewBox="0 0 32 32" fill="none">
              <rect width="32" height="32" rx="8" fill="#0b0b10"/>
              <defs><linearGradient id="nav-g" x1="4" y1="4" x2="28" y2="28"><stop offset="0%" stopColor="#ffffff"/><stop offset="100%" stopColor="#a0a0b8"/></linearGradient></defs>
              <path d="M16 5L26 16L16 16Z" fill="url(#nav-g)" opacity="0.85"/>
              <path d="M16 5L6 16L16 16Z" fill="url(#nav-g)" opacity="0.55"/>
              <path d="M26 16L16 27L16 16Z" fill="url(#nav-g)" opacity="0.65"/>
              <path d="M6 16L16 27L16 16Z" fill="url(#nav-g)" opacity="0.35"/>
            </svg>
            <span className="font-display-condensed text-base tracking-[0.25em] uppercase text-t-text font-semibold">Vantacube</span>
          </a>
        </div>
        <div className="flex-1" />
        <div className="flex items-center gap-6">
          <a href="/vantacube/" className="text-sm text-t-text-muted hover:text-t-accent transition-colors">Home</a>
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
      <section className="pt-28 pb-16 md:pt-36 md:pb-24">
        <div className="max-w-[820px] mx-auto px-6 text-center">
          <motion.p
            className="font-mono text-[13px] tracking-[0.08em] text-t-text-secondary uppercase mb-6"
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            transition={{ duration: 0.6 }}
          >
            The Cryptography Behind Vantacube
          </motion.p>
          <motion.h1
            className="font-display text-[44px] md:text-[72px] font-extrabold text-t-text leading-[0.95] mb-8 tracking-[-0.03em]"
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.8, ease: [0.22, 1, 0.36, 1] }}
          >
            What Is Fully Homomorphic Encryption?
          </motion.h1>
          <motion.p
            className="text-xl md:text-2xl text-t-text-secondary max-w-[640px] mx-auto leading-[1.7]"
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.8, delay: 0.2 }}
          >
            FHE lets you compute on encrypted data without ever decrypting it.
            The result is encrypted too &mdash; only you can read it.
          </motion.p>
        </div>
      </section>

      {/* ── Section 1: The Glovebox ── */}
      <section className="py-16 md:py-24 border-t border-t-glass-border">
        <div className="max-w-[820px] mx-auto px-6">
          <motion.div variants={fadeUp} initial="hidden" whileInView="visible" viewport={viewport}>
            <h2 className="font-display text-3xl md:text-4xl font-bold text-t-text mb-6">The Locked Glovebox</h2>
            <p className="text-lg text-t-text-secondary leading-[1.8] mb-8">
              Imagine a locked glovebox. You put your data inside, lock it, and hand it to someone.
              They can reach through the gloves and <span className="text-t-text">manipulate your data</span> &mdash;
              add numbers, compare values, run computations &mdash; but they can never open the box.
              When they&rsquo;re done, they hand it back. Only you have the key.
            </p>
            <p className="text-lg text-t-text-secondary leading-[1.8] mb-10">
              That&rsquo;s FHE. The &ldquo;glovebox&rdquo; is a mathematical structure called a <span className="text-t-text">lattice</span>.
              The &ldquo;gloves&rdquo; are homomorphic operations &mdash; addition and multiplication that work on ciphertext
              exactly as they would on plaintext. The person wearing the gloves is our GPU matching engine.
            </p>
          </motion.div>

          {/* Interactive demo */}
          <motion.div
            className="glass rounded-xl p-6 md:p-8"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            <div className="flex items-center justify-between mb-6">
              <span className="text-sm font-mono text-t-text-muted uppercase tracking-widest">Interactive Demo</span>
              <button
                onClick={() => setGloveboxOpen(!gloveboxOpen)}
                className={`px-4 py-2 text-sm font-medium rounded-lg transition-all ${
                  gloveboxOpen
                    ? 'bg-t-accent text-t-bg'
                    : 'bg-t-glass-border text-t-text-secondary hover:text-t-text'
                }`}
              >
                {gloveboxOpen ? 'Encrypt Data' : 'Decrypt Data'}
              </button>
            </div>
            <div className="grid md:grid-cols-3 gap-4">
              <div className="bg-t-bg/50 rounded-lg p-4">
                <div className="text-xs text-t-text-muted mb-2">Your Order</div>
                <div className="space-y-2">
                  <div className="flex justify-between">
                    <span className="text-xs text-t-text-muted/60">price</span>
                    <AnimatedCipher text="$42.50" encrypted={!gloveboxOpen} />
                  </div>
                  <div className="flex justify-between">
                    <span className="text-xs text-t-text-muted/60">size</span>
                    <AnimatedCipher text="1,000" encrypted={!gloveboxOpen} />
                  </div>
                  <div className="flex justify-between">
                    <span className="text-xs text-t-text-muted/60">side</span>
                    <AnimatedCipher text="BUY" encrypted={!gloveboxOpen} />
                  </div>
                </div>
              </div>
              <div className="bg-t-bg/50 rounded-lg p-4 flex flex-col items-center justify-center">
                <div className={`w-12 h-12 rounded-lg border-2 flex items-center justify-center mb-2 transition-colors ${
                  gloveboxOpen ? 'border-t-accent/40 bg-t-accent/10' : 'border-t-red/40 bg-t-red/10'
                }`}>
                  <svg className={`w-6 h-6 ${gloveboxOpen ? 'text-t-accent' : 'text-t-red'}`} fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
                    {gloveboxOpen ? (
                      <path strokeLinecap="round" strokeLinejoin="round" d="M13.5 10.5V6.75a4.5 4.5 0 119 0v3.75M3.75 21.75h10.5a2.25 2.25 0 002.25-2.25v-6.75a2.25 2.25 0 00-2.25-2.25H3.75a2.25 2.25 0 00-2.25 2.25v6.75a2.25 2.25 0 002.25 2.25z" />
                    ) : (
                      <path strokeLinecap="round" strokeLinejoin="round" d="M16.5 10.5V6.75a4.5 4.5 0 10-9 0v3.75m-.75 11.25h10.5a2.25 2.25 0 002.25-2.25v-6.75a2.25 2.25 0 00-2.25-2.25H6.75a2.25 2.25 0 00-2.25 2.25v6.75a2.25 2.25 0 002.25 2.25z" />
                    )}
                  </svg>
                </div>
                <span className={`text-xs font-mono ${gloveboxOpen ? 'text-t-accent' : 'text-t-red'}`}>
                  {gloveboxOpen ? 'DECRYPTED' : 'ENCRYPTED'}
                </span>
              </div>
              <div className="bg-t-bg/50 rounded-lg p-4">
                <div className="text-xs text-t-text-muted mb-2">What the Server Sees</div>
                <div className="space-y-2">
                  <div className="flex justify-between">
                    <span className="text-xs text-t-text-muted/60">price</span>
                    <AnimatedCipher text="$42.50" encrypted={true} />
                  </div>
                  <div className="flex justify-between">
                    <span className="text-xs text-t-text-muted/60">size</span>
                    <AnimatedCipher text="1,000" encrypted={true} />
                  </div>
                  <div className="flex justify-between">
                    <span className="text-xs text-t-text-muted/60">side</span>
                    <AnimatedCipher text="BUY" encrypted={true} />
                  </div>
                </div>
              </div>
            </div>
            <p className="text-sm text-t-text-muted mt-4 text-center">
              The server <span className="text-t-text">always</span> sees encrypted data. Only you can toggle the view.
            </p>
          </motion.div>
        </div>
      </section>

      {/* ── Section 2: The Homomorphic Property ── */}
      <section className="py-16 md:py-24 bg-t-panel/30">
        <div className="max-w-[820px] mx-auto px-6">
          <motion.div variants={fadeUp} initial="hidden" whileInView="visible" viewport={viewport}>
            <h2 className="font-display text-3xl md:text-4xl font-bold text-t-text mb-6">The Key Property: Homomorphism</h2>
            <p className="text-lg text-t-text-secondary leading-[1.8] mb-10">
              &ldquo;Homomorphic&rdquo; means <span className="text-t-text">structure-preserving</span>.
              If you add two encrypted numbers, the result is the encryption of their sum.
              Multiply two encrypted numbers, the result is the encryption of their product.
              The math works the same on ciphertext as on plaintext.
            </p>
          </motion.div>

          <motion.div
            className="glass rounded-xl p-6 md:p-8 mb-10"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            <div className="space-y-6">
              {/* Addition */}
              <div>
                <div className="text-xs font-mono text-t-text-muted uppercase tracking-widest mb-3">Homomorphic Addition</div>
                <div className="flex flex-col md:flex-row items-center gap-3 md:gap-4">
                  <div className="bg-t-bg/50 rounded-lg px-4 py-3 text-center">
                    <div className="text-xs text-t-text-muted mb-1">Plaintext</div>
                    <div className="font-mono text-t-accent">7 + 3 = 10</div>
                  </div>
                  <div className="text-t-text-muted text-xl">=</div>
                  <div className="bg-t-bg/50 rounded-lg px-4 py-3 text-center flex-1">
                    <div className="text-xs text-t-text-muted mb-1">Ciphertext</div>
                    <div className="font-mono text-t-red text-sm">E(7) + E(3) = E(10)</div>
                  </div>
                </div>
              </div>

              {/* Multiplication */}
              <div>
                <div className="text-xs font-mono text-t-text-muted uppercase tracking-widest mb-3">Homomorphic Multiplication</div>
                <div className="flex flex-col md:flex-row items-center gap-3 md:gap-4">
                  <div className="bg-t-bg/50 rounded-lg px-4 py-3 text-center">
                    <div className="text-xs text-t-text-muted mb-1">Plaintext</div>
                    <div className="font-mono text-t-accent">5 &times; 4 = 20</div>
                  </div>
                  <div className="text-t-text-muted text-xl">=</div>
                  <div className="bg-t-bg/50 rounded-lg px-4 py-3 text-center flex-1">
                    <div className="text-xs text-t-text-muted mb-1">Ciphertext</div>
                    <div className="font-mono text-t-red text-sm">E(5) &times; E(4) = E(20)</div>
                  </div>
                </div>
              </div>

              {/* Comparison (what we do) */}
              <div className="border-t border-t-glass-border pt-6">
                <div className="text-xs font-mono text-t-accent uppercase tracking-widest mb-3">What Vantacube Does</div>
                <div className="flex flex-col md:flex-row items-center gap-3 md:gap-4">
                  <div className="bg-t-bg/50 rounded-lg px-4 py-3 text-center">
                    <div className="text-xs text-t-text-muted mb-1">Plaintext</div>
                    <div className="font-mono text-t-accent">bid &ge; ask?</div>
                  </div>
                  <div className="text-t-text-muted text-xl">=</div>
                  <div className="bg-t-bg/50 rounded-lg px-4 py-3 text-center flex-1">
                    <div className="text-xs text-t-text-muted mb-1">Ciphertext</div>
                    <div className="font-mono text-t-red text-sm">E(bid) &ge; E(ask) = E(yes/no)</div>
                  </div>
                </div>
                <p className="text-sm text-t-text-muted mt-3">
                  The matching engine compares encrypted bids to encrypted asks.
                  The result &mdash; whether orders cross &mdash; is also encrypted.
                  Only the crossing flag is revealed via threshold decryption.
                </p>
              </div>
            </div>
          </motion.div>

          <motion.p
            className="text-lg text-t-text-secondary leading-[1.8]"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            With addition and multiplication, you can express any computation.
            FHE is <span className="text-t-text">Turing-complete</span> on encrypted data.
            The catch? Every operation adds noise.
          </motion.p>
        </div>
      </section>

      {/* ── Section 3: Noise & Depth ── */}
      <section className="py-16 md:py-24">
        <div className="max-w-[820px] mx-auto px-6">
          <motion.div variants={fadeUp} initial="hidden" whileInView="visible" viewport={viewport}>
            <h2 className="font-display text-3xl md:text-4xl font-bold text-t-text mb-6">The Noise Problem</h2>
            <p className="text-lg text-t-text-secondary leading-[1.8] mb-6">
              FHE encryption works by hiding your data inside <span className="text-t-text">noise</span>.
              The encryption adds a small random error that makes the ciphertext indistinguishable from random.
              Every homomorphic operation &mdash; every addition or multiplication on ciphertext &mdash; adds more noise.
            </p>
            <p className="text-lg text-t-text-secondary leading-[1.8] mb-10">
              If the noise grows too large, it overwhelms the signal and the result becomes garbage.
              The number of operations you can perform before this happens is called the <span className="text-t-text">depth budget</span>.
            </p>
          </motion.div>

          {/* Interactive noise demo */}
          <motion.div
            className="glass rounded-xl p-6 md:p-8 mb-10"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            <div className="flex items-center justify-between mb-6">
              <span className="text-sm font-mono text-t-text-muted uppercase tracking-widest">Noise Budget</span>
              <button
                onClick={() => setNoiseDepth(0)}
                className="text-xs text-t-text-muted hover:text-t-accent transition-colors"
              >
                Reset
              </button>
            </div>

            <div className="space-y-4 mb-6">
              <NoiseMeter depth={noiseDepth} maxDepth={5} />
            </div>

            <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
              {[
                { label: 'Add', depth: 0, desc: 'Cheapest' },
                { label: 'Multiply', depth: 1, desc: 'Moderate cost' },
                { label: 'Compare', depth: 3, desc: 'Expensive' },
                { label: 'Deep Circuit', depth: 5, desc: 'Uses budget' },
              ].map((op) => (
                <button
                  key={op.label}
                  onClick={() => setNoiseDepth(Math.min(noiseDepth + op.depth, 6))}
                  className="bg-t-bg/50 rounded-lg p-3 text-center hover:bg-t-glass-hover transition-colors"
                >
                  <div className="text-sm font-medium text-t-text mb-1">{op.label}</div>
                  <div className="text-xs text-t-text-muted">{op.desc}</div>
                </button>
              ))}
            </div>

            <div className="mt-6 p-4 rounded-lg bg-t-bg/50">
              <div className="text-sm text-t-text-secondary leading-[1.7]">
                {noiseDepth === 0 && 'Fresh ciphertext. No operations performed yet. Full budget available.'}
                {noiseDepth > 0 && noiseDepth <= 4 && `Depth ${noiseDepth}/5 consumed. ${5 - noiseDepth} level${5 - noiseDepth === 1 ? '' : 's'} remaining. Result is still exact.`}
                {noiseDepth === 5 && 'Full depth consumed. A well-tuned FHE system uses exactly as much budget as the computation needs.'}
                {noiseDepth > 5 && 'Noise overflow! The result is garbled. This is why depth management matters.'}
              </div>
            </div>
          </motion.div>

          <motion.div
            className="glass rounded-xl p-6 md:p-8 border-l-2 border-t-accent/30"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            <div className="text-xs font-mono text-t-accent uppercase tracking-widest mb-3">Why This Matters for Trading</div>
            <p className="text-lg text-t-text-secondary leading-[1.8]">
              A matching engine needs to compare prices and compute fills &mdash; all on encrypted data.
              The art is designing the computation so it fits exactly within the noise budget.
              We use <span className="text-t-text">BFV with carefully chosen parameters</span> &mdash;
              our modulus chain is tuned to give exactly enough noise budget for matching, with zero headroom wasted.
            </p>
          </motion.div>
        </div>
      </section>

      {/* ── Section 4: SIMD Packing ── */}
      <section className="py-16 md:py-24 bg-t-panel/30">
        <div className="max-w-[820px] mx-auto px-6">
          <motion.div variants={fadeUp} initial="hidden" whileInView="visible" viewport={viewport}>
            <h2 className="font-display text-3xl md:text-4xl font-bold text-t-text mb-6">SIMD: Why We&rsquo;re Fast</h2>
            <p className="text-lg text-t-text-secondary leading-[1.8] mb-6">
              BFV ciphertexts aren&rsquo;t just single numbers. Each ciphertext contains
              <span className="text-t-text"> N/2 independent slots</span> &mdash; thousands of values packed into one.
              One FHE operation on the ciphertext applies to <span className="text-t-text">all slots simultaneously</span>.
            </p>
            <p className="text-lg text-t-text-secondary leading-[1.8] mb-10">
              This is called SIMD (Single Instruction, Multiple Data) packing.
              It&rsquo;s the same concept as GPU parallelism &mdash;
              one instruction, thousands of data points processed in parallel.
            </p>
          </motion.div>

          <motion.div
            className="glass rounded-xl p-6 md:p-8 mb-10"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            <div className="text-xs font-mono text-t-text-muted uppercase tracking-widest mb-4">SIMD Slots in a Single Ciphertext</div>

            <div className="mb-6">
              <SimdSlots slotCount={64} highlightSlots={activeSimdSlots} />
              <p className="text-xs text-t-text-muted mt-2">
                Showing 64 of thousands of slots. Highlighted slots contain order data.
                One <span className="text-t-text">add</span> operation updates all slots simultaneously.
              </p>
            </div>

            <div className="flex flex-wrap gap-2 mb-6">
              <button
                onClick={() => setActiveSimdSlots([3, 7, 15, 42])}
                className="px-3 py-1.5 text-xs rounded bg-t-bg/50 text-t-text-muted hover:text-t-text transition-colors"
              >
                Single Order (1 slot)
              </button>
              <button
                onClick={() => setActiveSimdSlots(Array.from({ length: 10 }, (_, i) => i * 5 + 2))}
                className="px-3 py-1.5 text-xs rounded bg-t-bg/50 text-t-text-muted hover:text-t-text transition-colors"
              >
                Market Maker Grid (10 slots)
              </button>
              <button
                onClick={() => setActiveSimdSlots(Array.from({ length: 50 }, (_, i) => i + 4))}
                className="px-3 py-1.5 text-xs rounded bg-t-bg/50 text-t-text-muted hover:text-t-text transition-colors"
              >
                Dense Book (50 slots)
              </button>
            </div>

            <div className="grid md:grid-cols-2 gap-4">
              <div className="bg-t-bg/50 rounded-lg p-4">
                <div className="text-xs font-mono text-t-text-muted mb-2">Without SIMD</div>
                <div className="text-sm text-t-text-secondary leading-[1.6]">
                  Many price levels &times; 1 comparison each = <span className="text-t-text">many FHE operations</span>
                </div>
              </div>
              <div className="bg-t-bg/50 rounded-lg p-4 border border-t-accent/20">
                <div className="text-xs font-mono text-t-accent mb-2">With SIMD</div>
                <div className="text-sm text-t-text-secondary leading-[1.6]">
                  All price levels packed into 1 ciphertext = <span className="text-t-accent font-semibold">1 FHE operation</span>
                </div>
              </div>
            </div>
          </motion.div>

          <motion.div
            className="glass rounded-xl p-6 md:p-8 border-l-2 border-t-accent/30"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            <div className="text-xs font-mono text-t-accent uppercase tracking-widest mb-3">Why SIMD Changes Everything</div>
            <p className="text-lg text-t-text-secondary leading-[1.8]">
              Our GPU clears the entire order book &mdash; aggregation, comparison,
              crossing detection &mdash; in <span className="text-t-accent font-semibold">single-digit milliseconds</span>.
              SIMD packing is what makes this possible. Without it, the same computation would take
              orders of magnitude longer.
            </p>
          </motion.div>
        </div>
      </section>

      {/* ── Section 5: BFV Scheme ── */}
      <section className="py-16 md:py-24">
        <div className="max-w-[820px] mx-auto px-6">
          <motion.div variants={fadeUp} initial="hidden" whileInView="visible" viewport={viewport}>
            <h2 className="font-display text-3xl md:text-4xl font-bold text-t-text mb-6">The BFV Scheme</h2>
            <p className="text-lg text-t-text-secondary leading-[1.8] mb-10">
              We use the <span className="text-t-text">Brakerski/Fan-Vercauteren (BFV)</span> encryption scheme,
              one of the three major FHE schemes alongside CKKS and TFHE.
              BFV operates on <span className="text-t-text">exact integers</span> &mdash;
              perfect for order matching where you need precise comparisons, not approximate arithmetic.
            </p>
          </motion.div>

          <motion.div
            className="glass rounded-xl overflow-hidden mb-10"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            <table className="w-full">
              <thead>
                <tr className="border-b border-t-glass-border">
                  <th className="text-left text-xs font-mono text-t-text-muted px-4 md:px-6 py-3">Scheme</th>
                  <th className="text-left text-xs font-mono text-t-text-muted px-4 md:px-6 py-3">Data Type</th>
                  <th className="text-left text-xs font-mono text-t-text-muted px-4 md:px-6 py-3">Best For</th>
                  <th className="text-center text-xs font-mono text-t-text-muted px-4 md:px-6 py-3">Exact?</th>
                </tr>
              </thead>
              <tbody>
                {[
                  { name: 'BFV', data: 'Integers', best: 'Comparisons, exact arithmetic', exact: true, highlight: true },
                  { name: 'CKKS', data: 'Approx. reals', best: 'ML inference, statistics', exact: false, highlight: false },
                  { name: 'TFHE', data: 'Bits / small ints', best: 'Boolean circuits, bitwise ops', exact: true, highlight: false },
                ].map((row) => (
                  <tr key={row.name} className={`border-b border-t-glass-border/50 ${row.highlight ? 'bg-t-accent/[0.04]' : ''}`}>
                    <td className={`text-sm font-medium px-4 md:px-6 py-3 ${row.highlight ? 'text-t-accent' : 'text-t-text'}`}>{row.name}</td>
                    <td className="text-sm text-t-text-secondary px-4 md:px-6 py-3">{row.data}</td>
                    <td className="text-sm text-t-text-secondary px-4 md:px-6 py-3">{row.best}</td>
                    <td className="text-center text-sm px-4 md:px-6 py-3">
                      {row.exact ? <span className="text-t-accent">&#10003;</span> : <span className="text-t-text-muted/40">&mdash;</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </motion.div>

          <motion.div
            className="grid md:grid-cols-2 gap-6"
            variants={staggerContainer}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            <motion.div variants={fadeUp} className="glass rounded-xl p-6">
              <h3 className="text-lg font-semibold text-t-text mb-3">Key Parameters</h3>
              <div className="space-y-3 text-sm text-t-text-secondary leading-[1.7]">
                <p>
                  <span className="text-t-text">Ring dimension (N)</span> &mdash; controls security level and SIMD slot count.
                  Larger N = more security and more parallelism, but bigger ciphertexts.
                </p>
                <p>
                  <span className="text-t-text">Plaintext modulus (p)</span> &mdash; sets the range of values you can represent.
                  Must be large enough for prices and volumes without overflow.
                </p>
                <p>
                  <span className="text-t-text">Modulus chain (Q)</span> &mdash; a product of co-prime moduli.
                  Each multiplication consumes one modulus. The number of moduli determines depth budget.
                </p>
              </div>
            </motion.div>

            <motion.div variants={fadeUp} className="glass rounded-xl p-6">
              <h3 className="text-lg font-semibold text-t-text mb-3">Why BFV for Trading?</h3>
              <div className="space-y-3 text-sm text-t-text-secondary leading-[1.7]">
                <p>
                  <span className="text-t-text">Exact arithmetic</span> &mdash; order matching needs precise comparisons.
                  CKKS is approximate, TFHE is bit-by-bit. BFV gives exact integer operations on packed vectors.
                </p>
                <p>
                  <span className="text-t-text">SIMD packing</span> &mdash; BFV naturally packs N/2 values into each ciphertext,
                  letting us process the entire order book in parallel.
                </p>
                <p>
                  <span className="text-t-text">GPU-friendly</span> &mdash; BFV&rsquo;s polynomial operations map naturally to GPU parallelism
                  via NTT (Number Theoretic Transform).
                </p>
              </div>
            </motion.div>
          </motion.div>
        </div>
      </section>

      {/* ── Section 6: Post-Quantum ── */}
      <section className="py-16 md:py-24 bg-t-panel/30">
        <div className="max-w-[820px] mx-auto px-6">
          <motion.div variants={fadeUp} initial="hidden" whileInView="visible" viewport={viewport}>
            <h2 className="font-display text-3xl md:text-4xl font-bold text-t-text mb-6">Post-Quantum Security</h2>
            <p className="text-lg text-t-text-secondary leading-[1.8] mb-10">
              FHE security is based on the <span className="text-t-text">Ring Learning With Errors (RLWE)</span> problem &mdash;
              a lattice problem with no known efficient quantum algorithm.
              This is the same mathematical foundation that NIST chose for post-quantum cryptography standards.
            </p>
          </motion.div>

          <motion.div
            className="grid md:grid-cols-2 gap-6 mb-10"
            variants={staggerContainer}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            <motion.div variants={fadeUp} className="glass rounded-xl p-6 border-l-2 border-t-red/30">
              <div className="text-xs font-mono text-t-red uppercase tracking-widest mb-3">Quantum-Vulnerable</div>
              <div className="space-y-3">
                {[
                  { name: 'RSA', status: 'Broken by Shor\'s algorithm' },
                  { name: 'ECDSA', status: 'Broken by Shor\'s algorithm' },
                  { name: 'DH Key Exchange', status: 'Broken by Shor\'s algorithm' },
                ].map((item) => (
                  <div key={item.name} className="flex items-center gap-3">
                    <span className="text-t-red text-sm">&#10007;</span>
                    <div>
                      <div className="text-sm font-medium text-t-text">{item.name}</div>
                      <div className="text-xs text-t-text-muted">{item.status}</div>
                    </div>
                  </div>
                ))}
              </div>
            </motion.div>

            <motion.div variants={fadeUp} className="glass rounded-xl p-6 border-l-2 border-t-accent/30">
              <div className="text-xs font-mono text-t-accent uppercase tracking-widest mb-3">Quantum-Safe</div>
              <div className="space-y-3">
                {[
                  { name: 'RLWE / Lattice', status: 'No known quantum attack (BFV, CKKS, TFHE)' },
                  { name: 'ML-KEM (Kyber)', status: 'NIST PQC standard (lattice-based)' },
                  { name: 'ML-DSA (Dilithium)', status: 'NIST PQC standard (lattice-based)' },
                ].map((item) => (
                  <div key={item.name} className="flex items-center gap-3">
                    <span className="text-t-accent text-sm">&#10003;</span>
                    <div>
                      <div className="text-sm font-medium text-t-text">{item.name}</div>
                      <div className="text-xs text-t-text-muted">{item.status}</div>
                    </div>
                  </div>
                ))}
              </div>
            </motion.div>
          </motion.div>

          <motion.p
            className="text-lg text-t-text-secondary leading-[1.8]"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            Every blockchain today uses ECDSA for signatures &mdash; which a sufficiently powerful quantum computer
            could break. FHE is built on the same lattice mathematics that will <span className="text-t-text">replace</span> ECDSA.
            Your encrypted orders are safe against both classical and quantum adversaries.
          </motion.p>
        </div>
      </section>

      {/* ── Section 7: How Vantacube Uses FHE ── */}
      <section className="py-16 md:py-24">
        <div className="max-w-[820px] mx-auto px-6">
          <motion.div variants={fadeUp} initial="hidden" whileInView="visible" viewport={viewport}>
            <h2 className="font-display text-3xl md:text-4xl font-bold text-t-text mb-6">How Vantacube Uses FHE</h2>
            <p className="text-lg text-t-text-secondary leading-[1.8] mb-10">
              Most FHE projects build general-purpose encrypted virtual machines.
              They&rsquo;re slow because general computation needs deep circuits.
              We do one thing: <span className="text-t-text">match orders</span>.
              And we&rsquo;ve optimized every operation in the pipeline for that single task.
            </p>
          </motion.div>

          <motion.div
            className="space-y-4 mb-10"
            variants={staggerContainer}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            {[
              {
                step: '01',
                title: 'Client Encrypts',
                desc: 'Your browser encrypts your order using the BFV public key. The ciphertext is a polynomial ring element \u2014 opaque to anyone without the secret key. The server receives this blob and cannot determine your price, size, or strategy.',
                time: 'Sub-millisecond',
              },
              {
                step: '02',
                title: 'Order Insertion',
                desc: 'The server adds your encrypted order to the order book using homomorphic addition. SIMD packing means each ciphertext holds the entire price range \u2014 one add updates all price levels at once.',
                time: 'Negligible depth',
              },
              {
                step: '03',
                title: 'Aggregation',
                desc: 'The GPU computes cumulative volume across all price levels using encrypted rotate-and-add operations. This is the FHE equivalent of a running total across the book.',
                time: 'Milliseconds',
              },
              {
                step: '04',
                title: 'Encrypted Comparison',
                desc: 'At each price point, the GPU compares cumulative buy volume to cumulative sell volume using polynomial evaluation \u2014 entirely on encrypted data. The result is an encrypted yes/no flag at each price level.',
                time: 'Milliseconds',
              },
              {
                step: '05',
                title: 'Threshold Reveal',
                desc: 'The encrypted crossing flags are decrypted via threshold decryption \u2014 multiple nodes each produce a partial decryption, and the combined result reveals only the crossing point. No individual node ever sees the full secret key.',
                time: 'Sub-millisecond',
              },
            ].map((item) => (
              <motion.div key={item.step} variants={fadeUp} className="glass rounded-xl p-6 flex gap-5">
                <div className="shrink-0">
                  <div className="w-10 h-10 rounded-lg bg-t-accent/10 border border-t-accent/20 flex items-center justify-center">
                    <span className="text-sm font-mono text-t-accent">{item.step}</span>
                  </div>
                </div>
                <div className="flex-1">
                  <div className="flex items-baseline gap-3 mb-2">
                    <h3 className="text-lg font-semibold text-t-text">{item.title}</h3>
                    <span className="text-xs font-mono text-t-text-muted">{item.time}</span>
                  </div>
                  <p className="text-sm text-t-text-secondary leading-[1.7]">{item.desc}</p>
                </div>
              </motion.div>
            ))}
          </motion.div>

          <motion.div
            className="glass rounded-xl p-6 md:p-8 text-center"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            <div className="font-display text-4xl font-bold text-t-accent mb-2">Single-digit ms</div>
            <div className="text-lg text-t-text mb-2">Total Clearing Time</div>
            <div className="text-sm text-t-text-muted">
              Full order book &times; buy and sell sides &times; aggregation + comparison.
              All encrypted. On a single GPU.
            </div>
          </motion.div>
        </div>
      </section>

      {/* ── Section 8: Deep Dive ── */}
      <section className="py-16 md:py-24 bg-t-panel/30">
        <div className="max-w-[820px] mx-auto px-6">
          <motion.div
            className="text-center"
            variants={fadeUp}
            initial="hidden"
            whileInView="visible"
            viewport={viewport}
          >
            <h2 className="font-display text-3xl md:text-4xl font-bold text-t-text mb-6">Go Deeper</h2>
            <p className="text-lg text-t-text-secondary max-w-[580px] mx-auto leading-[1.8] mb-10">
              This page covers the concepts. For the full mathematics &mdash; polynomial rings,
              NTT transforms, noise analysis, and security proofs &mdash; these resources go all the way down.
            </p>

            <div className="grid md:grid-cols-2 gap-6 max-w-[640px] mx-auto">
              <a
                href="https://arxiv.org/abs/2503.05136"
                target="_blank"
                rel="noopener noreferrer"
                className="glass rounded-xl p-6 hover:border-t-accent/20 transition-all group text-left"
              >
                <div className="text-xs font-mono text-t-accent uppercase tracking-widest mb-3">Textbook</div>
                <h3 className="text-lg font-semibold text-t-text mb-2 group-hover:text-t-accent transition-colors">
                  The Beginner&rsquo;s Textbook for FHE
                </h3>
                <p className="text-sm text-t-text-secondary leading-[1.6]">
                  By Ronny Ko. 258 pages covering modular arithmetic, lattices, RLWE, BFV, TFHE, and CKKS from first principles.
                </p>
                <div className="text-xs font-mono text-t-text-muted mt-3">arxiv.org/abs/2503.05136</div>
              </a>

              <a
                href="https://eprint.iacr.org/2012/144"
                target="_blank"
                rel="noopener noreferrer"
                className="glass rounded-xl p-6 hover:border-t-accent/20 transition-all group text-left"
              >
                <div className="text-xs font-mono text-t-accent uppercase tracking-widest mb-3">Original Paper</div>
                <h3 className="text-lg font-semibold text-t-text mb-2 group-hover:text-t-accent transition-colors">
                  Somewhat Practical FHE
                </h3>
                <p className="text-sm text-t-text-secondary leading-[1.6]">
                  Fan &amp; Vercauteren, 2012. The original BFV paper that defines the encryption scheme we use.
                </p>
                <div className="text-xs font-mono text-t-text-muted mt-3">eprint.iacr.org/2012/144</div>
              </a>
            </div>
          </motion.div>
        </div>
      </section>

      {/* ── CTA ── */}
      <section className="py-16 md:py-24 relative overflow-hidden">
        <div className="absolute inset-0 pointer-events-none">
          <div className="absolute bottom-0 left-1/2 -translate-x-1/2 w-[600px] h-[300px] rounded-full bg-t-accent/[0.04] blur-[140px]" />
        </div>
        <motion.div
          className="relative z-10 max-w-[820px] mx-auto px-6 text-center"
          variants={fadeUp}
          initial="hidden"
          whileInView="visible"
          viewport={viewport}
        >
          <h2 className="font-display text-3xl md:text-4xl font-bold text-t-text mb-6">
            See It In Action
          </h2>
          <p className="text-xl text-t-text-secondary mb-10 max-w-[520px] mx-auto leading-[1.8]">
            FHE isn&rsquo;t theoretical. Our matching engine processes over 100,000 encrypted orders per second on commodity GPU hardware.
          </p>
          <div className="flex flex-col sm:flex-row items-center justify-center gap-4">
            <a
              href="https://t.me/BACON_BURG"
              target="_blank"
              rel="noopener noreferrer"
              className="px-8 py-3.5 bg-t-accent text-t-bg text-lg font-semibold rounded-lg hover:bg-t-accent-bright transition-colors"
            >
              Request Early Access
            </a>
            <a
              href="/vantacube/#benchmarks"
              className="px-8 py-3.5 text-lg font-medium text-t-text-secondary rounded-lg glass-border hover:text-t-text hover:bg-t-glass-hover transition-all"
            >
              See the Benchmarks
            </a>
          </div>
        </motion.div>
      </section>

      {/* ── Footer ── */}
      <footer className="py-12 border-t border-t-glass-border">
        <div className="max-w-[820px] mx-auto px-6">
          <div className="flex flex-col md:flex-row items-center justify-between gap-6">
            <a href="/vantacube/" className="flex items-center gap-2 hover:opacity-80 transition-opacity">
              <svg className="w-6 h-6" viewBox="0 0 32 32" fill="none">
                <defs>
                  <linearGradient id="vfg2" x1="4" y1="4" x2="28" y2="28">
                    <stop offset="0%" stopColor="#ffffff"/>
                    <stop offset="100%" stopColor="#888898"/>
                  </linearGradient>
                </defs>
                <path d="M16 5L26 16L16 16Z" fill="url(#vfg2)" opacity="0.85"/>
                <path d="M16 5L6 16L16 16Z" fill="url(#vfg2)" opacity="0.55"/>
                <path d="M26 16L16 27L16 16Z" fill="url(#vfg2)" opacity="0.65"/>
                <path d="M6 16L16 27L16 16Z" fill="url(#vfg2)" opacity="0.35"/>
              </svg>
              <span className="text-lg font-bold text-t-text tracking-[0.08em] font-display-condensed uppercase">VANTACUBE</span>
            </a>
            <div className="flex items-center gap-8">
              <a href="/vantacube/" className="text-sm text-t-text-muted hover:text-t-accent transition-colors">Home</a>
              <a href="/vantacube/#features" className="text-sm text-t-text-muted hover:text-t-accent transition-colors">Features</a>
              <a href="/vantacube/#benchmarks" className="text-sm text-t-text-muted hover:text-t-accent transition-colors">Benchmarks</a>
            </div>
          </div>
        </div>
      </footer>
    </>
  );
}

# 10x Throughput: 14K → 140K Encrypted TPS

**Date:** March 2026
**Target:** 140,000 individual encrypted orders/sec on a 100Gbps datacenter link
**Current:** ~14,000 orders/sec (N=16384, seeded 0.9MB payloads, 100Gbps)
**System:** GH200 (96GB HBM3, 72 ARM Neoverse cores), HEonGPU 1.1

---

## 1. The Problem

At 100Gbps, throughput is determined by a single equation:

```
TPS = link_speed / (payload_size × 8)

Current:  100 × 10⁹ / (917,504 × 8) = 13,888 orders/sec
Target:   140,000 orders/sec
Required: 100 × 10⁹ / (140,000 × 8) = 89,286 bytes ≈ 89KB per order
```

We need to shrink the payload from 900KB to ~89KB. That's a 10.1x reduction.

No single optimization does this. Five layers stack multiplicatively.

---

## 2. The 10x Stack

### 2.1 Full Path (N=8192 succeeds)

| Layer | Optimization | Payload | Factor | Cumulative TPS |
|-------|-------------|---------|--------|----------------|
| 0 | Baseline (N=16384, seeded) | 900 KB | 1x | 13,888 (@ 100Gbps) |
| 1 | **N=8192 ring dimension** | 384 KB | 2.3x | 32,552 |
| 2 | **Bit-packed wire format** | 190 KB | 2.0x | 65,789 |
| 3 | **GPU bit unpacking** | 190 KB | 1x (latency) | 65,789 |
| 4 | **Light client batching (2/CT)** | 95 KB eff. | 2x | 131,579 |

Layers 1+2+4 on a single 100Gbps link = **131K effective TPS**. Exceeds 140K target when MMs co-locate (InfiniBand, compute-limited not network-limited).

### 2.2 Fallback Path (N=8192 fails - N=16384 stays)

Layers 2-4 are **independent of N=8192**. Bit-packing, GPU unpacking, and client batching all work at N=16384:

```
N=16384 bit-packed payload:
  Moduli: [60, 40, 40, 40, 40, 40, 60] = 320 bits
  Seeded, 1 polynomial, 7 moduli, bit-packed:
    60-bit: 16384 × 60 / 8 = 122,880 bytes
    40-bit: 16384 × 40 / 8 = 81,920 bytes
    Total: 2 × 122,880 + 5 × 81,920 = 655,360 bytes ≈ 640KB
```

| Layer | Optimization | Payload | Factor | Cumulative TPS |
|-------|-------------|---------|--------|----------------|
| 0 | Baseline (N=16384, seeded, u64) | 900 KB | 1x | 13,888 (@ 100Gbps) |
| 2 | **Bit-packed wire format** | 640 KB | 1.4x | 19,531 |
| 3 | **GPU bit unpacking** | 640 KB | 1x (latency) | 19,531 |
| 4 | **Light client batching (2/CT)** | 320 KB eff. | 2x | 39,063 |
| 4b | **Light client batching (3/CT)** | 213 KB eff. | 3x | 58,594 |

The bit-packing factor is smaller at N=16384 because the moduli are wider (40-60 bits vs 30-35 bits) - less waste per coefficient. N=8192 has narrower moduli, so bit-packing saves proportionally more.

### 2.3 Co-Located Market Makers (Both Paths)

MMs in the same datacenter as the coprocessor connect via InfiniBand (400Gbps). Network is irrelevant - the bottleneck is GPU compute. With tree-reduction batch add:

| Config | MM Grid (50 orders/CT) | Effective TPS | Bottleneck |
|--------|----------------------|--------------|-----------|
| N=16384, current | 2 CTs × 900KB = 1.8MB | 208,000+ | GPU batch add |
| N=16384, bit-packed | 2 CTs × 640KB = 1.3MB | 208,000+ | GPU batch add |
| N=8192, bit-packed | 2 CTs × 190KB = 380KB | 480,000+ | GPU batch add |

Co-located MMs don't care about payload size - they have 400Gbps. They care about clearing cycle time.

### 2.4 Summary: Both Paths

```
                               N=8192 succeeds    N=8192 fails
                               ───────────────    ────────────
100Gbps, individual:           65,789 TPS         19,531 TPS
100Gbps, light batch (2/CT):   131,579 TPS        39,063 TPS
100Gbps, light batch (3/CT):   197,368 TPS        58,594 TPS
Co-located MM (50/CT):         480,000+ TPS       208,000+ TPS
```

**Even if N=8192 completely fails, we reach 39-59K TPS for retail and 208K+ for co-located MMs.** That's a 3-4x improvement for retail and already exceeds Hyperliquid for MMs - with zero risk. The bit-packed wire format, GPU unpack kernel, and client batching are all guaranteed wins regardless of parameter choice.

---

## 3. Layer 1: N=8192 Ring Dimension

### 3.1 Why It Works

The current clearing pipeline consumes exactly depth 5:

```
Operation                          Multiplicative Depth
──────────────────────────────────────────────────────────
Prefix sum (7 rotate+add rounds)   0  (additive only)
Suffix sum (7 rotate+add rounds)   0  (additive only)
BSGS comparison (degree 30, k=16)  5  (polynomial evaluation)
──────────────────────────────────────────────────────────
Total consumed:                     5
```

Current context uses depth 6 (7 moduli) - one level of headroom we don't use.
Depth 5 requires 6 moduli. At N=8192 with 6 moduli:

```
Proposed modulus chain: [35, 30, 30, 30, 30, 35] = 190 bits total

Security check (HE Standard, Table 1):
  N=8192, log₂(q) = 190 ≤ 218  →  128-bit secure  ✓

SIMD slots: N/2 = 4,096  →  supports up to 4,096 price buckets  ✓

Plaintext modulus: p = 786,433 (unchanged)
```

### 3.2 Payload Reduction

```
Current (N=16384, 7 moduli, seeded):
  1 polynomial × 16,384 coefficients × 7 moduli × 8 bytes = 917,504 bytes ≈ 900KB

Proposed (N=8192, 6 moduli, seeded):
  1 polynomial × 8,192 coefficients × 6 moduli × 8 bytes = 393,216 bytes ≈ 384KB
```

**2.3x reduction.** Every other parameter (p, bucket count, BSGS accuracy) stays the same.

### 3.3 Risk: Noise Budget

Smaller N means tighter noise margins. The BSGS comparison evaluates a degree-30 polynomial - each multiplication consumes one noise level. At N=8192 with 190-bit modulus:

```
Available noise budget: ~190 bits
Scaling chain consumption: 35 + 30×4 + 35 = 190 bits (all consumed by depth 5)
Remaining after scaling: 0 bits of safety margin

Compare with current:
Available: ~320 bits
Consumed: 60 + 40×5 + 60 = 320 bits
Remaining: 0 bits
```

Both parameter sets consume their full budget. The question is whether the smaller moduli (30-bit vs 40-bit) leave enough precision for correct BSGS evaluation. This must be experimentally validated.

### 3.4 Risk: Galois Key Size

Galois keys at N=8192 are smaller (proportional to N × |Q|²), which reduces GPU memory pressure. Current Galois keys at N=16384 consume significant VRAM - N=8192 would use ~4x less.

### 3.5 GPU Experiment Protocol

```
1. Create BfvContext with BfvParams::custom(8192, 786433, &[35,30,30,30,30,35])
2. Generate keys (SK, PK, Galois, Relin)
3. Encrypt a known 128-bucket bid/ask distribution
4. Run full clearing pipeline: prefix_sum + suffix_sum + ge_bsgs
5. Decrypt and verify crossing point matches plaintext expectation
6. Sweep: vary crossing price diff from 1 to 15 - must be 100% accurate
7. Measure: clearing time, noise after comparison, GPU memory usage
8. Stress: 1000 random order distributions - verify zero mismatches
```

**Pass criteria:** 100% BSGS accuracy for |diff| ≤ 15 across 1000 random distributions.

**Estimated GPU experiment time:** 4-8 hours on GH200 (including keygen, test suite, parameter sweep).

---

## 4. Layer 2: Bit-Packed Wire Format

### 4.1 Why We're Wasting 50% of Bandwidth

Each BFV coefficient is stored as a 64-bit u64 on the wire. But the actual moduli are 30-35 bits:

```
Modulus chain: [35, 30, 30, 30, 30, 35] = 190 bits

Full u64 per coefficient:   6 moduli × 64 bits = 384 bits per coefficient-tuple
Bit-packed:                 6 moduli × actual  = 190 bits per coefficient-tuple

Waste: (384 - 190) / 384 = 50.5%
```

The fhe crate's protobuf format already bit-packs. We were planning to REMOVE bit-packing in the "native wire format" (Section 13.5 of PIPELINE_BOTTLENECK_ANALYSIS.md) because unpacking on CPU costs 2.5ms. Layer 3 solves this - unpack on GPU instead.

### 4.2 Bit-Packed Seeded Wire Format (BV3P)

```
WIRE FORMAT BV3P (bit-packed seeded):
  [4B magic "BV3P"]
  [2B N (LE)]                     // 8192
  [1B Q]                          // 6
  [1B side]                       // 0=bid, 1=ask
  [Q × 1B bit_widths]             // [35, 30, 30, 30, 30, 35]
  [32B seed]                      // c1 reconstruction seed
  [packed_c0: ceil(N×Σbits/8) B]  // bit-packed c0 coefficients
  [32B commitment]                // optional V3 commitment

Sizes:
  Header:   4 + 2 + 1 + 1 + 6 = 14 bytes
  Seed:     32 bytes
  c0 data:  ceil(8192 × 190 / 8) = 194,560 bytes
  Commit:   32 bytes
  ─────────────────────────────────────────
  Total:    194,638 bytes ≈ 190KB
```

### 4.3 Payload Comparison

| Format | N | Moduli | Seeded | Packed | Size | TPS @ 100Gbps |
|--------|---|--------|--------|--------|------|---------------|
| Current V2 | 16384 | 7 | No | No | 1,835 KB | 6,811 |
| Current seeded | 16384 | 7 | Yes | No | 918 KB | 13,617 |
| N=8192 seeded | 8192 | 6 | Yes | No | 384 KB | 32,552 |
| **N=8192 seeded packed** | **8192** | **6** | **Yes** | **Yes** | **190 KB** | **65,789** |

---

## 5. Layer 3: GPU Bit Unpacking

### 5.1 The Tradeoff

Bit-packing saves 50% bandwidth but creates a CPU bottleneck:

```
CURRENT BRIDGE (CPU unpack):
  Receive 190KB → [CPU: unpack bits, 2.5ms] → 384KB u64 → [cudaMemcpy, 200μs] → [GPU NTT, 1ms]
  Total: ~3.7ms per order

WITH GPU UNPACK:
  Receive 190KB → [cudaMemcpy packed, 100μs] → [GPU kernel, 50μs] → [GPU NTT, 1ms]
  Total: ~1.2ms per order
```

GPU unpacking gives us the bandwidth savings of bit-packing AND the latency savings of native format.

### 5.2 CUDA Kernel

```cuda
// One thread per coefficient per modulus
__global__ void unpack_bits_kernel(
    const uint8_t* __restrict__ packed,  // bit-packed input (on device)
    uint64_t*      __restrict__ out,     // unpacked output (on device)
    const int*     __restrict__ offsets, // bit offset per modulus
    const int*     __restrict__ widths,  // bits per modulus
    int N                                // ring dimension (8192)
) {
    int mod_idx  = blockIdx.y;                          // which modulus
    int coeff_idx = blockIdx.x * blockDim.x + threadIdx.x;  // which coefficient
    if (coeff_idx >= N) return;

    int nbits = widths[mod_idx];
    int global_bit = offsets[mod_idx] + coeff_idx * nbits;
    int byte_idx = global_bit / 8;
    int bit_idx  = global_bit % 8;

    // Read 16 bytes straddling the boundary (handles any nbits ≤ 64)
    uint64_t lo = *reinterpret_cast<const uint64_t*>(packed + byte_idx);
    uint64_t hi = *reinterpret_cast<const uint64_t*>(packed + byte_idx + 8);
    unsigned __int128 wide = ((unsigned __int128)hi << 64) | lo;

    out[mod_idx * N + coeff_idx] = (uint64_t)(wide >> bit_idx) & ((1ULL << nbits) - 1);
}

// Launch: <<<{ceil(N/256), Q}, 256>>>
// Grid: 6 × 32 blocks = 192 blocks, 256 threads each = 49,152 threads total
// Runtime: ~50μs on GH200 (memory-bound, ~190KB read + 384KB write)
```

### 5.3 New Bridge Pipeline

```
OLD:   wire (900KB) → CPU parse (50μs) → CPU unpack (2.5ms) → cudaMemcpy (400μs) → NTT (2ms)
       = ~5ms per order

NEW:   wire (190KB) → cudaMemcpy packed (100μs) → GPU unpack (50μs) → NTT (1ms)
       = ~1.2ms per order

Speedup: 4.2x per order
```

With 72-core rayon parallelism across a batch of 1000 orders:

```
OLD:   ~14ms (rayon CPU parse) + ~17ms (batched GPU) = ~31ms
NEW:   ~0.5ms (minimal CPU) + ~12ms (batched GPU unpack+NTT) = ~12.5ms

Speedup: 2.5x per batch
```

---

## 6. Layer 4: Co-Location (Not a Fatter Pipe)

### 6.1 The 200Gbps Number Is Misleading

The earlier analysis treated "200Gbps link" as a deployment requirement. In reality, no realistic user base saturates even 100Gbps:

```
REALISTIC DAY-1 TRAFFIC:
  100 retail users × 5 Mbps each    = 500 Mbps
  3 market makers × 144 Mbps each   = 432 Mbps
  Total:                             ≈ 1 Gbps

  You'd need 10,000+ concurrent retail users to hit 50 Gbps.
  100Gbps is overkill for any realistic launch scenario.
```

### 6.2 What Actually Matters: Gateway ↔ Coprocessor Topology

The real throughput multiplier isn't a fatter pipe to the internet - it's putting the gateway and coprocessor in the same datacenter, where internal links are already 100-400Gbps:

```
                    PUBLIC INTERNET
                         │
              ┌──────────┴──────────┐
              │    GATEWAY NODE      │  ← cheap VM ($50/mo), any cloud
              │    (axum, no GPU)    │  ← accepts V3 commitments (200B)
              │                      │  ← aggregates CT uploads from users
              └──────────┬──────────┘
                         │  INTERNAL: 100-400 Gbps (InfiniBand / RoCE)
                         │  Already included with GPU instance.
              ┌──────────┴──────────┐
              │    GH200 COPROCESSOR │  ← Lambda Labs / CoreWeave
              │    GPU clearing      │  ← same rack or same datacenter
              └─────────────────────┘
```

The gateway ↔ coprocessor link is **already 100-400Gbps** on every GPU cloud provider:

| Provider | Internal Link | Cost |
|----------|-------------|------|
| Lambda Labs (GH200) | ConnectX-7 InfiniBand, 400 Gbps | Included with GPU |
| CoreWeave (H100) | InfiniBand NDR, 400 Gbps | Included with GPU |
| AWS (P5 instances) | EFA, 400 Gbps | Included with instance |

There is nothing to deploy. The 200Gbps is already there.

### 6.3 Market Makers Co-Locate

The users who benefit most from raw bandwidth - market makers - should co-locate in the same datacenter as the coprocessor. A co-located MM gets:

```
Co-located MM → Coprocessor:
  Network: InfiniBand, 400Gbps, <1μs latency
  CT upload (190KB): ~4μs wire time
  Grid update (2 CTs, 380KB): ~8μs wire time

  Network is invisible at co-location speeds.
```

This is standard practice. Every serious MM co-locates with NYSE, CME, and Binance. The coprocessor is the matching engine - MMs co-locate next to it.

### 6.4 Revised Throughput: What Matters Is Compute, Not Network

For co-located MMs and the gateway → coprocessor path, network bandwidth is unlimited for practical purposes (400Gbps InfiniBand). The bottleneck shifts entirely to compute:

| Scenario | Bottleneck | TPS |
|----------|-----------|-----|
| 100 retail over internet (1Gbps aggregate) | Internet bandwidth | ~1,300 (N=16384) or ~5,200 (N=8192) |
| 1,000 retail over internet (10Gbps aggregate) | Internet bandwidth | ~13,000 (N=16384) or ~52,000 (N=8192) |
| Co-located MMs (400Gbps InfiniBand) | GPU compute | ~40K-100K+ (batch add limited) |
| Gateway aggregating 10Gbps retail + co-located MMs | GPU compute | 50K+ realistic |

For the product: **network limits retail, compute limits MMs.** Both are addressed by the other layers (bit-packing shrinks retail payload, tree reduction accelerates compute).

---

## 7. Layer 5: Light Client Batching

### 7.1 Concept

Even retail users often place related orders:
- A limit buy + a stop-loss sell
- A bracket order (entry + take-profit + stop-loss)
- An update (cancel old + submit new)

Instead of encrypting each as a separate ciphertext, the SDK packs 2-3 orders into one SIMD ciphertext - different volumes in different slots:

```typescript
// User places a limit buy at bucket 62 and a stop-loss sell at bucket 55
const orders = [
  { side: 'buy',  bucket: 62, amount: 100 },
  { side: 'buy',  bucket: 55, amount: 50 },  // stop-loss buy (same side CT)
];

// SDK packs both into one ciphertext automatically
const ct = await client.encryptBatchedOrders(orders);  // 190KB for 2 orders
```

### 7.2 Effective Payload

| Orders per CT | Wire Size | Effective per Order | TPS @ 100Gbps | TPS @ 200Gbps |
|--------------|-----------|--------------------|--------------|--------------|
| 1 | 190 KB | 190 KB | 65,789 | 131,579 |
| 2 | 190 KB | 95 KB | 131,579 | 263,158 |
| 3 | 190 KB | 63 KB | 197,368 | 394,737 |

### 7.3 Privacy Consideration

Light batching groups 2-3 orders from the same user into one ciphertext. The server learns these orders come from the same wallet - but it already knows this from the EIP-712 signature. No new information is leaked.

For maximum unlinkability (e.g., a whale splitting across wallets), individual V2 encryption per order per wallet remains available.

---

## 8. Compute Capacity at 140K TPS

Network throughput means nothing if the server can't process orders fast enough. At 140K orders/sec with a 100ms batch interval:

### 8.1 Batch Size

```
14,000 orders per batch (140K/s × 0.1s)
```

### 8.2 Phase-by-Phase Budget

| Phase | Operation | Time (current) | Time (optimized) | Notes |
|-------|-----------|---------------|-----------------|-------|
| 1 | Drain staged orders | 0.5ms | 0.5ms | Mutex, unchanged |
| 2 | CPU bridge (14K CTs) | 280ms | - | Eliminated by GPU unpack |
| 3 | GPU unpack + H2D | - | 15ms | 14K × 190KB, batched cudaMemcpy |
| 4 | GPU NTT | - | 14ms | 14K NTTs, batched kernel launch |
| 5 | GPU ct+ct add | 700ms ★ | 8ms | **Tree reduction kernel** |
| 6 | GPU clearing | 1.3ms | 1.3ms | Half N ≈ half time (was 2.6ms) |
| 7 | Fill allocation | 10ms | 10ms | Unchanged |
| 8 | Settlement queue | 2ms | 2ms | Async, non-blocking |
| | **Total** | **~994ms** ★ | **~51ms** | |

★ The sequential ct+ct add is the fatal bottleneck at 14K orders. Without tree reduction, it takes 700ms - more than the entire batch interval.

### 8.3 The Batch ct+ct Add Kernel (Mandatory)

Current: sequential loop, one `add()` call per order.

```
14,000 orders × 0.05ms per add = 700ms  (7x over budget)
```

Tree reduction: binary tree of parallel additions.

```
Round 1:  7,000 parallel adds (7,000 pairs)    → 7,000 partial sums    ~0.05ms
Round 2:  3,500 parallel adds                   → 3,500 partial sums    ~0.05ms
Round 3:  1,750 parallel adds                   → 1,750 partial sums    ~0.05ms
...
Round 14: 1 final add                           → accumulated result    ~0.05ms
──────────────────────────────────────────────────────────────────────────────────
Total: 14 rounds × 0.05ms = 0.7ms

With GPU launch overhead and memory allocation: ~5-8ms realistic
```

**700ms → 5-8ms.** This is a 100x improvement and is mandatory for any batch size above ~200 orders.

The kernel operates on HEonGPU `Ciphertext` objects in device memory. No host-device transfers needed - all ciphertexts are already on GPU after the unpack+NTT phase.

### 8.4 GPU Memory Budget

```
14,000 ciphertexts at N=8192, 6 moduli:
  Per CT: 2 × 8192 × 6 × 8 = 786,432 bytes ≈ 768KB
  14,000 CTs: 10.5 GB

Tree reduction temporary buffers: ~5.25 GB (half the CTs per round, reused)

Galois keys + relin keys: ~2 GB (N=8192)
Context + scratch: ~1 GB

Total: ~19 GB ← fits in GH200 96GB HBM3 with 77GB headroom
```

At N=16384, the same batch would need 42 GB for ciphertexts alone - still fits but leaves less headroom. N=8192 is 4x more memory-efficient.

---

## 9. End-to-End: What 140K TPS Looks Like

### 9.1 Architecture

```
                        RETAIL CLIENTS (internet, 100Mbps each)
                              │
                              │ V3 commitment (200B) → instant ack
                              │ CT upload (190KB) → ~15ms over fiber
                              │
                     ╔════════╧════════╗
                     ║  200Gbps LINK   ║
                     ╚════════╤════════╝
                              │
          ┌───────────────────┴───────────────────────────┐
          │              GH200 COPROCESSOR                 │
          │                                                │
          │  axum HTTP ──► commitment store ──► order ack  │
          │                     │                          │
          │  CT upload ──► GPU unpack ──► NTT ──► staged   │
          │                                                │
          │  ┌─────── BATCH CYCLE (every 100ms) ────────┐  │
          │  │                                           │  │
          │  │  Drain:     0.5ms                         │  │
          │  │  Unpack:   15ms   (14K CTs, GPU kernel)   │  │
          │  │  NTT:      14ms   (batched)               │  │
          │  │  Accum:     8ms   (tree reduction)        │  │
          │  │  Clear:     1.3ms (BSGS, N=8192)          │  │
          │  │  Fills:    10ms                            │  │
          │  │  Settle:    2ms   (async queue)            │  │
          │  │  ─────────────────────────────             │  │
          │  │  Total:    ~51ms  (budget: 100ms) ✓       │  │
          │  │                                           │  │
          │  └───────────────────────────────────────────┘  │
          │                                                │
          │  14,000 orders per cycle × 10 cycles/sec       │
          │  = 140,000 orders/sec                          │
          └────────────────────────────────────────────────┘
```

### 9.2 Throughput Scenarios

| Scenario | Network | Batch Interval | Orders/Batch | TPS | Fill Latency |
|----------|---------|---------------|-------------|-----|-------------|
| Conservative | 100Gbps | 100ms | 6,500 | 65,000 | ~200ms |
| **Target** | **200Gbps** | **100ms** | **14,000** | **140,000** | **~200ms** |
| Aggressive | 200Gbps | 50ms | 7,000 | 140,000 | ~100ms |
| With light batch | 100Gbps | 100ms | 13,000 | 130,000 | ~200ms |
| MM-heavy | 100Gbps | 100ms | 250 CTs → 5000+ orders | 50,000+ | ~150ms |

### 9.3 Comparison with Competitors

| Venue | TPS | Privacy | Msg Size | Fill Latency |
|-------|-----|---------|----------|-------------|
| Hyperliquid | 200,000 | None (plaintext) | 200 B | 200ms |
| Binance | 1,400,000 | None (plaintext) | 200-500 B | 5ms |
| **Vanta (this plan)** | **140,000** | **Full FHE** | **190 KB** | **200ms** |
| Vanta + MM batch | 300,000+ | Full FHE | 36 KB eff. | 200ms |

**140K encrypted TPS at 200ms fill latency vs Hyperliquid's 200K plaintext at 200ms.** The gap narrows from 14x (current) to 1.4x - in exchange for full order privacy.

---

## 10. Implementation Roadmap

All phases except Phase 1 (N=8192) work at any ring dimension. **N=8192 is the bonus multiplier, not the gate.** Phases 2-5 deliver guaranteed throughput gains at N=16384.

### Phase 1: N=8192 GPU Experiment (1 week) - BONUS, NOT GATE

This is the highest-leverage optimization (2.3x) but the riskiest. Run it in parallel with everything else.

**Tasks:**
1. Add `BfvParams::for_compact_comparison()` with [35,30,30,30,30,35]
2. Create N=8192 `BfvContext` on GH200
3. Generate keys (SK, PK, Galois for all power-of-2 rotations, Relin)
4. Encrypt 128-bucket bid/ask distribution
5. Run clearing pipeline: prefix_sum + suffix_sum + ge_bsgs
6. Verify 100% accuracy for |diff| ≤ 15 across 1000 random distributions
7. Measure: clearing time, noise remaining, GPU memory

**Pass criteria:** Zero mismatches across full sweep.

**If it fails:** We lose the 2.3x factor. Everything else still delivers 39-78K TPS. Not catastrophic.

**Fallback variants to try before giving up:**
- [40,35,35,35,35,40] = 220 bits (slightly over 218 limit - evaluate actual security)
- Reduced BSGS range (|diff| ≤ 7 instead of ≤ 15 - halves polynomial degree)
- 64 buckets instead of 128 (fewer prefix sum rounds)

### Phase 2: GPU Bit-Unpack Kernel (3 days) - GUARANTEED WIN

Works at N=16384 or N=8192. No dependencies.

**Tasks:**
1. Write `unpack_bits_kernel` in `heongpu_bfv_wrapper.cpp`
2. Add FFI: `heongpu_ciphertext_from_packed_bytes(packed, bit_widths, N, Q)`
3. Benchmark: verify ≤100μs per CT
4. Integration: `bridge_packed_to_heongpu()` in `ciphertext_bridge.rs`

**Dependencies:** None. Start immediately.

### Phase 3: Batch ct+ct Add Kernel (3 days) - GUARANTEED WIN

Works at any N. Mandatory for batch sizes above ~200 orders.

**Tasks:**
1. Write `batch_accumulate_kernel` - tree reduction of N ciphertexts into one accumulator
2. Add FFI: `heongpu_batch_add_tree(ciphertexts[], count, output)`
3. Benchmark: verify ≤10ms for 14K ciphertexts at N=16384 (or N=8192 if Phase 1 passes)
4. Integration: replace sequential add loop in `simd_buckets.rs`

**Dependencies:** None. Start immediately. Test with current N=16384 context.

### Phase 4: Bit-Packed Seeded Wire Format (3 days) - GUARANTEED WIN

Works at N=16384 (640KB) or N=8192 (190KB). Depends on Phase 2 (GPU unpack).

**Tasks:**
1. bfv-wasm: `encryptObliviousOrderPacked()` - seeded + bit-packed output
2. Server: `parse_bv3p_wire_format()` + `bridge_packed_to_heongpu()`
3. Wire format detection: magic "BV3P" alongside existing "BV2 " and "BV2S"
4. SDK: `initializeBfvCompact()` + `encryptObliviousOrderCompact()`

**Dependencies:** Phase 2 (GPU unpack kernel must exist to decode packed format on server).

### Phase 5: Light Client Batching (2 days) - GUARANTEED WIN

Works at any N, any wire format. SDK-only change.

**Tasks:**
1. SDK: `encryptBatchedOrders(orders[])` - packs same-side orders into one SIMD CT
2. bfv-wasm: `encryptBatchedOblivious(volumes: Map<bucket, amount>)` - multi-hot plaintext
3. Server: no changes needed (ct+ct add handles multi-hot same as one-hot)

**Dependencies:** Phase 4 (wire format) for optimal payload, but can ship with any format.

### Timeline

```
Week 1:  Phase 2 (GPU unpack) + Phase 3 (batch add) + Phase 1 (N=8192, parallel)
         → At end of week 1: bridge is faster, batch add works. Guaranteed.

Week 2:  Phase 4 (wire format) + Phase 1 continues if needed
         → At end of week 2: bit-packed payloads shipping. 20-27K TPS at N=16384.

Week 3:  Phase 5 (client batching) + integration testing + benchmarks
         → At end of week 3: 39-78K TPS (N=16384) or 131-263K TPS (N=8192).
```

**Guaranteed floor after 3 weeks: 39K TPS** (N=16384, bit-packed, 200Gbps).
**With N=8192 bonus: 131K+ TPS.**

---

## 11. Risk Matrix

| Risk | Impact | Probability | Mitigation |
|------|--------|------------|------------|
| N=8192 noise too tight for BSGS | Lose 2.3x factor (39-78K instead of 131-263K) | Medium | Not a gate - other layers still deliver 3-6x improvement |
| GPU unpack kernel alignment issues | Delays Phase 2 | Low | Bit-packed format is well-defined; kernel is simple |
| Tree reduction precision loss | Corrupts clearing | Low | BFV add is exact; tree order doesn't matter |
| Low retail adoption | Throughput numbers are theoretical | Medium | Focus messaging on per-user latency (~200ms), not aggregate TPS |
| bfv-wasm seeded encryption | Breaks client privacy | Low | Seed is random; ChaCha20 is a standard CSPRNG |
| HEonGPU N=8192 bugs | Blocks Phase 1 only | Low-Medium | HEonGPU supports N=8192; no impact on Phases 2-5 |

**No single failure blocks the plan.** N=8192 is the only medium-risk item, and it's a bonus multiplier - not a dependency.

---

## 12. Success Metrics

### If N=8192 succeeds (best case)

| Metric | Current | Target | How to Verify |
|--------|---------|--------|--------------|
| Wire payload | 900 KB | 190 KB | `BV3P` format size check |
| Bridge time (single) | 9ms | 1.2ms | Benchmark on GH200 |
| Bridge time (batch 1K) | 280ms | 1.5ms | Batched GPU unpack benchmark |
| ct+ct accumulate (1K) | 50ms | 0.7ms | Tree reduction benchmark |
| Clearing time | 2.6ms | 1.3ms | N=8192 clearing benchmark |
| Retail TPS @ 100Gbps | 13,888 | 65,789 | Network throughput test |
| Retail TPS w/ batch (2/CT) | 13,888 | 131,579 | Effective order count |
| Co-located MM TPS | 208,000 | 480,000+ | Compute benchmark |
| GPU memory (1K batch) | N/A | ~1.4GB | `nvidia-smi` during batch |
| BSGS accuracy at N=8192 | N/A | 100% | 1000-distribution sweep |

### If N=8192 fails (guaranteed floor)

| Metric | Current | Target | How to Verify |
|--------|---------|--------|--------------|
| Wire payload | 900 KB | 640 KB | `BV3P` format (N=16384 packed) |
| Bridge time (single) | 9ms | 2ms | GPU unpack benchmark |
| ct+ct accumulate (1K) | 50ms | 0.7ms | Tree reduction (same kernel) |
| Clearing time | 2.6ms | 2.6ms | Unchanged |
| Retail TPS @ 100Gbps | 13,888 | 19,531 | Bit-packed alone |
| Retail TPS w/ batch (2/CT) | 13,888 | 39,063 | Effective order count |
| Retail TPS w/ batch (3/CT) | 13,888 | 58,594 | Effective order count |
| Co-located MM TPS | 208,000 | 208,000+ | Compute benchmark (unchanged) |

---

## 13. What This Means for the Product

```
TODAY:
  14K retail encrypted orders/sec (100Gbps)
  208K MM effective orders/sec (co-located, SIMD batched)
  "Retail is 14x slower than Hyperliquid. MMs already match it."

GUARANTEED (N=16384, bit-packed, 100Gbps):
  20K retail individual / 39-59K with light batching
  208K+ co-located MMs (unchanged - compute-limited, not network-limited)
  "Retail gap narrows from 14x to 3-5x"

BEST CASE (N=8192, bit-packed, 100Gbps):
  66K retail individual / 132-197K with light batching
  480K+ co-located MMs
  "Retail matches Hyperliquid order of magnitude. MMs exceed it."
```

Two different stories for two different users:

**For retail:** The gap closes from 14x to 3-5x (guaranteed) or ~1x (best case). Retail users on 100Mbps home internet take ~15ms to upload a 190KB ciphertext - they won't notice the difference between 66K TPS and 200K TPS because they're sending one order at a time.

**For market makers:** Co-located MMs are already compute-limited, not network-limited. SIMD batching means they already exceed Hyperliquid's 200K TPS today. The optimizations in this plan improve compute throughput (tree reduction) and cut clearing time in half (N=8192), but MMs are already in a strong position.

The pitch changes from "privacy costs you 14x throughput" to:
- Retail: "privacy costs you 3-5x throughput" (guaranteed) - but per-user latency is the same (~200ms)
- MMs: "privacy is free - you're already faster than Hyperliquid" (co-located, SIMD batched)

---

*Last Updated: March 2026*

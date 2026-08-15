# Scaling Architecture: Path to 100K+ TPS

**Created:** February 16, 2026
**Updated:** February 17, 2026
**Status:** Rust HTTP server complete (Phases 1-5). Async encryption pipeline in progress. Sharding deferred.

---

## Current Reality - Batch Clearing Mode (Post-Rust HTTP Server)

> **Note:** All TPS numbers in this document refer to **Batch Clearing Mode** (`MATCHING_MODE=batch`). CLOB continuous mode (`MATCHING_MODE=continuous`) scales differently and is not covered here.

The Rust-native HTTP server (axum + tonic) eliminated the Node.js/gRPC bottleneck. Orders go directly into `DoubleBufferedSimdBook` via `POST /order/binary` - no JSON parsing, no base64 decode, no gRPC hop.

```
Coprocessor (single GH200, batch=100):
  Processing-only (flush+clear+decrypt):    8,866 TPS
  Full cycle (drain+clear+decrypt):         6,055 TPS
  Full cycle + per-user encryption:         2,742 TPS

Coprocessor (single GH200, batch=500):
  Processing-only:                         44,058 TPS
  Full cycle:                              29,755 TPS
  Full cycle + per-user encryption:         5,121 TPS

Key timings:
  GPU clearing:          ~2.6ms (constant regardless of batch size)
  Per-user encryption:   ~0.19ms/fill (rayon parallel, CPU)
  Ingestion (stage):     ~1μs/order (Mutex + Vec::push)
```

**Previous bottleneck (eliminated):** Node.js single-threaded JSON parsing of 1.6MB base64 payloads + gRPC round-trip = 35 TPS E2E. The 850x gap between coprocessor and server is gone.

**Current bottleneck:** GPU clearing (2.6ms) is now the dominant cost at 84% of cycle time. Per-user encryption is offloaded to an async worker pool (0.19ms/fill, rayon parallel).

**HTTP ingestion capacity (verified February 17, 2026):**
```
Binary POST /order/binary (1KB):
  concurrency=1:    16,673 TPS  p50=0.0ms  p99=0.2ms
  concurrency=10:   65,165 TPS  p50=0.1ms  p99=1.1ms
  concurrency=50:   98,854 TPS  p50=0.1ms  p99=3.1ms
  concurrency=100: 106,433 TPS  p50=0.5ms  p99=3.9ms

Production-size (1.2MB ciphertext):
  concurrency=1:     2,080 TPS  p50=0.4ms  p99=1.2ms
  concurrency=10:   19,697 TPS  p50=0.4ms  p99=1.3ms
  concurrency=50:   29,179 TPS  p50=1.2ms  p99=4.9ms

JSON POST /order (1KB, for comparison):
  concurrency=1:     6,871 TPS  p50=0.1ms  p99=0.9ms
  concurrency=50:   79,756 TPS  p50=0.1ms  p99=3.2ms
```
Zero failures across all scenarios. 2.6M orders ingested during benchmark. HTTP ingestion is NOT the bottleneck.

---

## Performance Breakdown

### What Happens in a Batch Cycle

```
1. Drain staged orders from ingestion queue     ~150μs
2. Process RawV1 orders (FHE decrypt+re-encrypt) ~5ms/order (CPU→GPU, parallelized)
3. Upload V2 orders to GPU                      ~200μs
4. Execute SIMD clearing per dirty pair          ~2.6ms/pair (GPU, constant time)
5. Decrypt clearing results                      ~300μs
6. Compute per-order fill statuses               ~150μs
7. [BOTTLENECK] Per-user fill encryption         ~0.19ms/fill × N fills (CPU, rayon)
8. Update OrderStore + queue settlements         ~50μs
```

Steps 1-6 + 8 total: ~3-8ms per pair (dominated by GPU clearing).
Step 7 (per-user encryption): ~190ms for 1000 fills at batch=500. **This is the target for async offloading.**

### GPU Clearing is Constant-Time

SIMD-packed BFV operations operate on all 8192 slots simultaneously. Whether 10 or 500 orders are batched, the GPU clears in ~2.6ms. Batch size affects only the drain + ingestion overhead, not the FHE operations.

This means: **more orders per cycle = higher TPS** until queue drain or per-order CPU processing becomes the bottleneck.

---

## Scaling Roadmap

### Step 1: Async Per-User Encryption (Target: ~6K-30K TPS)

**Status:** In progress

Move `encrypt_batch_for_users()` off the clearing loop's critical path. Clearing loop sends (order_id, user_pk, fill_amount) to a background worker pool via `mpsc::unbounded_channel`. Workers encrypt using rayon and deliver results via OrderStore + WebSocket.

**Impact:** Clearing cycle drops from ~190ms (encryption-dominated) to ~8ms (GPU-dominated). Internal TPS matches "processing-only" numbers: ~6K at batch=100, ~30K at batch=500.

**Trade-off:** Users receive encrypted fills with ~10-50ms latency after the match notification, rather than inline. Acceptable - plaintext fill amounts are delivered immediately for settlement.

### Step 2: HTTP Load Testing (Target: Measure Real E2E TPS)

**Status:** In progress

Benchmark `POST /order/binary` under load on GH200. Measures axum ingestion overhead, concurrent connection scaling, and end-to-end latency percentiles. Expected submit TPS: 5K-10K per connection pool.

### Step 3: Settlement Throughput (Target: Match Clearing TPS)

**Status:** Design phase (see Settlement Scaling section below)

Current: ~500 settlements/sec (buffer=50, flush=5s).
Needed at 30K TPS: ~15K settlements/sec (after netting).

### Step 4: Horizontal Sharding (Target: 100K+ TPS)

**Status:** Deferred

A single GH200 at ~30K TPS provides significant runway. Sharding only needed when aggregate client demand exceeds single-GPU capacity. Architecture is designed and documented below - implementation starts when Step 3 is complete.

---

## Honest Scaling Projections (Batch Clearing Mode)

| Config | GPU Shards | Async Encrypt | Settlement | E2E TPS |
|--------|-----------|--------------|------------|---------|
| **Current** (sync encryption) | 1 | No | 500/sec | **~2.7K** |
| + Async encryption | 1 | Yes | 500/sec | **~6K** (batch=100) |
| + Larger batches | 1 | Yes | 500/sec | **~30K** (batch=500) |
| + Settlement scaling (Tier 2) | 1 | Yes | 25K/sec | **~30K** |
| + 4 GPU shards | 4 | Yes | 25K/sec | **~100K** |
| + 8 GPU shards | 8 | Yes | 50K/sec | **~200K** |

**Key insight:** A single GH200 can clear ~30K orders/sec internally. The bottlenecks are now (in order):
1. Per-user encryption (fix: async offload)
2. Settlement throughput (fix: parallel nonces + netting)
3. GPU capacity (fix: sharding, only when 1+2 are resolved)

---

## Settlement Scaling

### Current State

```
Buffer size:           50 settlements
Flush interval:        5s
Batch tx:              batchSettleMatches() - up to 50 per tx
Block time (HyperEVM): ~1s
Netting:               Bidirectional flow cancellation per (user_pair, token_pair)
Max throughput:         ~10 batch txs/sec = 500 settlements/sec
```

### Bottleneck at Scale

At 30K matches/sec with netting reducing to ~10K net flows:
- Need ~200 batch txs/sec
- Current: 1 sequential tx at a time (nonce management is serial)
- EVM nonce model: each account has monotonic nonce, can't parallelize naively

### Scaling Tiers

| Tier | Change | Code | Settlement TPS |
|------|--------|------|---------------|
| **0 (Current)** | buffer=50, flush=5s | None | ~500/sec |
| **1 (Config)** | buffer=500, flush=1s | Config only | ~5K/sec |
| **2 (Parallel Nonces)** | 5 settler keys, round-robin | New code | ~25K/sec |
| **3 (Cross-Pair Netting)** | Multi-pair aggregation | Extend netting | ~50K/sec |
| **4 (Off-Chain)** | Periodic on-chain anchoring | Protocol redesign | ~100K+/sec |

**Tier 1** is immediate - just change `SETTLEMENT_BUFFER_SIZE=500` and `SETTLEMENT_FLUSH_INTERVAL_MS=1000`.

**Tier 2** uses multiple settler private keys (each with its own nonce), round-robin assignment. 5 keys × 100 batch txs/sec each = 500 txs/sec × 50 settlements/tx = 25K settlements/sec.

**Tier 3** extends netting beyond bidirectional pairs. If Alice→Bob 100 HYPE and Bob→Carol 80 HYPE, net to Alice→Bob 20 HYPE + Alice→Carol 80 HYPE. Reduces on-chain settlement count by 2-5x depending on order flow correlation.

**Tier 4** moves settlement off-chain with periodic Merkle root anchoring. Requires protocol-level changes and is deferred.

---

## Horizontal Sharding (Deferred)

### Why Pair-Based Sharding

Trading pairs are completely independent. A BTC/USDC clearing never reads or writes ETH/USDC state. This means:

- **Zero cross-shard coordination.** No distributed locks, no consensus, no 2PC.
- **Linear scaling.** N GPUs = N× coprocessor throughput.
- **Works with HEonGPU 1.1.** Each shard is a separate process with its own GPU. No multi-device context needed.

### Architecture

```
                        ┌────────────────────────────┐
                        │       Load Balancer         │
                        └─────┬──────┬──────┬────────┘
                              │      │      │
                    ┌─────────┘      │      └─────────┐
                    ▼                ▼                 ▼
          ┌──────────────┐  ┌──────────────┐  ┌──────────────┐
          │  Server 0    │  │  Server 1    │  │  Server N    │
          │  ShardRouter │  │  ShardRouter │  │  ShardRouter │
          │  HTTP[0..S]  │  │  HTTP[0..S]  │  │  HTTP[0..S]  │
          └──┬───┬───┬───┘  └──┬───┬───┬───┘  └──┬───┬───┬───┘
             │   │   │         │   │   │         │   │   │
    ┌────────┘   │   └────┐    │   │   │         │   │   │
    ▼            ▼        ▼    ▼   ▼   ▼         ▼   ▼   ▼
┌────────┐ ┌────────┐ ┌────────┐ ┌────────┐
│Shard 0 │ │Shard 1 │ │Shard 2 │ │Shard 3 │
│ GH200  │ │ GH200  │ │ GH200  │ │ GH200  │
│ axum   │ │ axum   │ │ axum   │ │ axum   │
└────┬───┘ └────┬───┘ └────┬───┘ └────┬───┘
     └──────────┴──────────┴──────────┘
                     │
            ┌────────▼────────┐
            │  VantaVault.sol  │
            │  (shared, EVM)   │
            └─────────────────┘
```

**Note:** With the Rust HTTP server complete, each shard is a self-contained axum+tonic server with direct order ingestion, WebSocket, EIP-712 auth, and settlement pipeline. Sharding is purely a deployment concern - no code changes needed in the coprocessor.

### Shard Assignment

Simple modular hashing: `SHA256(canonical_pair) % num_shards`.

```
pair_key = sort(baseMint, quoteMint).join(":")
shard_id = SHA256(pair_key)[0..4] % num_shards
```

Every server computes the same result independently. No coordinator needed.

**Hot-pair problem:** Volume concentrates on a few pairs. Solution: static override for known hot pairs.

```bash
SHARD_OVERRIDE_BTC:USDC=0  # Dedicated GPU for BTC/USDC
```

### Coprocessor State and Recovery

The coprocessor is a stateful cache (GPU-resident ciphertexts) that can be reconstructed from PostgreSQL. On shard restart:
1. Server detects unhealthy shard
2. Orders queue in PostgreSQL
3. Shard restarts, creates fresh BFV context
4. Server replays pending orders (~1ms/order re-encryption)

GPU memory: ~2MB per pair. 1000 pairs = ~2GB. GH200 has 96GB.

### BFV Key Management

All shards share the same BFV keys. Key rotation requires draining all shards simultaneously.

### Server Horizontal Scaling

Multiple server instances share PostgreSQL and connect to all shards. Atomic order claiming with `FOR UPDATE SKIP LOCKED` prevents duplicate processing.

### When to Add Shards

Only after:
1. Async per-user encryption is deployed (current bottleneck)
2. Settlement throughput matches clearing TPS
3. A single server saturates a single coprocessor (>30K E2E TPS)

With current architecture, this threshold is not close. A single GH200 provides significant runway.

---

## Failure Modes

| Failure | Impact | Recovery |
|---------|--------|----------|
| **Shard down** | Pairs on that shard stop matching | Orders queue in PostgreSQL. Replay on restart. |
| **Server down** | Claimed orders stuck for 60s | Claim timeout releases orders. |
| **Network partition** | Affected pairs queue | Auto-reconnect on restore. |
| **PostgreSQL down** | All order ingestion stops | Standard HA (replicas, failover). |

---

## Open Questions

1. **Cross-pair atomicity:** User wants to buy ETH/USDC AND sell ETH/BTC atomically. Different shards. Defer to v2 or co-locate related pairs.

2. **Key rotation:** All shards must switch keys simultaneously. Need versioned keys with grace period.

3. **Batch synchronization:** Independent per-shard batching is simpler. Synchronized batching gives consistent cross-pair pricing but adds coordination. Start independent.

4. **Off-chain settlement protocol:** At Tier 4 throughput, on-chain settlement per match is impractical. Needs protocol-level redesign with periodic anchoring.

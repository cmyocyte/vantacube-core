# GPU Architecture: FHE Clearing Pipeline

## Overview

The FHE coprocessor uses GPU-accelerated BFV homomorphic encryption (via HEonGPU 1.1) to perform order matching and clearing on encrypted data. This document covers the GPU execution model, current performance characteristics, and the scaling strategy for multi-market deployments.

## Current Architecture: Single-GPU SimdMatcher

The production clearing pipeline runs entirely on a single GPU:

```
Client (browser)              Server (Express)              GPU (Coprocessor)
─────────────────             ─────────────────             ─────────────────
BFV encrypt (N=8192)  ───►    Extract plaintext volume
                              Quantize to BSGS range  ───►  SimdMatcher (N=16384)
                                                            ├─ SIMD pack 128 buckets
                                                            ├─ Prefix/suffix sums
                                                            ├─ BSGS comparison (ge)
                                                            └─ Find clearing bucket
                              Decrypt per-slot fills  ◄───  Return encrypted result
                              Apply order types
                              Settlement
```

### Key Parameters

| Parameter | Value | Notes |
|-----------|-------|-------|
| Polynomial degree (client) | N=8192 | Client encryption context |
| Polynomial degree (SIMD) | N=16384 | Clearing context, 8192 slots |
| Plaintext modulus | p=786,433 | Shared across contexts |
| Price buckets | 128 (default) | Configurable up to 4096 |
| BFV depth (clearing) | 6 | `BfvParams::for_ranged_comparison()` |
| Comparison method | BSGS degree-30 | Exact for |diff| ≤ 15 |

### Performance (H100 80GB SXM)

| Metric | Value |
|--------|-------|
| Total clearing (128 buckets) | ~371ms |
| Batch comparison (bottleneck) | ~361ms (97%) |
| Prefix/suffix sums | ~2.5ms |
| Find first true | ~7.5ms |
| Order insertion | ~1,275 orders/sec |
| GPU memory after keygen | 90.4% (73.3GB / 81GB) |

### Performance (GH200 96GB)

| Metric | Value |
|--------|-------|
| e2e clearing (SimdMatcher) | 33-52ms per scenario |
| Order insertion | ~1,600 inserts/ms |

> Note: The H100 benchmark uses `MultiGpuMatcher` (standard BFV, depth 3) which is slower than `SimdMatcher` (ranged comparison, depth 6 with GaloisKey). Production uses SimdMatcher.

## Why Not Multi-GPU Within a Single Market?

### HEonGPU 1.1 Limitation

HEonGPU 1.1 uses a **global CUDA memory pool** that is bound to the first `BfvContext` created. This is a hard library constraint:

- Creating a `BfvContext` on device 0 initializes the global RMM pool on device 0
- Creating a second `BfvContext` on device 1 corrupts the pool
- After corruption, even device 0 operations (keygen, encrypt) fail
- This was verified empirically on 4x H100 SXM (Feb 2025)

**Evidence from diagnostic testing:**
```
Device 1 alone:     Context OK → SK OK → PK OK → Encrypt OK
Device 0 after 1:   Context OK → SK::generate FAILS (pool corrupted)
```

### What We Tried

1. **Separate per-device BfvContexts** - Pool corruption (fundamental limitation)
2. **Key deserialization across devices** - C++ wrapper allocates on default device (device 0), not target device
3. **cudaSetDevice() in C++ wrapper** - Added but can't rebuild wrapper without full HEonGPU cmake build chain; and even with the fix, the global pool issue remains
4. **Shared context across devices** - BFV contexts have device affinity; can't use device 0's context on device 1

### Conclusion

True multi-GPU clearing (sharding buckets across GPUs) requires HEonGPU to adopt per-device memory pools. This is an upstream library change that doesn't exist yet.

## Scaling Strategy: Data-Parallel Multi-Market

Instead of splitting one market across GPUs, we run **independent markets on separate GPUs** using process-level isolation.

### Architecture

```
                    ┌─────────────────────────┐
  All orders ────►  │    Market Router (CPU)   │
                    │    (Express server or    │
                    │     Rust coordinator)    │
                    └───┬───┬───┬───┬─────────┘
                        │   │   │   │
               IPC      │   │   │   │    IPC
          (unix sock /  │   │   │   │  shared mem)
                        ▼   ▼   ▼   ▼
                   ┌────────────────────────────────┐
Process 0          │  CUDA_VISIBLE_DEVICES=0        │
(ETH/USDC)         │  SimdMatcher (depth-6 context) │
                   │  BFV keys (independent)        │
                   └────────────────────────────────┘
Process 1          ┌────────────────────────────────┐
(BTC/USDC)         │  CUDA_VISIBLE_DEVICES=1        │
                   │  SimdMatcher (depth-6 context) │
                   │  BFV keys (independent)        │
                   └────────────────────────────────┘
Process 2          ┌────────────────────────────────┐
(SOL/USDC)         │  CUDA_VISIBLE_DEVICES=2        │
                   │  SimdMatcher (depth-6 context) │
                   │  BFV keys (independent)        │
                   └────────────────────────────────┘
Process 3          ┌────────────────────────────────┐
(ARB/USDC)         │  CUDA_VISIBLE_DEVICES=3        │
                   │  SimdMatcher (depth-6 context) │
                   │  BFV keys (independent)        │
                   └────────────────────────────────┘
```

### Why Separate Processes

HEonGPU's global memory pool is per-process. By using `CUDA_VISIBLE_DEVICES=N`, each worker process sees exactly one GPU and initializes its own pool on that device. No cross-process interference.

This is not a workaround - it's the correct architecture:
- Each market pair has independent order flow, independent clearing, independent settlement
- There is no cross-market FHE operation (no reason to share ciphertexts between markets)
- Process isolation provides memory safety and fault isolation (one market crashing doesn't affect others)

### IPC Options

| Method | Latency | Complexity | Best For |
|--------|---------|------------|----------|
| Unix domain socket | ~10-50μs | Low | Default choice |
| Shared memory + semaphore | ~1-5μs | Medium | High-throughput |
| gRPC (localhost) | ~100-500μs | Low | Already have gRPC infra |

The router sends serialized `ClientBfvOrder` messages (already wire-format bytes) to the appropriate worker. Workers return clearing results (fill status per order) back to the router for settlement.

### Throughput Projections

| GPUs | Concurrent Markets | Aggregate Orders/sec | Clearing Latency |
|------|-------------------|---------------------|------------------|
| 1 | 1 | ~1,275 | ~50ms (SimdMatcher) |
| 4 | 4 | ~5,100 | ~50ms each (parallel) |
| 8 | 8 | ~10,200 | ~50ms each (parallel) |

Latency per market is constant - scaling is purely in the number of concurrent markets.

### Memory Budget Per GPU

| Component | Memory (H100 80GB) |
|-----------|-------------------|
| BFV context (N=16384, depth 6) | ~2GB |
| Secret key | ~0.5GB |
| Public key | ~1GB |
| Relin key | ~8GB |
| Galois key | ~40GB |
| SIMD bucket volumes (128 buckets) | ~10GB |
| Working memory (clearing) | ~10GB |
| **Total** | **~72GB** |

One market per H100 (80GB) fits comfortably. GH200 (96GB) has more headroom.

### When to Build This

This architecture should be implemented when:
1. There are 2+ trading pairs in production
2. Single-GPU latency needs to be maintained across concurrent clearings
3. The deployment has multi-GPU hardware (4x H100 or similar)

For a single trading pair, the current single-process `SimdMatcher` is sufficient.

## Existing Code (Multi-GPU Abstraction)

The `MultiGpuMatcher` and `GpuShard` code exists and works correctly on a single GPU:

| Module | Purpose | Status |
|--------|---------|--------|
| `heongpu/multi_gpu_matcher.rs` | Multi-GPU orchestrator | Works with `with_gpus(1)` |
| `heongpu/shard.rs` | Per-device shard | Works on device 0 |
| `heongpu/memory.rs` | GPU memory manager | Works (monitors CUDA memory) |
| `heongpu/simd_matcher.rs` | Production clearing | Fully operational |

The `MultiGpuMatcher` abstraction could be repurposed for the data-parallel model by wrapping each worker process's `SimdMatcher` behind the same interface, but the simpler approach is to just run independent `SimdMatcher` processes.

## Ciphertext Validity (Tier 2A)

Before ciphertexts reach the GPU, the `CiphertextValidator` checks:

1. **Size**: Exactly `2 × N × |Q| × 8` bytes (2 polynomials, N coefficients, |Q| RNS limbs, 8 bytes each)
2. **Coefficient ranges**: Each RNS coefficient `c_i` satisfies `0 ≤ c_i < Q[j]` for its modulus prime
3. **Polynomial count**: Exactly 2 (c0, c1) - no extra data appended

This runs on CPU in the `order.rs` deserialization path, before any FFI call to HEonGPU. It catches malformed or corrupted ciphertexts but does not prove RLWE well-formedness (that would require ZK proofs like PSE Greco).

## Future Considerations

### HEonGPU 2.x (Hypothetical)
If HEonGPU adds per-device memory pools, true bucket-sharding across GPUs becomes possible. The existing `GpuShard` and `MultiGpuMatcher` code was designed for this and would need minimal changes.

### Alternative FHE Backends
- **OpenFHE**: Mature, multi-device support, but no GPU acceleration
- **SEAL**: Microsoft's library, CPU-only
- **Concrete/TFHE**: Lattigo-based, different scheme (TFHE vs BFV)

BFV on GPU (HEonGPU) remains the best option for SIMD batch operations on encrypted integers.

### PSE Greco (ZK Ciphertext Proofs)
Research library for proving BFV ciphertext well-formedness using Halo2. Current status: unaudited, proof gen 9.6-18.1s (too slow for real-time). Could be used for async verification with a proof submission window.

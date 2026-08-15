# VantaCube

**An encrypted perpetuals & spot exchange that matches orders on fully homomorphically encrypted data.**

Orders, positions, and balances are never decrypted during matching. The operator sees only ciphertexts - front-running and position-leak exploits are impossible *by construction*, not by policy.

> This repository is published to demonstrate the architecture and implementation.
> See [NOTICE](NOTICE) for licensing - **all rights reserved**.

---

## What makes it different

Every "private" trading venue in production today relies on an operator *choosing not to look* (encrypted state diffs, off-chain data availability, trusted sequencers, TEEs). VantaCube is built so the operator **cannot look**: orders are encrypted under BFV (128-bit security), matched homomorphically on GPU, and only crossing booleans are revealed via threshold decryption.

## Performance (verified on NVIDIA H100 / GH200)

| Metric | Result | Notes |
|--------|--------|-------|
| Homomorphic clearing latency | **~2.6 ms** | Constant, 128 price buckets (prefix-sum + BSGS comparison) |
| Encrypted matched throughput | **6K-30K TPS** | Single GH200, batch clearing mode |
| Order ingestion throughput | **up to 106K TPS** | HTTP/binary commitment acceptance |
| Test suite | **200+ passing** | Rust + Foundry + TypeScript integration |

## Architecture

```
Client (browser WASM)                 Coprocessor (Rust + CUDA)            Settlement (EVM)
┌────────────────────┐    encrypted   ┌──────────────────────────┐        ┌───────────────┐
│ bfv-wasm           │ ─ orders ────▶ │ axum HTTP / tonic gRPC   │        │ VantaVault    │
│ EIP-712 signing    │  (~1.2 MB CT)  │ SIMD matching engine     │ ─────▶ │ PerpVault     │
│ IndexedDB keypair  │ ◀─ enc. fills ─│ threshold decryption     │  net   │ Groth16Verifier│
└────────────────────┘                │ verifiable FHE (Groth16) │        └───────────────┘
                                       └──────────────────────────┘
```

## Repository layout

| Path | Description |
|------|-------------|
| [`coprocessor/`](coprocessor) | Rust FHE matching engine (BFV over HEonGPU/CUDA) - self-contained axum+tonic server, SIMD clearing, oblivious insertion, encrypted fill allocation, threshold peek |
| [`crypto/`](crypto) | ZK-FHE circuits (Groth16/BN254), Merkle proofs, threshold FHE, secret sharing, commitments |
| [`contracts/`](contracts) | Solidity settlement contracts + Foundry tests (`VantaVault`, `PerpVault`, `ShieldedVault`, `Groth16Verifier`) |
| [`sdk/`](sdk) | TypeScript client SDK |
| [`bfv-wasm/`](bfv-wasm) | Browser-side BFV encryption compiled to WebAssembly |
| [`server/`](server) | TypeScript intent-pool / coordination server |
| [`client/`](client) | React trading frontend |
| [`tests/`](tests) | End-to-end integration tests |
| [`docs/`](docs) | Architecture, GPU internals, ZK-FHE exploration, security, deployment |

## Key technical work

- **O(1) bucket-based homomorphic clearing** - prefix-sum + suffix-sum + BSGS polynomial comparison, exact for volume diffs ≤ 15 at depth 6.
- **Oblivious order insertion** - one-hot encrypted SIMD vectors; a ciphertext bridge maps client BFV ciphertexts (N=8192) into the GPU SIMD context (N=16384) with no decryption.
- **Encrypted fill allocation** - per-order fills computed via homomorphic crossing-mask multiplication, then pro-rata settlement.
- **Encrypted perpetuals** - blind positions via a zero-decryption context bridge; margin/health checks run entirely on encrypted state.
- **Verifiable FHE** - on-chain Groth16/BN254 proofs of homomorphic `add_plain` / `rotate` / `prefix_sum`, verified through EVM precompiles, ~585× fewer constraints than a naive sponge approach.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`MATHEMATICS.md`](MATHEMATICS.md), and [`BENCHMARKS.md`](BENCHMARKS.md) for depth.

## Building

The GPU matching engine depends on [HEonGPU](https://github.com/Alisah-Ozcan/HEonGPU) (not vendored here) and requires an NVIDIA GPU with CUDA. The Rust workspace type-checks without a GPU:

```bash
cargo check --lib          # coprocessor + crypto crates
cd contracts && forge test # Solidity tests (run `forge install` first)
```

---

*Built by [@cmyocyte](https://github.com/cmyocyte).*

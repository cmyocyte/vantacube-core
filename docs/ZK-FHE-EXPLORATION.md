# ZK-FHE: Path to Verifiable Encrypted Computation

**Exploratory Technical Document**

*February 2026*

> This document explores how Nexus can evolve from trusted FHE computation to **verifiable** FHE computation using zero-knowledge proofs.

---

## Executive Summary

Today, Nexus users trust the coprocessor to compute correctly on their encrypted orders. With ZK-FHE, we can **prove** correct computation without revealing the data-eliminating trust while preserving privacy.

**Key insight**: Our existing architecture is already structured for this transition. The coprocessor's modular design means ZK proof generation can be added as a layer, not a rewrite.

---

## Part 1: Current Architecture & Trust Model

### What We Have

```
┌─────────────────────────────────────────────────────────────────┐
│                    CURRENT NEXUS FLOW                           │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  1. CLIENT                                                      │
│     └── Encrypt(price, amount, side) → Ciphertext              │
│                        │                                        │
│  2. SERVER             ▼                                        │
│     └── Receive ciphertext → Forward to coprocessor            │
│                        │                                        │
│  3. COPROCESSOR        ▼                                        │
│     └── FHE operations on ciphertexts                          │
│         • bid.price >= ask.price (comparison)                  │
│         • min(bid.amount, ask.amount) (match size)             │
│         • (bid.price + ask.price) / 2 (clearing price)         │
│                        │                                        │
│  4. THRESHOLD DECRYPT  ▼                                        │
│     └── 3-of-5 nodes decrypt match result                      │
│                        │                                        │
│  5. SETTLEMENT         ▼                                        │
│     └── On-chain atomic swap                                   │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

### Current Trust Assumptions

| Component | Trust Model | Risk |
|-----------|-------------|------|
| Client encryption | Cryptographic (TFHE/BFV) | None - user controls |
| Coprocessor computation | **Trusted operator** | Could compute incorrectly |
| Threshold decryption | 3-of-5 honest | Collusion risk |
| On-chain settlement | Trustless | None |

**The gap**: Steps 1, 4, and 5 are cryptographically secured. Step 3 requires trust.

---

## Part 2: What ZK-FHE Changes

### Target Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                    ZK-FHE NEXUS FLOW                            │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  1. CLIENT (unchanged)                                          │
│     └── Encrypt(price, amount, side) → Ciphertext              │
│                        │                                        │
│  2. SERVER (unchanged) ▼                                        │
│     └── Receive ciphertext → Forward to coprocessor            │
│                        │                                        │
│  3. COPROCESSOR        ▼                                        │
│     └── FHE operations + ZK proof generation                   │
│         ┌────────────────────────────────────────┐             │
│         │ Output:                                │             │
│         │ • match_result (encrypted)             │             │
│         │ • π (ZK proof of correct computation)  │             │
│         └────────────────────────────────────────┘             │
│                        │                                        │
│  4. ON-CHAIN VERIFIER  ▼   ← NEW                               │
│     └── Verify(π, public_inputs) → Accept/Reject               │
│                        │                                        │
│  5. THRESHOLD DECRYPT  ▼   (only if verified)                  │
│     └── 3-of-5 nodes decrypt match result                      │
│                        │                                        │
│  6. SETTLEMENT         ▼                                        │
│     └── On-chain atomic swap                                   │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

### New Trust Model

| Component | Trust Model | Risk |
|-----------|-------------|------|
| Client encryption | Cryptographic | None |
| Coprocessor computation | **Cryptographic (ZK)** | None |
| On-chain verification | Trustless | None |
| Threshold decryption | 3-of-5 honest | Collusion risk |
| On-chain settlement | Trustless | None |

**Result**: Only threshold decryption requires trust assumptions (and even this can be improved with threshold ZK).

---

## Part 3: Technical Approaches

### Approach A: Prove FHE Circuit Directly

**Concept**: Treat the entire FHE computation as a circuit, generate a ZK proof.

```
Input: ct_bid, ct_ask (ciphertexts)
Circuit:
  1. Homomorphic comparison (ct_bid.price >= ct_ask.price)
  2. Homomorphic min (min(ct_bid.amount, ct_ask.amount))
  3. Homomorphic average ((ct_bid.price + ct_ask.price) >> 1)
Output: ct_result (ciphertext)
Proof: π proves circuit was evaluated correctly
```

**Challenges**:
- FHE operations are massive circuits (millions of gates)
- Proof generation: hours to days
- Proof size: potentially gigabytes

**Status**: Active research. Not practical yet.

---

### Approach B: zkVM Execution (RISC Zero / SP1)

**Concept**: Run FHE operations inside a zkVM, get proof of correct execution.

```rust
// Pseudocode for RISC Zero guest
#[risc0_zkvm::guest::entry]
fn main() {
    // Read encrypted inputs
    let ct_bid: FheCiphertext = env::read();
    let ct_ask: FheCiphertext = env::read();

    // FHE operations (tfhe-rs compiled to RISC-V)
    let prices_cross = ct_bid.price.ge(&ct_ask.price);
    let match_amount = ct_bid.amount.min(&ct_ask.amount);

    // Commit result
    env::commit(&match_result);
}

// Host generates proof
let receipt = prover.prove(elf, inputs)?;
```

**Advantages**:
- General-purpose (any Rust code)
- Active tooling development
- Recursive proofs possible

**Challenges**:
- tfhe-rs is huge (proof generation slow)
- Memory constraints in zkVM
- Cost per operation high

**Current state**: RISC Zero has proven small FHE ops. Full matching circuit is research frontier.

---

### Approach C: Hybrid Approach (Most Promising)

**Concept**: Prove critical operations in ZK, use commit-reveal for others.

```
┌─────────────────────────────────────────────────────────────────┐
│                    HYBRID ZK-FHE                                │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  PHASE 1: Commitment (on-chain)                                 │
│  └── User submits: hash(ciphertext) as commitment              │
│                                                                 │
│  PHASE 2: FHE Computation (off-chain, trusted)                 │
│  └── Coprocessor computes match on ciphertexts                 │
│  └── Outputs: match_result, computation_trace                  │
│                                                                 │
│  PHASE 3: Selective ZK Proofs (off-chain)                      │
│  └── Prove specific claims:                                    │
│      • "Ciphertexts match commitments" (binding)               │
│      • "Comparison result is consistent" (correctness)         │
│      • "No ciphertexts were substituted" (integrity)           │
│                                                                 │
│  PHASE 4: Verification (on-chain)                              │
│  └── Verify proofs, proceed to decryption                      │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

**What we prove**:
1. **Input binding**: Ciphertexts used match on-chain commitments
2. **Output consistency**: If A and B matched, prove the encrypted result is consistent with inputs
3. **Fairness**: No selective execution (all valid orders considered)

**What we don't prove** (yet):
- Full FHE circuit execution (too expensive)

**Advantages**:
- Implementable now with existing ZK tooling
- Catches most attack vectors
- Path to full verification as tech matures

---

### Approach D: Threshold ZK (Future)

**Concept**: Distributed proof generation across threshold nodes.

```
┌─────────────────────────────────────────────────────────────────┐
│                    THRESHOLD ZK-FHE                             │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  Computation distributed across N nodes:                        │
│                                                                 │
│  Node 1: Compute share_1, generate proof_1                     │
│  Node 2: Compute share_2, generate proof_2                     │
│  Node 3: Compute share_3, generate proof_3                     │
│  ...                                                            │
│                                                                 │
│  Aggregator:                                                    │
│  └── Combine shares → result                                   │
│  └── Aggregate proofs → final_proof (recursive SNARK)          │
│                                                                 │
│  On-chain:                                                      │
│  └── Verify single aggregated proof                            │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

**Advantages**:
- No single party sees full computation
- Proof generation parallelized
- Aligns with existing threshold architecture

**Status**: Research. Requires MPC + ZK + FHE integration.

---

## Part 4: Mapping to Nexus Architecture

### Existing Components We Can Leverage

| Component | Location | ZK-FHE Role |
|-----------|----------|-------------|
| Ciphertext commitments | `sdk/src/encryption.ts` | Already generate SHA-256 commitments |
| On-chain commitment registry | `programs/fhe_orderbook/` | Store commitments, verify against proofs |
| Coprocessor matching | `coprocessor/src/matching/` | Add proof generation after computation |
| Batch processing | `server/src/fhe-coordinator.ts` | Amortize proof generation over batches |
| Settlement verification | `programs/fhe_settlement/` | Add proof verification before execution |

### Integration Points

```
┌─────────────────────────────────────────────────────────────────┐
│                    INTEGRATION ARCHITECTURE                     │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  sdk/src/encryption.ts                                          │
│  └── Add: generateCommitmentProof()                            │
│      Proves: "This ciphertext was generated correctly"          │
│                                                                 │
│  coprocessor/src/matching/engine.rs                            │
│  └── Add: ProofGenerator trait                                 │
│      impl RiscZeroProofGenerator { ... }                       │
│      impl Sp1ProofGenerator { ... }                            │
│      impl PlonkyProofGenerator { ... }                         │
│                                                                 │
│  coprocessor/src/matching/comparators.rs                       │
│  └── Wrap operations with proof hooks                          │
│      fn prices_cross_with_proof(bid, ask) -> (bool, Proof)     │
│                                                                 │
│  server/src/proof-aggregator.ts (NEW)                          │
│  └── Collect proofs from coprocessor                           │
│  └── Batch/aggregate for on-chain submission                   │
│                                                                 │
│  programs/fhe_orderbook/src/instructions/verify_proof.rs (NEW) │
│  └── On-chain proof verification                               │
│  └── Gate decryption on successful verification                │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

---

## Part 5: Implementation Phases

### Phase 1: Commitment Binding (3-6 months)

**Goal**: Prove ciphertexts match on-chain commitments.

```rust
// What we prove
Statement: "The ciphertext ct has commitment hash(ct) = c"

// Implementation
1. User generates commitment when encrypting (already done)
2. Commitment stored on-chain (already done)
3. Add: ZK proof that ciphertext matches commitment
4. Coprocessor verifies binding before processing
```

**Tools**: Groth16 or Plonk (small circuit, fast verification)

**Files to modify**:
- `sdk/src/encryption.ts` - Add commitment proof generation
- `programs/fhe_orderbook/` - Add commitment verification instruction
- `server/src/index.ts` - Verify proofs before forwarding to coprocessor

**Value**: Prevents ciphertext substitution attacks.

---

### Phase 2: Computation Consistency (6-12 months)

**Goal**: Prove FHE comparison results are consistent.

```rust
// What we prove
Statement: "Given encrypted values A and B, the comparison
           result R is consistent with TFHE semantics"

// Not proving full circuit - proving consistency
// If attacker claims wrong result, proof fails
```

**Approach**: Optimistic computation with fraud proofs

```
1. Coprocessor computes, publishes result
2. Challenge period (e.g., 10 blocks)
3. Anyone can submit fraud proof if result wrong
4. If no valid challenge, result accepted
```

**Tools**:
- RISC Zero for fraud proof generation
- On-chain verifier for dispute resolution

**Files to create**:
- `server/src/fraud-prover.ts` - Generate fraud proofs
- `programs/fhe_dispute/` - On-chain dispute resolution

**Value**: Economic security without full ZK overhead.

---

### Phase 3: Selective Operation Proofs (12-18 months)

**Goal**: ZK proofs for critical operations.

```rust
// Priority operations to prove
1. prices_cross(bid, ask) -> bool
   - Most critical for matching correctness
   - Relatively simple circuit

2. min(a, b) -> result
   - Determines match size
   - Medium complexity

3. Clearing price calculation
   - Can be optimistic (less critical)
```

**Implementation**:
```rust
// coprocessor/src/matching/comparators.rs
pub fn prices_cross_verified(
    bid_price: &FheUint64,
    ask_price: &FheUint64,
) -> (FheBool, MatchProof) {
    // Standard FHE comparison
    let result = bid_price.ge(ask_price);

    // Generate ZK proof
    let proof = ProofGenerator::prove_comparison(
        bid_price.as_bytes(),
        ask_price.as_bytes(),
        result.as_bytes(),
    );

    (result, proof)
}
```

**Tools**:
- Plonky2/Plonky3 for recursive proofs
- Custom circuits for FHE operations

**Value**: Cryptographic guarantee for core matching logic.

---

### Phase 4: Full Verifiable Computation (18-24+ months)

**Goal**: Complete ZK proof of FHE execution.

**Dependent on**:
- zkVM performance improvements (10-100x needed)
- FHE-specific ZK tooling
- Recursive proof aggregation

**Architecture**:
```
┌─────────────────────────────────────────────────────────────────┐
│                    FULL ZK-FHE FLOW                             │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  Batch of N orders → Coprocessor                               │
│                         │                                       │
│                         ▼                                       │
│  ┌─────────────────────────────────────────┐                   │
│  │ For each pair (i, j):                   │                   │
│  │   result_ij = match(order_i, order_j)   │                   │
│  │   proof_ij = prove(result_ij)           │                   │
│  └─────────────────────────────────────────┘                   │
│                         │                                       │
│                         ▼                                       │
│  ┌─────────────────────────────────────────┐                   │
│  │ Recursive aggregation:                  │                   │
│  │   batch_proof = aggregate(proof_1, ...) │                   │
│  └─────────────────────────────────────────┘                   │
│                         │                                       │
│                         ▼                                       │
│  On-chain: verify(batch_proof) → O(1) verification             │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

**Target metrics**:
- Proof generation: < 1 minute per batch
- Proof size: < 1 KB
- Verification: < 200k gas (Solana compute units)

---

## Part 6: Research Dependencies

### External Projects to Watch

| Project | Relevance | Status |
|---------|-----------|--------|
| **RISC Zero** | General zkVM, can run tfhe-rs | Production, improving |
| **SP1 (Succinct)** | Fast zkVM, LLVM-based | Production |
| **Zama fhEVM** | Native FHE + ZK integration | Research |
| **Sunscreen** | FHE compiler with ZK | Early stage |
| **Plonky3** | Fast recursive proofs | Development |
| **Jolt** | Lookup-based zkVM | Research |

### Key Research Papers

1. **"Verifiable FHE"** - Theoretical foundations
2. **"RISC Zero Architecture"** - zkVM approach
3. **"Folding Schemes"** - Efficient recursion (Nova, Sangria)
4. **"Lookup Arguments"** - Efficient range proofs

---

## Part 7: Risk Assessment

### Technical Risks

| Risk | Likelihood | Impact | Mitigation |
|------|------------|--------|------------|
| zkVM too slow | Medium | High | Hybrid approach, selective proofs |
| Proof size too large | Medium | Medium | Recursive aggregation |
| On-chain verification cost | Low | Medium | Batch proofs |
| Research doesn't mature | Low | High | Maintain trust-based fallback |

### Strategic Risks

| Risk | Likelihood | Impact | Mitigation |
|------|------------|--------|------------|
| Competitor achieves first | Medium | Medium | Focus on hybrid approach |
| Standards diverge | Low | Medium | Abstract proof interface |
| Regulatory uncertainty | Low | Low | Proofs improve auditability |

---

## Part 8: Resource Requirements

### Phase 1 (Commitment Binding)
- 1 cryptography engineer (3 months)
- 1 Solana developer (2 months)
- ZK tooling licenses/infrastructure

### Phase 2 (Consistency)
- 1 cryptography engineer (6 months)
- 1 systems engineer (3 months)
- Dispute resolution audit

### Phase 3+ (Full ZK)
- 2 cryptography engineers (ongoing)
- Research partnerships
- Significant compute infrastructure

---

## Part 9: Success Metrics

| Phase | Metric | Target |
|-------|--------|--------|
| Phase 1 | Commitment proofs verified | 100% of orders |
| Phase 2 | Fraud proofs generated | < 1 minute |
| Phase 3 | Comparison proofs | < 10 seconds |
| Phase 4 | Full batch proofs | < 1 minute |
| All | On-chain verification cost | < 50k compute units |

---

## Conclusion

ZK-FHE is the path from "trust the coprocessor" to "verify the coprocessor." Our architecture is positioned for this transition:

1. **Commitments exist** - We already generate and store ciphertext commitments
2. **Modular coprocessor** - Proof generation can be added as a layer
3. **Batch processing** - Amortizes proof costs
4. **Threshold structure** - Aligns with distributed proving

**Recommended path**:
1. Start with commitment binding (high value, achievable now)
2. Add optimistic execution with fraud proofs
3. Implement selective operation proofs as tooling matures
4. Full ZK-FHE when research enables it

The goal isn't to wait for perfect ZK-FHE. It's to **incrementally reduce trust** as technology allows, while maintaining the privacy guarantees users rely on today.

---

## Appendix: Proof of Concept Code

### Commitment Proof (Phase 1)

```typescript
// sdk/src/commitment-proof.ts

import { groth16 } from 'snarkjs';

export interface CommitmentProof {
  proof: Uint8Array;
  publicInputs: {
    commitment: string;  // SHA-256 hash
  };
}

export async function generateCommitmentProof(
  ciphertext: Uint8Array,
  randomness: Uint8Array
): Promise<CommitmentProof> {
  // Circuit: prove knowledge of preimage
  // Public: commitment = SHA256(ciphertext || randomness)
  // Private: ciphertext, randomness

  const input = {
    ciphertext: Array.from(ciphertext),
    randomness: Array.from(randomness),
  };

  const { proof, publicSignals } = await groth16.fullProve(
    input,
    'circuits/commitment.wasm',
    'circuits/commitment.zkey'
  );

  return {
    proof: serializeProof(proof),
    publicInputs: {
      commitment: publicSignals[0],
    },
  };
}
```

### Fraud Proof Interface (Phase 2)

```rust
// coprocessor/src/fraud/mod.rs

pub trait FraudProvable {
    /// Generate proof that a claimed result is incorrect
    fn prove_fraud(
        &self,
        claimed_result: &[u8],
        actual_computation: &ComputationTrace,
    ) -> Option<FraudProof>;
}

pub struct FraudProof {
    /// RISC Zero receipt proving incorrect execution
    pub receipt: Receipt,
    /// Index of first divergence
    pub divergence_point: u64,
    /// Correct result
    pub correct_result: Vec<u8>,
}

impl FraudProvable for MatchingEngine {
    fn prove_fraud(
        &self,
        claimed: &[u8],
        trace: &ComputationTrace,
    ) -> Option<FraudProof> {
        // Re-execute in zkVM
        let env = ExecutorEnv::builder()
            .add_input(&trace.inputs)
            .build()?;

        let receipt = default_prover()
            .prove(env, MATCHING_ELF)?;

        let correct: Vec<u8> = receipt.journal.decode()?;

        if correct != claimed {
            Some(FraudProof {
                receipt,
                divergence_point: find_divergence(claimed, &correct),
                correct_result: correct,
            })
        } else {
            None  // No fraud detected
        }
    }
}
```

---

## Related Documents

| Document | Purpose |
|----------|---------|
| [INNOVATION-ROADMAP.md](../INNOVATION-ROADMAP.md) | Overall technical roadmap |
| [VISION.md](../VISION.md) | Long-term product vision |
| [SECURITY_AUDIT_CHECKLIST.md](../server/docs/SECURITY_AUDIT_CHECKLIST.md) | Current security model |

---

*This document is exploratory. Update as research progresses and tooling matures.*

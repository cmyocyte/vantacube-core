# Mathematics of Encrypted Batch Clearing

## The Clearing Problem

We have a set of encrypted orders that need to be matched without the server learning individual prices or volumes. The mathematical structure is a **discrete supply-demand crossing** computed entirely on ciphertexts.

### Setup

Let there be `B` price buckets indexed `i ∈ {0, 1, ..., B-1}`, where bucket 0 is the most aggressive (highest bid / lowest ask) after inversion.

For a batch of orders, define:
- **b[i]** = total encrypted bid volume at bucket `i`
- **a[i]** = total encrypted ask volume at bucket `i`

These are BFV ciphertexts packed into SIMD slots - one slot per bucket. The server sees the ciphertexts but cannot read `b[i]` or `a[i]`.

### Crossing Detection via Prefix/Suffix Sums

The clearing algorithm finds where cumulative demand meets cumulative supply:

```
PS_b[i] = Σ_{j=0}^{i} b[j]     (prefix sum - cumulative bid demand)
SS_a[i] = Σ_{j=i}^{B-1} a[j]   (suffix sum - cumulative ask supply)
```

The **crossing bucket** `c*` is:

```
c* = max { i : PS_b[i] ≥ SS_a[i] }
```

This is the standard Walrasian auction clearing condition: the price where aggregate demand first exceeds aggregate supply, computed from the most aggressive side inward.

Both sums are computed homomorphically via `log₂(B)` rotate-and-add steps - no multiplication needed, so **depth cost = 0**.

### The Quantization Requirement

The comparison `PS_b[i] ≥ SS_a[i]` must be done on encrypted integers. We use a BSGS (Baby-step Giant-step) polynomial approximation of the comparison function, which is **exact for |diff| ≤ 15**.

This means we need:

```
|PS_b[i] - SS_a[i]| ≤ 15   ∀ i
```

Since raw volumes can be arbitrary, we **quantize** both sides independently:

```
q_b[i] = round(b[i] · 15 / T_b)    where T_b = Σ b[j]
q_a[i] = round(a[i] · 15 / T_a)    where T_a = Σ a[j]
```

**Critical insight**: the scaling is **per-side independent**, not shared. This preserves the crossing point because we're effectively comparing:

```
PS_b[i]/T_b  vs  SS_a[i]/T_a
```

which is the **proportional crossing** - where the fraction of total demand accumulated from the aggressive end meets the fraction of total supply remaining. The quantized prefix sum ranges `[0, ~15]` and the quantized suffix sum ranges `[~15, 0]`, so their difference is always in `[-15, 15]`.

If we used a shared scale factor `15/max(T_b, T_a)`, the smaller side would be permanently below the larger side at every slot - `ge` would return constant TRUE or FALSE, and matched volume would be 0.

### BSGS Polynomial Comparison

The comparison `ge(x, y)` evaluates a degree-30 Chebyshev-like polynomial `P(x-y)` where:

```
P(d) ≈ 1  if d ≥ 0    (TRUE)
P(d) ≈ 0  if d < 0    (FALSE)
```

This is exact (not approximate) for `|d| ≤ 15` because the polynomial is constructed to hit the exact values at integer points in this range.

BSGS evaluation with parameter `k=16`:
- **Baby steps**: compute `{1, z, z², ..., z^(k-1)}` where `z = x - y` - this costs `k-1 = 15` multiplications
- **Giant steps**: combine baby-step powers into the degree-30 result
- **Total multiplicative depth**: 5

### Noise Budget

BFV parameters for ranged comparison: `[60, 40, 40, 40, 40, 40, 60]` - 7 RNS moduli, **depth 6**.

| Operation | Multiplicative Depth | Noise |
|-----------|---------------------|-------|
| Prefix sum (7 rotate+adds) | 0 | Additive (rotation key-switching) |
| Suffix sum (7 rotate+adds) | 0 | Additive |
| BSGS ge (degree 30, k=16) | 5 | Multiplicative |
| **Total** | **5** | **1 level headroom** |

At `B=128`, the 14 rotation rounds (7 prefix + 7 suffix) consume enough additive noise that depth-5 parameters are insufficient - depth 6 is required. This is why `BfvParams::for_ranged_comparison()` exists as a separate parameter set.

### Security Model: What the Server Learns

**Server learns**: The crossing bucket `c*` (after threshold decryption) and the matched volume at `c*`. This is the **minimum information disclosure** - you can't settle trades without knowing the clearing price and fill amounts.

**Server does NOT learn**:
- Individual order prices or volumes
- Which bucket any specific order maps to (oblivious insertion)
- The shape of the supply/demand curves (only the crossing point)
- Whether a specific user's order was filled (per-user encrypted fills)

The threshold decryption (polynomial Shamir sharing of the BFV secret key) ensures no single node can decrypt even the crossing result - a quorum is required.

### Oblivious Insertion

For V2 (oblivious) orders, the client encrypts a **one-hot vector**:

```
e_i[j] = Enc(δ_{i,j} · v)    where δ is Kronecker delta
```

The server computes `V_new = V_old + e_i` which adds volume `v` to bucket `i` without knowing `i`. This is a depth-0 operation (`add` on ciphertexts).

The one-hot is encoded as a BFV polynomial via `Encoding::poly()` to avoid NTT slot permutation issues between the `fhe` crate and HEonGPU.

### Fill Allocation

After clearing at bucket `c*` with matched volume `M`:

For each order `k` on the bid side with one-hot `e_k`:

```
fill_mask = encrypt(1_{j ≤ c*})    (1 for slots at or below clearing price)
masked_k  = e_k ⊗ fill_mask        (encrypted multiplication, depth 1)
```

Then decrypt `masked_k` to get the per-order fill indicator. Pro-rata allocation:

```
fill_k = (v_k / T_side) · M
```

This is done in plaintext after single-value decryption (threshold peek), keeping the depth budget at 1 for the fill mask multiplication.

### Throughput Model

The bottleneck is the GPU clearing step at **2.6ms** per batch. With HTTP ingestion at **106K TPS**, the system can accumulate orders far faster than it clears them. The effective clearing throughput is:

```
Batches/sec = 1000 / (2.6 + overhead) ≈ 200-300 batches/sec
Orders/batch = limited by SIMD slots (8192 for N=16384)
```

In practice, batch intervals are set to 3-5 seconds to accumulate meaningful liquidity, giving ~20-50K orders per batch comfortably within SIMD capacity.

---

## BFV Encryption Scheme

Ring: `R_q = Z_q[X]/(X^N + 1)`, where `N` is a power of 2.

| Parameter | Value |
|-----------|-------|
| Polynomial degree N | 16,384 (SIMD), 8,192 (client) |
| Plaintext modulus p | 786,433 |
| Ciphertext modulus Q | Product of RNS primes |
| SIMD slots | N/2 = 8,192 (SIMD), 4,096 (client) |
| Standard params | [60, 40, 40, 60] - depth 3 |
| Comparison params | [60, 40, 40, 40, 40, 60] - depth 5 |
| Ranged comparison params | [60, 40, 40, 40, 40, 40, 60] - depth 6 |

Encryption: `ct = (a, a·s + e + Δ·m)` where `Δ = ⌊Q/p⌋`.

SIMD encoding: NTT-based packing gives `N/2` independent plaintext slots via the Chinese Remainder Theorem decomposition of `Z_p[X]/(X^N + 1)`.

---

## Economics and Game Theory of Encrypted Batch Clearing

### 1. The Mechanism Design Problem

An exchange is a mechanism that maps reported preferences (orders) into allocations (fills) and payments (settlement). The classical mechanism design question: **can we design a mechanism where truthful reporting is optimal?**

In a standard continuous limit order book (CLOB), truthful reporting is NOT a dominant strategy. Traders shade their bids, split orders, time their submissions - all because the order book is public and others can react to their information. The equilibrium involves strategic behavior that reduces total welfare.

Our system changes the information structure of the game. Let's formalize this.

### 2. The Game: Standard CLOB vs. Encrypted Batch

**Players**: `N` traders, each with private valuation `v_i` and quantity `q_i`.

**Standard CLOB** - each trader chooses a strategy `σ_i(v_i, H_t)` mapping their private value and the observable order book history `H_t` into an action (limit/market order at some price and size). The key feature: `H_t` is public. Every participant observes the full order book state.

**Encrypted Batch** - each trader chooses `σ_i(v_i)` mapping ONLY their private value into an encrypted order. There is no `H_t` because:
- The current batch contents are encrypted (unreadable)
- The only public information is `c*` and `M` from PREVIOUS batches
- No trader can condition on other traders' actions within the same batch

This is the critical game-theoretic difference: **the encrypted batch auction is a simultaneous-move game, not a sequential game**. In mechanism design terms, we've converted an extensive-form game (where move order and observation matter) into a normal-form game (where everyone moves simultaneously in ignorance of others' choices).

### 3. Incentive Compatibility: The Truthful Bidding Result

**Theorem (informal)**: In a uniform-price sealed-bid auction with encrypted bids, truthful bidding is an approximate Bayesian Nash equilibrium for small traders, and strategic deviation provides diminishing returns as the number of participants grows.

**Intuition**: In a Vickrey (second-price) auction, truthful bidding is a dominant strategy because the price you pay is determined by others' bids, not your own. Our batch clearing is a uniform-price auction: all fills execute at the clearing price `p(c*)`, regardless of individual bid prices.

For a buyer with value `v_i`:
- Bidding truthfully at `v_i`: fills if `v_i ≥ p(c*)`, at price `p(c*)`
- Bidding below value at `v_i - ε`: might miss fills if `v_i - ε < p(c*) ≤ v_i`
- Bidding above value at `v_i + ε`: might fill at a loss if `v_i < p(c*) ≤ v_i + ε`

The expected cost of shading (missed fills) exceeds the expected benefit (no benefit - you pay `p(c*)` regardless) when the trader is small relative to the market. This is the standard uniform-price auction result (Wilson 1979, Back and Zender 1993).

**Large traders** can still have incentive to shade (demand reduction) to move `c*` in their favor. But encryption makes this harder: you can't see the current aggregate and calibrate your shading. You're shading blind. The expected gain from blind shading is second-order in trader size.

### 4. Adverse Selection: The Glosten-Milgrom Model Under Encryption

The Glosten-Milgrom (1985) model explains why bid-ask spreads exist: market makers face a population of informed and uninformed traders. When a buy order arrives, it's more likely to come from someone who knows the asset is undervalued. The spread compensates for this **adverse selection**.

Define:
- `μ` = probability a trader is informed
- `V` = true asset value (known to informed traders, unknown to uninformed)
- `σ_V` = volatility (uncertainty in `V`)

**Standard CLOB spread** (Glosten-Milgrom):

```
s_CLOB = 2μ · E[|V - p_mid|] ≈ 2μ · σ_V
```

The spread scales linearly with the proportion of informed traders and with volatility.

**Encrypted batch spread**: The informed trader's advantage is **temporal**, not informational at the point of matching. In a CLOB, the informed trader sees the current state and picks off stale quotes. In a batch:

1. Orders are submitted simultaneously (can't condition on the book)
2. The matching engine is blind (can't leak information during collection)
3. All orders in the batch execute at the same price

The informed trader can still profit from knowing `V` - they buy when `V > p(c*)` and sell when `V < p(c*)`. But they can't pick off specific stale quotes because there are no resting quotes to pick off. The adverse selection cost to the market maker shifts from **order-by-order sniping** to **aggregate flow prediction**, which is much harder.

**Encrypted batch spread**:

```
s_FHE = 2μ · E[|V - p_mid|] · (1 - ρ)
```

where `ρ ∈ [0.4, 0.8]` is the **information rent reduction** from batch aggregation and encryption. The maker can't be sniped on individual quotes, and the informed trader can't see the aggregate before committing.

Empirically, TradFi dark pools show `ρ ≈ 0.4-0.5`. With FHE (stronger guarantee than operational privacy), `ρ` should be higher.

### 5. MEV as a Tax: Formal Extraction Model

Define MEV extraction on a public mempool:

**Sandwich attack profit** for a victim order of size `q` on a pool with liquidity `L`:

```
π_sandwich = q² / (2L) · (1 - fee_rate)
```

This comes from the constant-product AMM formula: the attacker front-runs to move the price by `q/L`, the victim trades at the worse price, and the attacker back-runs to capture the difference. It's quadratic in order size - large orders are disproportionately taxed.

**Front-running profit** on a limit order book for an informed order:

```
π_frontrun = Δp · q_front
```

where `Δp` is the expected price impact of the victim's order and `q_front` is the front-runner's size.

**Total MEV tax** on a venue with volume `V_daily`:

```
MEV_daily = α · V_daily · avg_impact
```

where `α` is the fraction of volume that is extractable (typically 1-5% on public mempools) and `avg_impact` is the average price impact.

**Under FHE**: `π_sandwich = 0` and `π_frontrun = 0` because the attacker cannot observe the victim's order (it's encrypted) and cannot predict the clearing price (it depends on all encrypted orders in the batch). The MEV extraction function becomes:

```
π_MEV_FHE = 0    (for all information-based extraction strategies)
```

This is not an approximation - it's a cryptographic guarantee. The attacker would need to break BFV to extract value, which requires solving the Ring-LWE problem.

### 6. Welfare Analysis: Surplus Distribution

Define total surplus as the sum of consumer surplus (takers) and producer surplus (makers):

```
W = W_taker + W_maker + W_mev + W_platform
```

On a public CLOB:
- `W_taker = Σ (v_i - p_fill) · q_i - MEV_extracted_from_taker`
- `W_maker = Σ spread_earned - adverse_selection_losses`
- `W_mev = MEV_total` (transferred to searchers/validators)
- `W_platform = fees`

On an encrypted batch:
- `W_taker = Σ (v_i - p(c*)) · q_i` (no MEV extraction)
- `W_maker = Σ spread_earned` (no adverse selection losses per-order)
- `W_mev = 0` (no MEV exists to extract)
- `W_platform = fees + privacy_premium`

The key result: **total welfare increases** because `W_mev` was pure rent extraction (a transfer from takers/makers to searchers that required real resources to capture - gas, infrastructure, latency optimization). Eliminating MEV converts deadweight loss (resources spent on extraction) into surplus retained by participants.

The **Pareto improvement** condition: if the platform charges a privacy premium `π_p` such that:

```
π_p < MEV_per_trade + adverse_selection_cost_per_trade
```

then every participant is strictly better off than on a public venue.

### 7. Batch Interval Optimization

The batch interval `τ` creates a tradeoff:

**Longer batches** (larger `τ`):
- (+) More orders per batch → better price discovery, more liquidity
- (+) Lower clearing cost per order (fixed GPU cost amortized)
- (-) Higher latency for traders who want immediate execution
- (-) More exposure to price movement during the batch window

**Shorter batches** (smaller `τ`):
- (+) Lower latency, closer to continuous execution feel
- (-) Fewer orders per batch → thinner crossing, more partial fills
- (-) Higher per-order GPU cost

The optimal interval minimizes the total cost:

```
C(τ) = λ_latency · τ + λ_liquidity / (λ_arrival · τ) + c_gpu / (λ_arrival · τ)
```

where `λ_arrival` is the order arrival rate, `λ_latency` is the latency cost coefficient, and `c_gpu` is the fixed clearing cost.

Taking the derivative and setting to zero:

```
τ* = √((λ_liquidity + c_gpu) / (λ_latency · λ_arrival))
```

For our parameters:
- `c_gpu = 2.6ms` (negligible amortized cost)
- `λ_arrival = 106K/s` (ingestion capacity)
- At moderate volume (~1000 orders/sec), `τ* ≈ 1-3 seconds`
- At low volume (~10 orders/sec), `τ* ≈ 5-10 seconds`

**Budish (2015) randomization**: The batch interval should NOT be deterministic, because a predictable clearing time creates a last-mover advantage (submitting orders just before the deadline with the freshest information). Adding uniform random jitter `τ ~ U[τ* - δ, τ* + δ]` eliminates the timing game. Our implementation does this.

### 8. Liquidity Equilibrium and Network Effects

Exchange liquidity exhibits **positive network effects**: more liquidity attracts more volume, which attracts more liquidity providers. The equilibrium is characterized by a **tipping point**.

Model the exchange as having liquidity `L(t)` and volume `V(t)`:

```
dL/dt = α · V(t) - β · L(t)    (liquidity grows with volume, decays with cost)
dV/dt = γ · L(t) - δ · V(t)    (volume grows with liquidity, decays naturally)
```

This is a standard predator-prey system. The non-trivial equilibrium is:

```
L* = (γ/δ) · V*
V* = (α/β) · L*
→ L* = αγ/(βδ), V* = αγ/(βδ) · (δ/γ)
```

The equilibrium exists when `αγ > βδ`, i.e., when the growth rate of the network effect exceeds the decay rate. For an encrypted venue, `α` (liquidity response to volume) is higher than for a public venue because:

1. **Market makers face lower adverse selection** → lower cost of providing liquidity → `β` decreases
2. **Takers face zero MEV** → more willing to route orders → `γ` increases
3. **Informed traders prefer privacy** → higher `V(t)` base → faster bootstrap

The implication: the **basin of attraction** for the positive equilibrium is larger for an encrypted venue. The tipping point comes sooner.

### 9. Price of Privacy: Computational Cost Model

FHE is not free. The economic question: does the computational cost exceed the MEV savings?

**Cost per clearing cycle**:

```
c_clear = GPU_hourly_rate / (3600 / τ)
        = $2.50/hr / (3600 / 3s)
        = $2.50 / 1200
        = $0.002 per batch
```

**Cost per order** at 1000 orders/batch: `$0.000002` = 0.0002 cents.

**MEV savings per order** (conservative estimate):
- Average trade size: $1,000
- Average MEV extraction: 5-20 bps
- MEV saved: $0.50 - $2.00 per trade

The ratio: **MEV savings are 250,000x to 1,000,000x larger than the computational cost**. The "price of privacy" in FHE compute is negligible relative to the economic value it creates.

Even at retail scale ($100 trades, 1 bps MEV), the savings ($0.01) are still 5,000x the compute cost. FHE is economically viable at any scale where MEV extraction exists.

### 10. Information Revelation Over Time

While individual batches reveal only `(c*, M)`, a sequence of batch results reveals information about aggregate market dynamics:

```
{(c*_t, M_t)}_{t=1}^{T}
```

An observer sees clearing price and volume over time. This is equivalent to the **transaction tape** in traditional markets - you see trade prices and volumes but not the order book. This is actually the NBBO (National Best Bid and Offer) standard in US equity markets.

The critical distinction: even with the time series, an observer cannot reconstruct:
- The depth at any price level (how much was resting away from `c*`)
- Individual order sizes (only aggregate `M`)
- Which traders participated (oblivious insertion + encrypted fills)
- Unfilled order information (resting liquidity remains encrypted)

This is **strictly less information** than any existing public exchange reveals, and comparable to what a TradFi dark pool's transaction tape shows - but with cryptographic rather than contractual guarantees.

### 11. Comparison: Economics of Alternative Privacy Approaches

| Approach | Compute Cost/Trade | MEV Protection | Latency Cost | Trust Premium |
|----------|-------------------|----------------|--------------|---------------|
| **FHE Batch** | ~$0.000002 | Complete | τ ≈ 3-5s | None (cryptographic) |
| MPC (3-party) | ~$0.001 | Complete | ~100ms | N-of-M honesty |
| TEE (SGX) | ~$0.00001 | Partial (side-channels) | <1ms | Hardware attestation |
| Private mempool | ~$0 | Partial (operator sees) | ~0 | Operator honesty |
| TradFi dark pool | ~$0 | Contractual | <1ms | Regulatory + contractual |

FHE has the highest per-trade compute cost in absolute terms but the lowest **trust premium** (zero). When you factor in the expected cost of trust failures (operator front-running, SGX exploits, MPC collusion), the risk-adjusted cost of FHE is lowest for any participant with material capital at risk.

### 12. The Endgame: Privacy as Default Infrastructure

The economic equilibrium of a world where FHE computation is cheap:

1. **All order matching becomes encrypted** - there's no economic reason to run a public order book if encrypted matching is fast enough. The only reason public books exist today is that FHE was too slow.

2. **MEV extraction collapses as an industry** - the ~$1B/year MEV extraction economy on Ethereum exists because order flow is public. Encrypted mempools and matching engines eliminate the input to MEV strategies.

3. **Spreads converge to the inventory-risk floor** - with adverse selection eliminated cryptographically, the bid-ask spread reflects only the market maker's inventory risk and operational cost. For liquid assets, this could be sub-basis-point.

4. **Price discovery shifts to the clearing price sequence** - instead of continuous price updates from an order book, markets produce discrete price signals at batch boundaries. This is sufficient for all practical purposes (the NYSE operated on periodic batch auctions for 200 years before electronic continuous trading).

5. **The privacy premium becomes the platform's moat** - unlike speed (where someone can always build a faster system) or liquidity (which can migrate), cryptographic privacy is a binary property. Either the math works or it doesn't. You can't half-encrypt an order.

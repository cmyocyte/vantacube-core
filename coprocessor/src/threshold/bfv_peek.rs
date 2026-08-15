//! BFV-Native Threshold Peek
//!
//! Threshold-decrypts ONLY crossing boolean flags from the SIMD clearing
//! pipeline. Reveals book shape (which price levels cross) but NOT volumes,
//! user identity, or exact prices.
//!
//! # Architecture
//!
//! BFV ciphertext = (c0, c1) where c0, c1 ∈ Z_Q[X]/(X^N+1), stored in RNS/NTT form.
//! BFV decryption: m_poly = c0 + c1·s (mod Q), then scale to recover plaintext.
//!
//! **Threshold sharing** (Shamir, coefficient-wise):
//! - BFV secret key `s` is a polynomial of degree N-1
//! - Each coefficient is independently shared: f_j(0) = s_j, share_i = f_j(i)
//! - Works identically in each RNS modulus (shares are computed mod each q_k)
//!
//! **Partial decryption**:
//! - Node i computes: partial_i = c1 · s_i (mod Q) — element-wise in NTT domain
//!
//! **Combining**:
//! - Lagrange interpolation coefficient-wise: combined = Σ λ_i · partial_i
//! - Recover: message_poly = c0 + combined (mod Q)
//! - Decode crossing flags: slot value < p/2 → true (crossing)
//!
//! **Privacy guarantee**: Each node sees only its partial decryption. No single
//! node can reconstruct the full secret key or the plaintext crossing flags.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// BFV polynomial key share for one threshold node.
///
/// The share is a polynomial of degree N-1 stored in RNS/NTT representation.
/// For the SIMD context (N=16384, 7 RNS primes), this is 7×16384 = 114,688 u64 values.
///
/// In NTT domain, polynomial multiplication becomes element-wise multiply.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BfvKeyShare {
    /// Node index (1-indexed, consistent with existing DKG)
    pub node_index: u32,
    /// Polynomial coefficients in RNS/NTT domain.
    /// Layout: `[rns_0: [coeff_0..N-1], rns_1: [coeff_0..N-1], ...]`
    pub coefficients: Vec<u64>,
    /// Polynomial modulus degree (N)
    pub poly_degree: usize,
    /// Number of RNS moduli (|Q|)
    pub num_moduli: usize,
    /// The RNS moduli values (for modular arithmetic)
    pub moduli: Vec<u64>,
}

/// Partial decryption share: c1 · s_i (mod Q).
///
/// Each node computes this from its key share and the extracted ciphertext
/// without learning anything about other shares or the full secret key.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BfvPeekShare {
    /// Node index (1-indexed)
    pub node_index: u32,
    /// Partial decryption polynomial in RNS/NTT domain.
    /// Same layout as `BfvKeyShare.coefficients`.
    pub partial: Vec<u64>,
    /// Polynomial modulus degree (N)
    pub poly_degree: usize,
    /// Number of RNS moduli
    pub num_moduli: usize,
    /// The RNS moduli values
    pub moduli: Vec<u64>,
}

/// BFV ciphertext extracted from GPU for threshold ceremony.
///
/// Contains the two polynomials (c0, c1) that make up a BFV ciphertext,
/// serialized in RNS/NTT domain from GPU memory.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BfvCiphertextForPeek {
    /// c0 polynomial in RNS/NTT domain
    pub c0: Vec<u64>,
    /// c1 polynomial in RNS/NTT domain
    pub c1: Vec<u64>,
    /// Polynomial modulus degree (N)
    pub poly_degree: usize,
    /// Number of RNS moduli (|Q|)
    pub num_moduli: usize,
    /// RNS moduli values
    pub moduli: Vec<u64>,
    /// Plaintext modulus (p, for final decoding)
    pub plain_modulus: u64,
}

/// Result of threshold peek: decoded crossing flags.
#[derive(Clone, Debug)]
pub struct PeekResult {
    /// Crossing flags per SIMD slot (true = crossing at this bucket)
    pub crossing_flags: Vec<bool>,
    /// Number of active buckets examined
    pub num_buckets: usize,
    /// First crossing bucket index (None if no crossing)
    pub first_crossing: Option<usize>,
    /// Contributing node indices
    pub contributors: Vec<u32>,
}

// ---------------------------------------------------------------------------
// Threshold Decryptor
// ---------------------------------------------------------------------------

/// BFV-native threshold decryptor for peek operations.
///
/// Collects polynomial partial decryption shares from threshold nodes,
/// combines them via coefficient-wise Lagrange interpolation, and
/// recovers the SIMD-packed crossing flags.
pub struct BfvThresholdDecryptor {
    /// Threshold required (t in t-of-n)
    threshold: u32,
    /// Total nodes in the threshold scheme
    total_nodes: u32,
    /// Collected peek shares per request
    pending: HashMap<String, Vec<BfvPeekShare>>,
    /// Registered ciphertexts (c0 needed for final decryption step)
    ciphertexts: HashMap<String, BfvCiphertextForPeek>,
}

impl BfvThresholdDecryptor {
    /// Create a new BFV threshold decryptor for a t-of-n scheme.
    pub fn new(threshold: u32, total_nodes: u32) -> Self {
        Self {
            threshold,
            total_nodes,
            pending: HashMap::new(),
            ciphertexts: HashMap::new(),
        }
    }

    /// Register a ciphertext for threshold peek.
    ///
    /// The ciphertext must be registered before shares can be submitted.
    /// The c0 component is needed for the final decryption step.
    pub fn register_ciphertext(&mut self, peek_id: &str, ct: BfvCiphertextForPeek) -> Result<()> {
        let expected = ct.poly_degree * ct.num_moduli;
        if ct.c0.len() != expected || ct.c1.len() != expected {
            return Err(anyhow!(
                "Ciphertext dimension mismatch: expected {} coefficients, got c0={}, c1={}",
                expected, ct.c0.len(), ct.c1.len()
            ));
        }
        if ct.moduli.len() != ct.num_moduli {
            return Err(anyhow!(
                "Moduli count mismatch: num_moduli={}, moduli.len()={}",
                ct.num_moduli, ct.moduli.len()
            ));
        }
        self.ciphertexts.insert(peek_id.to_string(), ct);
        Ok(())
    }

    /// Add a partial decryption share.
    ///
    /// Returns `Some(PeekResult)` when threshold is reached and the
    /// crossing flags are recovered. Returns `None` if more shares are needed.
    pub fn add_share(&mut self, peek_id: &str, share: BfvPeekShare) -> Result<Option<PeekResult>> {
        // Validate node index
        if share.node_index == 0 || share.node_index > self.total_nodes {
            return Err(anyhow!(
                "Invalid node index: {} (valid range: 1..{})",
                share.node_index, self.total_nodes
            ));
        }

        // Validate ciphertext exists
        let ct = self.ciphertexts.get(peek_id)
            .ok_or_else(|| anyhow!("No ciphertext registered for peek_id: {}", peek_id))?;

        // Validate share dimensions match ciphertext
        let expected = ct.poly_degree * ct.num_moduli;
        if share.partial.len() != expected {
            return Err(anyhow!(
                "Share dimension mismatch: expected {}, got {}",
                expected, share.partial.len()
            ));
        }

        // Check for duplicates
        let shares = self.pending.entry(peek_id.to_string()).or_default();
        if shares.iter().any(|s| s.node_index == share.node_index) {
            return Err(anyhow!("Duplicate share from node {}", share.node_index));
        }

        shares.push(share);

        // Check if threshold met
        if shares.len() >= self.threshold as usize {
            let shares = self.pending.remove(peek_id).unwrap();
            let ct = self.ciphertexts.remove(peek_id).unwrap();
            return Ok(Some(combine_bfv_shares(&shares, &ct, self.threshold)?));
        }

        Ok(None)
    }

    /// Get the threshold parameter.
    pub fn threshold(&self) -> u32 {
        self.threshold
    }

    /// Get number of shares received for a peek request.
    pub fn shares_received(&self, peek_id: &str) -> usize {
        self.pending.get(peek_id).map(|s| s.len()).unwrap_or(0)
    }

    /// Clear pending shares and ciphertext for a peek request (e.g., on timeout).
    pub fn clear_pending(&mut self, peek_id: &str) {
        self.pending.remove(peek_id);
        self.ciphertexts.remove(peek_id);
    }
}

// ---------------------------------------------------------------------------
// Core Operations
// ---------------------------------------------------------------------------

/// Combine threshold partial decryption shares and recover crossing flags.
///
/// Steps:
/// 1. Compute Lagrange coefficients at x=0 for each RNS modulus
/// 2. Lagrange-combine partial polynomials coefficient-wise
/// 3. Add c0 to get message polynomial: m_poly = c0 + combined
/// 4. Decode crossing flags from message polynomial slots
pub fn combine_bfv_shares(
    shares: &[BfvPeekShare],
    ct: &BfvCiphertextForPeek,
    threshold: u32,
) -> Result<PeekResult> {
    let t = threshold as usize;
    if shares.len() < t {
        return Err(anyhow!("Insufficient shares: {} < {}", shares.len(), t));
    }

    let n = ct.poly_degree;
    let num_moduli = ct.num_moduli;

    // Validate unique node indices
    let mut seen = std::collections::HashSet::new();
    for share in &shares[..t] {
        if !seen.insert(share.node_index) {
            return Err(anyhow!("Duplicate node index {} in shares", share.node_index));
        }
    }

    // Node evaluation points (1-indexed)
    let x_values: Vec<u64> = shares[..t].iter()
        .map(|s| s.node_index as u64)
        .collect();

    // Combine partial decryptions coefficient-wise with Lagrange interpolation.
    // For each RNS modulus q_k and polynomial coefficient j:
    //   combined[k*N + j] = Σ_i λ_i · partial_i[k*N + j] (mod q_k)
    let mut combined = vec![0u64; n * num_moduli];

    for k in 0..num_moduli {
        let q_k = ct.moduli[k];

        // Compute Lagrange coefficients mod q_k
        let lambdas = compute_lagrange_coefficients_mod(&x_values, q_k)?;

        for j in 0..n {
            let idx = k * n + j;
            let mut sum = 0u128;
            for (i, share) in shares[..t].iter().enumerate() {
                sum += (lambdas[i] as u128) * (share.partial[idx] as u128);
            }
            combined[idx] = (sum % q_k as u128) as u64;
        }
    }

    // Decryption: message_poly = c0 + combined (mod Q)
    // In RNS: for each modulus, add c0[k*N+j] + combined[k*N+j] mod q_k
    let mut message_poly = vec![0u64; n * num_moduli];
    for k in 0..num_moduli {
        let q_k = ct.moduli[k];
        for j in 0..n {
            let idx = k * n + j;
            message_poly[idx] = add_mod(ct.c0[idx], combined[idx], q_k);
        }
    }

    // Decode crossing flags from message polynomial.
    //
    // In BFV, after computing c0 + c1·s, the result ≈ (Q/p)·m + noise.
    // The message m is recovered by: round(p·val / Q) mod p.
    //
    // For crossing booleans (values 0 or 1), we use the first RNS modulus
    // as an approximation: scaled = round(p · val / q_0) mod p.
    // Values < p/2 → true (crossing), >= p/2 → false.
    //
    // NOTE: This simplified decoding works for boolean values because the
    // noise is small relative to q_0/p. For production with non-boolean
    // messages, full RNS-to-CRT reconstruction would be needed.
    let p = ct.plain_modulus;
    let q0 = ct.moduli[0];
    let slot_count = n / 2;

    let mut crossing_flags = Vec::with_capacity(slot_count);
    for j in 0..slot_count {
        let val = message_poly[j];
        let scaled = ((val as u128 * p as u128 + q0 as u128 / 2) / q0 as u128) as u64 % p;
        crossing_flags.push(scaled < p / 2);
    }

    let first_crossing = crossing_flags.iter().position(|&f| f);

    Ok(PeekResult {
        crossing_flags,
        num_buckets: slot_count,
        first_crossing,
        contributors: shares[..t].iter().map(|s| s.node_index).collect(),
    })
}

/// Compute a partial decryption share from a key share and ciphertext c1.
///
/// Computes: `partial = c1 · s_i (mod Q)` in RNS/NTT domain.
/// In NTT domain, polynomial multiplication is element-wise.
pub fn compute_peek_share(
    key_share: &BfvKeyShare,
    ct: &BfvCiphertextForPeek,
) -> Result<BfvPeekShare> {
    let n = ct.poly_degree;
    let num_moduli = ct.num_moduli;
    let expected = n * num_moduli;

    if key_share.coefficients.len() != expected {
        return Err(anyhow!(
            "Key share dimension mismatch: expected {}, got {}",
            expected, key_share.coefficients.len()
        ));
    }

    // In NTT domain: polynomial multiplication = element-wise multiply mod q_k
    let mut partial = vec![0u64; expected];
    for k in 0..num_moduli {
        let q_k = ct.moduli[k];
        for j in 0..n {
            let idx = k * n + j;
            partial[idx] = mul_mod(ct.c1[idx], key_share.coefficients[idx], q_k);
        }
    }

    Ok(BfvPeekShare {
        node_index: key_share.node_index,
        partial,
        poly_degree: n,
        num_moduli,
        moduli: ct.moduli.clone(),
    })
}

/// Single-node peek: directly decrypt crossing flags using the full secret key.
///
/// Used in `SINGLE_NODE_MODE` — no threshold ceremony needed.
/// Functionally equivalent to the threshold path with t=1, n=1.
pub fn peek_single_node(
    secret_key_ntt: &[u64],
    ct: &BfvCiphertextForPeek,
    num_buckets: usize,
) -> Result<PeekResult> {
    let n = ct.poly_degree;
    let num_moduli = ct.num_moduli;
    let expected = n * num_moduli;

    if secret_key_ntt.len() != expected {
        return Err(anyhow!(
            "Secret key dimension mismatch: expected {}, got {}",
            expected, secret_key_ntt.len()
        ));
    }

    // c1 · s in NTT domain (element-wise)
    let mut c1_s = vec![0u64; expected];
    for k in 0..num_moduli {
        let q_k = ct.moduli[k];
        for j in 0..n {
            let idx = k * n + j;
            c1_s[idx] = mul_mod(ct.c1[idx], secret_key_ntt[idx], q_k);
        }
    }

    // message_poly = c0 + c1·s (mod Q)
    let mut message_poly = vec![0u64; expected];
    for k in 0..num_moduli {
        let q_k = ct.moduli[k];
        for j in 0..n {
            let idx = k * n + j;
            message_poly[idx] = add_mod(ct.c0[idx], c1_s[idx], q_k);
        }
    }

    // Decode crossing flags
    let p = ct.plain_modulus;
    let q0 = ct.moduli[0];
    let active_buckets = num_buckets.min(n / 2);

    let mut crossing_flags = Vec::with_capacity(active_buckets);
    for j in 0..active_buckets {
        let val = message_poly[j];
        let scaled = ((val as u128 * p as u128 + q0 as u128 / 2) / q0 as u128) as u64 % p;
        crossing_flags.push(scaled < p / 2);
    }

    let first_crossing = crossing_flags.iter().position(|&f| f);

    Ok(PeekResult {
        crossing_flags,
        num_buckets: active_buckets,
        first_crossing,
        contributors: vec![0], // single node, no threshold
    })
}

/// Interpret raw decrypted polynomial slot values as crossing flags.
///
/// Used when the message polynomial has already been fully decoded
/// (e.g., by HEonGPU's decrypt function) and we just need boolean interpretation.
pub fn interpret_crossing_flags(
    slot_values: &[u64],
    plain_modulus: u64,
    num_buckets: usize,
) -> PeekResult {
    let active = num_buckets.min(slot_values.len());
    let half_p = plain_modulus / 2;

    let crossing_flags: Vec<bool> = slot_values[..active]
        .iter()
        .map(|&val| val < half_p)
        .collect();

    let first_crossing = crossing_flags.iter().position(|&f| f);

    PeekResult {
        crossing_flags,
        num_buckets: active,
        first_crossing,
        contributors: vec![],
    }
}

// ---------------------------------------------------------------------------
// Fill Value Decryption (Extension for Gap Step 2 Phase 5)
// ---------------------------------------------------------------------------

/// Result of threshold fill decryption: per-slot plaintext values.
///
/// Unlike `PeekResult` which returns booleans, this returns the actual
/// decoded u64 values from each SIMD slot. Used for per-order fill
/// allocation in the encrypted fill pipeline.
#[derive(Clone, Debug)]
pub struct FillDecryptResult {
    /// Decoded plaintext values per SIMD slot
    pub slot_values: Vec<u64>,
    /// Number of active slots
    pub num_slots: usize,
    /// Contributing node indices
    pub contributors: Vec<u32>,
}

/// Combine threshold partial decryption shares and recover per-slot values.
///
/// Same Lagrange interpolation math as `combine_bfv_shares`, but instead of
/// decoding booleans (val < p/2 → true), returns the actual plaintext values.
/// These values are fill volumes from `mul(one_hot, crossing_mask)`.
pub fn combine_bfv_shares_values(
    shares: &[BfvPeekShare],
    ct: &BfvCiphertextForPeek,
    threshold: u32,
    num_active_slots: usize,
) -> Result<FillDecryptResult> {
    let t = threshold as usize;
    if shares.len() < t {
        return Err(anyhow!("Insufficient shares: {} < {}", shares.len(), t));
    }

    let n = ct.poly_degree;
    let num_moduli = ct.num_moduli;

    // Validate unique node indices
    let mut seen = std::collections::HashSet::new();
    for share in &shares[..t] {
        if !seen.insert(share.node_index) {
            return Err(anyhow!("Duplicate node index {} in shares", share.node_index));
        }
    }

    let x_values: Vec<u64> = shares[..t].iter()
        .map(|s| s.node_index as u64)
        .collect();

    // Lagrange combine partial decryptions (identical to combine_bfv_shares)
    let mut combined = vec![0u64; n * num_moduli];
    for k in 0..num_moduli {
        let q_k = ct.moduli[k];
        let lambdas = compute_lagrange_coefficients_mod(&x_values, q_k)?;
        for j in 0..n {
            let idx = k * n + j;
            let mut sum = 0u128;
            for (i, share) in shares[..t].iter().enumerate() {
                sum += (lambdas[i] as u128) * (share.partial[idx] as u128);
            }
            combined[idx] = (sum % q_k as u128) as u64;
        }
    }

    // message_poly = c0 + combined (mod Q)
    let mut message_poly = vec![0u64; n * num_moduli];
    for k in 0..num_moduli {
        let q_k = ct.moduli[k];
        for j in 0..n {
            let idx = k * n + j;
            message_poly[idx] = add_mod(ct.c0[idx], combined[idx], q_k);
        }
    }

    // Decode as VALUES (not booleans):
    // scaled = round(p · val / q_0) mod p
    let p = ct.plain_modulus;
    let q0 = ct.moduli[0];
    let active = num_active_slots.min(n / 2);

    let mut slot_values = Vec::with_capacity(active);
    for j in 0..active {
        let val = message_poly[j];
        let scaled = ((val as u128 * p as u128 + q0 as u128 / 2) / q0 as u128) as u64 % p;
        slot_values.push(scaled);
    }

    Ok(FillDecryptResult {
        slot_values,
        num_slots: active,
        contributors: shares[..t].iter().map(|s| s.node_index).collect(),
    })
}

/// Single-node fill value decryption using the full secret key.
///
/// Used in `SINGLE_NODE_MODE` — no threshold ceremony needed.
/// Returns per-slot plaintext values instead of crossing booleans.
pub fn peek_fill_values_single_node(
    secret_key_ntt: &[u64],
    ct: &BfvCiphertextForPeek,
    num_active_slots: usize,
) -> Result<FillDecryptResult> {
    let n = ct.poly_degree;
    let num_moduli = ct.num_moduli;
    let expected = n * num_moduli;

    if secret_key_ntt.len() != expected {
        return Err(anyhow!(
            "Secret key dimension mismatch: expected {}, got {}",
            expected, secret_key_ntt.len()
        ));
    }

    // c1 · s in NTT domain
    let mut c1_s = vec![0u64; expected];
    for k in 0..num_moduli {
        let q_k = ct.moduli[k];
        for j in 0..n {
            let idx = k * n + j;
            c1_s[idx] = mul_mod(ct.c1[idx], secret_key_ntt[idx], q_k);
        }
    }

    // message_poly = c0 + c1·s
    let mut message_poly = vec![0u64; expected];
    for k in 0..num_moduli {
        let q_k = ct.moduli[k];
        for j in 0..n {
            let idx = k * n + j;
            message_poly[idx] = add_mod(ct.c0[idx], c1_s[idx], q_k);
        }
    }

    // Decode as values
    let p = ct.plain_modulus;
    let q0 = ct.moduli[0];
    let active = num_active_slots.min(n / 2);

    let mut slot_values = Vec::with_capacity(active);
    for j in 0..active {
        let val = message_poly[j];
        let scaled = ((val as u128 * p as u128 + q0 as u128 / 2) / q0 as u128) as u64 % p;
        slot_values.push(scaled);
    }

    Ok(FillDecryptResult {
        slot_values,
        num_slots: active,
        contributors: vec![0],
    })
}

/// Threshold fill decryptor — collects shares and returns fill values.
///
/// Similar to `BfvThresholdDecryptor` but returns `FillDecryptResult` (u64 values)
/// instead of `PeekResult` (boolean flags). Used for per-order fill allocation
/// in the multi-node encrypted fill pipeline.
pub struct BfvThresholdFillDecryptor {
    threshold: u32,
    total_nodes: u32,
    pending: HashMap<String, Vec<BfvPeekShare>>,
    ciphertexts: HashMap<String, BfvCiphertextForPeek>,
    num_active_slots: HashMap<String, usize>,
}

impl BfvThresholdFillDecryptor {
    pub fn new(threshold: u32, total_nodes: u32) -> Self {
        Self {
            threshold,
            total_nodes,
            pending: HashMap::new(),
            ciphertexts: HashMap::new(),
            num_active_slots: HashMap::new(),
        }
    }

    /// Register a fill ciphertext for threshold decryption.
    pub fn register_fill(
        &mut self,
        fill_id: &str,
        ct: BfvCiphertextForPeek,
        num_active_slots: usize,
    ) -> Result<()> {
        let expected = ct.poly_degree * ct.num_moduli;
        if ct.c0.len() != expected || ct.c1.len() != expected {
            return Err(anyhow!(
                "Fill CT dimension mismatch: expected {}, got c0={}, c1={}",
                expected, ct.c0.len(), ct.c1.len()
            ));
        }
        self.ciphertexts.insert(fill_id.to_string(), ct);
        self.num_active_slots.insert(fill_id.to_string(), num_active_slots);
        Ok(())
    }

    /// Add a partial decryption share. Returns `Some(FillDecryptResult)` when
    /// threshold is reached.
    pub fn add_share(
        &mut self,
        fill_id: &str,
        share: BfvPeekShare,
    ) -> Result<Option<FillDecryptResult>> {
        if share.node_index == 0 || share.node_index > self.total_nodes {
            return Err(anyhow!(
                "Invalid node index: {} (valid range: 1..{})",
                share.node_index, self.total_nodes
            ));
        }

        let ct = self.ciphertexts.get(fill_id)
            .ok_or_else(|| anyhow!("No fill CT registered for: {}", fill_id))?;

        let expected = ct.poly_degree * ct.num_moduli;
        if share.partial.len() != expected {
            return Err(anyhow!(
                "Share dimension mismatch: expected {}, got {}",
                expected, share.partial.len()
            ));
        }

        let shares = self.pending.entry(fill_id.to_string()).or_default();
        if shares.iter().any(|s| s.node_index == share.node_index) {
            return Err(anyhow!("Duplicate share from node {}", share.node_index));
        }

        shares.push(share);

        if shares.len() >= self.threshold as usize {
            let shares = self.pending.remove(fill_id).unwrap();
            let ct = self.ciphertexts.remove(fill_id).unwrap();
            let num_slots = self.num_active_slots.remove(fill_id).unwrap_or(ct.poly_degree / 2);
            return Ok(Some(combine_bfv_shares_values(
                &shares, &ct, self.threshold, num_slots,
            )?));
        }

        Ok(None)
    }

    pub fn threshold(&self) -> u32 {
        self.threshold
    }

    pub fn shares_received(&self, fill_id: &str) -> usize {
        self.pending.get(fill_id).map(|s| s.len()).unwrap_or(0)
    }

    pub fn clear_pending(&mut self, fill_id: &str) {
        self.pending.remove(fill_id);
        self.ciphertexts.remove(fill_id);
        self.num_active_slots.remove(fill_id);
    }
}

// ---------------------------------------------------------------------------
// Key Sharing
// ---------------------------------------------------------------------------

/// Generate BFV key shares using Shamir's secret sharing, applied coefficient-wise.
///
/// Given a BFV secret key polynomial (in RNS/NTT form), generates `n` shares
/// such that any `t` can reconstruct the original key.
///
/// Each coefficient s[k*N+j] is independently shared:
/// - Random polynomial f_{k,j}(x) of degree t-1 with f(0) = s[k*N+j]
/// - Share for node i: share_i[k*N+j] = f_{k,j}(i) mod q_k
pub fn generate_bfv_key_shares(
    secret_key_ntt: &[u64],
    poly_degree: usize,
    num_moduli: usize,
    moduli: &[u64],
    threshold: u32,
    total_nodes: u32,
) -> Result<Vec<BfvKeyShare>> {
    use rand::Rng;

    let expected = poly_degree * num_moduli;
    if secret_key_ntt.len() != expected {
        return Err(anyhow!(
            "Secret key dimension mismatch: expected {}, got {}",
            expected, secret_key_ntt.len()
        ));
    }
    if moduli.len() != num_moduli {
        return Err(anyhow!(
            "Moduli count mismatch: num_moduli={}, moduli.len()={}",
            num_moduli, moduli.len()
        ));
    }
    if threshold == 0 || threshold > total_nodes {
        return Err(anyhow!(
            "Invalid threshold: {} (total_nodes={})", threshold, total_nodes
        ));
    }

    let t = threshold as usize;
    let n_nodes = total_nodes as usize;
    let mut rng = rand::thread_rng();

    // Initialize share storage
    let mut shares: Vec<Vec<u64>> = vec![vec![0u64; expected]; n_nodes];

    // For each RNS modulus and each polynomial coefficient,
    // create a random degree-(t-1) polynomial with the secret as constant term
    for k in 0..num_moduli {
        let q_k = moduli[k];

        for j in 0..poly_degree {
            let idx = k * poly_degree + j;
            let secret_coeff = secret_key_ntt[idx];

            // f(x) = secret + a_1·x + a_2·x² + ... + a_{t-1}·x^{t-1}
            let mut poly_coeffs = vec![0u64; t];
            poly_coeffs[0] = secret_coeff;
            for d in 1..t {
                poly_coeffs[d] = rng.gen::<u64>() % q_k;
            }

            // Evaluate at x = 1, 2, ..., n_nodes (1-indexed)
            for node in 0..n_nodes {
                let x = (node + 1) as u64;
                let mut val = 0u128;
                let mut x_pow = 1u64;
                for d in 0..t {
                    val += (poly_coeffs[d] as u128) * (x_pow as u128);
                    val %= q_k as u128;
                    if d + 1 < t {
                        x_pow = mul_mod(x_pow, x, q_k);
                    }
                }
                shares[node][idx] = val as u64;
            }
        }
    }

    let result: Vec<BfvKeyShare> = shares
        .into_iter()
        .enumerate()
        .map(|(i, coeffs)| BfvKeyShare {
            node_index: (i + 1) as u32,
            coefficients: coeffs,
            poly_degree,
            num_moduli,
            moduli: moduli.to_vec(),
        })
        .collect();

    Ok(result)
}

// ---------------------------------------------------------------------------
// Modular Arithmetic Helpers
// ---------------------------------------------------------------------------

/// Modular addition: (a + b) mod m
#[inline]
fn add_mod(a: u64, b: u64, m: u64) -> u64 {
    ((a as u128 + b as u128) % m as u128) as u64
}

/// Modular multiplication: (a × b) mod m
#[inline]
fn mul_mod(a: u64, b: u64, m: u64) -> u64 {
    ((a as u128 * b as u128) % m as u128) as u64
}

/// Modular subtraction: (a - b) mod m
#[inline]
fn sub_mod(a: u64, b: u64, m: u64) -> u64 {
    if a >= b { a - b } else { m - (b - a) }
}

/// Modular multiplicative inverse via extended Euclidean algorithm.
fn mod_inverse(a: u64, m: u64) -> Result<u64> {
    if a == 0 {
        return Err(anyhow!("Cannot compute inverse of zero"));
    }

    let mut old_r = a as i128;
    let mut r = m as i128;
    let mut old_s: i128 = 1;
    let mut s: i128 = 0;

    while r != 0 {
        let q = old_r / r;
        let tmp_r = r;
        r = old_r - q * r;
        old_r = tmp_r;
        let tmp_s = s;
        s = old_s - q * s;
        old_s = tmp_s;
    }

    if old_r != 1 {
        return Err(anyhow!("{} has no inverse mod {}", a, m));
    }

    Ok(((old_s % m as i128 + m as i128) % m as i128) as u64)
}

/// Compute Lagrange coefficients at x=0 modulo a given modulus.
///
/// For evaluation points `x_values = [x_1, ..., x_t]`, computes:
///   `λ_i(0) = ∏_{j≠i} (x_j / (x_j - x_i)) mod m`
fn compute_lagrange_coefficients_mod(x_values: &[u64], m: u64) -> Result<Vec<u64>> {
    let t = x_values.len();
    let mut lambdas = Vec::with_capacity(t);

    for i in 0..t {
        let mut numer = 1u64;
        let mut denom = 1u64;

        for j in 0..t {
            if i == j { continue; }

            // numerator *= x_j mod m
            numer = mul_mod(numer, x_values[j] % m, m);

            // denominator *= (x_j - x_i) mod m
            let diff = sub_mod(x_values[j] % m, x_values[i] % m, m);
            if diff == 0 {
                return Err(anyhow!("Duplicate x values in Lagrange interpolation"));
            }
            denom = mul_mod(denom, diff, m);
        }

        let denom_inv = mod_inverse(denom, m)?;
        lambdas.push(mul_mod(numer, denom_inv, m));
    }

    Ok(lambdas)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use rand::Rng;

    // Small test parameters for fast unit tests (no GPU needed)
    const TEST_N: usize = 16;
    const TEST_P: u64 = 786433;
    // Two small NTT-friendly primes for RNS
    const TEST_MODULI: &[u64] = &[40961, 65537];
    const TEST_NUM_MODULI: usize = 2;

    fn random_poly(n: usize, num_moduli: usize, moduli: &[u64]) -> Vec<u64> {
        let mut rng = rand::thread_rng();
        let mut poly = vec![0u64; n * num_moduli];
        for k in 0..num_moduli {
            for j in 0..n {
                poly[k * n + j] = rng.gen::<u64>() % moduli[k];
            }
        }
        poly
    }

    fn make_test_ciphertext(c0: Vec<u64>, c1: Vec<u64>) -> BfvCiphertextForPeek {
        BfvCiphertextForPeek {
            c0,
            c1,
            poly_degree: TEST_N,
            num_moduli: TEST_NUM_MODULI,
            moduli: TEST_MODULI.to_vec(),
            plain_modulus: TEST_P,
        }
    }

    // -- Modular arithmetic --

    #[test]
    fn test_modular_arithmetic() {
        assert_eq!(add_mod(3, 5, 7), 1);
        assert_eq!(mul_mod(3, 5, 7), 1);
        assert_eq!(sub_mod(3, 5, 7), 5); // (3 - 5 + 7) mod 7
        assert_eq!(sub_mod(5, 3, 7), 2);
    }

    #[test]
    fn test_mod_inverse() {
        let inv = mod_inverse(3, 7).unwrap();
        assert_eq!(mul_mod(3, inv, 7), 1);

        let inv = mod_inverse(5, 13).unwrap();
        assert_eq!(mul_mod(5, inv, 13), 1);

        // Zero has no inverse
        assert!(mod_inverse(0, 7).is_err());
    }

    #[test]
    fn test_lagrange_coefficients() {
        // 2-of-3 scheme, nodes at x=1, x=2
        let x_vals = vec![1u64, 2];
        let m = 40961u64;
        let lambdas = compute_lagrange_coefficients_mod(&x_vals, m).unwrap();

        // λ_0(0) = x_1 / (x_1 - x_0) = 2 / (2 - 1) = 2
        assert_eq!(lambdas[0], 2);
        // λ_1(0) = x_0 / (x_0 - x_1) = 1 / (1 - 2) = -1 mod m = m-1
        assert_eq!(lambdas[1], m - 1);
        // Partition of unity: λ_0 + λ_1 = 1 mod m
        assert_eq!(add_mod(lambdas[0], lambdas[1], m), 1);
    }

    #[test]
    fn test_lagrange_three_nodes() {
        // 3-of-5, using nodes at x=1, x=3, x=5
        let x_vals = vec![1u64, 3, 5];
        let m = 65537u64;
        let lambdas = compute_lagrange_coefficients_mod(&x_vals, m).unwrap();

        // Verify partition of unity
        let sum = lambdas.iter().fold(0u64, |acc, &l| add_mod(acc, l, m));
        assert_eq!(sum, 1);
    }

    #[test]
    fn test_lagrange_duplicate_rejected() {
        let x_vals = vec![1u64, 1];
        let m = 40961u64;
        assert!(compute_lagrange_coefficients_mod(&x_vals, m).is_err());
    }

    // -- Key sharing and reconstruction --

    #[test]
    fn test_bfv_key_sharing_and_reconstruction() {
        let secret_key = random_poly(TEST_N, TEST_NUM_MODULI, TEST_MODULI);

        // 2-of-3 threshold sharing
        let shares = generate_bfv_key_shares(
            &secret_key, TEST_N, TEST_NUM_MODULI, TEST_MODULI, 2, 3,
        ).unwrap();
        assert_eq!(shares.len(), 3);

        // Reconstruct from shares {1, 2}
        let x_values = vec![1u64, 2];
        for k in 0..TEST_NUM_MODULI {
            let q_k = TEST_MODULI[k];
            let lambdas = compute_lagrange_coefficients_mod(&x_values, q_k).unwrap();
            for j in 0..TEST_N {
                let idx = k * TEST_N + j;
                let reconstructed = add_mod(
                    mul_mod(lambdas[0], shares[0].coefficients[idx], q_k),
                    mul_mod(lambdas[1], shares[1].coefficients[idx], q_k),
                    q_k,
                );
                assert_eq!(
                    reconstructed, secret_key[idx],
                    "Reconstruction (1,2) failed at modulus {} coeff {}", k, j
                );
            }
        }

        // Also verify reconstruction from shares {2, 3}
        let x_values = vec![2u64, 3];
        for k in 0..TEST_NUM_MODULI {
            let q_k = TEST_MODULI[k];
            let lambdas = compute_lagrange_coefficients_mod(&x_values, q_k).unwrap();
            for j in 0..TEST_N {
                let idx = k * TEST_N + j;
                let reconstructed = add_mod(
                    mul_mod(lambdas[0], shares[1].coefficients[idx], q_k),
                    mul_mod(lambdas[1], shares[2].coefficients[idx], q_k),
                    q_k,
                );
                assert_eq!(
                    reconstructed, secret_key[idx],
                    "Reconstruction (2,3) failed at modulus {} coeff {}", k, j
                );
            }
        }
    }

    #[test]
    fn test_key_sharing_3_of_5() {
        let secret_key = random_poly(TEST_N, TEST_NUM_MODULI, TEST_MODULI);

        let shares = generate_bfv_key_shares(
            &secret_key, TEST_N, TEST_NUM_MODULI, TEST_MODULI, 3, 5,
        ).unwrap();
        assert_eq!(shares.len(), 5);

        // Reconstruct from shares {1, 3, 5}
        let x_values = vec![1u64, 3, 5];
        for k in 0..TEST_NUM_MODULI {
            let q_k = TEST_MODULI[k];
            let lambdas = compute_lagrange_coefficients_mod(&x_values, q_k).unwrap();
            for j in 0..TEST_N {
                let idx = k * TEST_N + j;
                let mut reconstructed = 0u64;
                for (i, &node_idx) in [0usize, 2, 4].iter().enumerate() {
                    reconstructed = add_mod(
                        reconstructed,
                        mul_mod(lambdas[i], shares[node_idx].coefficients[idx], q_k),
                        q_k,
                    );
                }
                assert_eq!(
                    reconstructed, secret_key[idx],
                    "3-of-5 reconstruction failed at modulus {} coeff {}", k, j
                );
            }
        }
    }

    #[test]
    fn test_key_sharing_validation() {
        let secret_key = random_poly(TEST_N, TEST_NUM_MODULI, TEST_MODULI);

        // Invalid threshold
        assert!(generate_bfv_key_shares(
            &secret_key, TEST_N, TEST_NUM_MODULI, TEST_MODULI, 0, 3,
        ).is_err());
        assert!(generate_bfv_key_shares(
            &secret_key, TEST_N, TEST_NUM_MODULI, TEST_MODULI, 4, 3,
        ).is_err());

        // Wrong key size
        assert!(generate_bfv_key_shares(
            &[0u64; 10], TEST_N, TEST_NUM_MODULI, TEST_MODULI, 2, 3,
        ).is_err());
    }

    // -- Partial decryption --

    #[test]
    fn test_compute_peek_share() {
        let secret_key = random_poly(TEST_N, TEST_NUM_MODULI, TEST_MODULI);
        let c1 = random_poly(TEST_N, TEST_NUM_MODULI, TEST_MODULI);
        let c0 = random_poly(TEST_N, TEST_NUM_MODULI, TEST_MODULI);
        let ct = make_test_ciphertext(c0, c1.clone());

        let key_share = BfvKeyShare {
            node_index: 1,
            coefficients: secret_key.clone(),
            poly_degree: TEST_N,
            num_moduli: TEST_NUM_MODULI,
            moduli: TEST_MODULI.to_vec(),
        };

        let peek_share = compute_peek_share(&key_share, &ct).unwrap();
        assert_eq!(peek_share.node_index, 1);
        assert_eq!(peek_share.partial.len(), TEST_N * TEST_NUM_MODULI);

        // Verify: partial[idx] = c1[idx] * s[idx] mod q_k
        for k in 0..TEST_NUM_MODULI {
            let q_k = TEST_MODULI[k];
            for j in 0..TEST_N {
                let idx = k * TEST_N + j;
                let expected = mul_mod(c1[idx], secret_key[idx], q_k);
                assert_eq!(peek_share.partial[idx], expected);
            }
        }
    }

    #[test]
    fn test_peek_share_dimension_validation() {
        let ct = make_test_ciphertext(
            vec![0; TEST_N * TEST_NUM_MODULI],
            vec![0; TEST_N * TEST_NUM_MODULI],
        );

        let bad_share = BfvKeyShare {
            node_index: 1,
            coefficients: vec![0; 10], // Wrong size
            poly_degree: TEST_N,
            num_moduli: TEST_NUM_MODULI,
            moduli: TEST_MODULI.to_vec(),
        };
        assert!(compute_peek_share(&bad_share, &ct).is_err());
    }

    // -- Threshold decryption end-to-end --

    #[test]
    fn test_threshold_peek_all_crossing() {
        // Generate secret key and random c1
        let secret_key = random_poly(TEST_N, TEST_NUM_MODULI, TEST_MODULI);
        let c1 = random_poly(TEST_N, TEST_NUM_MODULI, TEST_MODULI);

        // Construct c0 such that c0 + c1·s = 0 → all slots decode as crossing (true)
        let mut c0 = vec![0u64; TEST_N * TEST_NUM_MODULI];
        for k in 0..TEST_NUM_MODULI {
            let q_k = TEST_MODULI[k];
            for j in 0..TEST_N {
                let idx = k * TEST_N + j;
                let c1_s = mul_mod(c1[idx], secret_key[idx], q_k);
                c0[idx] = sub_mod(0, c1_s, q_k); // c0 = -c1·s
            }
        }
        let ct = make_test_ciphertext(c0, c1);

        // 2-of-3 key sharing
        let shares = generate_bfv_key_shares(
            &secret_key, TEST_N, TEST_NUM_MODULI, TEST_MODULI, 2, 3,
        ).unwrap();

        // Compute peek shares from nodes 1 and 3
        let peek_share1 = compute_peek_share(&shares[0], &ct).unwrap();
        let peek_share3 = compute_peek_share(&shares[2], &ct).unwrap();

        // Threshold combine
        let mut decryptor = BfvThresholdDecryptor::new(2, 3);
        decryptor.register_ciphertext("peek-1", ct).unwrap();

        let result = decryptor.add_share("peek-1", peek_share1).unwrap();
        assert!(result.is_none()); // Need one more

        let result = decryptor.add_share("peek-1", peek_share3).unwrap();
        assert!(result.is_some());

        let peek_result = result.unwrap();
        // All slots should be crossing (message = 0)
        for (i, flag) in peek_result.crossing_flags.iter().enumerate() {
            assert!(*flag, "Slot {} should be crossing (message=0)", i);
        }
        assert_eq!(peek_result.contributors, vec![1, 3]);
    }

    #[test]
    fn test_threshold_peek_none_crossing() {
        let secret_key = random_poly(TEST_N, TEST_NUM_MODULI, TEST_MODULI);
        let c1 = random_poly(TEST_N, TEST_NUM_MODULI, TEST_MODULI);

        // Construct c0 such that message ≈ q_k - 1 → scaled ≈ p - 1 → NOT crossing
        let mut c0 = vec![0u64; TEST_N * TEST_NUM_MODULI];
        for k in 0..TEST_NUM_MODULI {
            let q_k = TEST_MODULI[k];
            for j in 0..TEST_N {
                let idx = k * TEST_N + j;
                let c1_s = mul_mod(c1[idx], secret_key[idx], q_k);
                // message = q_k - 1 → scaled ≈ p - 1 → false
                let msg_val = q_k - 1;
                c0[idx] = add_mod(msg_val, sub_mod(0, c1_s, q_k), q_k);
            }
        }
        let ct = make_test_ciphertext(c0, c1);

        let shares = generate_bfv_key_shares(
            &secret_key, TEST_N, TEST_NUM_MODULI, TEST_MODULI, 2, 3,
        ).unwrap();

        let peek_share1 = compute_peek_share(&shares[0], &ct).unwrap();
        let peek_share2 = compute_peek_share(&shares[1], &ct).unwrap();

        let mut decryptor = BfvThresholdDecryptor::new(2, 3);
        decryptor.register_ciphertext("peek-2", ct).unwrap();
        decryptor.add_share("peek-2", peek_share1).unwrap();
        let result = decryptor.add_share("peek-2", peek_share2).unwrap().unwrap();

        for (i, flag) in result.crossing_flags.iter().enumerate() {
            assert!(!flag, "Slot {} should NOT be crossing", i);
        }
        assert_eq!(result.first_crossing, None);
    }

    #[test]
    fn test_threshold_peek_mixed_pattern() {
        let secret_key = random_poly(TEST_N, TEST_NUM_MODULI, TEST_MODULI);
        let c1 = random_poly(TEST_N, TEST_NUM_MODULI, TEST_MODULI);

        // First 4 slots crossing (msg=0), rest not crossing (msg=q_k-1)
        let mut c0 = vec![0u64; TEST_N * TEST_NUM_MODULI];
        for k in 0..TEST_NUM_MODULI {
            let q_k = TEST_MODULI[k];
            for j in 0..TEST_N {
                let idx = k * TEST_N + j;
                let c1_s = mul_mod(c1[idx], secret_key[idx], q_k);
                if j < 4 {
                    c0[idx] = sub_mod(0, c1_s, q_k); // msg = 0 → crossing
                } else {
                    let msg_val = q_k - 1;
                    c0[idx] = add_mod(msg_val, sub_mod(0, c1_s, q_k), q_k);
                }
            }
        }
        let ct = make_test_ciphertext(c0, c1);

        let shares = generate_bfv_key_shares(
            &secret_key, TEST_N, TEST_NUM_MODULI, TEST_MODULI, 2, 3,
        ).unwrap();

        let peek_share2 = compute_peek_share(&shares[1], &ct).unwrap();
        let peek_share3 = compute_peek_share(&shares[2], &ct).unwrap();

        let mut decryptor = BfvThresholdDecryptor::new(2, 3);
        decryptor.register_ciphertext("peek-3", ct).unwrap();
        decryptor.add_share("peek-3", peek_share2).unwrap();
        let result = decryptor.add_share("peek-3", peek_share3).unwrap().unwrap();

        // slot_count = TEST_N / 2 = 8
        assert_eq!(result.num_buckets, TEST_N / 2);
        for i in 0..4 {
            assert!(result.crossing_flags[i], "Slot {} should be crossing", i);
        }
        for i in 4..result.num_buckets {
            assert!(!result.crossing_flags[i], "Slot {} should NOT be crossing", i);
        }
        assert_eq!(result.first_crossing, Some(0));
        assert_eq!(result.contributors, vec![2, 3]);
    }

    // -- Single node peek --

    #[test]
    fn test_single_node_peek_all_crossing() {
        let secret_key = random_poly(TEST_N, TEST_NUM_MODULI, TEST_MODULI);
        let c1 = random_poly(TEST_N, TEST_NUM_MODULI, TEST_MODULI);

        let mut c0 = vec![0u64; TEST_N * TEST_NUM_MODULI];
        for k in 0..TEST_NUM_MODULI {
            let q_k = TEST_MODULI[k];
            for j in 0..TEST_N {
                let idx = k * TEST_N + j;
                let c1_s = mul_mod(c1[idx], secret_key[idx], q_k);
                c0[idx] = sub_mod(0, c1_s, q_k);
            }
        }
        let ct = make_test_ciphertext(c0, c1);

        let result = peek_single_node(&secret_key, &ct, 8).unwrap();
        assert_eq!(result.num_buckets, 8);
        for i in 0..8 {
            assert!(result.crossing_flags[i], "Slot {} should be crossing", i);
        }
        assert_eq!(result.first_crossing, Some(0));
    }

    #[test]
    fn test_single_node_peek_mixed() {
        let secret_key = random_poly(TEST_N, TEST_NUM_MODULI, TEST_MODULI);
        let c1 = random_poly(TEST_N, TEST_NUM_MODULI, TEST_MODULI);

        let mut c0 = vec![0u64; TEST_N * TEST_NUM_MODULI];
        for k in 0..TEST_NUM_MODULI {
            let q_k = TEST_MODULI[k];
            for j in 0..TEST_N {
                let idx = k * TEST_N + j;
                let c1_s = mul_mod(c1[idx], secret_key[idx], q_k);
                if j < 4 {
                    c0[idx] = sub_mod(0, c1_s, q_k);
                } else {
                    let msg_val = q_k - 1;
                    c0[idx] = add_mod(msg_val, sub_mod(0, c1_s, q_k), q_k);
                }
            }
        }
        let ct = make_test_ciphertext(c0, c1);

        let result = peek_single_node(&secret_key, &ct, 8).unwrap();
        assert_eq!(result.num_buckets, 8);
        for i in 0..4 {
            assert!(result.crossing_flags[i], "Slot {} should be crossing", i);
        }
        for i in 4..8 {
            assert!(!result.crossing_flags[i], "Slot {} should NOT be crossing", i);
        }
        assert_eq!(result.first_crossing, Some(0));
    }

    #[test]
    fn test_single_node_peek_dimension_validation() {
        let ct = make_test_ciphertext(
            vec![0; TEST_N * TEST_NUM_MODULI],
            vec![0; TEST_N * TEST_NUM_MODULI],
        );
        assert!(peek_single_node(&vec![0; 10], &ct, 8).is_err());
    }

    // -- Interpret crossing flags --

    #[test]
    fn test_interpret_crossing_flags() {
        let p = 786433u64;
        let half_p = p / 2;
        let values = vec![0, 1, half_p - 1, half_p, p - 1, 0, half_p + 1, 100];
        let result = interpret_crossing_flags(&values, p, 8);

        assert_eq!(
            result.crossing_flags,
            vec![true, true, true, false, false, true, false, true]
        );
        assert_eq!(result.first_crossing, Some(0));
    }

    #[test]
    fn test_interpret_no_crossing() {
        let p = 786433u64;
        let values = vec![p - 1, p / 2, p / 2 + 1, p - 100];
        let result = interpret_crossing_flags(&values, p, 4);

        assert_eq!(result.crossing_flags, vec![false, false, false, false]);
        assert_eq!(result.first_crossing, None);
    }

    // -- Decryptor state management --

    #[test]
    fn test_decryptor_duplicate_share_rejected() {
        let ct = make_test_ciphertext(
            vec![0; TEST_N * TEST_NUM_MODULI],
            vec![0; TEST_N * TEST_NUM_MODULI],
        );

        let mut decryptor = BfvThresholdDecryptor::new(2, 3);
        decryptor.register_ciphertext("test", ct).unwrap();

        let share = BfvPeekShare {
            node_index: 1,
            partial: vec![0; TEST_N * TEST_NUM_MODULI],
            poly_degree: TEST_N,
            num_moduli: TEST_NUM_MODULI,
            moduli: TEST_MODULI.to_vec(),
        };

        decryptor.add_share("test", share.clone()).unwrap();
        assert!(decryptor.add_share("test", share).is_err());
    }

    #[test]
    fn test_decryptor_invalid_node_index() {
        let ct = make_test_ciphertext(
            vec![0; TEST_N * TEST_NUM_MODULI],
            vec![0; TEST_N * TEST_NUM_MODULI],
        );

        let mut decryptor = BfvThresholdDecryptor::new(2, 3);
        decryptor.register_ciphertext("test", ct).unwrap();

        // Index 0 (invalid, 1-indexed)
        let share0 = BfvPeekShare {
            node_index: 0,
            partial: vec![0; TEST_N * TEST_NUM_MODULI],
            poly_degree: TEST_N,
            num_moduli: TEST_NUM_MODULI,
            moduli: TEST_MODULI.to_vec(),
        };
        assert!(decryptor.add_share("test", share0).is_err());

        // Index > total_nodes
        let share4 = BfvPeekShare {
            node_index: 4,
            partial: vec![0; TEST_N * TEST_NUM_MODULI],
            poly_degree: TEST_N,
            num_moduli: TEST_NUM_MODULI,
            moduli: TEST_MODULI.to_vec(),
        };
        assert!(decryptor.add_share("test", share4).is_err());
    }

    #[test]
    fn test_decryptor_unregistered_ciphertext() {
        let mut decryptor = BfvThresholdDecryptor::new(2, 3);

        let share = BfvPeekShare {
            node_index: 1,
            partial: vec![0; TEST_N * TEST_NUM_MODULI],
            poly_degree: TEST_N,
            num_moduli: TEST_NUM_MODULI,
            moduli: TEST_MODULI.to_vec(),
        };

        assert!(decryptor.add_share("nonexistent", share).is_err());
    }

    #[test]
    fn test_decryptor_wrong_share_dimensions() {
        let ct = make_test_ciphertext(
            vec![0; TEST_N * TEST_NUM_MODULI],
            vec![0; TEST_N * TEST_NUM_MODULI],
        );

        let mut decryptor = BfvThresholdDecryptor::new(2, 3);
        decryptor.register_ciphertext("test", ct).unwrap();

        let share = BfvPeekShare {
            node_index: 1,
            partial: vec![0; 10], // Wrong size
            poly_degree: TEST_N,
            num_moduli: TEST_NUM_MODULI,
            moduli: TEST_MODULI.to_vec(),
        };
        assert!(decryptor.add_share("test", share).is_err());
    }

    #[test]
    fn test_decryptor_shares_received_and_clear() {
        let ct = make_test_ciphertext(
            vec![0; TEST_N * TEST_NUM_MODULI],
            vec![0; TEST_N * TEST_NUM_MODULI],
        );

        let mut decryptor = BfvThresholdDecryptor::new(3, 5);
        decryptor.register_ciphertext("test", ct).unwrap();

        assert_eq!(decryptor.shares_received("test"), 0);

        let share = BfvPeekShare {
            node_index: 1,
            partial: vec![0; TEST_N * TEST_NUM_MODULI],
            poly_degree: TEST_N,
            num_moduli: TEST_NUM_MODULI,
            moduli: TEST_MODULI.to_vec(),
        };
        decryptor.add_share("test", share).unwrap();
        assert_eq!(decryptor.shares_received("test"), 1);

        decryptor.clear_pending("test");
        assert_eq!(decryptor.shares_received("test"), 0);
    }

    // -- Consistency: threshold vs single-node --

    #[test]
    fn test_threshold_matches_single_node() {
        // Threshold 1-of-1 should produce the same result as single-node peek
        let secret_key = random_poly(TEST_N, TEST_NUM_MODULI, TEST_MODULI);
        let c1 = random_poly(TEST_N, TEST_NUM_MODULI, TEST_MODULI);

        // Mixed crossing pattern
        let mut c0 = vec![0u64; TEST_N * TEST_NUM_MODULI];
        for k in 0..TEST_NUM_MODULI {
            let q_k = TEST_MODULI[k];
            for j in 0..TEST_N {
                let idx = k * TEST_N + j;
                let c1_s = mul_mod(c1[idx], secret_key[idx], q_k);
                if j % 3 == 0 {
                    c0[idx] = sub_mod(0, c1_s, q_k); // crossing
                } else {
                    let msg_val = q_k - 1;
                    c0[idx] = add_mod(msg_val, sub_mod(0, c1_s, q_k), q_k);
                }
            }
        }
        let ct = make_test_ciphertext(c0, c1);

        // Single-node result
        let single_result = peek_single_node(&secret_key, &ct, TEST_N / 2).unwrap();

        // Threshold 1-of-1 with the full key as a "share"
        let key_share = BfvKeyShare {
            node_index: 1,
            coefficients: secret_key.clone(),
            poly_degree: TEST_N,
            num_moduli: TEST_NUM_MODULI,
            moduli: TEST_MODULI.to_vec(),
        };
        let peek_share = compute_peek_share(&key_share, &ct).unwrap();

        let mut decryptor = BfvThresholdDecryptor::new(1, 1);
        decryptor.register_ciphertext("test", ct).unwrap();
        let threshold_result = decryptor.add_share("test", peek_share).unwrap().unwrap();

        // Results must match
        assert_eq!(
            single_result.crossing_flags,
            threshold_result.crossing_flags,
            "Threshold 1-of-1 must match single-node peek"
        );
        assert_eq!(single_result.first_crossing, threshold_result.first_crossing);
    }

    #[test]
    fn test_ciphertext_registration_validation() {
        let mut decryptor = BfvThresholdDecryptor::new(2, 3);

        // Wrong c0 size
        let bad_ct = BfvCiphertextForPeek {
            c0: vec![0; 10],
            c1: vec![0; TEST_N * TEST_NUM_MODULI],
            poly_degree: TEST_N,
            num_moduli: TEST_NUM_MODULI,
            moduli: TEST_MODULI.to_vec(),
            plain_modulus: TEST_P,
        };
        assert!(decryptor.register_ciphertext("test", bad_ct).is_err());

        // Wrong moduli count
        let bad_ct2 = BfvCiphertextForPeek {
            c0: vec![0; TEST_N * TEST_NUM_MODULI],
            c1: vec![0; TEST_N * TEST_NUM_MODULI],
            poly_degree: TEST_N,
            num_moduli: TEST_NUM_MODULI,
            moduli: vec![40961], // Only 1 modulus, declared 2
            plain_modulus: TEST_P,
        };
        assert!(decryptor.register_ciphertext("test", bad_ct2).is_err());
    }

    // -- Fill value decryption --

    #[test]
    fn test_fill_values_single_node_zero() {
        let secret_key = random_poly(TEST_N, TEST_NUM_MODULI, TEST_MODULI);
        let c1 = random_poly(TEST_N, TEST_NUM_MODULI, TEST_MODULI);

        // message = 0 at all slots → all fill values = 0
        let mut c0 = vec![0u64; TEST_N * TEST_NUM_MODULI];
        for k in 0..TEST_NUM_MODULI {
            let q_k = TEST_MODULI[k];
            for j in 0..TEST_N {
                let idx = k * TEST_N + j;
                let c1_s = mul_mod(c1[idx], secret_key[idx], q_k);
                c0[idx] = sub_mod(0, c1_s, q_k);
            }
        }
        let ct = make_test_ciphertext(c0, c1);

        let result = peek_fill_values_single_node(&secret_key, &ct, 8).unwrap();
        assert_eq!(result.num_slots, 8);
        for i in 0..8 {
            assert_eq!(result.slot_values[i], 0, "Slot {} should be 0", i);
        }
    }

    #[test]
    fn test_fill_values_single_node_known_values() {
        let secret_key = random_poly(TEST_N, TEST_NUM_MODULI, TEST_MODULI);
        let c1 = random_poly(TEST_N, TEST_NUM_MODULI, TEST_MODULI);

        // Encode known fill values: slot 0 = 5, slot 1 = 10, slot 2 = 0, rest = 0
        let test_fills: Vec<u64> = {
            let mut v = vec![0u64; TEST_N];
            v[0] = 5;
            v[1] = 10;
            v
        };

        // c0 = msg_encoded - c1·s (mod Q)
        // For simplified single-modulus test: msg_encoded ≈ round(val * q0 / p)
        let mut c0 = vec![0u64; TEST_N * TEST_NUM_MODULI];
        for k in 0..TEST_NUM_MODULI {
            let q_k = TEST_MODULI[k];
            for j in 0..TEST_N {
                let idx = k * TEST_N + j;
                let c1_s = mul_mod(c1[idx], secret_key[idx], q_k);
                // Encode: val * q_k / p (with rounding)
                let msg_val = if j < test_fills.len() {
                    ((test_fills[j] as u128 * q_k as u128 + TEST_P as u128 / 2) / TEST_P as u128) as u64 % q_k
                } else {
                    0
                };
                c0[idx] = add_mod(msg_val, sub_mod(0, c1_s, q_k), q_k);
            }
        }
        let ct = make_test_ciphertext(c0, c1);

        let result = peek_fill_values_single_node(&secret_key, &ct, 8).unwrap();
        assert_eq!(result.slot_values[0], 5, "Slot 0 fill should be 5");
        assert_eq!(result.slot_values[1], 10, "Slot 1 fill should be 10");
        assert_eq!(result.slot_values[2], 0, "Slot 2 fill should be 0");
    }

    #[test]
    fn test_threshold_fill_values_match_single_node() {
        let secret_key = random_poly(TEST_N, TEST_NUM_MODULI, TEST_MODULI);
        let c1 = random_poly(TEST_N, TEST_NUM_MODULI, TEST_MODULI);

        // Zero fill (message = 0)
        let mut c0 = vec![0u64; TEST_N * TEST_NUM_MODULI];
        for k in 0..TEST_NUM_MODULI {
            let q_k = TEST_MODULI[k];
            for j in 0..TEST_N {
                let idx = k * TEST_N + j;
                let c1_s = mul_mod(c1[idx], secret_key[idx], q_k);
                c0[idx] = sub_mod(0, c1_s, q_k);
            }
        }
        let ct = make_test_ciphertext(c0, c1);

        // Single-node
        let single = peek_fill_values_single_node(&secret_key, &ct, 8).unwrap();

        // Threshold 1-of-1
        let key_share = BfvKeyShare {
            node_index: 1,
            coefficients: secret_key.clone(),
            poly_degree: TEST_N,
            num_moduli: TEST_NUM_MODULI,
            moduli: TEST_MODULI.to_vec(),
        };
        let peek_share = compute_peek_share(&key_share, &ct).unwrap();

        let mut decryptor = BfvThresholdFillDecryptor::new(1, 1);
        decryptor.register_fill("test", ct, 8).unwrap();
        let threshold = decryptor.add_share("test", peek_share).unwrap().unwrap();

        assert_eq!(
            single.slot_values, threshold.slot_values,
            "Threshold 1-of-1 fill values must match single-node"
        );
    }

    #[test]
    fn test_threshold_fill_decryptor_2_of_3() {
        let secret_key = random_poly(TEST_N, TEST_NUM_MODULI, TEST_MODULI);
        let c1 = random_poly(TEST_N, TEST_NUM_MODULI, TEST_MODULI);

        // message = 0 → all fills = 0
        let mut c0 = vec![0u64; TEST_N * TEST_NUM_MODULI];
        for k in 0..TEST_NUM_MODULI {
            let q_k = TEST_MODULI[k];
            for j in 0..TEST_N {
                let idx = k * TEST_N + j;
                let c1_s = mul_mod(c1[idx], secret_key[idx], q_k);
                c0[idx] = sub_mod(0, c1_s, q_k);
            }
        }
        let ct = make_test_ciphertext(c0, c1);

        let shares = generate_bfv_key_shares(
            &secret_key, TEST_N, TEST_NUM_MODULI, TEST_MODULI, 2, 3,
        ).unwrap();

        let peek_share1 = compute_peek_share(&shares[0], &ct).unwrap();
        let peek_share3 = compute_peek_share(&shares[2], &ct).unwrap();

        let mut decryptor = BfvThresholdFillDecryptor::new(2, 3);
        decryptor.register_fill("fill-1", ct, 8).unwrap();

        let result = decryptor.add_share("fill-1", peek_share1).unwrap();
        assert!(result.is_none());

        let result = decryptor.add_share("fill-1", peek_share3).unwrap();
        assert!(result.is_some());

        let fill_result = result.unwrap();
        assert_eq!(fill_result.num_slots, 8);
        for i in 0..8 {
            assert_eq!(fill_result.slot_values[i], 0, "Slot {} should be 0", i);
        }
        assert_eq!(fill_result.contributors, vec![1, 3]);
    }
}

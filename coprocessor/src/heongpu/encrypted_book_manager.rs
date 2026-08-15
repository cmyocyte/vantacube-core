//! Encrypted Book Manager — Decrypt-Reencrypt Model
//!
//! Bridges `PlaintextRestingBook` (mutations) and `SimdPackedBook` (matching).
//!
//! # Trust Model
//!
//! The coprocessor holds the secret key. Book mutations are performed on a
//! plaintext shadow copy, then re-encrypted into SIMD-packed ciphertexts.
//! This is consistent with the existing trust model where the coprocessor
//! decrypts match results to allocate fills.
//!
//! # Depth Budget
//!
//! Full FHE equality/insert would consume depth 3-5 per operation, leaving
//! no room for the write-back multiplication. The decrypt-reencrypt model
//! resets the noise budget to 0 on every `repack()`, giving a fresh depth-5
//! budget for the next matching operation.
//!
//! # Lifecycle
//!
//! ```text
//! [new()] → empty book (shadow + packed SIMD)
//!     |
//!     ├─ [insert()] → mutate shadow, repack
//!     ├─ [cancel()] → mutate shadow, repack
//!     ├─ [match_incoming()] → SIMD pipeline on packed book (depth 5)
//!     └─ [apply_match_result()] → decrypt fills, update shadow, sub_plain fast path
//! ```

use std::sync::Arc;
use super::resting_book::{PlaintextRestingBook, RestingBookConfig, RestingBookStats};
use super::context::BfvContext;
use super::keys::{SecretKey, PublicKey, RelinKey, GaloisKey};
use super::ciphertext::{EncryptedInt, EncryptedBool};
use super::operators::BfvOperator;
use super::oblivious_match::{EncryptedObliviousMatch, EncryptedMatchResult2};
use super::order::OrderType;

// ---------------------------------------------------------------------------
// SimdPackedBook
// ---------------------------------------------------------------------------

/// SIMD-packed representation of the resting book for matching.
///
/// Each ciphertext has one SIMD slot per price level:
///   slot i = field value for level i (0..num_levels-1)
///   slots num_levels..N/2 = zero padding
///
/// This is the format consumed by `EncryptedObliviousMatch::match_incoming()`.
pub struct SimdPackedBook {
    /// SIMD-packed level prices: slot i = price of level i
    pub prices: EncryptedInt,
    /// SIMD-packed bid volumes: slot i = bid volume at level i
    pub bid_volumes: EncryptedInt,
    /// SIMD-packed ask volumes: slot i = ask volume at level i
    pub ask_volumes: EncryptedInt,
    /// SIMD-packed active flags: slot i = 1 if level i is active, else 0
    pub active_flags: EncryptedInt,
    /// Number of levels packed
    pub num_levels: usize,
}

// ---------------------------------------------------------------------------
// DecryptedFillResult
// ---------------------------------------------------------------------------

/// Result of decrypting and applying a match to the resting book.
#[derive(Debug, Clone)]
pub struct DecryptedFillResult {
    /// Per-level fill amounts: (level_index, price, fill_amount)
    pub fills: Vec<(usize, u64, u64)>,
    /// Total volume filled across all levels
    pub total_filled: u64,
    /// Volume remaining after matching (for resting or discard)
    pub remaining: u64,
    /// Number of crossing levels found
    pub num_crossing: usize,
    /// Whether any level was fully depleted
    pub any_depleted: bool,
}

// ---------------------------------------------------------------------------
// EncryptedBookManager
// ---------------------------------------------------------------------------

/// Manages the encrypted resting book lifecycle.
///
/// Maintains a plaintext shadow (source of truth for mutations) and a
/// SIMD-packed encrypted copy (derived, used for matching).
///
/// See module-level docs for the trust model and depth budget rationale.
pub struct EncryptedBookManager {
    /// Plaintext shadow copy (source of truth)
    shadow: PlaintextRestingBook,
    /// SIMD-packed encrypted book (derived from shadow)
    packed: SimdPackedBook,
    /// BFV operator for add_plain/sub_plain fast path
    operator: BfvOperator,
    /// Keys for encryption/decryption
    public_key: Arc<PublicKey>,
    secret_key: Arc<SecretKey>,
    /// BFV context
    ctx: Arc<BfvContext>,
    /// Oblivious match engine
    matcher: EncryptedObliviousMatch,
    /// Configuration
    config: RestingBookConfig,
    /// Whether the packed book needs re-encryption before matching
    needs_repack: bool,
    /// Multiplicative depth consumed on the packed ciphertexts.
    /// 0 = freshly encrypted (can use targeted add_plain/sub_plain).
    /// >0 = after matching (must do full repack before next mutation).
    packed_depth: usize,
}

impl EncryptedBookManager {
    /// Create a new manager with an empty book.
    pub fn new(
        ctx: Arc<BfvContext>,
        public_key: Arc<PublicKey>,
        secret_key: Arc<SecretKey>,
        relin_key: Arc<RelinKey>,
        galois_key: Arc<GaloisKey>,
        config: RestingBookConfig,
        num_streams: usize,
    ) -> super::Result<Self> {
        let shadow = PlaintextRestingBook::new(config.clone());

        let operator = BfvOperator::with_keys(
            ctx.clone(),
            relin_key.clone(),
            galois_key.clone(),
        );

        let matcher = EncryptedObliviousMatch::new(
            ctx.clone(),
            relin_key,
            galois_key,
            config.clone(),
            num_streams,
        )?;

        // Pack the empty shadow into SIMD ciphertexts
        let packed = Self::pack_shadow(&shadow, &public_key, &config)?;

        Ok(Self {
            shadow,
            packed,
            operator,
            public_key,
            secret_key,
            ctx,
            matcher,
            config,
            needs_repack: false,
            packed_depth: 0,
        })
    }

    /// Insert volume at a price level.
    ///
    /// Mutates the plaintext shadow, then updates the SIMD-packed representation.
    /// Returns the level index where volume was placed, or None if book is full.
    pub fn insert(&mut self, price: u64, volume: u64, is_bid: bool) -> super::Result<Option<usize>> {
        let result = self.shadow.insert(price, volume, is_bid);

        if result.is_some() {
            if self.packed_depth == 0 && !self.needs_repack {
                // Fast path: targeted add_plain (no depth consumed)
                self.apply_targeted_insert(result.unwrap(), price, volume, is_bid)?;
            } else {
                self.needs_repack = true;
            }
        }

        Ok(result)
    }

    /// Cancel volume at a price level.
    ///
    /// Finds the level by price, reduces volume, updates SIMD representation.
    /// Returns the actually cancelled amount.
    pub fn cancel(&mut self, price: u64, volume: u64, is_bid: bool) -> super::Result<u64> {
        let level_idx = match self.shadow.find_level(price) {
            Some(idx) => idx,
            None => return Ok(0),
        };

        let was_active = self.shadow.levels()[level_idx].is_active;
        let cancelled = self.shadow.cancel(level_idx, volume, is_bid);
        let now_active = self.shadow.levels()[level_idx].is_active;

        if cancelled > 0 {
            if self.packed_depth == 0 && !self.needs_repack {
                // Fast path: targeted sub via add_plain with negated values
                self.apply_targeted_cancel(level_idx, cancelled, is_bid, was_active && !now_active)?;
            } else {
                self.needs_repack = true;
            }
        }

        Ok(cancelled)
    }

    /// Match an incoming order against the resting book.
    ///
    /// Uses the SIMD-packed book with `EncryptedObliviousMatch::match_incoming()`.
    /// The caller should then call `apply_match_result()` with the result.
    ///
    /// # Arguments
    /// - `incoming_price`: encrypted scalar price (single slot)
    /// - `is_bid`: true = buy (matches against ask volumes), false = sell
    pub fn match_incoming(
        &mut self,
        incoming_price: &EncryptedInt,
        is_bid: bool,
    ) -> super::Result<EncryptedMatchResult2> {
        // Ensure packed book is up-to-date
        if self.needs_repack {
            self.repack()?;
        }

        let volumes = if is_bid {
            &self.packed.ask_volumes
        } else {
            &self.packed.bid_volumes
        };

        let result = self.matcher.match_incoming(
            &self.packed.prices,
            volumes,
            &self.packed.active_flags,
            incoming_price,
            is_bid,
        )?;

        // After matching, packed ciphertexts are at depth 5 (fully consumed)
        self.packed_depth = 5;

        Ok(result)
    }

    /// Decrypt and apply match results to the book.
    ///
    /// 1. Decrypts crossing_flags and eligible_volumes
    /// 2. Computes fill allocation in plaintext (greedy)
    /// 3. Updates the plaintext shadow
    /// 4. Marks packed book for repack (depth exhausted after matching)
    ///
    /// Returns the decrypted fill details.
    pub fn apply_match_result(
        &mut self,
        match_result: &EncryptedMatchResult2,
        incoming_volume: u64,
        is_bid: bool,
    ) -> super::Result<DecryptedFillResult> {
        let max_levels = self.config.max_levels;
        let plain_mod = self.ctx.params().plain_modulus;
        let half_p = plain_mod / 2;

        // 1. Decrypt crossing flags
        let flags_raw = match_result.crossing_flags.as_int().decrypt(&self.secret_key)?;
        let crossing_bools: Vec<bool> = flags_raw.iter()
            .take(max_levels)
            .map(|&v| v > 0 && v <= half_p)
            .collect();

        // 2. Decrypt eligible volumes
        let eligible_raw = match_result.eligible_volumes.decrypt(&self.secret_key)?;
        let eligible: Vec<u64> = eligible_raw.iter()
            .take(max_levels)
            .copied()
            .collect();

        // 3. Compute fills in plaintext (greedy allocation)
        let mut remaining = incoming_volume;
        let mut fills = Vec::new();
        let mut any_depleted = false;

        for i in 0..max_levels {
            if !crossing_bools[i] || remaining == 0 {
                continue;
            }

            let available = eligible[i].min(remaining);
            if available == 0 {
                continue;
            }

            let price = self.shadow.levels()[i].price;
            fills.push((i, price, available));
            remaining -= available;
        }

        let total_filled = incoming_volume - remaining;
        let num_crossing = crossing_bools.iter().filter(|&&b| b).count();

        // 4. Update plaintext shadow
        for &(idx, _price, fill) in &fills {
            if is_bid {
                let level = &mut self.shadow.levels_mut()[idx];
                let sub = fill.min(level.ask_volume);
                level.ask_volume -= sub;
                if level.bid_volume == 0 && level.ask_volume == 0 {
                    level.is_active = false;
                    any_depleted = true;
                }
            } else {
                let level = &mut self.shadow.levels_mut()[idx];
                let sub = fill.min(level.bid_volume);
                level.bid_volume -= sub;
                if level.bid_volume == 0 && level.ask_volume == 0 {
                    level.is_active = false;
                    any_depleted = true;
                }
            }
        }

        // 5. Mark packed book for repack (depth exhausted after matching)
        self.needs_repack = true;

        Ok(DecryptedFillResult {
            fills,
            total_filled,
            remaining,
            num_crossing,
            any_depleted,
        })
    }

    /// Re-pack the plaintext shadow into SIMD-packed encrypted form.
    ///
    /// Creates 4 fresh ciphertexts at depth 0. Called automatically before
    /// `match_incoming()` when `needs_repack` is true.
    pub fn repack(&mut self) -> super::Result<()> {
        self.packed = Self::pack_shadow(&self.shadow, &self.public_key, &self.config)?;
        self.needs_repack = false;
        self.packed_depth = 0;
        Ok(())
    }

    /// Get book statistics (from plaintext shadow).
    pub fn stats(&self) -> RestingBookStats {
        self.shadow.stats()
    }

    /// Get the plaintext shadow for inspection/testing.
    pub fn shadow(&self) -> &PlaintextRestingBook {
        &self.shadow
    }

    /// Get the configuration.
    pub fn config(&self) -> &RestingBookConfig {
        &self.config
    }

    /// Get the number of active levels.
    pub fn num_active(&self) -> usize {
        self.shadow.num_active()
    }

    /// Compact the book (move active levels to front), then repack.
    pub fn compact(&mut self) -> super::Result<()> {
        self.shadow.compact();
        self.needs_repack = true;
        Ok(())
    }

    /// Check whether an incoming order should rest on the book.
    pub fn should_rest(order_type: OrderType, remaining_volume: u64) -> bool {
        remaining_volume > 0 && order_type.should_rest()
    }

    /// Frontier 2A: Match with BSGS pipeline and batch fill update.
    ///
    /// Single-call interface that combines:
    /// 1. BSGS SIMD crossing detection (depth 5, exact for |diff| ≤ 15)
    /// 2. Volume extraction (depth 6)
    /// 3. Decrypt crossing flags + greedy fill allocation (plaintext)
    /// 4. Batch state update via `add_plain` (depth 0, no repack needed)
    ///
    /// After this call, the packed book is immediately ready for the next
    /// match — no full repack required (unlike `match_incoming` + `apply_match_result`).
    ///
    /// # Requirements
    /// - BFV context must be `BfvParams::for_ranged_comparison()` (depth 6)
    /// - Price differences between levels must be ≤ 15 for BSGS accuracy
    ///
    /// # Arguments
    /// - `incoming_price`: encrypted scalar price (single slot)
    /// - `incoming_volume`: plaintext volume of the incoming order
    /// - `is_bid`: true = buy (matches against ask volumes), false = sell
    pub fn match_and_fill(
        &mut self,
        incoming_price: &EncryptedInt,
        incoming_volume: u64,
        is_bid: bool,
    ) -> super::Result<DecryptedFillResult> {
        // Ensure packed book is up-to-date
        if self.needs_repack {
            self.repack()?;
        }

        let volumes = if is_bid {
            &self.packed.ask_volumes
        } else {
            &self.packed.bid_volumes
        };

        // Step 1-2: BSGS SIMD crossing + volume extraction (depth 6)
        let match_result = self.matcher.match_incoming_bsgs(
            &self.packed.prices,
            volumes,
            incoming_price,
            is_bid,
        )?;

        // Step 3: Decrypt and compute fills
        let fill_result = self.apply_match_result(&match_result, incoming_volume, is_bid)?;

        // Step 4: Batch update encrypted state (avoids full repack)
        if fill_result.total_filled > 0 {
            let fill_pairs: Vec<(usize, u64)> = fill_result.fills.iter()
                .map(|&(idx, _price, amount)| (idx, amount))
                .collect();
            self.apply_fills_batch(&fill_pairs, is_bid)?;
        }

        Ok(fill_result)
    }

    /// Batch-update encrypted state after fills.
    ///
    /// Subtracts fill amounts from encrypted volumes and deactivates depleted
    /// levels, all via `add_plain` operations (depth 0, no multiplicative depth
    /// consumed). This avoids a full repack after matching.
    ///
    /// # How it works
    /// In BFV, subtraction is `a + (p - b) mod p`. We construct a negated fill
    /// delta vector and add it to the packed volume ciphertext in a single
    /// `add_plain` operation.
    ///
    /// # Arguments
    /// - `fills`: `(level_index, fill_amount)` pairs from greedy allocation
    /// - `is_bid`: true = subtract from ask volumes, false = from bid volumes
    pub fn apply_fills_batch(
        &mut self,
        fills: &[(usize, u64)],
        is_bid: bool,
    ) -> super::Result<()> {
        if fills.is_empty() {
            return Ok(());
        }

        let plain_mod = self.ctx.params().plain_modulus;
        let num_levels = self.config.max_levels;

        // Build negated fill delta: slot[i] = p - fill_amount for filled levels
        let mut neg_fill_delta = vec![0u64; num_levels];
        for &(idx, fill_amount) in fills {
            if fill_amount > 0 && idx < num_levels {
                neg_fill_delta[idx] = plain_mod - fill_amount;
            }
        }

        // Batch subtract from volumes (single add_plain, depth unchanged)
        if is_bid {
            self.packed.ask_volumes = self.operator.add_plain(
                &self.packed.ask_volumes, &neg_fill_delta,
            )?;
        } else {
            self.packed.bid_volumes = self.operator.add_plain(
                &self.packed.bid_volumes, &neg_fill_delta,
            )?;
        }

        // Check for depleted levels and deactivate
        let mut neg_active = vec![0u64; num_levels];
        let mut any_deactivated = false;
        let mut neg_price = vec![0u64; num_levels];

        for &(idx, _) in fills {
            if idx >= num_levels {
                continue;
            }
            let level = &self.shadow.levels()[idx];
            // Level is depleted if both bid and ask are 0
            if !level.is_active && neg_active[idx] == 0 {
                neg_active[idx] = plain_mod - 1;
                if level.price > 0 {
                    neg_price[idx] = plain_mod - level.price;
                }
                any_deactivated = true;
            }
        }

        if any_deactivated {
            self.packed.active_flags = self.operator.add_plain(
                &self.packed.active_flags, &neg_active,
            )?;
            // Zero out prices for deactivated levels
            if neg_price.iter().any(|&v| v > 0) {
                self.packed.prices = self.operator.add_plain(
                    &self.packed.prices, &neg_price,
                )?;
            }
        }

        // Packed ciphertexts remain at depth 0 (add_plain doesn't consume depth)
        // No repack needed — ready for next match immediately
        self.packed_depth = 0;
        self.needs_repack = false;

        Ok(())
    }

    /// Get the underlying matcher (for direct access).
    pub fn matcher(&self) -> &EncryptedObliviousMatch {
        &self.matcher
    }

    // -----------------------------------------------------------------------
    // Internal helpers
    // -----------------------------------------------------------------------

    /// Pack a PlaintextRestingBook into SimdPackedBook.
    fn pack_shadow(
        shadow: &PlaintextRestingBook,
        public_key: &PublicKey,
        config: &RestingBookConfig,
    ) -> super::Result<SimdPackedBook> {
        let max_levels = config.max_levels;
        let levels = shadow.levels();

        let mut prices_pt = vec![0u64; max_levels];
        let mut bid_vols_pt = vec![0u64; max_levels];
        let mut ask_vols_pt = vec![0u64; max_levels];
        let mut active_pt = vec![0u64; max_levels];

        for i in 0..max_levels {
            prices_pt[i] = levels[i].price;
            bid_vols_pt[i] = levels[i].bid_volume;
            ask_vols_pt[i] = levels[i].ask_volume;
            active_pt[i] = if levels[i].is_active { 1 } else { 0 };
        }

        let prices = EncryptedInt::encrypt(public_key, &prices_pt)?;
        let bid_volumes = EncryptedInt::encrypt(public_key, &bid_vols_pt)?;
        let ask_volumes = EncryptedInt::encrypt(public_key, &ask_vols_pt)?;
        let active_flags = EncryptedInt::encrypt(public_key, &active_pt)?;

        Ok(SimdPackedBook {
            prices,
            bid_volumes,
            ask_volumes,
            active_flags,
            num_levels: max_levels,
        })
    }

    /// Apply a targeted insert via add_plain (depth 0).
    ///
    /// Constructs a plaintext SIMD delta vector with volume at the target slot,
    /// then adds it to the packed ciphertext.
    fn apply_targeted_insert(
        &mut self,
        target_idx: usize,
        price: u64,
        volume: u64,
        is_bid: bool,
    ) -> super::Result<()> {
        let num_levels = self.config.max_levels;

        // Check if this was a new level activation (need to set price + active flag)
        let level = &self.shadow.levels()[target_idx];
        let newly_activated = level.is_active && (
            (is_bid && level.bid_volume == volume && level.ask_volume == 0) ||
            (!is_bid && level.ask_volume == volume && level.bid_volume == 0)
        );

        // Build volume delta
        let mut vol_delta = vec![0u64; num_levels];
        vol_delta[target_idx] = volume;

        if is_bid {
            self.packed.bid_volumes = self.operator.add_plain(
                &self.packed.bid_volumes, &vol_delta,
            )?;
        } else {
            self.packed.ask_volumes = self.operator.add_plain(
                &self.packed.ask_volumes, &vol_delta,
            )?;
        }

        if newly_activated {
            // Set price for the new level
            let mut price_delta = vec![0u64; num_levels];
            price_delta[target_idx] = price;
            self.packed.prices = self.operator.add_plain(
                &self.packed.prices, &price_delta,
            )?;

            // Activate the flag
            let mut active_delta = vec![0u64; num_levels];
            active_delta[target_idx] = 1;
            self.packed.active_flags = self.operator.add_plain(
                &self.packed.active_flags, &active_delta,
            )?;
        }

        Ok(())
    }

    /// Apply a targeted cancel via add_plain with negated values (depth 0).
    ///
    /// In BFV modular arithmetic, subtraction is `a + (p - b) mod p`.
    fn apply_targeted_cancel(
        &mut self,
        level_idx: usize,
        cancelled: u64,
        is_bid: bool,
        was_deactivated: bool,
    ) -> super::Result<()> {
        let num_levels = self.config.max_levels;
        let plain_mod = self.ctx.params().plain_modulus;

        // Build negated volume delta: p - cancelled
        let mut neg_delta = vec![0u64; num_levels];
        neg_delta[level_idx] = plain_mod - cancelled;

        if is_bid {
            self.packed.bid_volumes = self.operator.add_plain(
                &self.packed.bid_volumes, &neg_delta,
            )?;
        } else {
            self.packed.ask_volumes = self.operator.add_plain(
                &self.packed.ask_volumes, &neg_delta,
            )?;
        }

        if was_deactivated {
            // Deactivate: subtract 1 from active flag → add (p - 1)
            let mut neg_active = vec![0u64; num_levels];
            neg_active[level_idx] = plain_mod - 1;
            self.packed.active_flags = self.operator.add_plain(
                &self.packed.active_flags, &neg_active,
            )?;

            // Zero out the price: subtract current price → add (p - price)
            let price = self.shadow.levels()[level_idx].price;
            if price > 0 {
                let mut neg_price = vec![0u64; num_levels];
                neg_price[level_idx] = plain_mod - price;
                self.packed.prices = self.operator.add_plain(
                    &self.packed.prices, &neg_price,
                )?;
            }
        }

        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Tests (plaintext shadow logic — no GPU required)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::resting_book::RestingBookConfig;
    use super::super::order::OrderType;

    fn test_config() -> RestingBookConfig {
        RestingBookConfig {
            max_levels: 16,
            max_depth: 8,
            ..Default::default()
        }
    }

    // --- Fill allocation tests ---

    #[test]
    fn test_fill_allocation_greedy() {
        // Simulate the fill allocation logic directly on plaintext
        let crossing_bools = vec![true, true, true, false, false, false, false, false];
        let eligible = vec![50u64, 30, 80, 0, 0, 0, 0, 0];
        let prices = vec![100u64, 101, 102, 0, 0, 0, 0, 0];
        let incoming_volume = 70u64;

        let mut remaining = incoming_volume;
        let mut fills = Vec::new();
        for i in 0..8 {
            if !crossing_bools[i] || remaining == 0 { continue; }
            let available = eligible[i].min(remaining);
            if available == 0 { continue; }
            fills.push((i, prices[i], available));
            remaining -= available;
        }

        assert_eq!(fills, vec![(0, 100, 50), (1, 101, 20)]);
        assert_eq!(remaining, 0);
        assert_eq!(incoming_volume - remaining, 70);
    }

    #[test]
    fn test_fill_allocation_partial() {
        let crossing_bools = vec![true, false, false, false];
        let eligible = vec![30u64, 0, 0, 0];
        let incoming_volume = 100u64;

        let mut remaining = incoming_volume;
        let mut fills = Vec::new();
        for i in 0..4 {
            if !crossing_bools[i] || remaining == 0 { continue; }
            let available = eligible[i].min(remaining);
            if available == 0 { continue; }
            fills.push((i, 100u64, available));
            remaining -= available;
        }

        assert_eq!(fills, vec![(0, 100, 30)]);
        assert_eq!(remaining, 70);
    }

    #[test]
    fn test_fill_allocation_no_crossing() {
        let crossing_bools = vec![false, false, false, false];
        let incoming_volume = 50u64;

        let mut remaining = incoming_volume;
        let mut fills: Vec<(usize, u64, u64)> = Vec::new();
        for i in 0..4 {
            if !crossing_bools[i] || remaining == 0 { continue; }
            fills.push((i, 0, 0));
        }

        assert!(fills.is_empty());
        assert_eq!(remaining, 50);
    }

    // --- should_rest tests ---

    #[test]
    fn test_should_rest_by_order_type() {
        // Limit with remaining → rest
        assert!(EncryptedBookManager::should_rest(OrderType::Limit, 50));
        // Limit fully filled → no rest
        assert!(!EncryptedBookManager::should_rest(OrderType::Limit, 0));
        // Market with remaining → no rest (Market doesn't rest)
        assert!(!EncryptedBookManager::should_rest(OrderType::Market, 50));
        // IOC with remaining → no rest
        assert!(!EncryptedBookManager::should_rest(OrderType::IOC, 50));
        // PostOnly → rest
        assert!(EncryptedBookManager::should_rest(OrderType::PostOnly, 50));
        // GTC → rest
        assert!(EncryptedBookManager::should_rest(OrderType::GTC, 50));
    }

    // --- Shadow insert/cancel ---

    #[test]
    fn test_shadow_insert_and_find() {
        let mut shadow = PlaintextRestingBook::new(test_config());
        let idx = shadow.insert(100, 50, true);
        assert!(idx.is_some());
        let i = idx.unwrap();
        assert!(shadow.levels()[i].is_active);
        assert_eq!(shadow.levels()[i].price, 100);
        assert_eq!(shadow.levels()[i].bid_volume, 50);
    }

    #[test]
    fn test_shadow_cancel_deactivates() {
        let mut shadow = PlaintextRestingBook::new(test_config());
        let i = shadow.insert(100, 50, true).unwrap();
        let cancelled = shadow.cancel(i, 50, true);
        assert_eq!(cancelled, 50);
        assert!(!shadow.levels()[i].is_active);
        assert_eq!(shadow.num_active(), 0);
    }

    // --- Frontier 2A: batch fill allocation tests ---

    #[test]
    fn test_fill_allocation_4096_levels_greedy() {
        // Simulate greedy fill across 4096 levels
        let num_levels = 4096;
        let mut crossing_bools = vec![false; num_levels];
        let mut eligible = vec![0u64; num_levels];
        let mut prices = vec![0u64; num_levels];

        // First 100 levels are crossing with volume 5 each (500 total)
        for i in 0..100 {
            crossing_bools[i] = true;
            eligible[i] = 5;
            prices[i] = 1000 + i as u64;
        }

        let incoming_volume = 250u64;
        let mut remaining = incoming_volume;
        let mut fills = Vec::new();
        for i in 0..num_levels {
            if !crossing_bools[i] || remaining == 0 { continue; }
            let available = eligible[i].min(remaining);
            if available == 0 { continue; }
            fills.push((i, prices[i], available));
            remaining -= available;
        }

        assert_eq!(fills.len(), 50); // 250 / 5 = 50 levels filled
        assert_eq!(remaining, 0);
        assert_eq!(fills[0], (0, 1000, 5));
        assert_eq!(fills[49], (49, 1049, 5));
    }

    #[test]
    fn test_batch_fill_delta_construction() {
        // Verify the negated fill delta construction for BFV subtraction
        let plain_mod = 786_433u64;
        let fills = vec![(0usize, 50u64), (5, 30), (99, 20)];
        let num_levels = 256;

        let mut neg_fill_delta = vec![0u64; num_levels];
        for &(idx, fill_amount) in &fills {
            if fill_amount > 0 && idx < num_levels {
                neg_fill_delta[idx] = plain_mod - fill_amount;
            }
        }

        // Verify: adding neg_fill_delta is equivalent to subtracting fill
        assert_eq!(neg_fill_delta[0], 786_383); // p - 50
        assert_eq!(neg_fill_delta[5], 786_403); // p - 30
        assert_eq!(neg_fill_delta[99], 786_413); // p - 20
        assert_eq!(neg_fill_delta[1], 0); // untouched
        assert_eq!(neg_fill_delta[100], 0); // untouched

        // Simulated modular arithmetic: original + neg_delta mod p = original - fill
        let original = 100u64;
        let result = (original + neg_fill_delta[0]) % plain_mod;
        assert_eq!(result, 50); // 100 - 50 = 50
    }

    // --- DecryptedFillResult ---

    #[test]
    fn test_decrypted_fill_result_fields() {
        let result = DecryptedFillResult {
            fills: vec![(0, 100, 30), (1, 101, 20)],
            total_filled: 50,
            remaining: 0,
            num_crossing: 2,
            any_depleted: false,
        };
        assert_eq!(result.total_filled, 50);
        assert_eq!(result.remaining, 0);
        assert_eq!(result.fills.len(), 2);
    }
}

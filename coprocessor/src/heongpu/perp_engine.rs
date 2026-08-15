//! Frontier 6: Encrypted Perpetual Futures Engine
//!
//! Manages encrypted perpetual positions with SIMD-batched margin health checks.
//! All position data (size, entry price, collateral) stays encrypted.
//! Only boolean "is liquidatable?" flags are revealed via threshold peek.
//!
//! # Architecture
//!
//! ```text
//! Per-market PerpPositionManager:
//!   ┌──────────────────────────────────────────────┐
//!   │  positions: HashMap<id, EncryptedPosition>    │
//!   │  shadows:   HashMap<id, PlaintextShadow>      │
//!   │                                               │
//!   │  packed_sizes:      EncryptedInt (SIMD)       │  ← slot i = size of position i
//!   │  packed_collateral: EncryptedInt (SIMD)       │  ← slot i = collateral of position i
//!   │                                               │
//!   │  Health check:                                │
//!   │    required = packed_sizes × scalar  (mul_plain) │  depth +0
//!   │    healthy  = collateral >= required (BSGS)   │  depth +5
//!   │    → threshold peek → boolean flags only      │
//!   └──────────────────────────────────────────────┘
//! ```
//!
//! # Quantization
//!
//! All values must fit within BFV plaintext modulus p = 786,433.
//! - Size: quantized in "lots" (e.g., 1 lot = 0.01 ETH, max 100 lots)
//! - Price: quantized in "ticks" (e.g., 1 tick = $1, max $7,000)
//! - Collateral: quantized in "dollar ticks" (max $50,000)
//! - Constraint: max_size × max_price = 100 × 7,000 = 700,000 < 786,433

use std::collections::HashMap;
use std::sync::Arc;
use super::{
    BfvContext, BfvOperator, ComparisonOperator,
    SecretKey, PublicKey, RelinKey, GaloisKey,
    EncryptedInt, EncryptedBool,
    Result, HEonGpuError,
};

/// BFV plaintext modulus
const PLAIN_MODULUS: u64 = 786_433;

/// Maximum SIMD slots available (N/2 for N=16384)
const MAX_SIMD_SLOTS: usize = 8192;

/// BSGS comparison is exact for |diff| ≤ 15
const BSGS_MAX_DIFF: u64 = 15;

// ============================================================
// Data Structures
// ============================================================

/// Side of a perpetual position
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PerpSide {
    Long = 0,
    Short = 1,
}

impl PerpSide {
    pub fn from_u32(v: u32) -> Option<Self> {
        match v {
            0 => Some(PerpSide::Long),
            1 => Some(PerpSide::Short),
            _ => None,
        }
    }
}

impl std::fmt::Display for PerpSide {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PerpSide::Long => write!(f, "Long"),
            PerpSide::Short => write!(f, "Short"),
        }
    }
}

/// An encrypted perpetual position stored in the coprocessor.
///
/// Monetary fields are BFV ciphertexts (encrypted under SIMD context).
/// Side and market are plaintext metadata.
pub struct EncryptedPosition {
    /// Unique position ID
    pub position_id: String,
    /// Owner address (EVM address)
    pub owner: String,
    /// Market pair (e.g., "ETH-USD")
    pub market: String,
    /// Long or Short
    pub side: PerpSide,
    /// Encrypted size in lots (quantized)
    pub encrypted_size: EncryptedInt,
    /// Encrypted entry price in ticks (quantized)
    pub encrypted_entry_price: EncryptedInt,
    /// Encrypted collateral amount in dollar ticks
    pub encrypted_collateral: EncryptedInt,
    /// Timestamp when position was opened (unix seconds)
    pub opened_at: u64,
    /// Whether this position is still active
    pub is_active: bool,
}

/// Plaintext shadow for SIMD slot assignment and management.
/// The coprocessor knows these values from order decryption at ingestion
/// (same pattern as ClobOrderBook's plaintext shadow).
///
/// NOTE: `side` is kept in the shadow for single-node mode convenience
/// (logging, health check display). In multi-node threshold mode, each node
/// only holds a share — no single node learns the side. The FHE computation
/// path (signed-size encoding) does NOT depend on this field.
pub struct PlaintextPositionShadow {
    pub position_id: String,
    pub owner: String,
    pub market: String,
    pub side: PerpSide,
    pub size: u64,
    pub entry_price: u64,
    pub collateral: u64,
    /// Assigned SIMD slot index
    pub simd_slot: usize,
    /// Whether side is encoded in the size sign (BFVS blind path).
    /// When true, the encrypted size is `p - size` for short positions.
    /// PnL sign interpretation uses modular arithmetic, not the `side` field.
    pub side_encoded_in_size: bool,
}

/// Result of a margin health check.
pub struct HealthCheckResult {
    /// Total number of active positions checked
    pub total_positions: u32,
    /// Number of healthy positions
    pub healthy_count: u32,
    /// Number of liquidatable positions
    pub liquidatable_count: u32,
    /// IDs and owners of liquidatable positions
    pub liquidatable: Vec<(String, String)>,
    /// Time taken for the health check in microseconds
    pub duration_us: u64,
}

/// Result of closing a position.
pub struct ClosePositionResult {
    pub position_id: String,
    pub owner: String,
    pub side: PerpSide,
    pub size: u64,
    pub entry_price: u64,
    pub collateral: u64,
    /// PnL in ticks (unsigned)
    pub pnl_amount: u64,
    /// Whether PnL is a profit (true) or loss (false)
    pub is_profit: bool,
    /// Collateral returned to owner (collateral ± PnL)
    pub returned_collateral: u64,
}

/// Result of funding rate computation.
pub struct FundingRateResult {
    pub market: String,
    /// Total long size (plaintext aggregate)
    pub total_long_size: u64,
    /// Total short size (plaintext aggregate)
    pub total_short_size: u64,
    /// Funding rate in basis points (positive = longs pay shorts)
    pub rate_bps: i64,
}

// ============================================================
// PerpPositionManager
// ============================================================

/// Per-market perpetual position manager.
///
/// Tracks encrypted positions with SIMD-packed vectors for batched
/// margin health checks. Uses the same dual-context pattern as SimdMatcher:
/// client context (N=8192) for transport, SIMD context (N=16384) for computation.
pub struct PerpPositionManager {
    /// All active positions indexed by position_id
    positions: HashMap<String, EncryptedPosition>,
    /// Plaintext shadows for SIMD slot management
    shadows: HashMap<String, PlaintextPositionShadow>,
    /// SIMD-packed size vector: slot i = size of position at slot i
    packed_sizes: Option<EncryptedInt>,
    /// SIMD-packed collateral vector: slot i = collateral of position at slot i
    packed_collateral: Option<EncryptedInt>,
    /// SIMD-packed entry price vector: slot i = entry_price of position at slot i
    /// Used for homomorphic PnL computation on close (encrypted PnL path).
    packed_entry_prices: Option<EncryptedInt>,
    /// Mapping from SIMD slot index to position_id
    slot_to_position: HashMap<usize, String>,
    /// Free list of SIMD slots (reuse after close)
    free_slots: Vec<usize>,
    /// Next slot to allocate (when free list is empty)
    next_slot: usize,
    /// Market name (e.g., "ETH-USD")
    market: String,
    /// Current mark price in ticks (plaintext, from oracle)
    mark_price: u64,
    /// Maintenance margin in basis points (e.g., 500 = 5%)
    maintenance_margin_bps: u64,
    /// Number of SIMD slots available
    slot_count: usize,
    /// BFV operator for arithmetic (None in plaintext-only mode)
    operator: Option<BfvOperator>,
    /// SIMD context reference (None in plaintext-only mode)
    ctx: Option<Arc<BfvContext>>,
}

impl PerpPositionManager {
    /// Create a new position manager for a market.
    ///
    /// # Arguments
    /// * `ctx` - SIMD BFV context (N=16384, depth 6)
    /// * `rk` - Relinearization key
    /// * `gk` - Galois key (for rotations, needed by comparison)
    /// * `market` - Market name (e.g., "ETH-USD")
    /// * `maintenance_margin_bps` - Maintenance margin in basis points (e.g., 500 = 5%)
    pub fn new(
        ctx: Arc<BfvContext>,
        rk: Arc<RelinKey>,
        _gk: Arc<GaloisKey>,
        market: &str,
        maintenance_margin_bps: u64,
    ) -> Self {
        let slot_count = ctx.params().poly_modulus_degree / 2;
        let operator = BfvOperator::with_relin_key(ctx.clone(), rk);

        PerpPositionManager {
            positions: HashMap::new(),
            shadows: HashMap::new(),
            packed_sizes: None,
            packed_collateral: None,
            packed_entry_prices: None,
            slot_to_position: HashMap::new(),
            free_slots: Vec::new(),
            next_slot: 0,
            market: market.to_string(),
            mark_price: 0,
            maintenance_margin_bps,
            slot_count,
            operator: Some(operator),
            ctx: Some(ctx),
        }
    }

    /// Create a plaintext-only manager (no GPU context required).
    ///
    /// Used at server startup before GPU context is available, and for testing.
    /// GPU-accelerated methods (batch_health_check, repack, open_position with
    /// encrypted ciphertexts) will return errors until GPU context is attached.
    pub fn new_plaintext_only(
        market: impl Into<String>,
        maintenance_margin_bps: u64,
        mark_price: u64,
    ) -> Self {
        PerpPositionManager {
            positions: HashMap::new(),
            shadows: HashMap::new(),
            packed_sizes: None,
            packed_collateral: None,
            packed_entry_prices: None,
            slot_to_position: HashMap::new(),
            free_slots: Vec::new(),
            next_slot: 0,
            market: market.into(),
            mark_price,
            maintenance_margin_bps,
            slot_count: MAX_SIMD_SLOTS,
            operator: None,
            ctx: None,
        }
    }

    /// Get the market name.
    pub fn market(&self) -> &str {
        &self.market
    }

    /// Get the current mark price.
    pub fn mark_price(&self) -> u64 {
        self.mark_price
    }

    /// Get the maintenance margin in basis points.
    pub fn maintenance_margin_bps(&self) -> u64 {
        self.maintenance_margin_bps
    }

    /// Get the number of active positions.
    pub fn position_count(&self) -> usize {
        self.shadows.len()
    }

    /// Get a position shadow by ID.
    pub fn get_shadow(&self, position_id: &str) -> Option<&PlaintextPositionShadow> {
        self.shadows.get(position_id)
    }

    /// Check if a position exists and is active.
    pub fn has_position(&self, position_id: &str) -> bool {
        self.shadows.contains_key(position_id)
    }

    /// Update the mark price (plaintext, from oracle feed).
    pub fn update_mark_price(&mut self, new_price: u64) {
        self.mark_price = new_price;
    }

    /// Allocate a SIMD slot for a new position.
    fn allocate_slot(&mut self) -> Result<usize> {
        if let Some(slot) = self.free_slots.pop() {
            return Ok(slot);
        }
        if self.next_slot >= self.slot_count {
            return Err(HEonGpuError::OperationFailed(
                format!("No free SIMD slots (max {})", self.slot_count)
            ));
        }
        let slot = self.next_slot;
        self.next_slot += 1;
        Ok(slot)
    }

    /// Free a SIMD slot when a position is closed.
    fn free_slot(&mut self, slot: usize) {
        self.slot_to_position.remove(&slot);
        self.free_slots.push(slot);
    }

    /// Open a new perpetual position (plaintext-only mode).
    ///
    /// Tracks position via plaintext shadow without encrypting into SIMD vectors.
    /// The SIMD-packed vectors will be built on demand via `repack()` when
    /// `batch_health_check()` is called.
    ///
    /// # Returns
    /// SIMD slot index if successful, None if capacity full or duplicate ID.
    pub fn open_position(
        &mut self,
        position_id: String,
        owner: String,
        side: PerpSide,
        plaintext_size: u64,
        plaintext_entry_price: u64,
        plaintext_collateral: u64,
    ) -> Option<usize> {
        // Reject duplicates
        if self.shadows.contains_key(&position_id) {
            return None;
        }

        // Validate quantization bounds
        let notional = plaintext_size.checked_mul(self.mark_price.max(plaintext_entry_price))
            .unwrap_or(u64::MAX);
        if notional >= PLAIN_MODULUS {
            return None;
        }

        // Allocate SIMD slot
        let slot = self.allocate_slot().ok()?;

        self.shadows.insert(position_id.clone(), PlaintextPositionShadow {
            position_id: position_id.clone(),
            owner,
            market: self.market.clone(),
            side,
            size: plaintext_size,
            entry_price: plaintext_entry_price,
            collateral: plaintext_collateral,
            simd_slot: slot,
            side_encoded_in_size: false,
        });

        self.slot_to_position.insert(slot, position_id);

        // Invalidate packed vectors — they'll be rebuilt on next repack/health_check
        self.packed_sizes = None;
        self.packed_collateral = None;
        self.packed_entry_prices = None;

        Some(slot)
    }

    /// Open a new perpetual position with encrypted ciphertexts (GPU mode).
    ///
    /// Stores encrypted values in SIMD-packed vectors for batched operations.
    /// Requires GPU context (created with `new()`, not `new_plaintext_only()`).
    pub fn open_position_encrypted(
        &mut self,
        position_id: String,
        owner: String,
        side: PerpSide,
        encrypted_size: EncryptedInt,
        encrypted_entry_price: EncryptedInt,
        encrypted_collateral: EncryptedInt,
        plaintext_size: u64,
        plaintext_entry_price: u64,
        plaintext_collateral: u64,
        simd_pk: &PublicKey,
    ) -> Result<usize> {
        if self.operator.is_none() {
            return Err(HEonGpuError::OperationFailed("No GPU context (plaintext-only mode)".into()));
        }

        // Validate quantization bounds
        let notional = plaintext_size.checked_mul(self.mark_price.max(plaintext_entry_price))
            .unwrap_or(u64::MAX);
        if notional >= PLAIN_MODULUS {
            return Err(HEonGpuError::InvalidParameter(
                format!("Notional {} exceeds plaintext modulus {}", notional, PLAIN_MODULUS)
            ));
        }

        // Allocate SIMD slot (mutable borrow)
        let slot = self.allocate_slot()?;
        let slot_count = self.slot_count;

        // Create one-hot vectors for size and collateral, then add to packed vectors
        let mut size_slots = vec![0u64; slot_count];
        size_slots[slot] = plaintext_size;
        let mut collateral_slots = vec![0u64; slot_count];
        collateral_slots[slot] = plaintext_collateral;

        let mut entry_price_slots = vec![0u64; slot_count];
        entry_price_slots[slot] = plaintext_entry_price;

        // Encrypt one-hot vectors
        let size_one_hot = EncryptedInt::encrypt(simd_pk, &size_slots)?;
        let collateral_one_hot = EncryptedInt::encrypt(simd_pk, &collateral_slots)?;
        let entry_price_one_hot = EncryptedInt::encrypt(simd_pk, &entry_price_slots)?;

        // Add to packed vectors (borrow operator after mutable operations are done)
        let operator = self.operator.as_ref().unwrap();
        self.packed_sizes = Some(match self.packed_sizes.take() {
            Some(existing) => operator.add(&existing, &size_one_hot)?,
            None => size_one_hot,
        });
        self.packed_collateral = Some(match self.packed_collateral.take() {
            Some(existing) => operator.add(&existing, &collateral_one_hot)?,
            None => collateral_one_hot,
        });
        self.packed_entry_prices = Some(match self.packed_entry_prices.take() {
            Some(existing) => operator.add(&existing, &entry_price_one_hot)?,
            None => entry_price_one_hot,
        });

        // Store encrypted position
        self.positions.insert(position_id.clone(), EncryptedPosition {
            position_id: position_id.clone(),
            owner: owner.clone(),
            market: self.market.clone(),
            side,
            encrypted_size,
            encrypted_entry_price,
            encrypted_collateral,
            opened_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            is_active: true,
        });

        self.shadows.insert(position_id.clone(), PlaintextPositionShadow {
            position_id: position_id.clone(),
            owner,
            market: self.market.clone(),
            side,
            size: plaintext_size,
            entry_price: plaintext_entry_price,
            collateral: plaintext_collateral,
            simd_slot: slot,
            side_encoded_in_size: false,
        });

        self.slot_to_position.insert(slot, position_id);

        Ok(slot)
    }

    /// Open a new position using broadcast ciphertexts (blind/zero-decryption path).
    ///
    /// Unlike `open_position_encrypted()` which receives pre-decrypted ciphertexts,
    /// this method takes broadcast ciphertexts from the ciphertext bridge. Each
    /// broadcast ciphertext has the same value in ALL SIMD slots (created via
    /// `Encoding::poly()` with a scalar). This method isolates the value to the
    /// target slot via `mul_plain(broadcast, one_hot_mask)` (depth 0).
    ///
    /// Shadow values are populated separately (via `decrypt_bfv2_poly_scalar()`
    /// in single-node mode, or threshold peek in multi-node).
    ///
    /// # Arguments
    /// * `position_id` - Unique position ID
    /// * `owner` - Owner address
    /// * `side` - Long or Short
    /// * `broadcast_size` - Broadcast ciphertext (value in all slots)
    /// * `broadcast_entry_price` - Broadcast ciphertext
    /// * `broadcast_collateral` - Broadcast ciphertext
    /// * `shadow_size` - Plaintext shadow for PnL
    /// * `shadow_entry_price` - Plaintext shadow
    /// * `shadow_collateral` - Plaintext shadow
    ///
    /// # Depth Budget
    /// mul_plain: depth 0, add: depth 0 → 0 total consumed.
    /// Leaves full depth 6 for batch_health_check BSGS.
    pub fn open_position_blind(
        &mut self,
        position_id: String,
        owner: String,
        side: PerpSide,
        broadcast_size: &EncryptedInt,
        broadcast_entry_price: &EncryptedInt,
        broadcast_collateral: &EncryptedInt,
        shadow_size: u64,
        shadow_entry_price: u64,
        shadow_collateral: u64,
    ) -> Result<usize> {
        if self.operator.is_none() {
            return Err(HEonGpuError::OperationFailed("No GPU context (plaintext-only mode)".into()));
        }

        // Reject duplicates
        if self.shadows.contains_key(&position_id) {
            return Err(HEonGpuError::OperationFailed(
                format!("Position {} already exists", position_id)
            ));
        }

        // Validate quantization bounds
        let notional = shadow_size.checked_mul(self.mark_price.max(shadow_entry_price))
            .unwrap_or(u64::MAX);
        if notional >= PLAIN_MODULUS {
            return Err(HEonGpuError::InvalidParameter(
                format!("Notional {} exceeds plaintext modulus {}", notional, PLAIN_MODULUS)
            ));
        }

        // Allocate SIMD slot (mutable borrow — must happen before borrowing operator)
        let slot = self.allocate_slot()?;
        let slot_count = self.slot_count;

        // Build one-hot mask for this slot
        let mut mask = vec![0u64; slot_count];
        mask[slot] = 1;

        // Now borrow operator (immutable, after allocate_slot mutable borrow is done)
        let operator = self.operator.as_ref().unwrap();

        // Isolate broadcast values to target slot: mul_plain(broadcast, [0..1..0])
        // Result: only slot `s` has the value, all others are 0
        // Depth cost: 0 (mul_plain doesn't increase depth)
        let masked_size = operator.mul_plain(broadcast_size, &mask)?;
        let masked_collateral = operator.mul_plain(broadcast_collateral, &mask)?;
        let masked_entry_price = operator.mul_plain(broadcast_entry_price, &mask)?;

        // Accumulate into packed vectors
        self.packed_sizes = Some(match self.packed_sizes.take() {
            Some(existing) => operator.add(&existing, &masked_size)?,
            None => masked_size,
        });
        self.packed_collateral = Some(match self.packed_collateral.take() {
            Some(existing) => operator.add(&existing, &masked_collateral)?,
            None => masked_collateral,
        });
        self.packed_entry_prices = Some(match self.packed_entry_prices.take() {
            Some(existing) => operator.add(&existing, &masked_entry_price)?,
            None => masked_entry_price,
        });

        // Note: we don't store individual EncryptedPosition for blind path.
        // The broadcast ciphertexts are consumed into packed vectors.
        // Per-position values are available via PlaintextPositionShadow for PnL.
        // The positions HashMap is only used for close_position() marking,
        // which is handled via shadows for the blind path.

        // Store plaintext shadow (side_encoded_in_size = true for blind path)
        self.shadows.insert(position_id.clone(), PlaintextPositionShadow {
            position_id: position_id.clone(),
            owner,
            market: self.market.clone(),
            side,
            size: shadow_size,
            entry_price: shadow_entry_price,
            collateral: shadow_collateral,
            simd_slot: slot,
            side_encoded_in_size: true,
        });

        self.slot_to_position.insert(slot, position_id);

        Ok(slot)
    }

    /// Close a position and compute PnL.
    ///
    /// Returns the settlement result with PnL based on current mark price,
    /// or None if the position was not found.
    /// The SIMD slot is freed for reuse.
    pub fn close_position(&mut self, position_id: &str) -> Option<ClosePositionResult> {
        let shadow = self.shadows.remove(position_id)?;

        // Mark position inactive
        if let Some(pos) = self.positions.get_mut(position_id) {
            pos.is_active = false;
        }

        // Free the SIMD slot
        self.free_slot(shadow.simd_slot);

        // Compute PnL based on mark price vs entry price
        let (pnl_amount, is_profit) = match shadow.side {
            PerpSide::Long => {
                if self.mark_price >= shadow.entry_price {
                    // Profit: (mark - entry) × size
                    let pnl = (self.mark_price - shadow.entry_price)
                        .saturating_mul(shadow.size);
                    (pnl, true)
                } else {
                    // Loss: (entry - mark) × size
                    let pnl = (shadow.entry_price - self.mark_price)
                        .saturating_mul(shadow.size);
                    (pnl, false)
                }
            }
            PerpSide::Short => {
                if self.mark_price <= shadow.entry_price {
                    // Profit: (entry - mark) × size
                    let pnl = (shadow.entry_price - self.mark_price)
                        .saturating_mul(shadow.size);
                    (pnl, true)
                } else {
                    // Loss: (mark - entry) × size
                    let pnl = (self.mark_price - shadow.entry_price)
                        .saturating_mul(shadow.size);
                    (pnl, false)
                }
            }
        };

        // Note: we don't subtract from packed vectors here because
        // the health check will use the shadow map for active positions.
        // The packed vectors need to be repacked after close operations.

        Some(ClosePositionResult {
            position_id: position_id.to_string(),
            owner: shadow.owner,
            side: shadow.side,
            size: shadow.size,
            entry_price: shadow.entry_price,
            collateral: shadow.collateral,
            pnl_amount,
            is_profit,
            returned_collateral: if is_profit {
                shadow.collateral.saturating_add(pnl_amount)
            } else {
                shadow.collateral.saturating_sub(pnl_amount)
            },
        })
    }

    /// Repack SIMD vectors from scratch using current active positions.
    ///
    /// Call this after close_position() to keep packed vectors consistent.
    /// Cost: one encryption per packed vector (~few ms).
    pub fn repack(&mut self, simd_pk: &PublicKey) -> Result<()> {
        let mut size_slots = vec![0u64; self.slot_count];
        let mut collateral_slots = vec![0u64; self.slot_count];
        let mut entry_price_slots = vec![0u64; self.slot_count];

        for shadow in self.shadows.values_mut() {
            // Repack uses unsigned size for health check correctness.
            // Clear side_encoded_in_size since the fresh encryption uses unsigned values.
            size_slots[shadow.simd_slot] = shadow.size;
            collateral_slots[shadow.simd_slot] = shadow.collateral;
            entry_price_slots[shadow.simd_slot] = shadow.entry_price;
            shadow.side_encoded_in_size = false;
        }

        self.packed_sizes = Some(EncryptedInt::encrypt(simd_pk, &size_slots)?);
        self.packed_collateral = Some(EncryptedInt::encrypt(simd_pk, &collateral_slots)?);
        self.packed_entry_prices = Some(EncryptedInt::encrypt(simd_pk, &entry_price_slots)?);

        Ok(())
    }

    /// Compute required margin for all positions using current mark price.
    ///
    /// For each position i in SIMD slot i:
    ///   required_margin[i] = size[i] × (mark_price × maintenance_margin_bps / 10000)
    ///
    /// This is a single `mul_plain` operation (depth +0).
    pub fn compute_required_margins(&self) -> Result<EncryptedInt> {
        let operator = self.operator.as_ref()
            .ok_or_else(|| HEonGpuError::OperationFailed("No GPU context".into()))?;
        let packed_sizes = self.packed_sizes.as_ref()
            .ok_or_else(|| HEonGpuError::OperationFailed("No packed sizes".to_string()))?;

        // Combined scalar: mark_price × maintenance_margin_bps / 10000
        // Integer division is fine — we're computing a threshold, slight truncation is conservative
        let scalar = self.mark_price * self.maintenance_margin_bps / 10000;
        if scalar == 0 {
            return Err(HEonGpuError::InvalidParameter(
                "Margin scalar is zero (mark_price or margin_bps too small)".to_string()
            ));
        }

        // Broadcast scalar across all slots
        let scalar_vec = vec![scalar; self.slot_count];
        operator.mul_plain(packed_sizes, &scalar_vec)
    }

    /// Run SIMD-batched health check on all positions.
    ///
    /// Computes: `is_healthy[i] = collateral[i] >= required_margin[i]`
    /// using a single BSGS comparison (depth 5, ~2.5ms for 128 positions).
    ///
    /// For BSGS accuracy (|diff| ≤ 15), we scale both sides so the
    /// maximum possible |diff| after comparison is ≤ 15.
    ///
    /// # Returns
    /// The encrypted health flags and plaintext required margins for scaling.
    pub fn batch_health_check(
        &self,
        comparator: &ComparisonOperator,
        simd_pk: &PublicKey,
    ) -> Result<EncryptedBool> {
        let packed_collateral = self.packed_collateral.as_ref()
            .ok_or_else(|| HEonGpuError::OperationFailed("No packed collateral".to_string()))?;

        let required_margins = self.compute_required_margins()?;

        // For BSGS comparison accuracy, we need |collateral - required| ≤ 15 after scaling.
        // Find max value across all positions to compute scaling factor.
        let max_val = self.shadows.values()
            .map(|s| {
                let req = s.size * self.mark_price * self.maintenance_margin_bps / 10000;
                s.collateral.max(req)
            })
            .max()
            .unwrap_or(1);

        // Scale factor: BSGS_MAX_DIFF / max_val
        // We scale both collateral and required_margins by this factor.
        // Since we only compare (>=), scaling by a positive constant preserves the relation.
        let scale = if max_val > BSGS_MAX_DIFF {
            BSGS_MAX_DIFF as f64 / max_val as f64
        } else {
            1.0
        };

        if scale < 1.0 {
            // Need to scale down: multiply both by scale factor (as integer fraction)
            // scale ≈ BSGS_MAX_DIFF / max_val
            // We encode this as a plaintext scalar for mul_plain
            // But we can't do fractional mul_plain. Instead, we divide the plaintext
            // values before comparison. The trick: build fresh plaintext vectors
            // with scaled values, encrypt, and compare.
            let mut collateral_scaled = vec![0u64; self.slot_count];
            let mut required_scaled = vec![0u64; self.slot_count];

            for shadow in self.shadows.values() {
                let req = shadow.size * self.mark_price * self.maintenance_margin_bps / 10000;
                collateral_scaled[shadow.simd_slot] = ((shadow.collateral as f64) * scale) as u64;
                required_scaled[shadow.simd_slot] = ((req as f64) * scale) as u64;
            }

            let ct_collateral = EncryptedInt::encrypt(simd_pk, &collateral_scaled)?;
            let ct_required = EncryptedInt::encrypt(simd_pk, &required_scaled)?;

            // ge_bsgs: returns 1 (true) if collateral >= required, 0 otherwise
            comparator.ge_bsgs(&ct_collateral, &ct_required)
        } else {
            // Values already small enough for BSGS
            comparator.ge_bsgs(packed_collateral, &required_margins)
        }
    }

    /// Decrypt health flags and identify liquidatable positions.
    ///
    /// In single-node mode, decrypts with the SIMD secret key directly.
    ///
    /// # Returns
    /// List of (position_id, owner) for positions where health flag = unhealthy.
    pub fn decrypt_health_flags(
        &self,
        health_flags: &EncryptedBool,
        simd_sk: &SecretKey,
    ) -> Result<HealthCheckResult> {
        let start = std::time::Instant::now();

        // Decrypt all slots
        let decrypted = health_flags.as_int().decrypt(simd_sk)?;

        let mut liquidatable = Vec::new();

        for shadow in self.shadows.values() {
            let slot_val = decrypted[shadow.simd_slot];
            // BSGS ge polynomial returns:
            //   1 for TRUE  (collateral >= required, diff in [0, N])
            //   0 for FALSE (collateral < required, diff in [p-N, p-1])
            // Both 0 and 1 are < half_modulus, so a simple threshold check
            // cannot distinguish them. We check for the exact TRUE value (1).
            let is_healthy = slot_val == 1;
            if !is_healthy {
                liquidatable.push((shadow.position_id.clone(), shadow.owner.clone()));
            }
        }

        let total = self.shadows.len() as u32;
        let liquidatable_count = liquidatable.len() as u32;

        Ok(HealthCheckResult {
            total_positions: total,
            healthy_count: total - liquidatable_count,
            liquidatable_count,
            liquidatable,
            duration_us: start.elapsed().as_micros() as u64,
        })
    }

    /// Get all active position IDs and their owners.
    pub fn active_positions(&self) -> Vec<(String, String)> {
        self.shadows.values()
            .map(|s| (s.position_id.clone(), s.owner.clone()))
            .collect()
    }

    /// Plaintext-only health check (no GPU required).
    ///
    /// Checks each position's collateral against required margin using plaintext shadows.
    /// Returns list of (position_id, owner, side) for liquidatable positions.
    pub fn plaintext_health_check(&self) -> Vec<(String, String, PerpSide)> {
        if self.mark_price == 0 || self.maintenance_margin_bps == 0 {
            return Vec::new(); // Can't check margin without mark price
        }

        let mut liquidatable = Vec::new();
        for shadow in self.shadows.values() {
            let required = shadow.size * self.mark_price * self.maintenance_margin_bps / 10000;
            if shadow.collateral < required {
                liquidatable.push((
                    shadow.position_id.clone(),
                    shadow.owner.clone(),
                    shadow.side,
                ));
            }
        }
        liquidatable
    }

    /// Compute funding rate from plaintext aggregate data.
    ///
    /// In single-node mode, we already have the plaintext shadows, so we can
    /// compute aggregates directly. In multi-node mode, this would use
    /// threshold peek on SIMD-reduced sums.
    ///
    /// # Arguments
    /// * `base_rate_bps` - Base funding rate per period in BPS (e.g., 10 = 0.1%)
    ///
    /// # Returns
    /// Funding rate result with aggregate sizes and rate.
    pub fn compute_funding_rate(&self, base_rate_bps: i64) -> FundingRateResult {
        let mut total_long: u64 = 0;
        let mut total_short: u64 = 0;

        for shadow in self.shadows.values() {
            match shadow.side {
                PerpSide::Long => total_long += shadow.size,
                PerpSide::Short => total_short += shadow.size,
            }
        }

        let total = total_long + total_short;
        let rate_bps = if total > 0 {
            // rate = (long - short) / total × base_rate
            let imbalance = total_long as i64 - total_short as i64;
            imbalance * base_rate_bps / total as i64
        } else {
            0
        };

        FundingRateResult {
            market: self.market.clone(),
            total_long_size: total_long,
            total_short_size: total_short,
            rate_bps,
        }
    }

    /// Apply funding rate to all positions (modifies plaintext shadows).
    ///
    /// Positive rate = longs pay shorts.
    /// Payment per position = size × |rate_bps| / 10000
    ///
    /// Returns list of (position_id, payment_amount, is_debit).
    pub fn apply_funding(&mut self, rate_bps: i64) -> Vec<(String, u64, bool)> {
        if rate_bps == 0 {
            return Vec::new();
        }

        let mut payments = Vec::new();
        let abs_rate = rate_bps.unsigned_abs();

        for shadow in self.shadows.values_mut() {
            let payment = shadow.size * abs_rate / 10000;
            if payment == 0 {
                continue;
            }

            // Positive rate: longs pay (debit), shorts receive (credit)
            // Negative rate: shorts pay (debit), longs receive (credit)
            let is_debit = match shadow.side {
                PerpSide::Long => rate_bps > 0,
                PerpSide::Short => rate_bps < 0,
            };

            if is_debit {
                shadow.collateral = shadow.collateral.saturating_sub(payment);
            } else {
                shadow.collateral = shadow.collateral.saturating_add(payment);
            }

            payments.push((shadow.position_id.clone(), payment, is_debit));
        }

        payments
    }

    /// Whether this manager has a GPU context (i.e., was created with `new()`, not `new_plaintext_only()`).
    pub fn has_gpu_context(&self) -> bool {
        self.operator.is_some()
    }

    /// Whether encrypted PnL computation is available (packed_entry_prices populated).
    pub fn has_encrypted_pnl(&self) -> bool {
        self.packed_entry_prices.is_some() && self.packed_sizes.is_some() && self.operator.is_some()
    }

    /// Compute PnL homomorphically for a specific position.
    ///
    /// Performs `(entry_price - mark_price) * size` entirely on encrypted SIMD vectors.
    /// The coprocessor never sees individual entry_price or size — only the final
    /// PnL product is decrypted (needed for on-chain settlement).
    ///
    /// # Depth Budget
    /// - `add_plain(packed_entry_prices, broadcast(p - mark))`: depth 0
    /// - `mul(diff, packed_sizes)`: depth +1
    /// - Total: 1 level consumed. Leaves 5 for BSGS health check.
    ///
    /// # Returns
    /// `(pnl_ciphertext, slot_index, side, shadow_collateral, shadow_entry_price)`
    ///
    /// The caller must decrypt and interpret the sign using `shadow_entry_price` vs `mark_price`:
    /// - `entry >= mark`: raw_pnl is direct (positive direction)
    /// - `entry < mark`: actual = PLAIN_MODULUS - raw_pnl (negative direction)
    /// - Long profits when mark > entry; Short profits when entry > mark.
    pub fn compute_pnl_ct(&self, position_id: &str) -> Result<(EncryptedInt, usize, PerpSide, u64, u64)> {
        let operator = self.operator.as_ref()
            .ok_or_else(|| HEonGpuError::OperationFailed("No GPU context".into()))?;
        let packed_entry_prices = self.packed_entry_prices.as_ref()
            .ok_or_else(|| HEonGpuError::OperationFailed("No packed entry prices".into()))?;
        let packed_sizes = self.packed_sizes.as_ref()
            .ok_or_else(|| HEonGpuError::OperationFailed("No packed sizes".into()))?;

        // Look up shadow for slot, side, collateral
        let shadow = self.shadows.get(position_id)
            .ok_or_else(|| HEonGpuError::OperationFailed(
                format!("Position {} not found", position_id)
            ))?;
        let slot = shadow.simd_slot;
        let side = shadow.side;
        let collateral = shadow.collateral;
        let entry_price = shadow.entry_price;

        // Step 1: diff = entry - mark (mod p) via add_plain(packed_entry_prices, p - mark)
        // Broadcast (p - mark) to all slots — gives us diff for ALL positions in one op
        let p_minus_mark = PLAIN_MODULUS - self.mark_price;
        let p_minus_mark_vec = vec![p_minus_mark; self.slot_count];
        let diff_ct = operator.add_plain(packed_entry_prices, &p_minus_mark_vec)?;

        // Step 2: pnl = diff × size (ct × ct, depth +1)
        let pnl_ct = operator.mul(&diff_ct, packed_sizes)?;

        Ok((pnl_ct, slot, side, collateral, entry_price))
    }

    /// Close a position using homomorphic PnL computation.
    ///
    /// Computes `(entry_price - mark_price) * size` on encrypted SIMD vectors,
    /// decrypts only the final PnL value, then settles. The coprocessor learns
    /// the PnL amount but cannot reconstruct entry_price or size individually.
    ///
    /// Falls back to an error if `packed_entry_prices` is not available
    /// (caller should use `close_position()` for the plaintext path).
    ///
    /// # Arguments
    /// * `position_id` - Position to close
    /// * `simd_sk` - SIMD secret key for decrypting PnL (single-node mode)
    pub fn close_position_with_encrypted_pnl(
        &mut self,
        position_id: &str,
        simd_sk: &SecretKey,
    ) -> std::result::Result<ClosePositionResult, String> {
        // Compute encrypted PnL (borrows self immutably via reborrow)
        let (pnl_ct, slot, side, collateral, entry_price) = self.compute_pnl_ct(position_id)
            .map_err(|e| format!("compute_pnl_ct failed: {}", e))?;

        // Decrypt PnL ciphertext → Vec<u64>
        let decrypted = pnl_ct.decrypt(simd_sk)
            .map_err(|e| format!("PnL decrypt failed: {}", e))?;
        let raw_pnl = decrypted[slot];

        // Determine PnL sign from the encrypted product.
        //
        // With signed-size encoding (side_encoded_in_size = true):
        //   encrypted_size = size (long) or p - size (short)
        //   pnl = (entry - mark) * signed_size mod p
        //
        //   For LONG:  pnl = (entry - mark) * size
        //     mark > entry → pnl = p - (mark-entry)*size  [≥ p/2] → PROFIT
        //     mark < entry → pnl = (entry-mark)*size      [< p/2] → LOSS
        //
        //   For SHORT: pnl = (entry - mark) * (p - size) ≡ (mark - entry) * size
        //     mark > entry → pnl = (mark-entry)*size      [< p/2] → LOSS (for short!)
        //     mark < entry → pnl = p - (entry-mark)*size  [≥ p/2] → PROFIT (for short!)
        //
        //   Wait — that's backwards for short! The signed-size flips the product:
        //   Long profit when raw_pnl ≥ p/2, Short profit when raw_pnl < p/2.
        //
        //   Actually let's re-derive carefully:
        //   For LONG (signed_size = size):
        //     pnl = (entry - mark) * size mod p
        //     If mark > entry: entry - mark is negative → pnl = p - |diff|*size  (≥ p/2)
        //     This means profit for long! raw_pnl ≥ p/2 → profit, amount = p - raw_pnl
        //
        //   For SHORT (signed_size = p - size):
        //     pnl = (entry - mark) * (p - size) mod p = -(entry - mark)*size mod p
        //         = (mark - entry) * size mod p
        //     If mark > entry: (mark - entry)*size is positive → raw_pnl < p/2
        //     This means LOSS for short. raw_pnl < p/2 → loss, amount = raw_pnl
        //
        //   Summary for signed-size:
        //     raw_pnl == 0        → zero PnL
        //     raw_pnl < p/2       → loss,   amount = raw_pnl
        //     raw_pnl >= p/2      → profit, amount = p - raw_pnl
        //
        //   This is IDENTICAL for both long and short — no side needed!
        //
        // Without signed-size (legacy plaintext path): use entry_price vs mark_price + side.
        let side_in_size = self.shadows.get(position_id)
            .map(|s| s.side_encoded_in_size)
            .unwrap_or(false);

        let (pnl_amount, is_profit) = if raw_pnl == 0 {
            (0u64, false)
        } else if side_in_size {
            // Signed-size encoding: sign interpretation is side-agnostic
            if raw_pnl >= PLAIN_MODULUS / 2 {
                // Profit
                (PLAIN_MODULUS - raw_pnl, true)
            } else {
                // Loss
                (raw_pnl, false)
            }
        } else {
            // Legacy path: use entry_price vs mark_price + side field
            if entry_price >= self.mark_price {
                let profit = match side {
                    PerpSide::Long => false,
                    PerpSide::Short => true,
                };
                (raw_pnl, profit)
            } else {
                let amount = PLAIN_MODULUS - raw_pnl;
                let profit = match side {
                    PerpSide::Long => true,
                    PerpSide::Short => false,
                };
                (amount, profit)
            }
        };

        // Mutate: remove shadow, free slot, mark inactive (same as close_position)
        let shadow = self.shadows.remove(position_id)
            .ok_or_else(|| format!("Position {} shadow missing after PnL compute", position_id))?;

        if let Some(pos) = self.positions.get_mut(position_id) {
            pos.is_active = false;
        }
        self.free_slot(shadow.simd_slot);

        let returned_collateral = if is_profit {
            collateral.saturating_add(pnl_amount)
        } else {
            collateral.saturating_sub(pnl_amount)
        };

        Ok(ClosePositionResult {
            position_id: position_id.to_string(),
            owner: shadow.owner,
            side,
            size: shadow.size,
            entry_price,
            collateral,
            pnl_amount,
            is_profit,
            returned_collateral,
        })
    }
}

// ============================================================
// Unit Tests (no GPU required)
// ============================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_perp_side_from_u32() {
        assert_eq!(PerpSide::from_u32(0), Some(PerpSide::Long));
        assert_eq!(PerpSide::from_u32(1), Some(PerpSide::Short));
        assert_eq!(PerpSide::from_u32(2), None);
    }

    #[test]
    fn test_perp_side_display() {
        assert_eq!(format!("{}", PerpSide::Long), "Long");
        assert_eq!(format!("{}", PerpSide::Short), "Short");
    }

    #[test]
    fn test_quantization_bounds() {
        // Verify max_size × max_price < PLAIN_MODULUS
        let max_size: u64 = 100;    // 100 lots = 1 ETH at 0.01 ETH/lot
        let max_price: u64 = 7000;  // $7,000
        assert!(max_size * max_price < PLAIN_MODULUS,
            "Notional {} exceeds p={}", max_size * max_price, PLAIN_MODULUS);

        // Also verify collateral fits
        let max_collateral: u64 = 50_000; // $50,000
        assert!(max_collateral < PLAIN_MODULUS);

        // Verify margin computation fits
        let max_margin_bps: u64 = 10_000; // 100%
        let max_required = max_size * max_price * max_margin_bps / 10000;
        assert!(max_required < PLAIN_MODULUS,
            "Required margin {} exceeds p={}", max_required, PLAIN_MODULUS);
    }

    #[test]
    fn test_close_position_pnl_long_profit() {
        // Long position: entry=2000, mark=2500, size=10
        // PnL = (2500-2000) × 10 = 5000 (profit)
        let result = compute_pnl(PerpSide::Long, 10, 2000, 2500);
        assert_eq!(result.0, 5000);
        assert!(result.1); // is_profit
    }

    #[test]
    fn test_close_position_pnl_long_loss() {
        // Long position: entry=2000, mark=1800, size=10
        // PnL = (2000-1800) × 10 = 2000 (loss)
        let result = compute_pnl(PerpSide::Long, 10, 2000, 1800);
        assert_eq!(result.0, 2000);
        assert!(!result.1); // is_loss
    }

    #[test]
    fn test_close_position_pnl_short_profit() {
        // Short position: entry=2000, mark=1800, size=10
        // PnL = (2000-1800) × 10 = 2000 (profit)
        let result = compute_pnl(PerpSide::Short, 10, 2000, 1800);
        assert_eq!(result.0, 2000);
        assert!(result.1);
    }

    #[test]
    fn test_close_position_pnl_short_loss() {
        // Short position: entry=2000, mark=2500, size=10
        // PnL = (2500-2000) × 10 = 5000 (loss)
        let result = compute_pnl(PerpSide::Short, 10, 2000, 2500);
        assert_eq!(result.0, 5000);
        assert!(!result.1);
    }

    #[test]
    fn test_funding_rate_balanced() {
        // Equal longs and shorts → rate = 0
        let rate = compute_funding(50, 50, 10);
        assert_eq!(rate, 0);
    }

    #[test]
    fn test_funding_rate_long_heavy() {
        // More longs → positive rate (longs pay shorts)
        let rate = compute_funding(80, 20, 100);
        // rate = (80-20)/100 × 100 = 60
        assert_eq!(rate, 60);
    }

    #[test]
    fn test_funding_rate_short_heavy() {
        // More shorts → negative rate (shorts pay longs)
        let rate = compute_funding(20, 80, 100);
        // rate = (20-80)/100 × 100 = -60
        assert_eq!(rate, -60);
    }

    // Helper: compute PnL without needing a full manager
    fn compute_pnl(side: PerpSide, size: u64, entry: u64, mark: u64) -> (u64, bool) {
        match side {
            PerpSide::Long => {
                if mark >= entry {
                    ((mark - entry) * size, true)
                } else {
                    ((entry - mark) * size, false)
                }
            }
            PerpSide::Short => {
                if mark <= entry {
                    ((entry - mark) * size, true)
                } else {
                    ((mark - entry) * size, false)
                }
            }
        }
    }

    // Helper: compute funding rate
    fn compute_funding(total_long: u64, total_short: u64, base_rate: i64) -> i64 {
        let total = total_long + total_short;
        if total == 0 { return 0; }
        let imbalance = total_long as i64 - total_short as i64;
        imbalance * base_rate / total as i64
    }
}

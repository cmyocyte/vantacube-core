//! Continuous Limit Order Book (CLOB) — Frontier 3
//!
//! A true limit order book with price-time priority, built on top of the
//! existing FHE infrastructure. Orders are matched continuously on arrival,
//! not in batch windows.
//!
//! # Trust Model
//!
//! In single-node mode, the coprocessor holds the secret key and decrypts
//! orders on arrival. Matching happens entirely on plaintext data in the
//! shadow book. FHE protects the transport layer (client → coprocessor),
//! not the matching engine itself.
//!
//! In threshold mode (future), SIMD crossing detection + threshold peek
//! provides the FHE matching path. See `ClobWithSimd` (Phase B).
//!
//! # Architecture
//!
//! ```text
//! Incoming Order (encrypted BFV)
//!     │ decrypt
//!     ▼
//! ClobOrderBook (BTreeMap-based plaintext shadow)
//!     │
//!     ├─ Buy: walk asks low→high, fill FIFO within each level
//!     ├─ Sell: walk bids high→low, fill FIFO within each level
//!     │
//!     ├─ Filled: return OrderFill results → settlement
//!     └─ Remainder: insert as resting order (Limit/GTC) or discard (Market/IOC)
//! ```
//!
//! # Performance
//!
//! - Match with crossing: <1ms (single-node), ~7-22ms (threshold)
//! - Match without crossing: <0.1ms
//! - Cancel: <0.1ms
//! - Insert: O(log N) via BTreeMap

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;
use super::order::{OrderType, OrderSide};
use super::context::BfvContext;
use super::keys::{SecretKey, PublicKey, RelinKey, GaloisKey};
use super::ciphertext::EncryptedInt;
use super::operators::BfvOperator;
use super::matcher::BucketConfig;
use super::comparison::ComparisonOperator;
use super::simd_buckets::{simd_prefix_sum, simd_suffix_sum};

// ---------------------------------------------------------------------------
// Core Types
// ---------------------------------------------------------------------------

/// A single resting order on the book.
#[derive(Debug, Clone)]
pub struct RestingOrder {
    pub order_id: String,
    pub owner: String,
    pub price: u64,
    pub remaining_volume: u64,
    pub original_volume: u64,
    pub timestamp: u64,
    pub side: OrderSide,
    pub order_type: OrderType,
    pub input_mint: String,
    pub output_mint: String,
}

/// An incoming order to be matched against the book.
#[derive(Debug, Clone)]
pub struct IncomingOrder {
    pub order_id: String,
    pub owner: String,
    pub price: u64,
    pub volume: u64,
    pub side: OrderSide,
    pub order_type: OrderType,
    pub input_mint: String,
    pub output_mint: String,
}

/// A single fill against a resting order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderFill {
    /// ID of the resting order that was filled
    pub resting_order_id: String,
    /// Owner of the resting order
    pub resting_owner: String,
    /// Price at which the fill occurred (resting order's price)
    pub price: u64,
    /// Volume filled
    pub volume: u64,
}

/// Result of matching an incoming order against the book.
#[derive(Debug, Clone)]
pub struct ClobMatchResult {
    /// Individual fills against resting orders
    pub fills: Vec<OrderFill>,
    /// Total volume filled
    pub total_filled: u64,
    /// Volume remaining after matching
    pub remaining: u64,
    /// Whether the remainder was placed as a resting order
    pub is_resting: bool,
    /// The resting order ID if remainder was placed
    pub resting_order_id: Option<String>,
    /// Whether the order was rejected (PostOnly that would cross)
    pub rejected: bool,
}

/// Aggregated book depth at a single price level.
#[derive(Debug, Clone)]
pub struct BookLevel {
    pub price: u64,
    pub total_volume: u64,
    pub order_count: usize,
}

/// Summary of order book depth.
#[derive(Debug, Clone)]
pub struct BookDepth {
    /// Bid levels sorted high→low (best bid first)
    pub bids: Vec<BookLevel>,
    /// Ask levels sorted low→high (best ask first)
    pub asks: Vec<BookLevel>,
    pub best_bid: Option<u64>,
    pub best_ask: Option<u64>,
    pub spread: Option<u64>,
    pub total_bid_volume: u64,
    pub total_ask_volume: u64,
    pub total_orders: usize,
}

// ---------------------------------------------------------------------------
// ClobOrderBook
// ---------------------------------------------------------------------------

/// Continuous Limit Order Book with price-time priority.
///
/// Uses `BTreeMap<price, VecDeque<RestingOrder>>` for O(log N) price lookup
/// and FIFO ordering within each price level.
pub struct ClobOrderBook {
    /// Bid side: price → orders at that price (FIFO queue)
    bids: BTreeMap<u64, VecDeque<RestingOrder>>,
    /// Ask side: price → orders at that price (FIFO queue)
    asks: BTreeMap<u64, VecDeque<RestingOrder>>,
    /// Index: order_id → (side, price) for O(1) cancel lookup
    order_index: HashMap<String, (OrderSide, u64)>,
    /// Monotonic timestamp counter for arrival ordering
    next_timestamp: u64,
    /// Running totals
    total_bid_volume: u64,
    total_ask_volume: u64,
}

impl ClobOrderBook {
    /// Create a new empty order book.
    pub fn new() -> Self {
        Self {
            bids: BTreeMap::new(),
            asks: BTreeMap::new(),
            order_index: HashMap::new(),
            next_timestamp: 0,
            total_bid_volume: 0,
            total_ask_volume: 0,
        }
    }

    /// Match an incoming order against the book.
    ///
    /// Follows price-time priority:
    /// - Buy orders fill against asks (lowest price first, FIFO within level)
    /// - Sell orders fill against bids (highest price first, FIFO within level)
    ///
    /// Remainder handling depends on order type:
    /// - Limit/GTC: rests on book
    /// - Market/IOC: discarded
    /// - PostOnly: rejected if would cross (never fills)
    pub fn match_order(&mut self, order: IncomingOrder) -> ClobMatchResult {
        // PostOnly check: reject if would cross
        if order.order_type == OrderType::PostOnly {
            if self.would_cross(&order) {
                return ClobMatchResult {
                    fills: vec![],
                    total_filled: 0,
                    remaining: order.volume,
                    is_resting: false,
                    resting_order_id: None,
                    rejected: true,
                };
            }
            // Doesn't cross → place on book
            let resting_id = self.insert_resting(&order, order.volume);
            return ClobMatchResult {
                fills: vec![],
                total_filled: 0,
                remaining: order.volume,
                is_resting: true,
                resting_order_id: Some(resting_id),
                rejected: false,
            };
        }

        // Fill against opposite side
        let (fills, total_filled) = match order.side {
            OrderSide::Buy => self.fill_against_asks(order.price, order.volume, &order.owner),
            OrderSide::Sell => self.fill_against_bids(order.price, order.volume, &order.owner),
        };

        let remaining = order.volume - total_filled;

        // Handle remainder
        let (is_resting, resting_order_id) = if remaining > 0 && order.order_type.should_rest() {
            let id = self.insert_resting(&order, remaining);
            (true, Some(id))
        } else {
            (false, None)
        };

        ClobMatchResult {
            fills,
            total_filled,
            remaining,
            is_resting,
            resting_order_id,
            rejected: false,
        }
    }

    /// Cancel a resting order by ID.
    ///
    /// Returns the cancelled order if found, None if not on the book.
    pub fn cancel_order(&mut self, order_id: &str) -> Option<RestingOrder> {
        let (side, price) = self.order_index.remove(order_id)?;

        let book_side = match side {
            OrderSide::Buy => &mut self.bids,
            OrderSide::Sell => &mut self.asks,
        };

        let queue = book_side.get_mut(&price)?;
        let pos = queue.iter().position(|o| o.order_id == order_id)?;
        let order = queue.remove(pos)?;

        // Update volume tracking
        match side {
            OrderSide::Buy => self.total_bid_volume -= order.remaining_volume,
            OrderSide::Sell => self.total_ask_volume -= order.remaining_volume,
        }

        // Clean up empty price level
        if queue.is_empty() {
            book_side.remove(&price);
        }

        Some(order)
    }

    /// Best (highest) bid price.
    pub fn best_bid(&self) -> Option<u64> {
        self.bids.keys().next_back().copied()
    }

    /// Best (lowest) ask price.
    pub fn best_ask(&self) -> Option<u64> {
        self.asks.keys().next().copied()
    }

    /// Spread (best_ask - best_bid). None if either side is empty.
    pub fn spread(&self) -> Option<u64> {
        match (self.best_bid(), self.best_ask()) {
            (Some(bid), Some(ask)) if ask >= bid => Some(ask - bid),
            _ => None,
        }
    }

    /// Check if an incoming order would cross the book.
    pub fn would_cross(&self, order: &IncomingOrder) -> bool {
        match order.side {
            OrderSide::Buy => {
                // Buy crosses if there's an ask at or below buy price
                self.best_ask().map_or(false, |ask| order.price >= ask)
            }
            OrderSide::Sell => {
                // Sell crosses if there's a bid at or above sell price
                self.best_bid().map_or(false, |bid| order.price <= bid)
            }
        }
    }

    /// Get aggregated book depth.
    pub fn depth(&self) -> BookDepth {
        let bids: Vec<BookLevel> = self.bids.iter().rev().map(|(&price, queue)| {
            BookLevel {
                price,
                total_volume: queue.iter().map(|o| o.remaining_volume).sum(),
                order_count: queue.len(),
            }
        }).collect();

        let asks: Vec<BookLevel> = self.asks.iter().map(|(&price, queue)| {
            BookLevel {
                price,
                total_volume: queue.iter().map(|o| o.remaining_volume).sum(),
                order_count: queue.len(),
            }
        }).collect();

        BookDepth {
            best_bid: self.best_bid(),
            best_ask: self.best_ask(),
            spread: self.spread(),
            total_bid_volume: self.total_bid_volume,
            total_ask_volume: self.total_ask_volume,
            total_orders: self.order_index.len(),
            bids,
            asks,
        }
    }

    /// Total number of resting orders on the book.
    pub fn order_count(&self) -> usize {
        self.order_index.len()
    }

    /// Number of distinct price levels on the bid side.
    pub fn bid_level_count(&self) -> usize {
        self.bids.len()
    }

    /// Number of distinct price levels on the ask side.
    pub fn ask_level_count(&self) -> usize {
        self.asks.len()
    }

    /// Total bid volume across all levels.
    pub fn total_bid_volume(&self) -> u64 {
        self.total_bid_volume
    }

    /// Total ask volume across all levels.
    pub fn total_ask_volume(&self) -> u64 {
        self.total_ask_volume
    }

    /// Check if a specific order is resting on the book.
    pub fn has_order(&self, order_id: &str) -> bool {
        self.order_index.contains_key(order_id)
    }

    /// Get a resting order by ID.
    pub fn get_order(&self, order_id: &str) -> Option<&RestingOrder> {
        let (side, price) = self.order_index.get(order_id)?;
        let book_side = match side {
            OrderSide::Buy => &self.bids,
            OrderSide::Sell => &self.asks,
        };
        let queue = book_side.get(price)?;
        queue.iter().find(|o| o.order_id == order_id)
    }

    // -----------------------------------------------------------------------
    // Internal methods
    // -----------------------------------------------------------------------

    /// Fill a buy order against resting asks (lowest price first, FIFO within level).
    ///
    /// Returns (fills, total_filled_volume).
    fn fill_against_asks(
        &mut self,
        buy_price: u64,
        mut remaining: u64,
        buyer_owner: &str,
    ) -> (Vec<OrderFill>, u64) {
        let mut fills = Vec::new();
        let mut total_filled = 0u64;
        let mut empty_prices = Vec::new();

        // Walk asks from lowest to highest price
        for (&ask_price, queue) in self.asks.iter_mut() {
            if ask_price > buy_price || remaining == 0 {
                break;
            }

            let mut i = 0;
            while i < queue.len() && remaining > 0 {
                let resting = &mut queue[i];

                // Self-trade prevention: skip orders from same owner
                if resting.owner == buyer_owner {
                    i += 1;
                    continue;
                }

                let fill_volume = remaining.min(resting.remaining_volume);

                fills.push(OrderFill {
                    resting_order_id: resting.order_id.clone(),
                    resting_owner: resting.owner.clone(),
                    price: ask_price,
                    volume: fill_volume,
                });

                total_filled += fill_volume;
                remaining -= fill_volume;
                resting.remaining_volume -= fill_volume;
                self.total_ask_volume -= fill_volume;

                if resting.remaining_volume == 0 {
                    // Fully filled — remove from index and queue
                    self.order_index.remove(&resting.order_id);
                    queue.remove(i);
                    // Don't increment i — next element shifted into position
                } else {
                    i += 1;
                }
            }

            if queue.is_empty() {
                empty_prices.push(ask_price);
            }
        }

        // Clean up empty price levels
        for price in empty_prices {
            self.asks.remove(&price);
        }

        (fills, total_filled)
    }

    /// Fill a sell order against resting bids (highest price first, FIFO within level).
    ///
    /// Returns (fills, total_filled_volume).
    fn fill_against_bids(
        &mut self,
        sell_price: u64,
        mut remaining: u64,
        seller_owner: &str,
    ) -> (Vec<OrderFill>, u64) {
        let mut fills = Vec::new();
        let mut total_filled = 0u64;
        let mut empty_prices = Vec::new();

        // Walk bids from highest to lowest price
        // BTreeMap iterates ascending, so we need to iterate in reverse
        let bid_prices: Vec<u64> = self.bids.keys().rev().copied().collect();

        for bid_price in bid_prices {
            if bid_price < sell_price || remaining == 0 {
                break;
            }

            let queue = match self.bids.get_mut(&bid_price) {
                Some(q) => q,
                None => continue,
            };

            let mut i = 0;
            while i < queue.len() && remaining > 0 {
                let resting = &mut queue[i];

                // Self-trade prevention
                if resting.owner == seller_owner {
                    i += 1;
                    continue;
                }

                let fill_volume = remaining.min(resting.remaining_volume);

                fills.push(OrderFill {
                    resting_order_id: resting.order_id.clone(),
                    resting_owner: resting.owner.clone(),
                    price: bid_price,
                    volume: fill_volume,
                });

                total_filled += fill_volume;
                remaining -= fill_volume;
                resting.remaining_volume -= fill_volume;
                self.total_bid_volume -= fill_volume;

                if resting.remaining_volume == 0 {
                    self.order_index.remove(&resting.order_id);
                    queue.remove(i);
                } else {
                    i += 1;
                }
            }

            if queue.is_empty() {
                empty_prices.push(bid_price);
            }
        }

        for price in empty_prices {
            self.bids.remove(&price);
        }

        (fills, total_filled)
    }

    /// Insert an order as resting on the book.
    ///
    /// Returns the order ID of the resting order (same as incoming).
    pub(crate) fn insert_resting(&mut self, order: &IncomingOrder, volume: u64) -> String {
        let timestamp = self.next_timestamp;
        self.next_timestamp += 1;

        let resting = RestingOrder {
            order_id: order.order_id.clone(),
            owner: order.owner.clone(),
            price: order.price,
            remaining_volume: volume,
            original_volume: order.volume,
            timestamp,
            side: order.side,
            order_type: order.order_type,
            input_mint: order.input_mint.clone(),
            output_mint: order.output_mint.clone(),
        };

        let book_side = match order.side {
            OrderSide::Buy => &mut self.bids,
            OrderSide::Sell => &mut self.asks,
        };

        book_side
            .entry(order.price)
            .or_insert_with(VecDeque::new)
            .push_back(resting);

        self.order_index.insert(
            order.order_id.clone(),
            (order.side, order.price),
        );

        match order.side {
            OrderSide::Buy => self.total_bid_volume += volume,
            OrderSide::Sell => self.total_ask_volume += volume,
        }

        order.order_id.clone()
    }
}

impl Default for ClobOrderBook {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// ClobWithSimd — SIMD crossing detection for threshold mode
// ---------------------------------------------------------------------------

/// Result of SIMD crossing detection on the CLOB.
///
/// Contains decrypted per-level crossing flags, allowing the CLOB
/// to determine which levels have resting orders that cross the
/// incoming order's price — without the coprocessor seeing the
/// individual orders (in threshold mode).
#[derive(Debug, Clone)]
pub struct SimdCrossingResult {
    /// Per-level crossing flags: true if incoming order crosses this level
    pub crossing_flags: Vec<bool>,
    /// Prices corresponding to each crossing flag
    pub level_prices: Vec<u64>,
    /// Indices of levels that are crossing
    pub crossing_indices: Vec<usize>,
    /// Number of crossing levels
    pub num_crossing: usize,
}

/// CLOB wrapper with SIMD-encrypted crossing detection (incremental mode).
///
/// Maintains a `ClobOrderBook` (plaintext shadow, source of truth) alongside
/// two fixed-bucket SIMD volume ciphertexts (bid_volumes, ask_volumes). In
/// single-node mode, matching uses the plaintext `ClobOrderBook` directly
/// (<1ms). In threshold mode, the clearing pipeline (prefix_sum + suffix_sum
/// + ge_bsgs) detects crossings in ~2.6ms.
///
/// # Incremental Updates (replaces repack)
///
/// Instead of re-encrypting 6 ciphertexts from scratch after every mutation
/// (old repack, ~42ms), volume changes are applied incrementally via
/// `add_plain` (depth 0, ~0.1ms). Subtraction uses modular negation:
/// `add_plain(p - vol)` where p=786,433.
///
/// # Depth Budget (with `BfvParams::for_ranged_comparison()`, depth 6)
///
/// | Step | Operation | Depth |
/// |------|-----------|-------|
/// | 0 | Volume ciphertexts (from add_plain) | 0 |
/// | 1 | Prefix sum (7 rotate+add rounds) | 0 (additions only) |
/// | 2 | Suffix sum (7 rotate+add rounds) | 0 (additions only) |
/// | 3 | BSGS ge crossing detection | 5 |
/// | | **Total** | **5 of 6** |
///
/// # Epoch Management
///
/// BSGS is exact for |diff| ≤ 15. When cumulative volume in any bucket
/// exceeds EPOCH_THRESHOLD (12), an epoch reset re-encrypts fresh volumes
/// from the plaintext shadow (~14ms, infrequent).
pub struct ClobWithSimd {
    /// Plaintext CLOB engine (source of truth)
    book: ClobOrderBook,
    /// SIMD-packed bid volumes: slot i = total bid volume at bucket i (fixed mapping)
    bid_volumes: Option<EncryptedInt>,
    /// SIMD-packed ask volumes: slot i = total ask volume at bucket i (fixed mapping)
    ask_volumes: Option<EncryptedInt>,
    /// BFV operator for add_plain / prefix_sum / suffix_sum
    operator: Option<BfvOperator>,
    /// Keys
    public_key: Option<Arc<PublicKey>>,
    secret_key: Option<Arc<SecretKey>>,
    /// BFV context (SIMD context for N=16384, depth 6)
    ctx: Option<Arc<BfvContext>>,
    /// Price → bucket mapping
    bucket_config: Option<BucketConfig>,
    /// Number of price buckets (128)
    num_buckets: usize,
    /// Number of SIMD slots (N/2)
    slot_count: usize,
    /// BFV plaintext modulus (for modular subtraction)
    plain_modulus: u64,
    /// Cumulative volume tracker per bucket for BSGS accuracy guard.
    /// Key: bucket_idx, Value: max(bid_vol, ask_vol) that has been added since last epoch reset.
    epoch_bid_volume: HashMap<usize, u64>,
    epoch_ask_volume: HashMap<usize, u64>,
}

/// Maximum cumulative volume per bucket before triggering epoch reset.
/// BSGS is exact for |diff| ≤ 15. We use 12 to leave margin.
const EPOCH_THRESHOLD: u64 = 12;

impl ClobWithSimd {
    /// Create a new CLOB with SIMD support (GPU context provided later via `init_simd()`).
    ///
    /// Starts in plaintext-only mode. Call `init_simd()` to enable encrypted
    /// crossing detection.
    pub fn new() -> Self {
        Self {
            book: ClobOrderBook::new(),
            bid_volumes: None,
            ask_volumes: None,
            operator: None,
            public_key: None,
            secret_key: None,
            ctx: None,
            bucket_config: None,
            num_buckets: 128,
            slot_count: 0,
            plain_modulus: 786_433,
            epoch_bid_volume: HashMap::new(),
            epoch_ask_volume: HashMap::new(),
        }
    }

    /// Initialize the SIMD subsystem with FHE keys and context.
    ///
    /// Creates fixed-bucket volume ciphertexts (encrypted zeros) and sets up
    /// the BfvOperator for incremental add_plain updates.
    ///
    /// Uses the ranged comparison context (N=16384, depth 6) for BSGS crossing.
    pub fn init_simd(
        &mut self,
        ctx: Arc<BfvContext>,
        public_key: Arc<PublicKey>,
        secret_key: Arc<SecretKey>,
        relin_key: Arc<RelinKey>,
        galois_key: Arc<GaloisKey>,
        bucket_config: BucketConfig,
    ) -> super::Result<()> {
        let slot_count = ctx.params().poly_modulus_degree / 2;
        let plain_modulus = ctx.params().plain_modulus;
        let num_buckets = bucket_config.num_buckets;

        let operator = BfvOperator::with_keys(ctx.clone(), relin_key, galois_key);

        // Initialize volumes to encrypted zeros
        let zeros = vec![0u64; slot_count];
        let bid_volumes = EncryptedInt::encrypt(&public_key, &zeros)?;
        let ask_volumes = EncryptedInt::encrypt(&public_key, &zeros)?;

        self.ctx = Some(ctx);
        self.public_key = Some(public_key);
        self.secret_key = Some(secret_key);
        self.operator = Some(operator);
        self.bid_volumes = Some(bid_volumes);
        self.ask_volumes = Some(ask_volumes);
        self.bucket_config = Some(bucket_config);
        self.num_buckets = num_buckets;
        self.slot_count = slot_count;
        self.plain_modulus = plain_modulus;
        self.epoch_bid_volume = HashMap::new();
        self.epoch_ask_volume = HashMap::new();
        Ok(())
    }

    /// Whether SIMD crossing detection is available.
    pub fn simd_available(&self) -> bool {
        self.bid_volumes.is_some()
    }

    /// Get a reference to the underlying plaintext CLOB.
    pub fn book(&self) -> &ClobOrderBook {
        &self.book
    }

    /// Get a mutable reference to the underlying plaintext CLOB.
    ///
    /// WARNING: Direct mutations bypass incremental SIMD volume tracking.
    /// Call `epoch_reset()` afterwards to resync.
    pub fn book_mut(&mut self) -> &mut ClobOrderBook {
        &mut self.book
    }

    /// Map a price to its inverted SIMD slot index.
    ///
    /// Uses bucket inversion: `simd_slot = num_buckets - 1 - price_bucket`.
    /// Both sides use the same inversion so that prefix sum (left→right)
    /// accumulates bids and suffix sum (right→left) accumulates asks.
    fn price_to_simd_slot(&self, price: u64) -> usize {
        let bucket_config = self.bucket_config.as_ref().unwrap();
        let bucket_idx = bucket_config.price_to_bucket(price);
        self.num_buckets - 1 - bucket_idx
    }

    /// Increment volume at a bucket via add_plain (depth 0, ~0.1ms).
    fn add_volume(&mut self, slot: usize, volume: u64, is_bid: bool) -> super::Result<()> {
        let operator = self.operator.as_ref()
            .ok_or_else(|| super::HEonGpuError::NotInitialized)?;

        let mut placement = vec![0u64; self.slot_count];
        placement[slot] = volume;

        if is_bid {
            let vols = self.bid_volumes.as_ref().unwrap();
            self.bid_volumes = Some(operator.add_plain(vols, &placement)?);
            *self.epoch_bid_volume.entry(slot).or_insert(0) += volume;
        } else {
            let vols = self.ask_volumes.as_ref().unwrap();
            self.ask_volumes = Some(operator.add_plain(vols, &placement)?);
            *self.epoch_ask_volume.entry(slot).or_insert(0) += volume;
        }
        Ok(())
    }

    /// Decrement volume at a bucket via add_plain with modular negation (depth 0).
    ///
    /// Uses `add_plain(p - vol)` since sub_plain doesn't exist in HEonGPU.
    /// In BFV modular arithmetic: `Enc(a) + (p - v) ≡ Enc(a - v) (mod p)`.
    fn sub_volume(&mut self, slot: usize, volume: u64, is_bid: bool) -> super::Result<()> {
        let operator = self.operator.as_ref()
            .ok_or_else(|| super::HEonGpuError::NotInitialized)?;

        let mut placement = vec![0u64; self.slot_count];
        placement[slot] = self.plain_modulus - volume;

        if is_bid {
            let vols = self.bid_volumes.as_ref().unwrap();
            self.bid_volumes = Some(operator.add_plain(vols, &placement)?);
            // Subtraction still adds to cumulative epoch tracking (noise accumulates)
            *self.epoch_bid_volume.entry(slot).or_insert(0) += volume;
        } else {
            let vols = self.ask_volumes.as_ref().unwrap();
            self.ask_volumes = Some(operator.add_plain(vols, &placement)?);
            *self.epoch_ask_volume.entry(slot).or_insert(0) += volume;
        }
        Ok(())
    }

    /// Match an order using the plaintext CLOB engine (single-node mode).
    ///
    /// Delegates to `ClobOrderBook::match_order()` and incrementally updates
    /// SIMD volume ciphertexts for fills and resting remainder.
    pub fn match_order(&mut self, order: IncomingOrder) -> ClobMatchResult {
        let price = order.price;
        let side = order.side;
        let result = self.book.match_order(order);

        // Incrementally update SIMD volumes if initialized
        if self.simd_available() {
            let _ = self.update_volumes_for_result(&result, price, side);
        }

        result
    }

    /// Update SIMD volume ciphertexts after a match result.
    fn update_volumes_for_result(
        &mut self,
        result: &ClobMatchResult,
        incoming_price: u64,
        incoming_side: OrderSide,
    ) -> super::Result<()> {
        // Subtract filled volume from opposite side's resting levels
        for fill in &result.fills {
            let slot = self.price_to_simd_slot(fill.price);
            let is_resting_bid = incoming_side == OrderSide::Sell;
            self.sub_volume(slot, fill.volume, is_resting_bid)?;
        }

        // If order rests, add remaining volume to its side
        if result.is_resting && result.remaining > 0 {
            let slot = self.price_to_simd_slot(incoming_price);
            let is_bid = incoming_side == OrderSide::Buy;
            self.add_volume(slot, result.remaining, is_bid)?;
        }

        Ok(())
    }

    /// Cancel a resting order and update SIMD volumes.
    pub fn cancel_order(&mut self, order_id: &str) -> Option<RestingOrder> {
        // Look up price and side before cancelling (need it for SIMD update)
        let (price, is_bid) = {
            if let Some(order) = self.book.get_order(order_id) {
                (order.price, order.side == OrderSide::Buy)
            } else {
                return None;
            }
        };

        let result = self.book.cancel_order(order_id);
        if let Some(ref cancelled) = result {
            if self.simd_available() {
                let slot = self.price_to_simd_slot(price);
                let _ = self.sub_volume(slot, cancelled.remaining_volume, is_bid);
            }
        }
        result
    }

    /// Detect crossing using the clearing pipeline (prefix_sum + suffix_sum + ge_bsgs).
    ///
    /// Runs the same algorithm as batch clearing but on the CLOB's incrementally-
    /// updated volume ciphertexts. Cost: ~2.6ms on GH200 (128 buckets).
    ///
    /// # Returns
    /// `true` if any bucket has cumulative bid volume >= cumulative ask volume.
    pub fn detect_crossing_via_clearing(
        &mut self,
        comparator: &ComparisonOperator,
    ) -> super::Result<bool> {
        let operator = self.operator.as_ref()
            .ok_or_else(|| super::HEonGpuError::NotInitialized)?;
        let sk = self.secret_key.as_ref()
            .ok_or_else(|| super::HEonGpuError::NotInitialized)?;
        let bid_vols = self.bid_volumes.as_ref()
            .ok_or_else(|| super::HEonGpuError::NotInitialized)?;
        let ask_vols = self.ask_volumes.as_ref()
            .ok_or_else(|| super::HEonGpuError::NotInitialized)?;

        // Epoch reset if needed (infrequent, ~14ms)
        if self.needs_epoch_reset() {
            self.epoch_reset()?;
            // Re-borrow after mutation
            let bid_vols = self.bid_volumes.as_ref().unwrap();
            let ask_vols = self.ask_volumes.as_ref().unwrap();
            let operator = self.operator.as_ref().unwrap();
            let sk = self.secret_key.as_ref().unwrap();

            let cum_bids = simd_prefix_sum(operator, bid_vols, self.num_buckets)?;
            let cum_asks = simd_suffix_sum(operator, ask_vols, self.num_buckets)?;
            let crossing = comparator.ge_bsgs(&cum_bids, &cum_asks)?;
            let decrypted = crossing.as_int().decrypt(sk)?;

            for i in 0..self.num_buckets {
                let val = decrypted.get(i).copied().unwrap_or(0);
                if val == 1 {
                    return Ok(true);
                }
            }
            return Ok(false);
        }

        let cum_bids = simd_prefix_sum(operator, bid_vols, self.num_buckets)?;
        let cum_asks = simd_suffix_sum(operator, ask_vols, self.num_buckets)?;
        let crossing = comparator.ge_bsgs(&cum_bids, &cum_asks)?;

        // Decrypt crossing flags
        let decrypted = crossing.as_int().decrypt(sk)?;

        // Check if any bucket has crossing (BSGS returns 1 for TRUE)
        for i in 0..self.num_buckets {
            let val = decrypted.get(i).copied().unwrap_or(0);
            if val == 1 {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Check if epoch reset is needed (any bucket exceeds BSGS accuracy threshold).
    fn needs_epoch_reset(&self) -> bool {
        for vol in self.epoch_bid_volume.values() {
            if *vol > EPOCH_THRESHOLD {
                return true;
            }
        }
        for vol in self.epoch_ask_volume.values() {
            if *vol > EPOCH_THRESHOLD {
                return true;
            }
        }
        false
    }

    /// Re-encrypt volumes from the plaintext shadow book (fresh depth 0).
    ///
    /// Cost: ~14ms (2 encryptions). Called infrequently when cumulative
    /// volume in any bucket exceeds EPOCH_THRESHOLD.
    pub fn epoch_reset(&mut self) -> super::Result<()> {
        let pk = self.public_key.as_ref()
            .ok_or_else(|| super::HEonGpuError::NotInitialized)?;

        let depth = self.book.depth();
        let mut bid_vec = vec![0u64; self.slot_count];
        let mut ask_vec = vec![0u64; self.slot_count];

        // Aggregate resting bid volumes per bucket
        for level in &depth.bids {
            let slot = self.price_to_simd_slot(level.price);
            if slot < self.num_buckets {
                bid_vec[slot] += level.total_volume;
            }
        }

        // Aggregate resting ask volumes per bucket
        for level in &depth.asks {
            let slot = self.price_to_simd_slot(level.price);
            if slot < self.num_buckets {
                ask_vec[slot] += level.total_volume;
            }
        }

        self.bid_volumes = Some(EncryptedInt::encrypt(pk, &bid_vec)?);
        self.ask_volumes = Some(EncryptedInt::encrypt(pk, &ask_vec)?);
        self.epoch_bid_volume.clear();
        self.epoch_ask_volume.clear();
        Ok(())
    }

    /// Match an order using SIMD crossing detection (threshold mode).
    ///
    /// 1. Run clearing pipeline on incremental volume ciphertexts (~2.6ms)
    /// 2. If crossing detected → plaintext fill allocation
    /// 3. If no crossing → rest/discard based on order type
    /// 4. Incrementally update SIMD volumes for fills and resting remainder
    ///
    /// If `comparator` is `None`, falls back to plaintext matching (for CPU-only tests).
    /// In production threshold mode, the clearing result decryption would use
    /// `BfvThresholdDecryptor` with multi-node partial decryption shares.
    pub fn match_order_with_simd(
        &mut self,
        order: IncomingOrder,
        comparator: Option<&ComparisonOperator>,
    ) -> super::Result<ClobMatchResult> {
        // PostOnly check: use plaintext shadow for O(1) check
        if order.order_type == OrderType::PostOnly {
            if self.book.would_cross(&order) {
                return Ok(ClobMatchResult {
                    fills: vec![],
                    total_filled: 0,
                    remaining: order.volume,
                    is_resting: false,
                    resting_order_id: None,
                    rejected: true,
                });
            }
        }

        // If SIMD is available and comparator provided, do clearing-based crossing detection
        if self.simd_available() && comparator.is_some() {
            let has_opposite = match order.side {
                OrderSide::Buy => !self.book.depth().asks.is_empty(),
                OrderSide::Sell => !self.book.depth().bids.is_empty(),
            };

            if has_opposite {
                let has_crossing = self.detect_crossing_via_clearing(comparator.unwrap())?;

                if !has_crossing {
                    // No crossing — rest or discard
                    if order.order_type.should_rest() {
                        let price = order.price;
                        let side = order.side;
                        let volume = order.volume;
                        let id = self.book.insert_resting(&order, volume);
                        // Incrementally update SIMD volumes for resting order
                        let slot = self.price_to_simd_slot(price);
                        let is_bid = side == OrderSide::Buy;
                        self.add_volume(slot, volume, is_bid)?;
                        return Ok(ClobMatchResult {
                            fills: vec![],
                            total_filled: 0,
                            remaining: volume,
                            is_resting: true,
                            resting_order_id: Some(id),
                            rejected: false,
                        });
                    } else {
                        return Ok(ClobMatchResult {
                            fills: vec![],
                            total_filled: 0,
                            remaining: order.volume,
                            is_resting: false,
                            resting_order_id: None,
                            rejected: false,
                        });
                    }
                }

                // Crossing detected — fall through to plaintext fill
            }
        }

        // Plaintext fill allocation (single-node or post-peek)
        let price = order.price;
        let side = order.side;
        let result = self.book.match_order(order);

        // Incrementally update SIMD volumes
        if self.simd_available() {
            let _ = self.update_volumes_for_result(&result, price, side);
        }

        Ok(result)
    }

    /// Number of price buckets.
    pub fn num_buckets(&self) -> usize {
        self.num_buckets
    }
}

impl Default for ClobWithSimd {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn buy(id: &str, price: u64, volume: u64) -> IncomingOrder {
        IncomingOrder {
            order_id: id.to_string(),
            owner: format!("owner_{}", id),
            price,
            volume,
            side: OrderSide::Buy,
            order_type: OrderType::Limit,
            input_mint: "USDC".to_string(),
            output_mint: "HYPE".to_string(),
        }
    }

    fn sell(id: &str, price: u64, volume: u64) -> IncomingOrder {
        IncomingOrder {
            order_id: id.to_string(),
            owner: format!("owner_{}", id),
            price,
            volume,
            side: OrderSide::Sell,
            order_type: OrderType::Limit,
            input_mint: "HYPE".to_string(),
            output_mint: "USDC".to_string(),
        }
    }

    fn sell_with_type(id: &str, price: u64, volume: u64, order_type: OrderType) -> IncomingOrder {
        IncomingOrder {
            order_id: id.to_string(),
            owner: format!("owner_{}", id),
            price,
            volume,
            side: OrderSide::Sell,
            order_type,
            input_mint: "HYPE".to_string(),
            output_mint: "USDC".to_string(),
        }
    }

    fn buy_with_type(id: &str, price: u64, volume: u64, order_type: OrderType) -> IncomingOrder {
        IncomingOrder {
            order_id: id.to_string(),
            owner: format!("owner_{}", id),
            price,
            volume,
            side: OrderSide::Buy,
            order_type,
            input_mint: "USDC".to_string(),
            output_mint: "HYPE".to_string(),
        }
    }

    fn buy_with_owner(id: &str, owner: &str, price: u64, volume: u64) -> IncomingOrder {
        IncomingOrder {
            order_id: id.to_string(),
            owner: owner.to_string(),
            price,
            volume,
            side: OrderSide::Buy,
            order_type: OrderType::Limit,
            input_mint: "USDC".to_string(),
            output_mint: "HYPE".to_string(),
        }
    }

    fn sell_with_owner(id: &str, owner: &str, price: u64, volume: u64) -> IncomingOrder {
        IncomingOrder {
            order_id: id.to_string(),
            owner: owner.to_string(),
            price,
            volume,
            side: OrderSide::Sell,
            order_type: OrderType::Limit,
            input_mint: "HYPE".to_string(),
            output_mint: "USDC".to_string(),
        }
    }

    // Test 1: Price priority — buy fills cheapest ask first
    #[test]
    fn test_price_priority() {
        let mut book = ClobOrderBook::new();

        // Place asks at 102, 100, 101 (out of order)
        book.match_order(sell("a1", 102, 10));
        book.match_order(sell("a2", 100, 10));
        book.match_order(sell("a3", 101, 10));
        assert_eq!(book.order_count(), 3);

        // Buy at 102 for 25 units — should fill 100 first (10), then 101 (10), then 102 (5)
        let result = book.match_order(buy("b1", 102, 25));

        assert_eq!(result.total_filled, 25);
        assert_eq!(result.fills.len(), 3);
        assert_eq!(result.fills[0].price, 100); // cheapest first
        assert_eq!(result.fills[0].volume, 10);
        assert_eq!(result.fills[1].price, 101);
        assert_eq!(result.fills[1].volume, 10);
        assert_eq!(result.fills[2].price, 102);
        assert_eq!(result.fills[2].volume, 5);

        // Remaining ask at 102 should have 5 volume left
        assert_eq!(book.order_count(), 1);
        assert_eq!(book.best_ask(), Some(102));
    }

    // Test 2: Time priority — same-price asks filled FIFO
    #[test]
    fn test_time_priority() {
        let mut book = ClobOrderBook::new();

        // Place 3 asks at same price, different volumes
        book.match_order(sell("a1", 100, 5));  // first
        book.match_order(sell("a2", 100, 10)); // second
        book.match_order(sell("a3", 100, 8));  // third

        // Buy 12 units — should fill a1 (5), then a2 (7 of 10)
        let result = book.match_order(buy("b1", 100, 12));

        assert_eq!(result.total_filled, 12);
        assert_eq!(result.fills.len(), 2);
        assert_eq!(result.fills[0].resting_order_id, "a1");
        assert_eq!(result.fills[0].volume, 5);
        assert_eq!(result.fills[1].resting_order_id, "a2");
        assert_eq!(result.fills[1].volume, 7);

        // a2 should have 3 remaining, a3 untouched
        assert_eq!(book.order_count(), 2);
        let a2 = book.get_order("a2").unwrap();
        assert_eq!(a2.remaining_volume, 3);
        let a3 = book.get_order("a3").unwrap();
        assert_eq!(a3.remaining_volume, 8);
    }

    // Test 3: Multi-level fill — buy crosses 3 ask levels
    #[test]
    fn test_multi_level_fill() {
        let mut book = ClobOrderBook::new();

        book.match_order(sell("a1", 100, 10));
        book.match_order(sell("a2", 101, 20));
        book.match_order(sell("a3", 102, 30));
        book.match_order(sell("a4", 103, 40)); // won't be reached

        // Buy at 102 for 50 — fills 100 (10) + 101 (20) + 102 (20 of 30)
        let result = book.match_order(buy("b1", 102, 50));

        assert_eq!(result.total_filled, 50);
        assert_eq!(result.remaining, 0);
        assert_eq!(result.fills.len(), 3);
        assert_eq!(result.fills[0].price, 100);
        assert_eq!(result.fills[1].price, 101);
        assert_eq!(result.fills[2].price, 102);
        assert_eq!(result.fills[2].volume, 20);

        // a3 has 10 remaining, a4 untouched
        assert_eq!(book.order_count(), 2);
        assert_eq!(book.best_ask(), Some(102));
    }

    // Test 4: Partial fill + resting
    #[test]
    fn test_partial_fill_resting() {
        let mut book = ClobOrderBook::new();

        book.match_order(sell("a1", 100, 30));
        book.match_order(sell("a2", 101, 30));

        // Buy at 105 for 100 — fills 60, rests 40
        let result = book.match_order(buy("b1", 105, 100));

        assert_eq!(result.total_filled, 60);
        assert_eq!(result.remaining, 40);
        assert!(result.is_resting);
        assert_eq!(result.resting_order_id, Some("b1".to_string()));

        // Book should have the resting buy at 105
        assert_eq!(book.order_count(), 1);
        assert_eq!(book.best_bid(), Some(105));
        let resting = book.get_order("b1").unwrap();
        assert_eq!(resting.remaining_volume, 40);
    }

    // Test 5: PostOnly rejection — would cross
    #[test]
    fn test_post_only_rejection() {
        let mut book = ClobOrderBook::new();

        book.match_order(sell("a1", 100, 10));

        // PostOnly buy at 100 — would cross → rejected
        let result = book.match_order(buy_with_type("b1", 100, 10, OrderType::PostOnly));

        assert!(result.rejected);
        assert_eq!(result.total_filled, 0);
        assert!(!result.is_resting);

        // Book unchanged
        assert_eq!(book.order_count(), 1);
        assert_eq!(book.best_ask(), Some(100));
    }

    // Test 6: PostOnly success — doesn't cross → rests
    #[test]
    fn test_post_only_success() {
        let mut book = ClobOrderBook::new();

        book.match_order(sell("a1", 105, 10));

        // PostOnly buy at 100 — doesn't cross → rests on book
        let result = book.match_order(buy_with_type("b1", 100, 10, OrderType::PostOnly));

        assert!(!result.rejected);
        assert_eq!(result.total_filled, 0);
        assert!(result.is_resting);
        assert_eq!(book.order_count(), 2);
        assert_eq!(book.best_bid(), Some(100));
    }

    // Test 7: IOC partial — fills what it can, discards rest
    #[test]
    fn test_ioc_partial() {
        let mut book = ClobOrderBook::new();

        book.match_order(sell("a1", 100, 30));

        // IOC buy at 100 for 50 — fills 30, discards 20 (no resting)
        let result = book.match_order(buy_with_type("b1", 100, 50, OrderType::IOC));

        assert_eq!(result.total_filled, 30);
        assert_eq!(result.remaining, 20);
        assert!(!result.is_resting);
        assert_eq!(book.order_count(), 0);
    }

    // Test 8: Market order — fills at any price, discards remainder
    #[test]
    fn test_market_order() {
        let mut book = ClobOrderBook::new();

        book.match_order(sell("a1", 100, 10));
        book.match_order(sell("a2", 200, 10));
        book.match_order(sell("a3", 500, 10));

        // Market buy for 25 — fills at 100 (10), 200 (10), 500 (5), discards 0
        // Market orders use u64::MAX as price to cross everything
        let mut market = buy_with_type("b1", u64::MAX, 25, OrderType::Market);
        let result = book.match_order(market);

        assert_eq!(result.total_filled, 25);
        assert_eq!(result.remaining, 0);
        assert!(!result.is_resting);
        assert_eq!(result.fills.len(), 3);
    }

    // Test 9: GTC resting — unfilled → rests on book
    #[test]
    fn test_gtc_resting() {
        let mut book = ClobOrderBook::new();

        // GTC buy with no asks → rests
        let result = book.match_order(buy_with_type("b1", 100, 50, OrderType::GTC));

        assert_eq!(result.total_filled, 0);
        assert_eq!(result.remaining, 50);
        assert!(result.is_resting);
        assert_eq!(book.order_count(), 1);
        assert_eq!(book.best_bid(), Some(100));
    }

    // Test 10: Cancel resting order
    #[test]
    fn test_cancel_resting() {
        let mut book = ClobOrderBook::new();

        book.match_order(sell("a1", 100, 10));
        book.match_order(sell("a2", 101, 20));
        assert_eq!(book.order_count(), 2);
        assert_eq!(book.total_ask_volume(), 30);

        // Cancel a1
        let cancelled = book.cancel_order("a1");
        assert!(cancelled.is_some());
        let cancelled = cancelled.unwrap();
        assert_eq!(cancelled.order_id, "a1");
        assert_eq!(cancelled.remaining_volume, 10);

        assert_eq!(book.order_count(), 1);
        assert_eq!(book.total_ask_volume(), 20);
        assert_eq!(book.best_ask(), Some(101));

        // Cancel non-existent
        assert!(book.cancel_order("nonexistent").is_none());
    }

    // Test 11: Empty book — entire order rests (Limit)
    #[test]
    fn test_empty_book() {
        let mut book = ClobOrderBook::new();

        let result = book.match_order(buy("b1", 100, 50));

        assert_eq!(result.total_filled, 0);
        assert_eq!(result.remaining, 50);
        assert!(result.is_resting);
        assert_eq!(book.order_count(), 1);
        assert_eq!(book.best_bid(), Some(100));
        assert!(book.best_ask().is_none());
    }

    // Test 12: Both sides — interleaved bids and asks
    #[test]
    fn test_both_sides() {
        let mut book = ClobOrderBook::new();

        // Build a book with non-crossing orders
        book.match_order(buy("b1", 98, 10));
        book.match_order(buy("b2", 99, 20));
        book.match_order(buy("b3", 97, 15));
        book.match_order(sell("a1", 101, 10));
        book.match_order(sell("a2", 102, 20));
        book.match_order(sell("a3", 100, 15));

        assert_eq!(book.order_count(), 6);
        assert_eq!(book.best_bid(), Some(99));
        assert_eq!(book.best_ask(), Some(100));
        assert_eq!(book.spread(), Some(1));
        assert_eq!(book.total_bid_volume(), 45);
        assert_eq!(book.total_ask_volume(), 45);

        let d = book.depth();
        assert_eq!(d.bids.len(), 3);
        assert_eq!(d.asks.len(), 3);
        // Bids sorted high→low
        assert_eq!(d.bids[0].price, 99);
        assert_eq!(d.bids[1].price, 98);
        assert_eq!(d.bids[2].price, 97);
        // Asks sorted low→high
        assert_eq!(d.asks[0].price, 100);
        assert_eq!(d.asks[1].price, 101);
        assert_eq!(d.asks[2].price, 102);
    }

    // Test 13: Book depth — insert 50 orders
    #[test]
    fn test_book_depth() {
        let mut book = ClobOrderBook::new();

        // 25 bids at 5 price levels (5 orders each)
        for i in 0..25 {
            let price = 95 + (i % 5);
            book.match_order(buy(&format!("b{}", i), price as u64, 10));
        }
        // 25 asks at 5 price levels
        for i in 0..25 {
            let price = 101 + (i % 5);
            book.match_order(sell(&format!("a{}", i), price as u64, 10));
        }

        assert_eq!(book.order_count(), 50);
        assert_eq!(book.bid_level_count(), 5);
        assert_eq!(book.ask_level_count(), 5);

        let d = book.depth();
        assert_eq!(d.total_orders, 50);
        assert_eq!(d.total_bid_volume, 250);
        assert_eq!(d.total_ask_volume, 250);
        // Each level has 5 orders × 10 volume = 50
        assert_eq!(d.bids[0].order_count, 5);
        assert_eq!(d.bids[0].total_volume, 50);
    }

    // Test 14: Self-trade prevention
    #[test]
    fn test_self_trade_prevention() {
        let mut book = ClobOrderBook::new();

        // Alice places ask at 100
        book.match_order(sell_with_owner("a1", "alice", 100, 10));
        // Bob places ask at 101
        book.match_order(sell_with_owner("a2", "bob", 101, 10));

        // Alice buys at 101 — should skip her own ask at 100, fill Bob's at 101
        let result = book.match_order(buy_with_owner("b1", "alice", 101, 10));

        assert_eq!(result.total_filled, 10);
        assert_eq!(result.fills.len(), 1);
        assert_eq!(result.fills[0].resting_order_id, "a2"); // Bob's order
        assert_eq!(result.fills[0].price, 101);

        // Alice's ask still on book
        assert!(book.has_order("a1"));
    }

    // Test 15: Exact fill — order exactly fills one resting order
    #[test]
    fn test_exact_fill() {
        let mut book = ClobOrderBook::new();

        book.match_order(sell("a1", 100, 50));

        let result = book.match_order(buy("b1", 100, 50));

        assert_eq!(result.total_filled, 50);
        assert_eq!(result.remaining, 0);
        assert!(!result.is_resting);
        assert_eq!(result.fills.len(), 1);
        assert_eq!(result.fills[0].volume, 50);

        // Book should be empty
        assert_eq!(book.order_count(), 0);
        assert!(book.best_bid().is_none());
        assert!(book.best_ask().is_none());
    }

    // Test: Sell side matching — sell fills against bids
    #[test]
    fn test_sell_side_matching() {
        let mut book = ClobOrderBook::new();

        // Place bids at different prices
        book.match_order(buy("b1", 100, 10));
        book.match_order(buy("b2", 102, 20));
        book.match_order(buy("b3", 101, 15));

        // Sell at 101 for 25 — fills bid at 102 (20), then 101 (5 of 15)
        let result = book.match_order(sell("a1", 101, 25));

        assert_eq!(result.total_filled, 25);
        assert_eq!(result.fills.len(), 2);
        assert_eq!(result.fills[0].price, 102); // highest bid first
        assert_eq!(result.fills[0].volume, 20);
        assert_eq!(result.fills[1].price, 101);
        assert_eq!(result.fills[1].volume, 5);

        // b3 has 10 remaining, b1 untouched
        assert_eq!(book.order_count(), 2);
    }

    // Test: Market order with no liquidity
    #[test]
    fn test_market_no_liquidity() {
        let mut book = ClobOrderBook::new();

        // Market buy with empty book — fills nothing, discards everything
        let result = book.match_order(buy_with_type("b1", u64::MAX, 100, OrderType::Market));

        assert_eq!(result.total_filled, 0);
        assert_eq!(result.remaining, 100);
        assert!(!result.is_resting); // Market doesn't rest
        assert_eq!(book.order_count(), 0);
    }
}

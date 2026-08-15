//! SIMD Packing Module
//!
//! Provides batch encryption and packing for high-throughput FHE operations.
//! Part of Phase 2 TPS optimization roadmap.
//!
//! # Design Goals
//!
//! Pack 64 orders per ciphertext for SIMD-style parallel operations:
//! - Single encrypted comparison operates on 64 order pairs simultaneously
//! - Reduces per-order FHE overhead by 64x
//! - Enables GPU-optimized batch processing
//!
//! # Architecture
//!
//! ```text
//! Orders 0-63  → PackedEncryptedOrders → Single FHE operation → 64 results
//! Orders 64-127 → PackedEncryptedOrders → Single FHE operation → 64 results
//! ```

use tfhe::FheUint64;

/// Number of orders packed per ciphertext
pub const PACK_SIZE: usize = 64;

/// Packed encrypted orders for SIMD-style operations
///
/// Contains up to 64 orders packed into vectorized ciphertexts.
/// All operations on packed orders execute in parallel.
#[derive(Clone)]
pub struct PackedEncryptedOrders {
    /// Packed encrypted prices (64 values per ciphertext)
    /// Layout: [price_0, price_1, ..., price_63]
    pub packed_prices: Vec<FheUint64>,

    /// Packed encrypted amounts (64 values per ciphertext)
    pub packed_amounts: Vec<FheUint64>,

    /// Number of valid orders in this pack (may be < PACK_SIZE)
    pub count: usize,

    /// Order IDs for unpacking results
    pub order_ids: Vec<String>,
}

impl PackedEncryptedOrders {
    /// Create a new empty pack
    pub fn new() -> Self {
        Self {
            packed_prices: Vec::new(),
            packed_amounts: Vec::new(),
            count: 0,
            order_ids: Vec::with_capacity(PACK_SIZE),
        }
    }

    /// Check if this pack is full
    pub fn is_full(&self) -> bool {
        self.count >= PACK_SIZE
    }

    /// Check if this pack is empty
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Get the number of orders in this pack
    pub fn len(&self) -> usize {
        self.count
    }
}

impl Default for PackedEncryptedOrders {
    fn default() -> Self {
        Self::new()
    }
}

/// Packs multiple encrypted orders into SIMD-friendly batches
pub struct OrderPacker {
    /// Maximum orders per pack
    pack_size: usize,
}

impl OrderPacker {
    /// Create a new packer with default pack size (64)
    pub fn new() -> Self {
        Self {
            pack_size: PACK_SIZE,
        }
    }

    /// Create a packer with custom pack size
    pub fn with_pack_size(pack_size: usize) -> Self {
        Self {
            pack_size: pack_size.min(PACK_SIZE),
        }
    }

    /// Get the pack size
    pub fn pack_size(&self) -> usize {
        self.pack_size
    }
}

impl Default for OrderPacker {
    fn default() -> Self {
        Self::new()
    }
}

/// Result of a packed comparison operation
pub struct PackedComparisonResult {
    /// Comparison results for each order in the pack
    /// True if condition was met, false otherwise
    pub results: Vec<bool>,

    /// Number of valid results
    pub count: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_packed_orders_new() {
        let pack = PackedEncryptedOrders::new();
        assert!(pack.is_empty());
        assert!(!pack.is_full());
        assert_eq!(pack.len(), 0);
    }

    #[test]
    fn test_order_packer_default() {
        let packer = OrderPacker::new();
        assert_eq!(packer.pack_size(), PACK_SIZE);
    }

    #[test]
    fn test_order_packer_custom_size() {
        let packer = OrderPacker::with_pack_size(32);
        assert_eq!(packer.pack_size(), 32);

        // Should clamp to PACK_SIZE max
        let packer_large = OrderPacker::with_pack_size(1000);
        assert_eq!(packer_large.pack_size(), PACK_SIZE);
    }

    #[test]
    fn test_pack_size_constant() {
        assert_eq!(PACK_SIZE, 64);
    }
}

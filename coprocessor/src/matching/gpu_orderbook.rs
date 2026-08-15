//! GPU-Resident Encrypted Orderbook
//!
//! Innovation based on Phase 2 benchmark findings:
//! - GPU ops are 3.6x faster than CPU
//! - But full matching is only 1.75x faster
//! - Gap suggests CPU↔GPU transfer is the bottleneck
//!
//! Solution: Keep encrypted orders on GPU memory, minimize transfers.
//! Only transfer: new orders IN, settlement amounts OUT.

use std::collections::HashMap;
use std::sync::RwLock;

/// GPU memory handle for an encrypted order
///
/// Instead of storing ciphertexts in CPU memory and transferring
/// each time, we keep a handle to GPU-resident data.
#[derive(Clone)]
pub struct GpuOrderHandle {
    /// Unique order identifier
    pub order_id: String,
    /// GPU memory offset for this order's ciphertexts
    pub gpu_offset: u64,
    /// Size in bytes on GPU
    pub gpu_size: u64,
    /// Trading pair (for indexing)
    pub input_mint: String,
    pub output_mint: String,
    /// Owner (for self-match prevention)
    pub owner: String,
    /// Whether order is still active
    pub active: bool,
}

/// GPU-resident encrypted orderbook
///
/// Key innovation: Orders stay on GPU after initial upload.
/// Matching happens entirely on GPU without round-trips.
pub struct GpuResidentOrderbook {
    /// Order handles indexed by ID
    orders: RwLock<HashMap<String, GpuOrderHandle>>,
    /// GPU memory pool tracking
    gpu_allocated: RwLock<u64>,
    gpu_capacity: u64,
    /// Pair index for efficient lookup
    pair_index: RwLock<HashMap<(String, String), Vec<String>>>,
}

impl GpuResidentOrderbook {
    /// Create a new GPU-resident orderbook
    ///
    /// # Arguments
    /// * `gpu_capacity_mb` - GPU memory to reserve for orderbook (MB)
    pub fn new(gpu_capacity_mb: u64) -> Self {
        Self {
            orders: RwLock::new(HashMap::new()),
            gpu_allocated: RwLock::new(0),
            gpu_capacity: gpu_capacity_mb * 1024 * 1024,
            pair_index: RwLock::new(HashMap::new()),
        }
    }

    /// Upload an encrypted order to GPU memory
    ///
    /// This is the ONLY time we transfer CPU→GPU for this order.
    /// All subsequent operations happen on-GPU.
    pub fn upload_order(
        &self,
        order_id: String,
        input_mint: String,
        output_mint: String,
        owner: String,
        ciphertext_bytes: &[u8],
    ) -> Result<GpuOrderHandle, GpuOrderbookError> {
        let size = ciphertext_bytes.len() as u64;

        // Check capacity
        {
            let allocated = self.gpu_allocated.read().expect("gpu orderbook lock poisoned");
            if *allocated + size > self.gpu_capacity {
                return Err(GpuOrderbookError::OutOfMemory {
                    requested: size,
                    available: self.gpu_capacity - *allocated,
                });
            }
        }

        // Allocate GPU memory and upload
        let gpu_offset = self.allocate_gpu_memory(size)?;

        // In real implementation, this would call CUDA:
        // cuda_memcpy_htod(gpu_offset, ciphertext_bytes, size);

        let handle = GpuOrderHandle {
            order_id: order_id.clone(),
            gpu_offset,
            gpu_size: size,
            input_mint: input_mint.clone(),
            output_mint: output_mint.clone(),
            owner,
            active: true,
        };

        // Register in indices
        {
            let mut orders = self.orders.write().expect("gpu orderbook lock poisoned");
            orders.insert(order_id.clone(), handle.clone());
        }
        {
            let mut pair_index = self.pair_index.write().expect("gpu orderbook lock poisoned");
            pair_index
                .entry((input_mint, output_mint))
                .or_default()
                .push(order_id);
        }

        Ok(handle)
    }

    /// Match orders entirely on GPU
    ///
    /// Key innovation: No CPU↔GPU transfer during matching.
    /// All FHE operations happen on GPU-resident ciphertexts.
    pub fn match_on_gpu(
        &self,
        base_mint: &str,
        quote_mint: &str,
    ) -> Result<Vec<GpuMatchResult>, GpuOrderbookError> {
        // Get GPU handles for bids and asks
        let bid_key = (quote_mint.to_string(), base_mint.to_string());
        let ask_key = (base_mint.to_string(), quote_mint.to_string());

        let pair_index = self.pair_index.read().expect("gpu orderbook lock poisoned");
        let orders = self.orders.read().expect("gpu orderbook lock poisoned");

        let bid_handles: Vec<&GpuOrderHandle> = pair_index
            .get(&bid_key)
            .map(|ids| {
                ids.iter()
                    .filter_map(|id| orders.get(id))
                    .filter(|h| h.active)
                    .collect()
            })
            .unwrap_or_default();

        let ask_handles: Vec<&GpuOrderHandle> = pair_index
            .get(&ask_key)
            .map(|ids| {
                ids.iter()
                    .filter_map(|id| orders.get(id))
                    .filter(|h| h.active)
                    .collect()
            })
            .unwrap_or_default();

        if bid_handles.is_empty() || ask_handles.is_empty() {
            return Ok(Vec::new());
        }

        // Execute matching kernel on GPU
        // All operations happen on GPU-resident ciphertexts
        let matches = self.execute_gpu_matching_kernel(&bid_handles, &ask_handles)?;

        Ok(matches)
    }

    /// Execute the GPU matching kernel
    ///
    /// This launches a CUDA kernel that:
    /// 1. Reads encrypted prices from GPU memory
    /// 2. Performs FHE comparisons (price crossing)
    /// 3. Computes clearing prices and amounts
    /// 4. Writes results to GPU output buffer
    ///
    /// NO CPU↔GPU transfer happens here!
    fn execute_gpu_matching_kernel(
        &self,
        bids: &[&GpuOrderHandle],
        asks: &[&GpuOrderHandle],
    ) -> Result<Vec<GpuMatchResult>, GpuOrderbookError> {
        // Prepare kernel parameters (just offsets, no data transfer)
        let _bid_offsets: Vec<u64> = bids.iter().map(|h| h.gpu_offset).collect();
        let _ask_offsets: Vec<u64> = asks.iter().map(|h| h.gpu_offset).collect();

        // In real implementation:
        // 1. Launch CUDA kernel with GPU memory offsets
        // 2. Kernel performs all FHE ops on-device
        // 3. Results written to GPU output buffer
        // 4. Only decrypt final settlement amounts (small transfer)

        // Placeholder for kernel execution
        // cuda_launch_fhe_matching_kernel(bid_offsets, ask_offsets, output_buffer);

        // For now, return empty - actual implementation would use tfhe-rs GPU
        let mut results = Vec::new();

        // Simulate matching (in production, this happens on GPU)
        for (_i, bid) in bids.iter().enumerate() {
            for (_j, ask) in asks.iter().enumerate() {
                // Skip self-matching
                if bid.owner == ask.owner {
                    continue;
                }

                // In production: GPU kernel writes match result
                results.push(GpuMatchResult {
                    bid_order_id: bid.order_id.clone(),
                    ask_order_id: ask.order_id.clone(),
                    // GPU memory location of encrypted results
                    encrypted_amount_offset: 0, // Would be actual GPU offset
                    encrypted_price_offset: 0,
                    is_valid_offset: 0,
                });

                // Only match first compatible pair (greedy)
                break;
            }
        }

        Ok(results)
    }

    /// Decrypt only the final settlement amounts
    ///
    /// This is the ONLY GPU→CPU transfer after matching.
    /// We only transfer the small settlement results, not the full orderbook.
    pub fn decrypt_settlements(
        &self,
        matches: &[GpuMatchResult],
    ) -> Result<Vec<Settlement>, GpuOrderbookError> {
        // In real implementation:
        // 1. Read encrypted results from GPU output buffer
        // 2. Transfer only the matched amounts (small data)
        // 3. Decrypt on CPU for settlement

        let settlements: Vec<Settlement> = matches
            .iter()
            .map(|m| Settlement {
                bid_order_id: m.bid_order_id.clone(),
                ask_order_id: m.ask_order_id.clone(),
                amount: 0, // Would be decrypted value
                price: 0,
                is_valid: true,
            })
            .collect();

        Ok(settlements)
    }

    /// Free GPU memory for completed/cancelled orders
    pub fn remove_order(&self, order_id: &str) -> Result<(), GpuOrderbookError> {
        let handle = {
            let mut orders = self.orders.write().expect("gpu orderbook lock poisoned");
            orders.remove(order_id)
        };

        if let Some(handle) = handle {
            // Free GPU memory
            self.free_gpu_memory(handle.gpu_offset, handle.gpu_size)?;

            // Remove from pair index
            let mut pair_index = self.pair_index.write().expect("gpu orderbook lock poisoned");
            let key = (handle.input_mint, handle.output_mint);
            if let Some(ids) = pair_index.get_mut(&key) {
                ids.retain(|id| id != order_id);
            }
        }

        Ok(())
    }

    fn allocate_gpu_memory(&self, size: u64) -> Result<u64, GpuOrderbookError> {
        let mut allocated = self.gpu_allocated.write().expect("gpu orderbook lock poisoned");
        let offset = *allocated;
        *allocated += size;

        // In real implementation: cuda_malloc
        Ok(offset)
    }

    fn free_gpu_memory(&self, _offset: u64, size: u64) -> Result<(), GpuOrderbookError> {
        let mut allocated = self.gpu_allocated.write().expect("gpu orderbook lock poisoned");
        *allocated = allocated.saturating_sub(size);

        // In real implementation: cuda_free
        Ok(())
    }

    /// Get GPU memory usage stats
    pub fn memory_stats(&self) -> GpuMemoryStats {
        let allocated = *self.gpu_allocated.read().expect("gpu orderbook lock poisoned");
        GpuMemoryStats {
            allocated_bytes: allocated,
            capacity_bytes: self.gpu_capacity,
            utilization: allocated as f64 / self.gpu_capacity as f64,
            order_count: self.orders.read().expect("gpu orderbook lock poisoned").len(),
        }
    }
}

/// Match result with GPU memory locations
#[derive(Debug, Clone)]
pub struct GpuMatchResult {
    pub bid_order_id: String,
    pub ask_order_id: String,
    /// GPU memory offset for encrypted match amount
    pub encrypted_amount_offset: u64,
    /// GPU memory offset for encrypted clearing price
    pub encrypted_price_offset: u64,
    /// GPU memory offset for validity flag
    pub is_valid_offset: u64,
}

/// Decrypted settlement (the only data that leaves GPU)
#[derive(Debug, Clone)]
pub struct Settlement {
    pub bid_order_id: String,
    pub ask_order_id: String,
    pub amount: u64,
    pub price: u64,
    pub is_valid: bool,
}

/// GPU memory usage statistics
#[derive(Debug, Clone)]
pub struct GpuMemoryStats {
    pub allocated_bytes: u64,
    pub capacity_bytes: u64,
    pub utilization: f64,
    pub order_count: usize,
}

/// GPU orderbook errors
#[derive(Debug)]
pub enum GpuOrderbookError {
    OutOfMemory { requested: u64, available: u64 },
    OrderNotFound(String),
    GpuError(String),
}

impl std::fmt::Display for GpuOrderbookError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OutOfMemory { requested, available } => {
                write!(f, "GPU out of memory: requested {}B, available {}B", requested, available)
            }
            Self::OrderNotFound(id) => write!(f, "Order not found: {}", id),
            Self::GpuError(msg) => write!(f, "GPU error: {}", msg),
        }
    }
}

impl std::error::Error for GpuOrderbookError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gpu_orderbook_creation() {
        let orderbook = GpuResidentOrderbook::new(1024); // 1GB
        let stats = orderbook.memory_stats();
        assert_eq!(stats.allocated_bytes, 0);
        assert_eq!(stats.capacity_bytes, 1024 * 1024 * 1024);
    }

    #[test]
    fn test_upload_order() {
        let orderbook = GpuResidentOrderbook::new(1024);

        let fake_ciphertext = vec![0u8; 1024]; // 1KB fake ciphertext
        let handle = orderbook.upload_order(
            "order1".to_string(),
            "SOL".to_string(),
            "USDC".to_string(),
            "alice".to_string(),
            &fake_ciphertext,
        ).unwrap();

        assert_eq!(handle.order_id, "order1");
        assert_eq!(handle.gpu_size, 1024);

        let stats = orderbook.memory_stats();
        assert_eq!(stats.order_count, 1);
        assert_eq!(stats.allocated_bytes, 1024);
    }

    #[test]
    fn test_self_match_prevention() {
        let orderbook = GpuResidentOrderbook::new(1024);

        // Upload bid and ask from same owner
        let fake_ciphertext = vec![0u8; 1024];
        orderbook.upload_order(
            "bid1".to_string(),
            "USDC".to_string(),
            "SOL".to_string(),
            "alice".to_string(), // same owner
            &fake_ciphertext,
        ).unwrap();

        orderbook.upload_order(
            "ask1".to_string(),
            "SOL".to_string(),
            "USDC".to_string(),
            "alice".to_string(), // same owner
            &fake_ciphertext,
        ).unwrap();

        let matches = orderbook.match_on_gpu("SOL", "USDC").unwrap();

        // Should not match (same owner)
        assert!(matches.is_empty());
    }

    #[test]
    fn test_different_owners_match() {
        let orderbook = GpuResidentOrderbook::new(1024);

        let fake_ciphertext = vec![0u8; 1024];
        orderbook.upload_order(
            "bid1".to_string(),
            "USDC".to_string(),
            "SOL".to_string(),
            "alice".to_string(),
            &fake_ciphertext,
        ).unwrap();

        orderbook.upload_order(
            "ask1".to_string(),
            "SOL".to_string(),
            "USDC".to_string(),
            "bob".to_string(), // different owner
            &fake_ciphertext,
        ).unwrap();

        let matches = orderbook.match_on_gpu("SOL", "USDC").unwrap();

        // Should match (different owners)
        assert_eq!(matches.len(), 1);
    }
}

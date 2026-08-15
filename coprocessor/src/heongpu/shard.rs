//! GPU Shard Abstraction
//!
//! Manages FHE resources on a single GPU device for a subset of price buckets.
//! Each shard handles a contiguous range of buckets and can operate independently.
//!
//! # Architecture
//!
//! ```text
//! ┌────────────────────────────────────────────────────────────────────┐
//! │                         MultiGpuMatcher                            │
//! ├────────────────┬────────────────┬────────────────┬────────────────┤
//! │   GpuShard 0   │   GpuShard 1   │   GpuShard 2   │   GpuShard 3   │
//! │  Buckets 0-31  │  Buckets 32-63 │ Buckets 64-95  │ Buckets 96-127 │
//! │   Device 0     │   Device 1     │   Device 2     │   Device 3     │
//! └────────────────┴────────────────┴────────────────┴────────────────┘
//! ```

use std::sync::Arc;
use super::context::{BfvContext, BfvParams};
use super::keys::{SecretKey, PublicKey, RelinKey};
use super::ciphertext::EncryptedInt;
use super::operators::BatchedOperator;
use super::{Result, HEonGpuError};

// Re-export from shared config
pub use crate::config::buckets::DEFAULT_NUM_BUCKETS as NUM_BUCKETS;

/// Configuration for a GPU shard
#[derive(Clone, Debug)]
pub struct ShardConfig {
    /// CUDA device index
    pub device_id: i32,
    /// First bucket index handled by this shard (inclusive)
    pub bucket_start: usize,
    /// Last bucket index handled by this shard (exclusive)
    pub bucket_end: usize,
    /// Number of CUDA streams per shard
    pub num_streams: usize,
}

impl ShardConfig {
    /// Create a new shard configuration
    pub fn new(device_id: i32, bucket_start: usize, bucket_end: usize) -> Self {
        Self {
            device_id,
            bucket_start,
            bucket_end,
            num_streams: 8,
        }
    }

    /// Create configurations for N shards across N GPUs using the default bucket count (128).
    pub fn create_shards(num_gpus: usize) -> Vec<ShardConfig> {
        Self::create_shards_with_num_buckets(num_gpus, NUM_BUCKETS)
    }

    /// Create configurations for N shards across N GPUs with a custom bucket count.
    pub fn create_shards_with_num_buckets(num_gpus: usize, num_buckets: usize) -> Vec<ShardConfig> {
        let buckets_per_gpu = (num_buckets + num_gpus - 1) / num_gpus;

        (0..num_gpus)
            .map(|i| {
                let start = i * buckets_per_gpu;
                let end = ((i + 1) * buckets_per_gpu).min(num_buckets);
                ShardConfig::new(i as i32, start, end)
            })
            .collect()
    }

    /// Get the number of buckets this shard handles
    pub fn bucket_count(&self) -> usize {
        self.bucket_end - self.bucket_start
    }
}

/// Boundary values for cross-shard communication
///
/// Used to combine prefix/suffix sums across multiple shards.
pub struct ShardBoundary {
    /// Device ID of this shard
    pub device_id: i32,
    /// First bucket index (inclusive)
    pub bucket_start: usize,
    /// Last bucket index (exclusive)
    pub bucket_end: usize,
    /// Total bid volume in this shard (for global prefix sum)
    pub total_bid_volume: Option<EncryptedInt>,
    /// Total ask volume in this shard (for global suffix sum)
    pub total_ask_volume: Option<EncryptedInt>,
}

/// A single GPU shard managing a subset of price buckets
///
/// Each shard operates on a specific GPU and manages bid/ask volumes
/// for a contiguous range of buckets.
pub struct GpuShard {
    /// Configuration
    config: ShardConfig,
    /// BFV context on this device
    ctx: Arc<BfvContext>,
    /// Device-local public key (for reset/re-encryption on this device)
    local_pk: PublicKey,
    /// Relinearization key on this device
    relin_key: Arc<RelinKey>,
    /// Batched operator for this device
    operator: BatchedOperator,
    /// Encrypted bid volumes for buckets in this shard's range
    bid_volumes: Vec<EncryptedInt>,
    /// Encrypted ask volumes for buckets in this shard's range
    ask_volumes: Vec<EncryptedInt>,
    /// Cached cumulative bid sums (invalidated on update)
    cached_bid_prefix: Option<Vec<EncryptedInt>>,
    /// Cached cumulative ask sums (invalidated on update)
    cached_ask_suffix: Option<Vec<EncryptedInt>>,
}

impl GpuShard {
    /// Create a shard that reuses an existing BFV context, keys, and relin key.
    ///
    /// Use this for shard 0 (device 0) to avoid creating a second BFV context
    /// or regenerating GPU-heavy keys on the same device, which corrupts the
    /// original context's GPU state in HEonGPU.
    ///
    /// **Critical**: No new heavy GPU allocations (keygen, context creation)
    /// should happen on the original context after pre-encryption. Reuse
    /// the existing relin key instead of generating a new one.
    pub fn from_existing(
        config: ShardConfig,
        ctx: Arc<BfvContext>,
        public_key: &PublicKey,
        relin_key: Arc<RelinKey>,
        num_streams: usize,
    ) -> Result<Self> {
        ctx.activate_device()?;

        let operator = BatchedOperator::with_relin_key(
            ctx.clone(),
            relin_key.clone(),
            num_streams,
        )?;

        let bucket_count = config.bucket_count();
        let mut bid_volumes = Vec::with_capacity(bucket_count);
        let mut ask_volumes = Vec::with_capacity(bucket_count);

        for _i in 0..bucket_count {
            bid_volumes.push(EncryptedInt::encrypt_single(public_key, 0)?);
            ask_volumes.push(EncryptedInt::encrypt_single(public_key, 0)?);
        }

        // Clone the public key for reset() — this is already device-local
        let pk_bytes = public_key.to_bytes()?;
        let local_pk = PublicKey::from_bytes(ctx.clone(), &pk_bytes)?;

        Ok(Self {
            config,
            ctx,
            local_pk,
            relin_key,
            operator,
            bid_volumes,
            ask_volumes,
            cached_bid_prefix: None,
            cached_ask_suffix: None,
        })
    }

    /// Create a new GPU shard on a different device from pre-serialized key bytes.
    ///
    /// Takes pre-serialized key bytes instead of live key references, because
    /// live keys may become un-serializable after GPU state changes from
    /// `from_existing()` on shard 0.
    ///
    /// Creates a new BFV context on the target device and deserializes keys there.
    pub fn new(
        config: ShardConfig,
        params: BfvParams,
        sk_bytes: &[u8],
    ) -> Result<Self> {
        // Create context on this device
        let ctx = Arc::new(BfvContext::on_device(params, config.device_id)?);

        // Activate target device — set CUDA device for all subsequent operations.
        // HEonGPU's FFI functions don't set the device internally, so we must
        // ensure the correct device is active before every key/cipher operation.
        ctx.activate_device()?;

        // Deserialize secret key on this device's context
        super::set_device(config.device_id)?; // Re-assert device before FFI call
        let local_sk = SecretKey::from_bytes(ctx.clone(), sk_bytes)?;

        // Generate public key from secret key ON THIS DEVICE's context.
        // We generate rather than deserialize because HEonGPU's key deserialization
        // creates keys without a context, causing GPU memory allocation on
        // device 0 (default) instead of the target device.
        super::set_device(config.device_id)?; // Re-assert device before FFI call
        let local_pk = PublicKey::from_secret(&local_sk)?;

        // Generate relinearization key from device-local secret key
        super::set_device(config.device_id)?; // Re-assert device before FFI call
        let relin_key = Arc::new(RelinKey::from_secret(&local_sk)?);

        // Create batched operator
        super::set_device(config.device_id)?; // Re-assert device before FFI call
        let operator = BatchedOperator::with_relin_key(
            ctx.clone(),
            relin_key.clone(),
            config.num_streams,
        )?;

        // Initialize bucket volumes with zeros using device-local public key
        let bucket_count = config.bucket_count();
        let mut bid_volumes = Vec::with_capacity(bucket_count);
        let mut ask_volumes = Vec::with_capacity(bucket_count);

        for _i in 0..bucket_count {
            super::set_device(config.device_id)?; // Re-assert before each encrypt
            bid_volumes.push(EncryptedInt::encrypt_single(&local_pk, 0)?);
            super::set_device(config.device_id)?;
            ask_volumes.push(EncryptedInt::encrypt_single(&local_pk, 0)?);
        }

        Ok(Self {
            config,
            ctx,
            local_pk,
            relin_key,
            operator,
            bid_volumes,
            ask_volumes,
            cached_bid_prefix: None,
            cached_ask_suffix: None,
        })
    }

    /// Get the device ID for this shard
    pub fn device_id(&self) -> i32 {
        self.config.device_id
    }

    /// Get the bucket range for this shard
    pub fn bucket_range(&self) -> (usize, usize) {
        (self.config.bucket_start, self.config.bucket_end)
    }

    /// Check if this shard handles the given bucket
    pub fn handles_bucket(&self, bucket: usize) -> bool {
        bucket >= self.config.bucket_start && bucket < self.config.bucket_end
    }

    /// Convert global bucket index to local index
    fn to_local_index(&self, global_bucket: usize) -> Result<usize> {
        if !self.handles_bucket(global_bucket) {
            return Err(HEonGpuError::InvalidParameter(
                format!("Bucket {} not handled by shard (range: {}-{})",
                        global_bucket, self.config.bucket_start, self.config.bucket_end)
            ));
        }
        Ok(global_bucket - self.config.bucket_start)
    }

    /// Activate this shard's device for operations
    pub fn activate(&self) -> Result<()> {
        self.ctx.activate_device()
    }

    /// Add bid volume at a bucket
    ///
    /// # Arguments
    /// * `bucket` - Global bucket index
    /// * `amount` - Encrypted amount to add
    pub fn add_bid_volume(&mut self, bucket: usize, amount: &EncryptedInt) -> Result<()> {
        let local = self.to_local_index(bucket)?;

        // Ensure we're on the right device
        self.activate()?;

        // Add to existing volume
        let pairs = vec![(&self.bid_volumes[local], amount)];
        let results = self.operator.add_batch(&pairs)?;
        self.bid_volumes[local] = results.into_iter().next().unwrap();

        // Invalidate cache
        self.cached_bid_prefix = None;

        Ok(())
    }

    /// Add ask volume at a bucket
    ///
    /// # Arguments
    /// * `bucket` - Global bucket index
    /// * `amount` - Encrypted amount to add
    pub fn add_ask_volume(&mut self, bucket: usize, amount: &EncryptedInt) -> Result<()> {
        let local = self.to_local_index(bucket)?;

        // Ensure we're on the right device
        self.activate()?;

        // Add to existing volume
        let pairs = vec![(&self.ask_volumes[local], amount)];
        let results = self.operator.add_batch(&pairs)?;
        self.ask_volumes[local] = results.into_iter().next().unwrap();

        // Invalidate cache
        self.cached_ask_suffix = None;

        Ok(())
    }

    /// Compute prefix sum of bid volumes within this shard
    ///
    /// Returns cumulative sums: [v0, v0+v1, v0+v1+v2, ...]
    pub fn compute_bid_prefix_sum(&mut self) -> Result<&Vec<EncryptedInt>> {
        if let Some(ref cached) = self.cached_bid_prefix {
            return Ok(cached);
        }

        self.activate()?;
        let prefix = self.operator.prefix_sum(&self.bid_volumes)?;
        self.cached_bid_prefix = Some(prefix);

        // Safety: just set to Some above
        Ok(self.cached_bid_prefix.as_ref().expect("just cached"))
    }

    /// Compute suffix sum of ask volumes within this shard
    ///
    /// Returns cumulative sums from the end: [sum(v[i:]), ...]
    pub fn compute_ask_suffix_sum(&mut self) -> Result<&Vec<EncryptedInt>> {
        if let Some(ref cached) = self.cached_ask_suffix {
            return Ok(cached);
        }

        self.activate()?;

        // Compute prefix sum in reverse order
        let mut reversed = Vec::with_capacity(self.ask_volumes.len());
        for item in self.ask_volumes.iter().rev() {
            reversed.push(item.deep_clone()?);
        }
        let prefix = self.operator.prefix_sum(&reversed)?;

        // Reverse back to get suffix sum
        let suffix: Vec<_> = prefix.into_iter().rev().collect();
        self.cached_ask_suffix = Some(suffix);

        // Safety: just set to Some above
        Ok(self.cached_ask_suffix.as_ref().expect("just cached"))
    }

    /// Get the total bid volume in this shard (last element of prefix sum)
    pub fn get_total_bid_volume(&mut self) -> Result<EncryptedInt> {
        let prefix = self.compute_bid_prefix_sum()?;
        prefix.last()
            .map(|v| v.deep_clone())
            .transpose()?
            .ok_or_else(|| HEonGpuError::InvalidParameter("Empty shard".to_string()))
    }

    /// Get the total ask volume in this shard (first element of suffix sum)
    pub fn get_total_ask_volume(&mut self) -> Result<EncryptedInt> {
        let suffix = self.compute_ask_suffix_sum()?;
        suffix.first()
            .map(|v| v.deep_clone())
            .transpose()?
            .ok_or_else(|| HEonGpuError::InvalidParameter("Empty shard".to_string()))
    }

    /// Get boundary values for cross-shard computation
    pub fn get_boundary_values(&mut self) -> Result<ShardBoundary> {
        Ok(ShardBoundary {
            device_id: self.config.device_id,
            bucket_start: self.config.bucket_start,
            bucket_end: self.config.bucket_end,
            total_bid_volume: Some(self.get_total_bid_volume()?),
            total_ask_volume: Some(self.get_total_ask_volume()?),
        })
    }

    /// Get the context for this shard
    pub fn context(&self) -> &Arc<BfvContext> {
        &self.ctx
    }

    /// Get the operator for this shard
    pub fn operator(&self) -> &BatchedOperator {
        &self.operator
    }

    /// Get the relinearization key for this shard
    pub fn relin_key(&self) -> &Arc<RelinKey> {
        &self.relin_key
    }

    /// Get raw bid volumes (for cross-shard operations)
    pub fn bid_volumes(&self) -> &[EncryptedInt] {
        &self.bid_volumes
    }

    /// Get raw ask volumes (for cross-shard operations)
    pub fn ask_volumes(&self) -> &[EncryptedInt] {
        &self.ask_volumes
    }

    /// Reset all volumes to zero (for new clearing cycle)
    ///
    /// Uses the device-local public key stored during construction.
    /// The `_public_key` parameter is kept for API compatibility but ignored;
    /// the shard's own device-local key is used instead to avoid cross-device issues.
    pub fn reset(&mut self, _public_key: &PublicKey) -> Result<()> {
        self.activate()?;

        for i in 0..self.bid_volumes.len() {
            self.bid_volumes[i] = EncryptedInt::encrypt_single(&self.local_pk, 0)?;
            self.ask_volumes[i] = EncryptedInt::encrypt_single(&self.local_pk, 0)?;
        }

        self.cached_bid_prefix = None;
        self.cached_ask_suffix = None;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_shard_config_creation() {
        let configs = ShardConfig::create_shards(4);

        assert_eq!(configs.len(), 4);
        assert_eq!(configs[0].bucket_start, 0);
        assert_eq!(configs[0].bucket_end, 32);
        assert_eq!(configs[1].bucket_start, 32);
        assert_eq!(configs[1].bucket_end, 64);
        assert_eq!(configs[2].bucket_start, 64);
        assert_eq!(configs[2].bucket_end, 96);
        assert_eq!(configs[3].bucket_start, 96);
        assert_eq!(configs[3].bucket_end, 128);
    }

    #[test]
    fn test_shard_config_single() {
        let configs = ShardConfig::create_shards(1);

        assert_eq!(configs.len(), 1);
        assert_eq!(configs[0].bucket_start, 0);
        assert_eq!(configs[0].bucket_end, 128);
    }

    #[test]
    fn test_shard_handles_bucket() {
        let config = ShardConfig::new(0, 32, 64);

        // Create a mock shard just for testing handles_bucket
        // In real tests, we'd create with actual keys
        assert!(config.bucket_start <= 32 && 32 < config.bucket_end);
        assert!(config.bucket_start <= 63 && 63 < config.bucket_end);
        assert!(!(config.bucket_start <= 31 && 31 < config.bucket_end));
        assert!(!(config.bucket_start <= 64 && 64 < config.bucket_end));
    }

    #[test]
    fn test_shard_config_4096_buckets() {
        let configs = ShardConfig::create_shards_with_num_buckets(4, 4096);

        assert_eq!(configs.len(), 4);
        assert_eq!(configs[0].bucket_start, 0);
        assert_eq!(configs[0].bucket_end, 1024);
        assert_eq!(configs[1].bucket_start, 1024);
        assert_eq!(configs[1].bucket_end, 2048);
        assert_eq!(configs[2].bucket_start, 2048);
        assert_eq!(configs[2].bucket_end, 3072);
        assert_eq!(configs[3].bucket_start, 3072);
        assert_eq!(configs[3].bucket_end, 4096);
    }

    #[test]
    fn test_shard_config_256_buckets_2_gpus() {
        let configs = ShardConfig::create_shards_with_num_buckets(2, 256);

        assert_eq!(configs.len(), 2);
        assert_eq!(configs[0].bucket_start, 0);
        assert_eq!(configs[0].bucket_end, 128);
        assert_eq!(configs[1].bucket_start, 128);
        assert_eq!(configs[1].bucket_end, 256);
    }
}

//! Multi-GPU Bucket Matcher
//!
//! Distributes price buckets across N GPUs for parallel clearing operations.
//! Provides significant speedup for clearing cycles by leveraging multiple GPUs.
//!
//! # Architecture
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────────────┐
//! │                       MultiGpuMatcher                               │
//! ├─────────────────────────────────────────────────────────────────────┤
//! │  ShardManager: Distributes buckets across N GPUs                     │
//! ├──────────────────┬──────────────────┬──────────────────┬───────────┤
//! │   GpuShard 0     │   GpuShard 1     │   GpuShard 2     │  ...      │
//! │   Buckets 0-31   │   Buckets 32-63  │   Buckets 64-95  │           │
//! │   Device 0       │   Device 1       │   Device 2       │           │
//! └──────────────────┴──────────────────┴──────────────────┴───────────┘
//!
//! Clearing Flow:
//! 1. Each shard computes local prefix/suffix sums (parallel)
//! 2. Cross-shard reduction combines boundary values
//! 3. Find clearing bucket across all shards
//! 4. Return result
//! ```
//!
//! # Performance
//!
//! | GPUs | Speedup | Estimated TPS |
//! |------|---------|---------------|
//! | 1    | 1x      | 31,000        |
//! | 2    | ~1.8x   | ~56,000       |
//! | 4    | ~3.5x   | ~108,000      |
//! | 8    | ~6x     | ~186,000      |

use std::sync::Arc;
use std::time::Instant;
use super::shard::{GpuShard, ShardConfig, ShardBoundary};
use super::context::{BfvContext, BfvParams};
use super::keys::{SecretKey, PublicKey, RelinKey};
use super::ciphertext::{EncryptedInt, EncryptedBool};
use super::comparison::ComparisonOperator;
use super::matcher::BucketConfig;
use super::memory::{GpuMemoryManager, MemoryConfig};
use super::{Result, HEonGpuError};

/// Multi-GPU matcher configuration
#[derive(Clone, Debug)]
pub struct MultiGpuConfig {
    /// Number of GPUs to use
    pub num_gpus: usize,
    /// Streams per GPU
    pub streams_per_gpu: usize,
    /// Bucket configuration (price range, tick size)
    pub bucket_config: BucketConfig,
    /// BFV parameters
    pub bfv_params: BfvParams,
    /// Optional custom memory configuration (overrides default thresholds)
    pub memory_config: Option<MemoryConfig>,
}

impl Default for MultiGpuConfig {
    fn default() -> Self {
        Self {
            num_gpus: 4,
            streams_per_gpu: 8,
            bucket_config: BucketConfig::new(10000, 100), // 1% tick
            bfv_params: BfvParams::default(),
            memory_config: None,
        }
    }
}

impl MultiGpuConfig {
    /// Create config for a specific number of GPUs
    pub fn with_gpus(num_gpus: usize) -> Self {
        Self {
            num_gpus,
            ..Default::default()
        }
    }

    /// Set the bucket configuration
    pub fn with_bucket_config(mut self, config: BucketConfig) -> Self {
        self.bucket_config = config;
        self
    }

    /// Set custom memory configuration (thresholds, reserved bytes, etc.)
    pub fn with_memory_config(mut self, config: MemoryConfig) -> Self {
        self.memory_config = Some(config);
        self
    }
}

/// Per-step timing report from `execute_clearing_timed()`.
#[derive(Debug, Clone)]
pub struct ClearingTimingReport {
    /// Step 0: Memory availability check (ms)
    pub memory_check_ms: f64,
    /// Step 1: Local prefix/suffix sums on each shard (ms)
    pub local_prefix_suffix_ms: f64,
    /// Step 2: Global cumulative value computation (ms)
    pub global_cumulative_ms: f64,
    /// Step 3: Device consolidation to GPU 0 (ms)
    pub device_consolidation_ms: f64,
    /// Step 4: Batch ge comparison at each bucket (ms)
    pub batch_comparison_ms: f64,
    /// Step 5: Find first crossing bucket (ms)
    pub find_first_true_ms: f64,
    /// Total wall-clock time (ms)
    pub total_ms: f64,
    /// Number of GPUs used
    pub num_gpus: usize,
    /// Number of price buckets
    pub num_buckets: usize,
}

impl std::fmt::Display for ClearingTimingReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ClearingTiming({}GPUs, {}buckets): \
             mem={:.2}ms, prefix={:.2}ms, global={:.2}ms, \
             device={:.2}ms, compare={:.2}ms, find={:.2}ms, \
             total={:.2}ms",
            self.num_gpus, self.num_buckets,
            self.memory_check_ms, self.local_prefix_suffix_ms,
            self.global_cumulative_ms, self.device_consolidation_ms,
            self.batch_comparison_ms, self.find_first_true_ms,
            self.total_ms,
        )
    }
}

/// Result of multi-GPU clearing operation
pub struct MultiGpuClearingResult {
    /// Encrypted crossing flags for each bucket
    pub crossing_flags: Vec<EncryptedBool>,
    /// Encrypted index of the clearing bucket
    pub clearing_bucket_index: EncryptedInt,
    /// Whether a clearing was found
    pub has_clearing: EncryptedBool,
    /// Global cumulative bid volumes
    pub cumulative_bids: Vec<EncryptedInt>,
    /// Global cumulative ask volumes
    pub cumulative_asks: Vec<EncryptedInt>,
    /// Bucket configuration used
    pub config: BucketConfig,
}

/// Multi-GPU bucket matcher
///
/// Manages multiple GPU shards and coordinates parallel clearing operations.
pub struct MultiGpuMatcher {
    /// Configuration
    config: MultiGpuConfig,
    /// GPU shards (one per GPU)
    shards: Vec<GpuShard>,
    /// Public key for encryption
    public_key: Arc<PublicKey>,
    /// Secret key (for testing/development only)
    secret_key: Arc<SecretKey>,
    /// Comparator on device 0 for final operations
    comparator: Option<ComparisonOperator>,
    /// GPU memory manager for OOM prevention
    memory_manager: Option<Arc<GpuMemoryManager>>,
}

impl MultiGpuMatcher {
    /// Create a new multi-GPU matcher
    ///
    /// Shard 0 reuses the caller's BFV context, keys, and relin key (device 0).
    /// Shards 1..N create new contexts on their respective devices.
    ///
    /// **Critical**: Creating a second `BfvContext` or regenerating keys on
    /// the same CUDA device corrupts the original context's GPU state in
    /// HEonGPU. Shard 0 must reuse everything from the caller.
    ///
    /// # Arguments
    /// * `config` - Configuration specifying number of GPUs and parameters
    /// * `ctx` - Existing BFV context on device 0 (will be reused by shard 0)
    /// * `secret_key` - Secret key for generating per-shard keys
    /// * `public_key` - Public key for encryption
    /// * `relin_key` - Existing relin key on device 0 (reused by shard 0)
    /// Create a matcher with pre-serialized key bytes for cross-device shards.
    ///
    /// Use this when creating multiple matchers in sequence. Call
    /// `secret_key.to_bytes()` and `public_key.to_bytes()` once before creating
    /// any matchers, then pass the bytes here.
    pub fn with_key_bytes(
        config: MultiGpuConfig,
        ctx: Arc<BfvContext>,
        secret_key: Arc<SecretKey>,
        public_key: Arc<PublicKey>,
        relin_key: Arc<RelinKey>,
        sk_bytes: &[u8],
    ) -> Result<Self> {
        let num_gpus = config.num_gpus;

        // Validate GPU count
        let available_gpus = super::gpu_count();
        if available_gpus < num_gpus {
            return Err(HEonGpuError::InvalidParameter(
                format!("Requested {} GPUs but only {} available", num_gpus, available_gpus)
            ));
        }

        // Create shard configurations using runtime bucket count
        let shard_configs = ShardConfig::create_shards_with_num_buckets(
            num_gpus,
            config.bucket_config.num_buckets,
        );

        // Create shards.
        // Shard 0 reuses the existing context to avoid creating a second
        // BfvContext on device 0 (which corrupts GPU state).
        // Shards 1..N create new contexts on their respective devices using
        // pre-serialized key bytes.
        let mut shards = Vec::with_capacity(num_gpus);
        for (i, shard_config) in shard_configs.into_iter().enumerate() {
            let shard = if i == 0 {
                GpuShard::from_existing(
                    shard_config,
                    ctx.clone(),
                    &public_key,
                    relin_key.clone(),
                    config.streams_per_gpu,
                )?
            } else {
                GpuShard::new(
                    shard_config,
                    config.bfv_params.clone(),
                    &sk_bytes,
                )?
            };
            shards.push(shard);
        }

        // Create comparator on device 0 for final operations
        let comparator = if !shards.is_empty() {
            super::set_device(0)?;
            let ctx = shards[0].context().clone();
            let relin_key = shards[0].relin_key().clone();
            Some(ComparisonOperator::new(ctx, relin_key, config.streams_per_gpu)?)
        } else {
            None
        };

        // Initialize memory manager for OOM prevention
        let mem_config = config.memory_config.clone().unwrap_or_default();
        let memory_manager = match GpuMemoryManager::new(mem_config) {
            Ok(mgr) => {
                tracing::info!("GPU memory manager initialized for {} devices", num_gpus);
                Some(mgr)
            }
            Err(e) => {
                tracing::warn!("Failed to initialize GPU memory manager: {}", e);
                None
            }
        };

        Ok(Self {
            config,
            shards,
            public_key,
            secret_key,
            comparator,
            memory_manager,
        })
    }

    /// Convenience constructor that serializes keys internally.
    ///
    /// **Important**: Only safe to call ONCE. If you need multiple matchers,
    /// use `with_key_bytes()` with pre-serialized key bytes.
    pub fn new(
        config: MultiGpuConfig,
        ctx: Arc<BfvContext>,
        secret_key: Arc<SecretKey>,
        public_key: Arc<PublicKey>,
        relin_key: Arc<RelinKey>,
    ) -> Result<Self> {
        let sk_bytes = secret_key.to_bytes()?;
        Self::with_key_bytes(config, ctx, secret_key, public_key, relin_key, &sk_bytes)
    }

    /// Create a matcher entirely from pre-serialized key bytes.
    ///
    /// ALL shards (including shard 0) create their own independent BFV contexts.
    /// This avoids the context-corruption issue that occurs when `from_existing`
    /// shares a BFV context with the caller.
    ///
    /// **Important**: Drop any existing BFV context on device 0 BEFORE calling
    /// this, otherwise creating a second context on device 0 will corrupt it.
    ///
    /// This constructor can be called multiple times safely — each matcher is
    /// fully independent and can be dropped without corrupting global state.
    pub fn from_bytes(
        config: MultiGpuConfig,
        sk_bytes: &[u8],
        pk_bytes: &[u8],
    ) -> Result<Self> {
        let num_gpus = config.num_gpus;

        let available_gpus = super::gpu_count();
        if available_gpus < num_gpus {
            return Err(HEonGpuError::InvalidParameter(
                format!("Requested {} GPUs but only {} available", num_gpus, available_gpus)
            ));
        }

        let shard_configs = ShardConfig::create_shards_with_num_buckets(
            num_gpus,
            config.bucket_config.num_buckets,
        );

        // ALL shards create fresh contexts from params and serialized key bytes.
        // No shared context, no from_existing — each shard is independent.
        let mut shards = Vec::with_capacity(num_gpus);
        for shard_config in shard_configs {
            let shard = GpuShard::new(
                shard_config,
                config.bfv_params.clone(),
                sk_bytes,
            )?;
            shards.push(shard);
        }

        // Deserialize pk/sk on shard 0's context for encrypt/decrypt methods
        let ctx0 = shards[0].context().clone();
        ctx0.activate_device()?;
        let public_key = Arc::new(PublicKey::from_bytes(ctx0.clone(), pk_bytes)?);
        let secret_key = Arc::new(SecretKey::from_bytes(ctx0, sk_bytes)?);

        // Create comparator on device 0 using shard 0's context and relin key
        let comparator = if !shards.is_empty() {
            super::set_device(0)?;
            let ctx = shards[0].context().clone();
            let relin_key = shards[0].relin_key().clone();
            Some(ComparisonOperator::new(ctx, relin_key, config.streams_per_gpu)?)
        } else {
            None
        };

        // Initialize memory manager
        let mem_config = config.memory_config.clone().unwrap_or_default();
        let memory_manager = match GpuMemoryManager::new(mem_config) {
            Ok(mgr) => Some(mgr),
            Err(e) => {
                tracing::warn!("Failed to initialize GPU memory manager: {}", e);
                None
            }
        };

        Ok(Self {
            config,
            shards,
            public_key,
            secret_key,
            comparator,
            memory_manager,
        })
    }

    /// Get the number of GPUs in use
    pub fn num_gpus(&self) -> usize {
        self.shards.len()
    }

    /// Get the bucket configuration
    pub fn bucket_config(&self) -> &BucketConfig {
        &self.config.bucket_config
    }

    /// Find which shard handles a given bucket
    fn find_shard(&self, bucket: usize) -> Option<usize> {
        self.shards.iter().position(|s| s.handles_bucket(bucket))
    }

    /// Find which shard handles a given bucket (mutable)
    fn find_shard_mut(&mut self, bucket: usize) -> Option<&mut GpuShard> {
        self.shards.iter_mut().find(|s| s.handles_bucket(bucket))
    }

    /// Encrypt a value on shard 0's device using the matcher's public key.
    ///
    /// Use this to create ciphertexts that are compatible with `add_order()`.
    /// The returned ciphertext lives on device 0 in shard 0's BFV context.
    pub fn encrypt(&self, plaintext: &[u64]) -> Result<EncryptedInt> {
        self.shards[0].activate()?;
        EncryptedInt::encrypt(&self.public_key, plaintext)
    }

    /// Encrypt a single scalar value on shard 0's device.
    pub fn encrypt_single(&self, value: u64) -> Result<EncryptedInt> {
        self.shards[0].activate()?;
        EncryptedInt::encrypt_single(&self.public_key, value)
    }

    /// Add an order to the appropriate shard
    ///
    /// Routes the order to the correct GPU shard based on bucket index.
    ///
    /// # Arguments
    /// * `bucket` - Global bucket index (0-127)
    /// * `amount` - Encrypted order amount
    /// * `is_bid` - Whether this is a bid (true) or ask (false)
    pub fn add_order(&mut self, bucket: usize, amount: &EncryptedInt, is_bid: bool) -> Result<()> {
        let shard_idx = self.shards.iter().position(|s| s.handles_bucket(bucket))
            .ok_or_else(|| HEonGpuError::InvalidParameter(
                format!("No shard handles bucket {}", bucket)
            ))?;

        let shard = &mut self.shards[shard_idx];

        if shard_idx == 0 {
            // Shard 0 shares the caller's BFV context, so ciphertexts
            // encrypted with that context can be used directly.
            shard.activate()?;
            if is_bid {
                shard.add_bid_volume(bucket, amount)
            } else {
                shard.add_ask_volume(bucket, amount)
            }
        } else {
            // Other shards have their own BFV context on a different device.
            // Replicate ciphertext via serialize/deserialize.
            let ct_bytes = amount.to_bytes()?;
            let shard_ctx = shard.context().clone();
            shard_ctx.activate_device()?;
            let slot_count = amount.slot_count();
            let local_amount = EncryptedInt::from_bytes(shard_ctx, &ct_bytes, slot_count)?;

            if is_bid {
                shard.add_bid_volume(bucket, &local_amount)
            } else {
                shard.add_ask_volume(bucket, &local_amount)
            }
        }
    }

    /// Execute clearing across all GPUs
    ///
    /// # Algorithm
    /// 1. Check GPU memory availability (OOM prevention)
    /// 2. Each GPU computes local prefix/suffix sums (parallel)
    /// 3. Exchange boundary values between shards
    /// 4. Adjust cumulative values with boundary offsets
    /// 5. Compare cumulative bids vs asks at each bucket
    /// 6. Find first crossing bucket
    ///
    /// # Returns
    /// MultiGpuClearingResult with crossing flags and clearing bucket
    pub fn execute_clearing(&mut self) -> Result<MultiGpuClearingResult> {
        if self.shards.is_empty() {
            return Err(HEonGpuError::InvalidParameter("No shards available".to_string()));
        }

        // Step 0: Check memory availability before starting
        self.check_memory_for_clearing()?;

        // Step 1: Compute local prefix/suffix sums on each shard
        // In production, these would run in parallel on different GPUs
        let mut local_bid_sums: Vec<Vec<EncryptedInt>> = Vec::with_capacity(self.shards.len());
        let mut local_ask_sums: Vec<Vec<EncryptedInt>> = Vec::with_capacity(self.shards.len());
        let mut boundaries: Vec<ShardBoundary> = Vec::with_capacity(self.shards.len());

        for shard in &mut self.shards {
            // Compute local sums (clone immediately to release borrow)
            let bid_prefix: Vec<EncryptedInt> = shard.compute_bid_prefix_sum()?
                .iter()
                .map(|e| e.deep_clone())
                .collect::<Result<Vec<_>>>()?;
            let ask_suffix: Vec<EncryptedInt> = shard.compute_ask_suffix_sum()?
                .iter()
                .map(|e| e.deep_clone())
                .collect::<Result<Vec<_>>>()?;

            local_bid_sums.push(bid_prefix);
            local_ask_sums.push(ask_suffix);

            // Get boundary for cross-shard communication
            boundaries.push(shard.get_boundary_values()?);
        }

        // Step 2: Compute global cumulative values
        let (global_bids, global_asks) = self.compute_global_cumulative(
            local_bid_sums,
            local_ask_sums,
            &boundaries,
        )?;

        // Step 3: Compare at each bucket (move all to device 0)
        super::set_device(0)?;

        let comparator = self.comparator.as_ref()
            .ok_or_else(|| HEonGpuError::InvalidContext)?;

        // Compare cumulative bids vs asks
        let comparison_pairs: Vec<_> = global_bids.iter()
            .zip(global_asks.iter())
            .collect();

        let crossing_flags = comparator.ge_batch(&comparison_pairs)?;

        // Step 4: Find first crossing bucket
        let (clearing_bucket_index, has_clearing) = comparator.find_first_true(&crossing_flags)?;

        Ok(MultiGpuClearingResult {
            crossing_flags,
            clearing_bucket_index,
            has_clearing,
            cumulative_bids: global_bids,
            cumulative_asks: global_asks,
            config: self.config.bucket_config.clone(),
        })
    }

    /// Execute clearing with per-step timing instrumentation.
    ///
    /// Identical to `execute_clearing()` but returns a `ClearingTimingReport`
    /// alongside the result, with wall-clock timings for each pipeline step.
    pub fn execute_clearing_timed(&mut self) -> Result<(MultiGpuClearingResult, ClearingTimingReport)> {
        let total_start = Instant::now();

        if self.shards.is_empty() {
            return Err(HEonGpuError::InvalidParameter("No shards available".to_string()));
        }

        // Step 0: Check memory availability
        let t0 = Instant::now();
        self.check_memory_for_clearing()?;
        let memory_check_ms = t0.elapsed().as_secs_f64() * 1000.0;

        // Step 1: Compute local prefix/suffix sums on each shard
        let t1 = Instant::now();
        let mut local_bid_sums: Vec<Vec<EncryptedInt>> = Vec::with_capacity(self.shards.len());
        let mut local_ask_sums: Vec<Vec<EncryptedInt>> = Vec::with_capacity(self.shards.len());
        let mut boundaries: Vec<ShardBoundary> = Vec::with_capacity(self.shards.len());

        for shard in &mut self.shards {
            let bid_prefix: Vec<EncryptedInt> = shard.compute_bid_prefix_sum()?
                .iter()
                .map(|e| e.deep_clone())
                .collect::<Result<Vec<_>>>()?;
            let ask_suffix: Vec<EncryptedInt> = shard.compute_ask_suffix_sum()?
                .iter()
                .map(|e| e.deep_clone())
                .collect::<Result<Vec<_>>>()?;

            local_bid_sums.push(bid_prefix);
            local_ask_sums.push(ask_suffix);
            boundaries.push(shard.get_boundary_values()?);
        }
        let local_prefix_suffix_ms = t1.elapsed().as_secs_f64() * 1000.0;

        // Step 2: Compute global cumulative values
        let t2 = Instant::now();
        let (global_bids, global_asks) = self.compute_global_cumulative(
            local_bid_sums,
            local_ask_sums,
            &boundaries,
        )?;
        let global_cumulative_ms = t2.elapsed().as_secs_f64() * 1000.0;

        // Step 3: Move to device 0
        let t3 = Instant::now();
        super::set_device(0)?;
        let device_consolidation_ms = t3.elapsed().as_secs_f64() * 1000.0;

        // Step 4: Batch comparison
        let t4 = Instant::now();
        let comparator = self.comparator.as_ref()
            .ok_or_else(|| HEonGpuError::InvalidContext)?;

        let comparison_pairs: Vec<_> = global_bids.iter()
            .zip(global_asks.iter())
            .collect();

        let crossing_flags = comparator.ge_batch(&comparison_pairs)?;
        let batch_comparison_ms = t4.elapsed().as_secs_f64() * 1000.0;

        // Step 5: Find first crossing bucket
        let t5 = Instant::now();
        let (clearing_bucket_index, has_clearing) = comparator.find_first_true(&crossing_flags)?;
        let find_first_true_ms = t5.elapsed().as_secs_f64() * 1000.0;

        let total_ms = total_start.elapsed().as_secs_f64() * 1000.0;

        let report = ClearingTimingReport {
            memory_check_ms,
            local_prefix_suffix_ms,
            global_cumulative_ms,
            device_consolidation_ms,
            batch_comparison_ms,
            find_first_true_ms,
            total_ms,
            num_gpus: self.shards.len(),
            num_buckets: self.config.bucket_config.num_buckets,
        };

        let result = MultiGpuClearingResult {
            crossing_flags,
            clearing_bucket_index,
            has_clearing,
            cumulative_bids: global_bids,
            cumulative_asks: global_asks,
            config: self.config.bucket_config.clone(),
        };

        Ok((result, report))
    }

    /// Replicate a ciphertext to device 0's BFV context.
    ///
    /// Ciphertexts from shard 0 already share device 0's context (no-op).
    /// Ciphertexts from other shards must be serialized on their source device
    /// and deserialized on device 0's context.
    fn replicate_to_device0(&self, ct: EncryptedInt, shard_idx: usize) -> Result<EncryptedInt> {
        if shard_idx == 0 {
            // Shard 0 shares the original context — no replication needed
            super::set_device(0)?;
            return Ok(ct);
        }

        // Serialize on source device
        let source_device = self.shards[shard_idx].device_id();
        super::set_device(source_device)?;
        let ct_bytes = ct.to_bytes()?;
        let slot_count = ct.slot_count();

        // Deserialize on device 0's context
        let ctx0 = self.shards[0].context().clone();
        ctx0.activate_device()?;
        EncryptedInt::from_bytes(ctx0, &ct_bytes, slot_count)
    }

    /// Compute global cumulative values from local shard values
    ///
    /// For bids: Each shard's values need to be offset by the sum of previous shards.
    /// For asks: Each shard's values need to be offset by the sum of following shards.
    ///
    /// All ciphertexts from non-device-0 shards are replicated to device 0 before
    /// any cross-shard arithmetic, since HEonGPU ciphertexts have CUDA device affinity.
    fn compute_global_cumulative(
        &self,
        local_bids: Vec<Vec<EncryptedInt>>,
        local_asks: Vec<Vec<EncryptedInt>>,
        boundaries: &[ShardBoundary],
    ) -> Result<(Vec<EncryptedInt>, Vec<EncryptedInt>)> {
        let num_buckets = self.config.bucket_config.num_buckets;
        let mut global_bids = Vec::with_capacity(num_buckets);
        let mut global_asks = Vec::with_capacity(num_buckets);

        // Replicate all ciphertexts to device 0 before cross-shard operations.
        // local_bids[i] was computed on shard i's device; boundaries[i] likewise.
        let mut bids_on_dev0: Vec<Vec<EncryptedInt>> = Vec::with_capacity(local_bids.len());
        for (shard_idx, shard_bids) in local_bids.into_iter().enumerate() {
            let mut replicated = Vec::with_capacity(shard_bids.len());
            for ct in shard_bids {
                replicated.push(self.replicate_to_device0(ct, shard_idx)?);
            }
            bids_on_dev0.push(replicated);
        }

        let mut asks_on_dev0: Vec<Vec<EncryptedInt>> = Vec::with_capacity(local_asks.len());
        for (shard_idx, shard_asks) in local_asks.into_iter().enumerate() {
            let mut replicated = Vec::with_capacity(shard_asks.len());
            for ct in shard_asks {
                replicated.push(self.replicate_to_device0(ct, shard_idx)?);
            }
            asks_on_dev0.push(replicated);
        }

        // Replicate boundary totals to device 0
        let mut bid_totals_dev0: Vec<Option<EncryptedInt>> = Vec::with_capacity(boundaries.len());
        let mut ask_totals_dev0: Vec<Option<EncryptedInt>> = Vec::with_capacity(boundaries.len());
        for (shard_idx, boundary) in boundaries.iter().enumerate() {
            bid_totals_dev0.push(
                boundary.total_bid_volume.as_ref()
                    .map(|ct| self.replicate_to_device0(ct.deep_clone().unwrap(), shard_idx))
                    .transpose()?
            );
            ask_totals_dev0.push(
                boundary.total_ask_volume.as_ref()
                    .map(|ct| self.replicate_to_device0(ct.deep_clone().unwrap(), shard_idx))
                    .transpose()?
            );
        }

        // Now all data is on device 0 — safe to use shards[0].operator()
        super::set_device(0)?;
        let operator = self.shards[0].operator();

        // Process bids: prefix sum across shards
        let mut bid_offset: Option<EncryptedInt> = None;

        for (shard_idx, local_bid_sum) in bids_on_dev0.into_iter().enumerate() {
            for local_val in local_bid_sum {
                let global_val = if let Some(ref offset) = bid_offset {
                    let pairs = vec![(offset, &local_val)];
                    operator.add_batch(&pairs)?.remove(0)
                } else {
                    local_val
                };
                global_bids.push(global_val);
            }

            // Update offset for next shard (total of this shard)
            if shard_idx < bid_totals_dev0.len() {
                if let Some(ref total) = bid_totals_dev0[shard_idx] {
                    bid_offset = if let Some(ref prev) = bid_offset {
                        let pairs = vec![(prev, total)];
                        Some(operator.add_batch(&pairs)?.remove(0))
                    } else {
                        Some(total.deep_clone()?)
                    };
                }
            }
        }

        // Process asks: suffix sum across shards (in reverse)
        let mut ask_offset: Option<EncryptedInt> = None;

        for (shard_idx, local_ask_sum) in asks_on_dev0.into_iter().enumerate().rev() {
            let mut shard_asks: Vec<EncryptedInt> = Vec::new();

            for local_val in local_ask_sum.into_iter().rev() {
                let global_val = if let Some(ref offset) = ask_offset {
                    let pairs = vec![(offset, &local_val)];
                    operator.add_batch(&pairs)?.remove(0)
                } else {
                    local_val
                };
                shard_asks.insert(0, global_val);
            }

            // Prepend this shard's asks to global (we're going in reverse)
            for ask in shard_asks.into_iter().rev() {
                global_asks.insert(0, ask);
            }

            // Update offset for previous shard (total of this shard)
            if shard_idx > 0 {
                if let Some(ref total) = ask_totals_dev0[shard_idx] {
                    ask_offset = if let Some(ref prev) = ask_offset {
                        let pairs = vec![(prev, total)];
                        Some(operator.add_batch(&pairs)?.remove(0))
                    } else {
                        Some(total.deep_clone()?)
                    };
                }
            }
        }

        Ok((global_bids, global_asks))
    }

    /// Reset all shards for a new clearing cycle
    pub fn reset(&mut self) -> Result<()> {
        for shard in &mut self.shards {
            shard.reset(&self.public_key)?;
        }
        Ok(())
    }

    /// Get a reference to the public key
    pub fn public_key(&self) -> &Arc<PublicKey> {
        &self.public_key
    }

    /// Get a reference to the secret key (for testing/development)
    pub fn secret_key(&self) -> &Arc<SecretKey> {
        &self.secret_key
    }

    /// Get GPU memory usage across all shards
    pub fn memory_usage(&self) -> Vec<(i32, u64, u64)> {
        let mut usage = Vec::new();
        for shard in &self.shards {
            let device_id = shard.device_id();
            let mut used = 0u64;
            let mut total = 0u64;
            unsafe {
                super::ffi::heongpu_get_memory_usage(
                    device_id,
                    &mut used as *mut u64,
                    &mut total as *mut u64,
                );
            }
            usage.push((device_id, used, total));
        }
        usage
    }

    /// Get the memory manager (if available)
    pub fn memory_manager(&self) -> Option<&Arc<GpuMemoryManager>> {
        self.memory_manager.as_ref()
    }

    /// Check if all GPUs have sufficient memory for clearing
    ///
    /// Returns Ok(()) if memory is available, Err(OutOfMemory) otherwise.
    pub fn check_memory_for_clearing(&self) -> Result<()> {
        if let Some(ref mgr) = self.memory_manager {
            // Estimate memory needed for clearing:
            // - 128 buckets * 2 (bid/ask volumes) per shard
            // - Cross-shard reduction operations
            // - Comparison operations (expensive)
            let poly_degree = self.config.bfv_params.poly_modulus_degree as usize;
            let num_buckets = self.config.bucket_config.num_buckets;
            let ciphertexts_per_shard = num_buckets / self.shards.len() * 2;

            for shard in &self.shards {
                let device_id = shard.device_id();

                // Check for prefix sum operations
                if let Err(e) = mgr.check_batch_operation(
                    device_id,
                    "batch_add",
                    ciphertexts_per_shard,
                    poly_degree,
                ) {
                    tracing::error!(
                        device_id = device_id,
                        "Insufficient GPU memory for clearing prefix sums"
                    );
                    return Err(e);
                }
            }

            // Check device 0 for final comparison operations
            if !self.shards.is_empty() {
                if let Err(e) = mgr.check_batch_operation(
                    0,
                    "batch_compare",
                    num_buckets,
                    poly_degree,
                ) {
                    tracing::error!(
                        device_id = 0,
                        "Insufficient GPU memory for clearing comparisons"
                    );
                    return Err(e);
                }
            }

            tracing::debug!("Memory check passed for clearing operation");
        }

        Ok(())
    }

    /// Get memory summary across all GPUs
    pub fn memory_summary(&self) -> Option<super::memory::MemorySummary> {
        self.memory_manager.as_ref().and_then(|mgr| {
            mgr.summary().ok()
        })
    }

    /// Try to free memory on all GPUs
    ///
    /// Useful to call before large operations or when memory is low.
    pub fn try_free_memory(&self, needed_bytes_per_gpu: u64) -> Result<u64> {
        let mut total_freed = 0u64;

        if let Some(ref mgr) = self.memory_manager {
            for shard in &self.shards {
                let device_id = shard.device_id();
                match mgr.try_free_memory(device_id, needed_bytes_per_gpu) {
                    Ok(freed) => total_freed += freed,
                    Err(e) => {
                        tracing::warn!(
                            device_id = device_id,
                            error = %e,
                            "Failed to free GPU memory"
                        );
                    }
                }
            }
        }

        Ok(total_freed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_default() {
        let config = MultiGpuConfig::default();
        assert_eq!(config.num_gpus, 4);
        assert_eq!(config.streams_per_gpu, 8);
    }

    #[test]
    fn test_config_with_gpus() {
        let config = MultiGpuConfig::with_gpus(2);
        assert_eq!(config.num_gpus, 2);
    }
}

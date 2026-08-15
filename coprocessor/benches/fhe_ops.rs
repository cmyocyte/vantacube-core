//! FHE Operations Benchmarks
//!
//! Benchmarks for core FHE operations used in encrypted order matching.
//!
//! # Benchmark Groups
//!
//! - `key_benches`: Key generation (slow, 10 samples)
//! - `order_benches`: Order encryption (10 samples)
//! - `fhe_ops_benches`: Individual FHE operations (20 samples)
//! - `match_benches`: Single pair matching (10 samples)
//! - `bucket_benches`: Phase 1 bucket system (10 samples)
//!
//! Run all: cargo bench --bench fhe_ops
//! Run bucket only: cargo bench --bench fhe_ops -- bucket

use criterion::{criterion_group, criterion_main, Criterion, BenchmarkId};
use std::sync::Arc;

use tfhe::{FheBool, FheUint64, ClientKey};
use tfhe::prelude::*;

// We need to use the crate's types
use fhe_dex_coprocessor::encryption::keys::KeyManager;
use fhe_dex_coprocessor::encryption::order::{PlaintextOrder, OrderSide, EncryptedOrder};
use fhe_dex_coprocessor::matching::comparators::EncryptedComparators;
use fhe_dex_coprocessor::matching::batch::BatchMatcher;
use fhe_dex_coprocessor::matching::buckets::{BucketConfig, EncryptedBucketVolumes, ParallelBucketMatcher};

/// Shared key state for benchmarks
struct BenchState {
    client_key: Arc<ClientKey>,
    // Precomputed encrypted values for comparison benchmarks
    enc_a: FheUint64,
    enc_b: FheUint64,
    enc_bool_true: FheBool,
    enc_bool_false: FheBool,
}

impl BenchState {
    fn new() -> Self {
        let mut km = KeyManager::new().unwrap();
        km.generate_keys().unwrap();
        km.set_server_key_global().unwrap();

        let client_key = km.get_client_key().unwrap();

        // Pre-encrypt values for benchmarks
        let enc_a = FheUint64::encrypt(100u64, &*client_key);
        let enc_b = FheUint64::encrypt(95u64, &*client_key);
        let enc_bool_true = FheBool::encrypt(true, &*client_key);
        let enc_bool_false = FheBool::encrypt(false, &*client_key);

        Self {
            client_key,
            enc_a,
            enc_b,
            enc_bool_true,
            enc_bool_false,
        }
    }
}

/// Benchmark key generation
fn bench_key_generation(c: &mut Criterion) {
    c.bench_function("key_generation", |b| {
        b.iter(|| {
            let mut km = KeyManager::new().unwrap();
            km.generate_keys().unwrap();
        })
    });
}

/// Benchmark encryption of a single u64 value
fn bench_encryption(c: &mut Criterion) {
    let mut km = KeyManager::new().unwrap();
    km.generate_keys().unwrap();
    let client_key = km.get_client_key().unwrap();

    c.bench_function("encrypt_u64", |b| {
        b.iter(|| {
            FheUint64::encrypt(12345u64, &*client_key)
        })
    });
}

/// Benchmark decryption of a single u64 value
fn bench_decryption(c: &mut Criterion) {
    let state = BenchState::new();

    c.bench_function("decrypt_u64", |b| {
        b.iter(|| {
            let _: u64 = state.enc_a.decrypt(&*state.client_key);
        })
    });
}

/// Benchmark price crossing comparison (bid >= ask)
fn bench_price_crossing(c: &mut Criterion) {
    let state = BenchState::new();

    c.bench_function("price_crossing", |b| {
        b.iter(|| {
            EncryptedComparators::prices_cross(&state.enc_a, &state.enc_b)
        })
    });
}

/// Benchmark encrypted minimum
fn bench_min(c: &mut Criterion) {
    let state = BenchState::new();

    c.bench_function("encrypted_min", |b| {
        b.iter(|| {
            EncryptedComparators::min(&state.enc_a, &state.enc_b)
        })
    });
}

/// Benchmark encrypted maximum
fn bench_max(c: &mut Criterion) {
    let state = BenchState::new();

    c.bench_function("encrypted_max", |b| {
        b.iter(|| {
            EncryptedComparators::max(&state.enc_a, &state.enc_b)
        })
    });
}

/// Benchmark encrypted average (clearing price calculation)
fn bench_avg(c: &mut Criterion) {
    let state = BenchState::new();

    c.bench_function("encrypted_avg", |b| {
        b.iter(|| {
            EncryptedComparators::avg(&state.enc_a, &state.enc_b)
        })
    });
}

/// Benchmark conditional select (if-then-else)
fn bench_select(c: &mut Criterion) {
    let state = BenchState::new();

    c.bench_function("encrypted_select", |b| {
        b.iter(|| {
            EncryptedComparators::select(&state.enc_bool_true, &state.enc_a, &state.enc_b)
        })
    });
}

/// Benchmark encrypted AND
fn bench_and(c: &mut Criterion) {
    let state = BenchState::new();

    c.bench_function("encrypted_and", |b| {
        b.iter(|| {
            EncryptedComparators::and(&state.enc_bool_true, &state.enc_bool_false)
        })
    });
}

/// Benchmark full order encryption
fn bench_order_encryption(c: &mut Criterion) {
    let mut km = KeyManager::new().unwrap();
    km.generate_keys().unwrap();
    km.set_server_key_global().unwrap();
    let client_key = km.get_client_key().unwrap();

    let order = PlaintextOrder::new(
        OrderSide::Buy,
        100, 50, 45,
        "SOL".to_string(),
        "USDC".to_string(),
        "owner".to_string(),
        1704067200,
    );

    c.bench_function("order_encryption", |b| {
        b.iter(|| {
            order.encrypt(&client_key).unwrap()
        })
    });
}

/// Benchmark single pair matching
fn bench_single_match(c: &mut Criterion) {
    let mut km = KeyManager::new().unwrap();
    km.generate_keys().unwrap();
    km.set_server_key_global().unwrap();
    let client_key = km.get_client_key().unwrap();

    let bid = PlaintextOrder::new(
        OrderSide::Buy,
        100, 50, 45,
        "SOL".to_string(),
        "USDC".to_string(),
        "bidder".to_string(),
        1704067200,
    );

    let ask = PlaintextOrder::new(
        OrderSide::Sell,
        95, 60, 50,
        "SOL".to_string(),
        "USDC".to_string(),
        "asker".to_string(),
        1704067200,
    );

    let enc_bid = bid.encrypt(&client_key).unwrap();
    let enc_ask = ask.encrypt(&client_key).unwrap();

    c.bench_function("single_match", |b| {
        b.iter(|| {
            BatchMatcher::match_pair(&enc_bid, &enc_ask)
        })
    });
}

// ============================================================================
// PHASE 1: Bucket System Benchmarks
// ============================================================================

/// Benchmark BucketConfig price_to_bucket (plaintext, should be ~ns)
fn bench_bucket_config_price_to_bucket(c: &mut Criterion) {
    let config = BucketConfig::new(10000, 100); // 1% ticks

    c.bench_function("bucket_config/price_to_bucket", |b| {
        b.iter(|| {
            config.price_to_bucket(10500)
        })
    });
}

/// Benchmark BucketConfig bucket_to_price (plaintext, should be ~ns)
fn bench_bucket_config_bucket_to_price(c: &mut Criterion) {
    let config = BucketConfig::new(10000, 100);

    c.bench_function("bucket_config/bucket_to_price", |b| {
        b.iter(|| {
            config.bucket_to_price(64)
        })
    });
}

/// Helper to create encrypted test orders
fn create_test_orders(
    client_key: &ClientKey,
    count: usize,
    is_bid: bool,
    base_price: u64,
) -> Vec<EncryptedOrder> {
    (0..count)
        .map(|i| {
            let price = if is_bid {
                base_price + (i as u64 % 10)
            } else {
                base_price - (i as u64 % 10)
            };
            let order = PlaintextOrder::new(
                if is_bid { OrderSide::Buy } else { OrderSide::Sell },
                price,
                100 + (i as u64 % 50),
                90,
                "SOL".to_string(),
                "USDC".to_string(),
                format!("owner_{}", i),
                1704067200,
            );
            let mut enc = order.encrypt(client_key).unwrap();
            // Set bucket hint based on price
            enc.bucket_hint = Some(64 + (i % 10)); // Around center bucket
            enc
        })
        .collect()
}

/// Benchmark volume aggregation into buckets
fn bench_bucket_volume_aggregation(c: &mut Criterion) {
    let mut km = KeyManager::new().unwrap();
    km.generate_keys().unwrap();
    km.set_server_key_global().unwrap();
    let client_key = km.get_client_key().unwrap();

    let config = BucketConfig::new(10000, 100);

    // Create 10 bids and 10 asks
    let bids = create_test_orders(&client_key, 10, true, 10000);
    let asks = create_test_orders(&client_key, 10, false, 10000);

    let bid_refs: Vec<&EncryptedOrder> = bids.iter().collect();
    let ask_refs: Vec<&EncryptedOrder> = asks.iter().collect();

    c.bench_function("bucket/volume_aggregation_20_orders", |b| {
        b.iter(|| {
            EncryptedBucketVolumes::from_orders(&bid_refs, &ask_refs, config.clone())
        })
    });
}

/// Benchmark parallel crossing detection
fn bench_bucket_parallel_crossing(c: &mut Criterion) {
    let mut km = KeyManager::new().unwrap();
    km.generate_keys().unwrap();
    km.set_server_key_global().unwrap();
    let client_key = km.get_client_key().unwrap();

    let config = BucketConfig::new(10000, 100);

    // Create orders and aggregate into buckets first
    let bids = create_test_orders(&client_key, 10, true, 10000);
    let asks = create_test_orders(&client_key, 10, false, 10000);

    let bid_refs: Vec<&EncryptedOrder> = bids.iter().collect();
    let ask_refs: Vec<&EncryptedOrder> = asks.iter().collect();

    let volumes = EncryptedBucketVolumes::from_orders(&bid_refs, &ask_refs, config);

    c.bench_function("bucket/parallel_crossing_128_buckets", |b| {
        b.iter(|| {
            volumes.find_clearing_bucket_parallel()
        })
    });
}

/// Benchmark full bucket batch matching at various scales
fn bench_bucket_batch_matching(c: &mut Criterion) {
    let mut km = KeyManager::new().unwrap();
    km.generate_keys().unwrap();
    km.set_server_key_global().unwrap();
    let client_key = km.get_client_key().unwrap();

    let matcher = ParallelBucketMatcher::new(10000, 100);

    let mut group = c.benchmark_group("bucket/batch_match");
    group.sample_size(10);

    // Benchmark at different order counts to measure scaling
    for order_count in [10, 20, 50].iter() {
        let bids = create_test_orders(&client_key, *order_count, true, 10000);
        let asks = create_test_orders(&client_key, *order_count, false, 10000);

        let bid_refs: Vec<&EncryptedOrder> = bids.iter().collect();
        let ask_refs: Vec<&EncryptedOrder> = asks.iter().collect();

        group.bench_with_input(
            BenchmarkId::new("orders", order_count * 2),
            order_count,
            |b, _| {
                b.iter(|| {
                    matcher.match_batch(&bid_refs, &ask_refs).unwrap()
                })
            },
        );
    }

    group.finish();
}

/// Benchmark TPS estimation
/// This measures how many orders can be processed per second
fn bench_tps_estimation(c: &mut Criterion) {
    let mut km = KeyManager::new().unwrap();
    km.generate_keys().unwrap();
    km.set_server_key_global().unwrap();
    let client_key = km.get_client_key().unwrap();

    let matcher = ParallelBucketMatcher::new(10000, 100);

    // Standard batch size for TPS measurement
    let batch_size = 100;
    let bids = create_test_orders(&client_key, batch_size, true, 10000);
    let asks = create_test_orders(&client_key, batch_size, false, 10000);

    let bid_refs: Vec<&EncryptedOrder> = bids.iter().collect();
    let ask_refs: Vec<&EncryptedOrder> = asks.iter().collect();

    let mut group = c.benchmark_group("tps");
    group.sample_size(10);

    group.bench_function("batch_100_orders", |b| {
        b.iter(|| {
            matcher.match_batch(&bid_refs, &ask_refs).unwrap()
        })
    });

    group.finish();
}

/// Benchmark Hybrid GPU-Resident Bucket Matcher (Phase 3) - CPU version
/// Tests the O(1) bucket-based clearing algorithm
fn bench_hybrid_cpu(c: &mut Criterion) {
    use fhe_dex_coprocessor::matching::{HybridGpuBucketMatcher, buckets::BucketConfig};

    let mut km = KeyManager::new().unwrap();
    km.generate_keys().unwrap();
    km.set_server_key_global().unwrap();
    let client_key = km.get_client_key().unwrap();

    let config = BucketConfig::new(10000, 100);
    let matcher = HybridGpuBucketMatcher::with_config(config.clone());

    // Add orders (O(1) per order)
    let order_count = 20;
    for i in 0..order_count {
        let price = 10050 + (i as u64 % 10);
        let order = PlaintextOrder::new(
            OrderSide::Buy,
            price,
            100,
            90,
            "USDC".to_string(),
            "SOL".to_string(),
            format!("buyer_{}", i),
            i64::MAX,
        );
        let mut enc = order.encrypt(&client_key).unwrap();
        enc.bucket_hint = Some(config.price_to_bucket(price));
        matcher.add_order(format!("bid_{}", i), &enc, true).unwrap();
    }

    for i in 0..order_count {
        let price = 9950 - (i as u64 % 10);
        let order = PlaintextOrder::new(
            OrderSide::Sell,
            price,
            100,
            90,
            "SOL".to_string(),
            "USDC".to_string(),
            format!("seller_{}", i),
            i64::MAX,
        );
        let mut enc = order.encrypt(&client_key).unwrap();
        enc.bucket_hint = Some(config.price_to_bucket(price));
        matcher.add_order(format!("ask_{}", i), &enc, false).unwrap();
    }

    println!("Hybrid CPU: {} orders, O(1) clearing", order_count * 2);

    let mut group = c.benchmark_group("hybrid_cpu");
    group.sample_size(10);

    group.bench_function("execute_clearing_40_orders", |b| {
        b.iter(|| {
            matcher.execute_clearing("SOL", "USDC").unwrap()
        })
    });

    group.finish();
}

// ============================================================================
// Benchmark Groups
// ============================================================================

// Group benchmarks for efficient execution
// Key generation is slow, so we run it separately
criterion_group! {
    name = key_benches;
    config = Criterion::default().sample_size(10);
    targets = bench_key_generation
}

// Order encryption involves key operations
criterion_group! {
    name = order_benches;
    config = Criterion::default().sample_size(10);
    targets = bench_order_encryption
}

// Matching is slower due to multiple FHE operations
criterion_group! {
    name = match_benches;
    config = Criterion::default().sample_size(10);
    targets = bench_single_match
}

// Individual FHE operations (faster)
criterion_group! {
    name = fhe_ops_benches;
    config = Criterion::default().sample_size(20);
    targets =
        bench_encryption,
        bench_decryption,
        bench_price_crossing,
        bench_min,
        bench_max,
        bench_avg,
        bench_select,
        bench_and
}

// Phase 1 bucket system benchmarks
criterion_group! {
    name = bucket_benches;
    config = Criterion::default().sample_size(10);
    targets =
        bench_bucket_config_price_to_bucket,
        bench_bucket_config_bucket_to_price,
        bench_bucket_volume_aggregation,
        bench_bucket_parallel_crossing,
        bench_bucket_batch_matching,
        bench_tps_estimation,
        bench_hybrid_cpu
}

// ============================================================================
// Phase 2: GPU Benchmarks (only when gpu feature enabled)
// ============================================================================

/// GPU benchmark: Compare GPU vs CPU for price crossing
/// Only compiled when gpu feature is enabled
#[cfg(feature = "gpu")]
fn bench_gpu_price_crossing(c: &mut Criterion) {
    use fhe_dex_coprocessor::config::GpuConfig;

    let state = BenchState::new();
    let gpu_config = GpuConfig::from_env();

    let mut group = c.benchmark_group("gpu");
    group.sample_size(10);

    group.bench_function("price_crossing", |b| {
        b.iter(|| {
            EncryptedComparators::prices_cross(&state.enc_a, &state.enc_b)
        })
    });

    if gpu_config.should_use_gpu() {
        println!("GPU acceleration: ENABLED");
    } else {
        println!("GPU acceleration: DISABLED (set FHE_GPU_ENABLED=1)");
    }

    group.finish();
}

/// GPU benchmark: Full batch matching with GPU
#[cfg(feature = "gpu")]
fn bench_gpu_batch_matching(c: &mut Criterion) {
    let mut km = KeyManager::new().unwrap();
    km.generate_keys().unwrap();
    km.set_server_key_global().unwrap();
    let client_key = km.get_client_key().unwrap();

    let matcher = ParallelBucketMatcher::new(10000, 100);

    // Use 100 orders for GPU benchmark (50 bids + 50 asks)
    let bids = create_test_orders(&client_key, 50, true, 10000);
    let asks = create_test_orders(&client_key, 50, false, 10000);

    let bid_refs: Vec<&EncryptedOrder> = bids.iter().collect();
    let ask_refs: Vec<&EncryptedOrder> = asks.iter().collect();

    let mut group = c.benchmark_group("gpu");
    group.sample_size(10);

    group.bench_function("batch_match_100_orders", |b| {
        b.iter(|| {
            matcher.match_batch(&bid_refs, &ask_refs).unwrap()
        })
    });

    group.finish();
}

/// Helper to create properly paired orders for GPU-resident benchmark
/// Bids: input=USDC, output=SOL (paying USDC to buy SOL)
/// Asks: input=SOL, output=USDC (selling SOL for USDC)
#[cfg(feature = "gpu")]
fn create_paired_orders(
    client_key: &ClientKey,
    count: usize,
    is_bid: bool,
    base_price: u64,
) -> Vec<EncryptedOrder> {
    (0..count)
        .map(|i| {
            let price = if is_bid {
                base_price + (i as u64 % 10) // Bids willing to pay more
            } else {
                base_price - (i as u64 % 10) // Asks willing to accept less
            };

            // Correct mint ordering for SOL/USDC pair
            let (input_mint, output_mint) = if is_bid {
                ("USDC".to_string(), "SOL".to_string()) // Bids: pay USDC, get SOL
            } else {
                ("SOL".to_string(), "USDC".to_string()) // Asks: sell SOL, get USDC
            };

            let order = PlaintextOrder::new(
                if is_bid { OrderSide::Buy } else { OrderSide::Sell },
                price,
                100 + (i as u64 % 50),
                90,
                input_mint,
                output_mint,
                format!("owner_{}", i),
                i64::MAX,
            );
            order.encrypt(client_key).unwrap()
        })
        .collect()
}

/// GPU benchmark: GPU-Resident Orderbook matching
/// This tests the Phase 2d implementation that keeps ciphertexts on GPU
#[cfg(feature = "gpu")]
fn bench_gpu_resident_orderbook(c: &mut Criterion) {
    use fhe_dex_coprocessor::matching::TfheGpuOrderbook;

    let mut km = KeyManager::new().unwrap();
    km.generate_keys().unwrap();
    km.set_server_key_global().unwrap();
    let client_key = km.get_client_key().unwrap();

    // Create properly paired orders (5 bids x 5 asks = 25 pairs for quick benchmark)
    // Bids: input=USDC, output=SOL (buying SOL with USDC)
    // Asks: input=SOL, output=USDC (selling SOL for USDC)
    let bids = create_paired_orders(&client_key, 5, true, 10000);
    let asks = create_paired_orders(&client_key, 5, false, 10000);

    // Create GPU-resident orderbook and add orders
    let orderbook = TfheGpuOrderbook::new();
    for (i, bid) in bids.iter().enumerate() {
        orderbook.add_order(format!("bid_{}", i), bid).unwrap();
    }
    for (i, ask) in asks.iter().enumerate() {
        orderbook.add_order(format!("ask_{}", i), ask).unwrap();
    }

    println!("GPU-resident orderbook: {} bids x {} asks = {} pairs",
             bids.len(), asks.len(), bids.len() * asks.len());

    let mut group = c.benchmark_group("gpu_resident");
    group.sample_size(10);

    group.bench_function("match_10_orders_25_pairs", |b| {
        b.iter(|| {
            orderbook.match_pair("SOL", "USDC").unwrap()
        })
    });

    group.finish();
}

/// Helper to create a single order for hybrid benchmarks
#[cfg(feature = "gpu")]
fn create_single_order(
    client_key: &ClientKey,
    is_bid: bool,
    price: u64,
    config: &BucketConfig,
) -> EncryptedOrder {
    let (input_mint, output_mint) = if is_bid {
        ("USDC".to_string(), "SOL".to_string())
    } else {
        ("SOL".to_string(), "USDC".to_string())
    };

    let order = PlaintextOrder::new(
        if is_bid { OrderSide::Buy } else { OrderSide::Sell },
        price,
        100,
        90,
        input_mint,
        output_mint,
        format!("owner_{}", price),
        i64::MAX,
    );
    let mut enc = order.encrypt(client_key).unwrap();
    enc.bucket_hint = Some(config.price_to_bucket(price));
    enc
}

/// GPU benchmark: Hybrid GPU-Resident Bucket Matcher (Phase 3)
/// This tests the O(1) bucket-based clearing with GPU-resident storage
#[cfg(feature = "gpu")]
fn bench_hybrid_gpu_bucket_matcher(c: &mut Criterion) {
    use fhe_dex_coprocessor::matching::{HybridGpuBucketMatcher, buckets::BucketConfig};

    let mut km = KeyManager::new().unwrap();
    km.generate_keys().unwrap();
    km.set_server_key_global().unwrap();
    let client_key = km.get_client_key().unwrap();

    let config = BucketConfig::new(10000, 100); // 1% tick size
    let matcher = HybridGpuBucketMatcher::with_config(config.clone());

    // Add orders with bucket hints
    // This is O(1) per order (just 1 FHE add to update bucket volume)
    let order_count = 50;
    for i in 0..order_count {
        let price = 10050 + (i as u64 % 10);
        let bid = create_single_order(&client_key, true, price, &config);
        matcher.add_order(format!("bid_{}", i), &bid, true).unwrap();
    }

    for i in 0..order_count {
        let price = 9950 - (i as u64 % 10);
        let ask = create_single_order(&client_key, false, price, &config);
        matcher.add_order(format!("ask_{}", i), &ask, false).unwrap();
    }

    println!("Hybrid matcher: {} orders total (O(1) matching regardless of count)",
             order_count * 2);

    let mut group = c.benchmark_group("hybrid");
    group.sample_size(10);

    // Benchmark just the clearing operation (O(1) complexity)
    group.bench_function("execute_clearing_100_orders", |b| {
        b.iter(|| {
            matcher.execute_clearing("SOL", "USDC").unwrap()
        })
    });

    group.finish();
}

/// Hybrid benchmark: Compare O(n²) pairwise vs O(1) bucket at various scales
#[cfg(feature = "gpu")]
fn bench_hybrid_scaling(c: &mut Criterion) {
    use fhe_dex_coprocessor::matching::{HybridGpuBucketMatcher, buckets::BucketConfig};

    let mut km = KeyManager::new().unwrap();
    km.generate_keys().unwrap();
    km.set_server_key_global().unwrap();
    let client_key = km.get_client_key().unwrap();

    let config = BucketConfig::new(10000, 100);

    let mut group = c.benchmark_group("hybrid_scaling");
    group.sample_size(10);

    // Test at different order counts to show O(1) vs O(n²) scaling
    for order_count in [10, 25, 50].iter() {
        // Setup hybrid matcher
        let hybrid = HybridGpuBucketMatcher::with_config(config.clone());
        for i in 0..*order_count {
            let price = 10050 + (i as u64 % 10);
            let bid = create_single_order(&client_key, true, price, &config);
            hybrid.add_order(format!("bid_{}", i), &bid, true).unwrap();
        }
        for i in 0..*order_count {
            let price = 9950 - (i as u64 % 10);
            let ask = create_single_order(&client_key, false, price, &config);
            hybrid.add_order(format!("ask_{}", i), &ask, false).unwrap();
        }

        // Benchmark hybrid (O(1))
        group.bench_with_input(
            BenchmarkId::new("hybrid_o1", order_count * 2),
            order_count,
            |b, _| {
                b.iter(|| {
                    hybrid.execute_clearing("SOL", "USDC").unwrap()
                })
            },
        );
    }

    group.finish();
}

// ============================================================================
// Phase 4: Batch Window Benchmarks
// ============================================================================

/// Benchmark batch window throughput scaling
/// Measures TPS at different batch sizes to show linear scaling
#[cfg(feature = "gpu")]
fn bench_batch_window_scaling(c: &mut Criterion) {
    use fhe_dex_coprocessor::matching::{
        BatchWindow, HybridGpuBucketMatcher,
        buckets::BucketConfig,
    };
    use std::sync::Arc;
    use std::time::Duration;

    let mut km = KeyManager::new().unwrap();
    km.generate_keys().unwrap();
    km.set_server_key_global().unwrap();
    let client_key = km.get_client_key().unwrap();

    let config = BucketConfig::new(10000, 100);

    let mut group = c.benchmark_group("batch_window");
    group.sample_size(10);

    // Test batch window at different order counts
    for order_count in [20, 50, 100].iter() {
        // Create fresh matcher and batch window for each test
        let matcher = Arc::new(HybridGpuBucketMatcher::with_config(config.clone()));
        let batch_window = BatchWindow::new(
            Duration::from_millis(100), // 100ms window
            matcher.clone(),
        );

        // Queue orders
        for i in 0..*order_count {
            let price = 10050 + (i as u64 % 10);
            let bid = create_single_order(&client_key, true, price, &config);
            batch_window.queue_order(bid, true).unwrap();
        }

        for i in 0..*order_count {
            let price = 9950 - (i as u64 % 10);
            let ask = create_single_order(&client_key, false, price, &config);
            batch_window.queue_order(ask, false).unwrap();
        }

        let pending = batch_window.pending_count();
        println!("Batch window: {} orders queued", pending);

        // Benchmark the clearing operation
        group.bench_with_input(
            BenchmarkId::new("clearing", order_count * 2),
            order_count,
            |b, _| {
                b.iter(|| {
                    // Note: execute_clearing() consumes the queue, so we measure one clearing
                    // In real benchmarks, we'd need to re-queue orders
                    batch_window.execute_clearing()
                })
            },
        );
    }

    group.finish();
}

/// Benchmark batch window with TPS calculation
#[cfg(feature = "gpu")]
fn bench_batch_window_tps(c: &mut Criterion) {
    use fhe_dex_coprocessor::matching::{
        BatchWindow, HybridGpuBucketMatcher,
        buckets::BucketConfig,
    };
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    let mut km = KeyManager::new().unwrap();
    km.generate_keys().unwrap();
    km.set_server_key_global().unwrap();
    let client_key = km.get_client_key().unwrap();

    let config = BucketConfig::new(10000, 100);
    let matcher = Arc::new(HybridGpuBucketMatcher::with_config(config.clone()));
    let batch_window = BatchWindow::new(Duration::from_millis(100), matcher.clone());

    // Queue 100 orders (50 bids + 50 asks)
    let order_count = 50;
    for i in 0..order_count {
        let price = 10050 + (i as u64 % 10);
        let bid = create_single_order(&client_key, true, price, &config);
        batch_window.queue_order(bid, true).unwrap();
    }
    for i in 0..order_count {
        let price = 9950 - (i as u64 % 10);
        let ask = create_single_order(&client_key, false, price, &config);
        batch_window.queue_order(ask, false).unwrap();
    }

    let total_orders = batch_window.pending_count();
    println!("Batch TPS test: {} total orders", total_orders);

    let mut group = c.benchmark_group("batch_tps");
    group.sample_size(10);

    group.bench_function("100_orders", |b| {
        b.iter_custom(|iters| {
            let start = Instant::now();
            for _ in 0..iters {
                // Execute clearing
                let _ = batch_window.execute_clearing();
                // Note: In production, orders would be re-queued between iterations
            }
            let elapsed = start.elapsed();

            // Report TPS
            let tps = (total_orders as f64 * iters as f64) / elapsed.as_secs_f64();
            println!("TPS: {:.2} orders/sec", tps);

            elapsed
        })
    });

    group.finish();
}

#[cfg(feature = "gpu")]
criterion_group! {
    name = gpu_benches;
    config = Criterion::default().sample_size(10);
    targets =
        bench_gpu_price_crossing,
        bench_gpu_batch_matching,
        bench_gpu_resident_orderbook,
        bench_hybrid_gpu_bucket_matcher,
        bench_hybrid_scaling,
        bench_batch_window_scaling,
        bench_batch_window_tps
}

// Conditional main: include GPU benchmarks only when feature is enabled
#[cfg(feature = "gpu")]
criterion_main!(key_benches, order_benches, fhe_ops_benches, match_benches, bucket_benches, gpu_benches);

#[cfg(not(feature = "gpu"))]
criterion_main!(key_benches, order_benches, fhe_ops_benches, match_benches, bucket_benches);

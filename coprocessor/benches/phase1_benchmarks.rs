//! Phase 1 Benchmarks: PBS ArgMin and Bucket Clearing
//!
//! These benchmarks validate the Phase 1 optimization targets:
//! - PBS ArgMin: < 400ms
//! - Full clearing pipeline (200 orders): < 2s
//! - Throughput: 100+ TPS
//!
//! # Running Benchmarks
//!
//! ```bash
//! cargo bench --release -p fhe-dex-coprocessor phase1
//! ```

use criterion::{criterion_group, criterion_main, Criterion, BenchmarkId};

use fhe_dex_coprocessor::encryption::keys::KeyManager;
use fhe_dex_coprocessor::encryption::order::{PlaintextOrder, OrderSide};
use fhe_dex_coprocessor::matching::{
    PbsArgMin, BucketConfig, EncryptedBucketVolumes,
    ParallelBucketMatcher, ClearingEngine, ClearingEngineConfig,
    NUM_BUCKETS,
};

use tfhe::prelude::*;
use tfhe::FheBool;

/// Setup FHE keys (done once per benchmark session)
fn setup_keys() -> KeyManager {
    let mut km = KeyManager::new().unwrap();
    km.generate_keys().unwrap();
    km.set_server_key_global().unwrap();
    km
}

/// Create test orders for benchmarking
fn create_test_orders(
    km: &KeyManager,
    count: usize,
    is_bid: bool,
    base_price: u64,
) -> Vec<fhe_dex_coprocessor::encryption::order::EncryptedOrder> {
    let client_key = km.get_client_key().unwrap();
    (0..count)
        .map(|i| {
            let price = if is_bid {
                base_price + (i as u64 * 10)
            } else {
                base_price - (i as u64 * 10)
            };
            let order = PlaintextOrder::new(
                if is_bid { OrderSide::Buy } else { OrderSide::Sell },
                price,
                100 + (i as u64 * 10),
                90,
                "SOL".to_string(),
                "USDC".to_string(),
                format!("owner_{}", i),
                i64::MAX,
            );
            let mut enc = order.encrypt(&client_key).unwrap();
            let config = BucketConfig::new(base_price, 100);
            enc.bucket_hint = Some(config.price_to_bucket(price));
            enc
        })
        .collect()
}

/// Benchmark PBS ArgMin performance
///
/// Target: < 400ms for 128 flags
fn bench_pbs_argmin(c: &mut Criterion) {
    let km = setup_keys();
    let ck = km.get_client_key().unwrap();

    // Create 128 encrypted boolean flags with TRUE at position 42
    let mut flags = vec![false; NUM_BUCKETS];
    flags[42] = true;
    flags[50] = true;

    let encrypted_flags: Vec<FheBool> = flags
        .iter()
        .map(|&v| FheBool::encrypt(v, &*ck))
        .collect();

    c.bench_function("pbs_argmin_128_flags", |b| {
        b.iter(|| {
            PbsArgMin::find_first_true(&encrypted_flags)
        })
    });
}

/// Benchmark parallel bucket clearing
///
/// Target: < 2s for 200 orders
fn bench_bucket_clearing(c: &mut Criterion) {
    let km = setup_keys();

    let mut group = c.benchmark_group("bucket_clearing");
    group.sample_size(10); // FHE benchmarks are slow

    for order_count in [20, 50, 100].iter() {
        let bids = create_test_orders(&km, *order_count / 2, true, 10050);
        let asks = create_test_orders(&km, *order_count / 2, false, 10000);

        let bid_refs: Vec<_> = bids.iter().collect();
        let ask_refs: Vec<_> = asks.iter().collect();

        let matcher = ParallelBucketMatcher::new(10000, 100);

        group.bench_with_input(
            BenchmarkId::new("orders", order_count),
            &(&bid_refs, &ask_refs),
            |b, (bids, asks)| {
                b.iter(|| {
                    matcher.match_batch(bids, asks).unwrap()
                })
            },
        );
    }

    group.finish();
}

/// Benchmark the full clearing engine
fn bench_clearing_engine(c: &mut Criterion) {
    let km = setup_keys();

    let config = ClearingEngineConfig {
        reference_price: 10000,
        tick_size_bps: 100,
        bucket_clearing_threshold: 10,
        max_batch_size: 200,
        use_encrypted_bucket_selection: false,
    };

    let engine = ClearingEngine::with_config(config);

    let mut group = c.benchmark_group("clearing_engine");
    group.sample_size(10);

    for order_count in [20, 50].iter() {
        let bids = create_test_orders(&km, *order_count / 2, true, 10050);
        let asks = create_test_orders(&km, *order_count / 2, false, 10000);

        let bid_refs: Vec<_> = bids.iter().collect();
        let ask_refs: Vec<_> = asks.iter().collect();

        group.bench_with_input(
            BenchmarkId::new("orders", order_count),
            &(&bid_refs, &ask_refs),
            |b, (bids, asks)| {
                b.iter(|| {
                    engine.clear_batch(bids, asks).unwrap()
                })
            },
        );
    }

    group.finish();
}

/// Benchmark volume aggregation (part of clearing)
fn bench_volume_aggregation(c: &mut Criterion) {
    let km = setup_keys();

    let bids = create_test_orders(&km, 50, true, 10050);
    let asks = create_test_orders(&km, 50, false, 10000);

    let bid_refs: Vec<_> = bids.iter().collect();
    let ask_refs: Vec<_> = asks.iter().collect();

    let config = BucketConfig::new(10000, 100);

    c.bench_function("volume_aggregation_100_orders", |b| {
        b.iter(|| {
            EncryptedBucketVolumes::from_orders(&bid_refs, &ask_refs, config.clone())
        })
    });
}

criterion_group! {
    name = phase1_benches;
    config = Criterion::default()
        .sample_size(10)
        .measurement_time(std::time::Duration::from_secs(60));
    targets =
        bench_pbs_argmin,
        bench_bucket_clearing,
        bench_clearing_engine,
        bench_volume_aggregation
}

criterion_main!(phase1_benches);

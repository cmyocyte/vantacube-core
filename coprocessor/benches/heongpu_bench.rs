//! HEonGPU Benchmarks
//!
//! Benchmarks for HEonGPU-accelerated FHE operations.
//!
//! # Benchmark Groups
//!
//! - `heongpu_init`: Library initialization
//! - `heongpu_keygen`: Key generation
//! - `heongpu_encrypt`: Encryption operations
//! - `heongpu_ops`: Arithmetic operations (single and batched)
//! - `heongpu_comparison`: Comparison operations
//! - `heongpu_matcher`: Bucket matcher clearing
//!
//! Run all: cargo bench --features heongpu --bench heongpu_bench
//! Run specific: cargo bench --features heongpu --bench heongpu_bench -- batch

#[cfg(feature = "heongpu")]
mod heongpu_benchmarks {
    use criterion::{criterion_group, criterion_main, Criterion, BenchmarkId, Throughput};
    use std::sync::Arc;

    use fhe_dex_coprocessor::heongpu::{
        self,
        BfvContext, BfvParams, KeyPair, SecretKey, PublicKey, RelinKey,
        EncryptedInt, EncryptedBool, BatchedOperator, BfvOperator, ComparisonOperator,
        HEonGpuBucketMatcher, BucketConfig,
        PlaintextOrder, OrderSide,
        ObliviousOps,
    };

    /// Benchmark state with pre-initialized keys
    struct BenchState {
        ctx: Arc<BfvContext>,
        secret_key: Arc<SecretKey>,
        public_key: Arc<PublicKey>,
        relin_key: Arc<RelinKey>,
        // Pre-encrypted values
        enc_values: Vec<EncryptedInt>,
    }

    impl BenchState {
        fn new() -> Option<Self> {
            // Initialize HEonGPU
            if heongpu::init().is_err() {
                eprintln!("HEonGPU not available, skipping benchmarks");
                return None;
            }

            if !heongpu::is_available() {
                eprintln!("HEonGPU not available after init");
                return None;
            }

            // Create context with default BFV parameters
            let params = BfvParams::default();
            let ctx = match BfvContext::new(params) {
                Ok(ctx) => Arc::new(ctx),
                Err(e) => {
                    eprintln!("Failed to create context: {:?}", e);
                    return None;
                }
            };

            // Generate keys
            let key_pair = match KeyPair::generate(ctx.clone()) {
                Ok(kp) => kp,
                Err(e) => {
                    eprintln!("Failed to generate keys: {:?}", e);
                    return None;
                }
            };

            let secret_key = Arc::new(key_pair.secret_key);
            let public_key = Arc::new(key_pair.public_key);
            let relin_key = Arc::new(key_pair.relin_key);

            // Pre-encrypt some values for benchmarks
            let mut enc_values = Vec::with_capacity(128);
            for i in 0..128 {
                match EncryptedInt::encrypt_single(&public_key, i as u64 * 100) {
                    Ok(enc) => enc_values.push(enc),
                    Err(e) => {
                        eprintln!("Failed to encrypt value: {:?}", e);
                        return None;
                    }
                }
            }

            Some(Self {
                ctx,
                secret_key,
                public_key,
                relin_key,
                enc_values,
            })
        }
    }

    /// Benchmark HEonGPU initialization
    fn bench_init(c: &mut Criterion) {
        c.bench_function("heongpu_init", |b| {
            b.iter(|| {
                // Note: init() is idempotent, measures overhead of checking
                let _ = heongpu::init();
            })
        });
    }

    /// Benchmark key generation
    fn bench_keygen(c: &mut Criterion) {
        let _ = heongpu::init();
        if !heongpu::is_available() {
            return;
        }

        let params = BfvParams::default();
        let ctx = match BfvContext::new(params) {
            Ok(ctx) => Arc::new(ctx),
            Err(_) => return,
        };

        let mut group = c.benchmark_group("heongpu_keygen");
        group.sample_size(10); // Key generation is slow

        group.bench_function("secret_key", |b| {
            b.iter(|| {
                let _ = SecretKey::generate(ctx.clone());
            })
        });

        // Need secret key for other key generation
        let sk = SecretKey::generate(ctx.clone()).unwrap();

        group.bench_function("public_key", |b| {
            b.iter(|| {
                let _ = PublicKey::from_secret(&sk);
            })
        });

        group.bench_function("relin_key", |b| {
            b.iter(|| {
                let _ = RelinKey::from_secret(&sk);
            })
        });

        group.bench_function("full_keypair", |b| {
            b.iter(|| {
                let _ = KeyPair::generate(ctx.clone());
            })
        });

        group.finish();
    }

    /// Benchmark encryption operations
    fn bench_encryption(c: &mut Criterion) {
        let state = match BenchState::new() {
            Some(s) => s,
            None => return,
        };

        let mut group = c.benchmark_group("heongpu_encrypt");

        group.bench_function("single_u64", |b| {
            b.iter(|| {
                let _ = EncryptedInt::encrypt_single(&state.public_key, 12345);
            })
        });

        group.bench_function("decrypt_u64", |b| {
            b.iter(|| {
                let _ = state.enc_values[0].decrypt_single(&state.secret_key);
            })
        });

        group.finish();
    }

    /// Benchmark single arithmetic operations
    fn bench_single_ops(c: &mut Criterion) {
        let state = match BenchState::new() {
            Some(s) => s,
            None => return,
        };

        let operator = BfvOperator::with_relin_key(
            state.ctx.clone(),
            state.relin_key.clone(),
        );

        let mut group = c.benchmark_group("heongpu_single_ops");

        group.bench_function("add", |b| {
            b.iter(|| {
                let _ = operator.add(&state.enc_values[0], &state.enc_values[1]);
            })
        });

        group.bench_function("sub", |b| {
            b.iter(|| {
                let _ = operator.sub(&state.enc_values[0], &state.enc_values[1]);
            })
        });

        group.bench_function("mul", |b| {
            b.iter(|| {
                let _ = operator.mul(&state.enc_values[0], &state.enc_values[1]);
            })
        });

        group.bench_function("negate", |b| {
            b.iter(|| {
                let _ = operator.negate(&state.enc_values[0]);
            })
        });

        group.finish();
    }

    /// Benchmark batched operations - THE KEY PERFORMANCE METRIC
    fn bench_batched_ops(c: &mut Criterion) {
        let state = match BenchState::new() {
            Some(s) => s,
            None => return,
        };

        let mut group = c.benchmark_group("heongpu_batched_ops");

        for num_streams in [4, 8, 16] {
            let operator = match BatchedOperator::with_relin_key(
                state.ctx.clone(),
                state.relin_key.clone(),
                num_streams,
            ) {
                Ok(op) => op,
                Err(_) => continue,
            };

            // Benchmark batch addition at different sizes
            for batch_size in [16, 32, 64, 128] {
                if batch_size > state.enc_values.len() {
                    continue;
                }

                let pairs: Vec<_> = (0..batch_size / 2)
                    .map(|i| (&state.enc_values[i * 2], &state.enc_values[i * 2 + 1]))
                    .collect();

                group.throughput(Throughput::Elements(pairs.len() as u64));
                group.bench_with_input(
                    BenchmarkId::new(
                        format!("add_batch_{}streams", num_streams),
                        batch_size,
                    ),
                    &pairs,
                    |b, pairs| {
                        b.iter(|| {
                            // Use black_box to prevent optimization and check for errors
                            let result = operator.add_batch(pairs).expect("add_batch failed");
                            criterion::black_box(result)
                        })
                    },
                );
            }

            // Benchmark prefix sum (critical for bucket matching)
            for size in [32, 64, 128] {
                if size > state.enc_values.len() {
                    continue;
                }

                let values = &state.enc_values[..size];
                group.bench_with_input(
                    BenchmarkId::new(
                        format!("prefix_sum_{}streams", num_streams),
                        size,
                    ),
                    &values,
                    |b, values| {
                        b.iter(|| {
                            let _ = operator.prefix_sum(values);
                        })
                    },
                );
            }
        }

        group.finish();
    }

    /// Benchmark comparison operations
    fn bench_comparison(c: &mut Criterion) {
        let state = match BenchState::new() {
            Some(s) => s,
            None => return,
        };

        let comparator = match ComparisonOperator::new(
            state.ctx.clone(),
            state.relin_key.clone(),
            8,
        ) {
            Ok(cmp) => cmp,
            Err(_) => return,
        };

        let mut group = c.benchmark_group("heongpu_comparison");

        group.bench_function("ge_single", |b| {
            b.iter(|| {
                let _ = comparator.ge(&state.enc_values[0], &state.enc_values[1]);
            })
        });

        group.bench_function("min_single", |b| {
            b.iter(|| {
                let _ = comparator.min(&state.enc_values[0], &state.enc_values[1]);
            })
        });

        // Batch comparison
        for batch_size in [16, 32, 64, 128] {
            if batch_size > state.enc_values.len() {
                continue;
            }

            let pairs: Vec<_> = (0..batch_size / 2)
                .map(|i| (&state.enc_values[i * 2], &state.enc_values[i * 2 + 1]))
                .collect();

            group.throughput(Throughput::Elements(pairs.len() as u64));
            group.bench_with_input(
                BenchmarkId::new("ge_batch", batch_size),
                &pairs,
                |b, pairs| {
                    b.iter(|| {
                        let _ = comparator.ge_batch(pairs);
                    })
                },
            );
        }

        group.finish();
    }

    /// Benchmark full clearing operation
    fn bench_clearing(c: &mut Criterion) {
        let state = match BenchState::new() {
            Some(s) => s,
            None => return,
        };

        let _config = BucketConfig::new(10000, 100);

        let mut group = c.benchmark_group("heongpu_clearing");
        group.sample_size(10); // Full clearing is expensive

        for num_orders in [10, 50, 100] {
            // Create matcher
            let mut matcher = match HEonGpuBucketMatcher::new(
                state.ctx.clone(),
                state.public_key.clone(),
                state.relin_key.clone(),
                10000,
                100,
                8,
            ) {
                Ok(m) => m,
                Err(_) => continue,
            };

            // Add orders
            for i in 0..num_orders {
                let price = 9500 + (i as u64 * 10);
                let order = PlaintextOrder::new(
                    if i % 2 == 0 { OrderSide::Buy } else { OrderSide::Sell },
                    price,
                    100,
                    90,
                    "SOL".to_string(),
                    "USDC".to_string(),
                    format!("user{}", i),
                    i64::MAX,
                );

                let enc_order = match order.encrypt(&state.public_key, 9000, 11000) {
                    Ok(o) => o,
                    Err(_) => continue,
                };

                let _ = matcher.add_order(format!("order{}", i), enc_order);
            }

            group.throughput(Throughput::Elements(num_orders as u64));
            group.bench_with_input(
                BenchmarkId::new("full_clearing", num_orders),
                &(),
                |b, _| {
                    b.iter(|| {
                        let _ = matcher.execute_clearing("SOL", "USDC");
                    })
                },
            );
        }

        group.finish();
    }

    /// Benchmark BSGS comparison (degree 40) vs Chebyshev (degree 6)
    fn bench_bsgs(c: &mut Criterion) {
        let state = match BenchState::new() {
            Some(s) => s,
            None => return,
        };

        // Use comparison context for BSGS (needs depth 5)
        let comp_params = BfvParams::for_comparison();
        let comp_ctx = match BfvContext::new(comp_params) {
            Ok(ctx) => Arc::new(ctx),
            Err(_) => return,
        };
        let comp_keys = match KeyPair::generate(comp_ctx.clone()) {
            Ok(kp) => kp,
            Err(_) => return,
        };
        let comp_relin = Arc::new(comp_keys.relin_key);
        let comp_pk = comp_keys.public_key;

        let comparator = match ComparisonOperator::new(comp_ctx.clone(), comp_relin, 8) {
            Ok(cmp) => cmp,
            Err(_) => return,
        };

        let a = EncryptedInt::encrypt_single(&comp_pk, 50).unwrap();
        let b = EncryptedInt::encrypt_single(&comp_pk, 30).unwrap();

        let mut group = c.benchmark_group("heongpu_bsgs");
        group.sample_size(10);

        group.bench_function("ge_bsgs_single", |bench| {
            bench.iter(|| {
                let _ = comparator.ge_bsgs(&a, &b);
            })
        });

        group.bench_function("ge_chebyshev_single", |bench| {
            bench.iter(|| {
                let _ = comparator.ge_chebyshev(&a, &b);
            })
        });

        group.finish();
    }

    /// Benchmark SIMD matching pipeline
    fn bench_simd_matching(c: &mut Criterion) {
        use fhe_dex_coprocessor::heongpu::{
            EncryptedLevelLookup, EncryptedObliviousMatch, GaloisKey,
        };
        use fhe_dex_coprocessor::heongpu::resting_book::RestingBookConfig;

        let _ = heongpu::init();
        if !heongpu::is_available() { return; }

        // Use comparison context
        let params = BfvParams::for_comparison();
        let ctx = match BfvContext::new(params) {
            Ok(ctx) => Arc::new(ctx),
            Err(_) => return,
        };
        let keys = match KeyPair::generate(ctx.clone()) {
            Ok(kp) => kp,
            Err(_) => return,
        };
        let relin = Arc::new(keys.relin_key);
        let galois = Arc::new(keys.galois_key);
        let pk = keys.public_key;

        for num_levels in [16, 64, 128] {
            let config = RestingBookConfig {
                max_levels: num_levels,
                max_depth: 8,
                ..Default::default()
            };

            let lookup = match EncryptedLevelLookup::new(
                ctx.clone(), relin.clone(), galois.clone(), config.clone(), 8,
            ) {
                Ok(l) => l,
                Err(_) => continue,
            };

            // Prepare SIMD-packed data
            let mut prices = vec![0u64; num_levels];
            let mut volumes = vec![0u64; num_levels];
            let mut active = vec![0u64; num_levels];
            for i in 0..num_levels.min(16) {
                prices[i] = 10 + (i as u64 % 4); // prices 10-13
                volumes[i] = 50;
                active[i] = 1;
            }

            let prices_enc = match EncryptedInt::encrypt(&pk, &prices) {
                Ok(e) => e,
                Err(_) => continue,
            };
            let volumes_enc = match EncryptedInt::encrypt(&pk, &volumes) {
                Ok(e) => e,
                Err(_) => continue,
            };
            let active_enc = match EncryptedInt::encrypt(&pk, &active) {
                Ok(e) => e,
                Err(_) => continue,
            };
            let target = match EncryptedInt::encrypt_single(&pk, 12) {
                Ok(e) => e,
                Err(_) => continue,
            };

            let mut group = c.benchmark_group(format!("simd_matching_{}", num_levels));
            group.sample_size(10);

            group.bench_function("broadcast", |bench| {
                bench.iter(|| {
                    let _ = lookup.broadcast(&target);
                })
            });

            group.bench_function("crossing_lookup", |bench| {
                bench.iter(|| {
                    let _ = lookup.lookup_crossing(&prices_enc, &active_enc, &target, true);
                })
            });

            // Volume extract (crossing_flags × volumes)
            let crossing = lookup.lookup_crossing(&prices_enc, &active_enc, &target, true)
                .unwrap();
            group.bench_function("volume_extract", |bench| {
                bench.iter(|| {
                    let _ = lookup.extract_crossing_volumes(&crossing, &volumes_enc);
                })
            });

            // Reduce sum (rotate-and-add across SIMD slots)
            let eligible = lookup.extract_crossing_volumes(&crossing, &volumes_enc)
                .unwrap();
            group.bench_function("reduce_sum", |bench| {
                bench.iter(|| {
                    let _ = lookup.simd_reduce_sum(&eligible);
                })
            });

            // Full pipeline via EncryptedObliviousMatch
            let matcher = match EncryptedObliviousMatch::new(
                ctx.clone(), relin.clone(), galois.clone(), config.clone(), 8,
            ) {
                Ok(m) => m,
                Err(_) => { group.finish(); continue; },
            };

            group.bench_function("full_match", |bench| {
                bench.iter(|| {
                    let _ = matcher.match_incoming(
                        &prices_enc, &volumes_enc, &active_enc, &target, true,
                    );
                })
            });

            group.finish();
        }
    }

    /// Benchmark individual encrypted ops (ge, le, min, select, sub, and, zero)
    fn bench_encrypted_ops(c: &mut Criterion) {
        use fhe_dex_coprocessor::heongpu::{EncryptedOps, GaloisKey};

        let _ = heongpu::init();
        if !heongpu::is_available() { return; }

        let params = BfvParams::for_comparison();
        let ctx = match BfvContext::new(params) {
            Ok(ctx) => Arc::new(ctx),
            Err(_) => return,
        };
        let keys = match KeyPair::generate(ctx.clone()) {
            Ok(kp) => kp,
            Err(_) => return,
        };
        let relin = Arc::new(keys.relin_key);
        let galois = Arc::new(keys.galois_key);
        let pk = keys.public_key;

        let ops = match EncryptedOps::new(
            ctx.clone(), relin, galois, &pk, 8,
        ) {
            Ok(o) => o,
            Err(_) => return,
        };

        let a = EncryptedInt::encrypt_single(&pk, 50).unwrap();
        let b = EncryptedInt::encrypt_single(&pk, 40).unwrap();
        let enc_true = make_enc_bool(&pk, 1);
        let enc_false = make_enc_bool(&pk, 0);

        let mut group = c.benchmark_group("heongpu_encrypted_ops");
        group.sample_size(10);

        group.bench_function("ge", |bench| bench.iter(|| { let _ = ops.ge(&a, &b); }));
        group.bench_function("le", |bench| bench.iter(|| { let _ = ops.le(&a, &b); }));
        group.bench_function("min", |bench| bench.iter(|| { let _ = ops.min(&a, &b); }));
        group.bench_function("sub", |bench| bench.iter(|| { let _ = ops.sub(&a, &b); }));
        group.bench_function("and", |bench| bench.iter(|| { let _ = ops.and(&enc_true, &enc_true); }));
        group.bench_function("zero", |bench| bench.iter(|| { let _ = ops.zero(); }));
        group.bench_function("select", |bench| {
            bench.iter(|| { let _ = ops.select(&enc_true, &a, &b); })
        });

        group.finish();
    }

    /// Benchmark BSGS vs Chebyshev at multiple difference values
    fn bench_bsgs_comparison_matrix(c: &mut Criterion) {
        let _ = heongpu::init();
        if !heongpu::is_available() { return; }

        let params = BfvParams::for_comparison();
        let ctx = match BfvContext::new(params) {
            Ok(ctx) => Arc::new(ctx),
            Err(_) => return,
        };
        let keys = match KeyPair::generate(ctx.clone()) {
            Ok(kp) => kp,
            Err(_) => return,
        };
        let relin = Arc::new(keys.relin_key);
        let pk = keys.public_key;

        let comparator = match ComparisonOperator::new(ctx.clone(), relin, 8) {
            Ok(cmp) => cmp,
            Err(_) => return,
        };

        let mut group = c.benchmark_group("heongpu_bsgs_matrix");
        group.sample_size(10);

        for &diff in &[1u64, 5, 10, 15, 20] {
            let a = EncryptedInt::encrypt_single(&pk, 100 + diff).unwrap();
            let b = EncryptedInt::encrypt_single(&pk, 100).unwrap();

            group.bench_with_input(
                BenchmarkId::new("ge_bsgs", diff),
                &diff,
                |bench, _| bench.iter(|| { let _ = comparator.ge_bsgs(&a, &b); }),
            );

            group.bench_with_input(
                BenchmarkId::new("ge_chebyshev", diff),
                &diff,
                |bench, _| bench.iter(|| { let _ = comparator.ge_chebyshev(&a, &b); }),
            );
        }

        group.finish();
    }

    /// Helper to create EncryptedBool from a u64 value
    pub fn make_enc_bool(pk: &PublicKey, val: u64) -> EncryptedBool {
        EncryptedBool::from_encrypted_int(
            EncryptedInt::encrypt_single(pk, val).unwrap()
        )
    }

    criterion_group!(
        name = heongpu_benches;
        config = Criterion::default()
            .sample_size(20)
            .measurement_time(std::time::Duration::from_secs(10));
        targets =
            bench_init,
            bench_keygen,
            bench_encryption,
            bench_single_ops,
            bench_batched_ops,
            bench_comparison,
            bench_clearing,
            bench_bsgs,
            bench_simd_matching,
            bench_encrypted_ops,
            bench_bsgs_comparison_matrix
    );

    criterion_main!(heongpu_benches);
}

#[cfg(not(feature = "heongpu"))]
fn main() {
    eprintln!("HEonGPU benchmarks require --features heongpu");
    eprintln!("Run with: cargo bench --features heongpu --bench heongpu_bench");
}

#[cfg(feature = "heongpu")]
fn main() {
    heongpu_benchmarks::heongpu_benches();
}

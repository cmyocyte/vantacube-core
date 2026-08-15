use std::sync::Arc;

#[cfg(feature = "heongpu")]
fn main() {
    use fhe_dex_coprocessor::heongpu::{
        self, BfvContext, BfvParams, KeyPair,
        ComparisonOperator,
        simd_buckets::SimdBucketVolumes,
    };

    println!("=== Testing 512 buckets directly ===");

    if let Err(e) = heongpu::init() {
        eprintln!("FAIL: init: {:?}", e);
        std::process::exit(1);
    }
    println!("GPU initialized");

    let params = BfvParams::for_comparison();
    let ctx = Arc::new(BfvContext::new(params).expect("ctx"));
    let slot_count = ctx.params().poly_modulus_degree / 2;
    println!("slot_count={}, chain_depth={}", slot_count, ctx.chain_depth());

    let KeyPair { secret_key, public_key, relin_key, galois_key } =
        KeyPair::generate(ctx.clone()).expect("keygen");
    let public_key = Arc::new(public_key);
    let relin_key = Arc::new(relin_key);
    let galois_key = Arc::new(galois_key);
    println!("Keys generated");

    let comparator = ComparisonOperator::new(ctx.clone(), relin_key.clone(), 8)
        .expect("comparator");

    // Test 512 directly — no prior iterations
    let num_buckets = 512;
    println!("\nCreating SimdBucketVolumes with {} buckets...", num_buckets);
    let mut volumes = SimdBucketVolumes::new_with_num_buckets(
        ctx.clone(), &public_key, relin_key.clone(), galois_key.clone(), num_buckets,
    ).expect("init volumes");
    println!("Created OK");

    // Add 5 orders per side (small volumes, cumulative <= 5)
    let center = num_buckets / 2;
    for i in 0..5usize {
        let bucket = center - 10 + i;
        volumes.add_order(bucket, 1, true, &public_key).expect("add bid");
        println!("  Added bid at bucket {}", bucket);
    }
    for i in 0..5usize {
        let bucket = center + i;
        volumes.add_order(bucket, 1, false, &public_key).expect("add ask");
        println!("  Added ask at bucket {}", bucket);
    }

    println!("\nTrying deep_clone on bid_volumes...");
    match volumes.bid_volumes.deep_clone() {
        Ok(cloned) => {
            println!("  deep_clone OK");
            println!("  Trying prefix_sum...");
            match volumes.simd_prefix_sum(&cloned) {
                Ok(_) => println!("  prefix_sum OK"),
                Err(e) => println!("  prefix_sum FAILED: {:?}", e),
            }
        }
        Err(e) => println!("  deep_clone FAILED: {:?}", e),
    }

    println!("\nTrying execute_clearing...");
    match volumes.execute_clearing(&comparator, None) {
        Ok(result) => {
            println!("  execute_clearing OK");
            let dec = volumes.decrypt_clearing(&result, &secret_key).expect("decrypt");
            println!("  clearing_bucket: {}, has_clearing: {}, matched_vol: {}",
                dec.clearing_bucket, dec.has_clearing, dec.matched_volume);
        }
        Err(e) => println!("  execute_clearing FAILED: {:?}", e),
    }
}

#[cfg(not(feature = "heongpu"))]
fn main() {
    eprintln!("Needs heongpu feature");
}

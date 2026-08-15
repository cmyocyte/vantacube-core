//! Debug test to trace clearing bucket computation
//!
//! Run with: cargo run --features heongpu --release --bin debug_clearing

use std::sync::Arc;

#[cfg(feature = "heongpu")]
fn main() {
    use fhe_dex_coprocessor::heongpu::{
        self, BfvContext, BfvParams, KeyPair, EncryptedInt,
        ComparisonOperator, BatchedOperator,
        matcher::{HEonGpuBucketVolumes, BucketConfig, DEFAULT_NUM_BUCKETS},
    };

    println!("=== Debug Clearing Bucket Computation ===\n");

    // Initialize
    if let Err(e) = heongpu::init() {
        eprintln!("Failed to initialize: {:?}", e);
        return;
    }

    let params = BfvParams::default();
    let ctx = Arc::new(BfvContext::new(params).unwrap());
    let KeyPair { secret_key, public_key, relin_key, galois_key: _ } =
        KeyPair::generate(ctx.clone()).unwrap();
    let public_key = Arc::new(public_key);
    let relin_key = Arc::new(relin_key);

    let operator = BatchedOperator::with_relin_key(ctx.clone(), relin_key.clone(), 8).unwrap();
    let comparator = ComparisonOperator::new(ctx.clone(), relin_key.clone(), 8).unwrap();

    // Create simple test case with known volumes
    let config = BucketConfig::new(100_000, 100);
    let mut volumes = HEonGpuBucketVolumes::new(ctx.clone(), &public_key, config.clone()).unwrap();

    // Add ONE bid at bucket 50 with volume 1000
    println!("Adding bid: bucket=50, volume=1000");
    let bid_volume = EncryptedInt::encrypt(&public_key, &[1000]).unwrap();
    volumes.add_bid_volume(50, &bid_volume, &operator).unwrap();

    // Add ONE ask at bucket 70 with volume 500
    println!("Adding ask: bucket=70, volume=500");
    let ask_volume = EncryptedInt::encrypt(&public_key, &[500]).unwrap();
    volumes.add_ask_volume(70, &ask_volume, &operator).unwrap();

    println!("\nExpected pattern:");
    println!("  - cum_bids[0..49] = 0");
    println!("  - cum_bids[50..127] = 1000");
    println!("  - cum_asks[0..69] = 500");
    println!("  - cum_asks[70..127] = 500 (at 70), then 0");
    println!("  - Crossing should be at bucket 50 (first bucket where 1000 >= 500)");

    // Get cumulative volumes — decrypt immediately to release mutable borrow
    let sample_idxs = [0, 25, 49, 50, 51, 69, 70, 71, 100, 127];

    println!("\n=== Cumulative Bids (prefix sum) ===");
    let cum_bid_vals: Vec<(usize, u64)> = {
        let cum = volumes.get_cumulative_bids(&operator).unwrap();
        sample_idxs.iter()
            .map(|&i| (i, cum[i].decrypt_single(&secret_key).unwrap()))
            .collect()
    };
    for &(i, val) in &cum_bid_vals {
        println!("  cum_bids[{}] = {}", i, val);
    }

    println!("\n=== Cumulative Asks (suffix sum) ===");
    let cum_ask_vals: Vec<(usize, u64)> = {
        let cum = volumes.get_cumulative_asks(&operator).unwrap();
        sample_idxs.iter()
            .map(|&i| (i, cum[i].decrypt_single(&secret_key).unwrap()))
            .collect()
    };
    for &(i, val) in &cum_ask_vals {
        println!("  cum_asks[{}] = {}", i, val);
    }

    // Compute comparisons manually
    println!("\n=== Comparison at key buckets ===");
    let p = 786433u64;
    let half_p = p / 2;

    for (&(i, bid), &(_, ask)) in cum_bid_vals.iter().zip(cum_ask_vals.iter()) {

        // Manual comparison: bid >= ask
        // diff = bid - ask (mod p)
        let diff = if bid >= ask {
            bid - ask
        } else {
            p - (ask - bid)
        };
        let comparison = diff < half_p;

        println!("  bucket[{}]: bid={}, ask={}, diff={}, bid>=ask? {}",
                 i, bid, ask, diff, comparison);
    }

    // Now run the actual clearing
    println!("\n=== Running find_clearing_bucket ===");
    let result = volumes.find_clearing_bucket(&operator, &comparator).unwrap();

    // Decrypt result
    let decrypted = result.decrypt(&secret_key).unwrap();

    println!("  Clearing bucket: {}", decrypted.clearing_bucket);
    println!("  Clearing price: {}", decrypted.clearing_price);
    println!("  Matched volume: {}", decrypted.matched_volume);
    println!("  Is valid: {}", decrypted.is_valid);

    // Count crossing flags
    let true_count = decrypted.crossing_flags.iter().filter(|&&f| f).count();
    println!("  Crossing flags true: {}/{}", true_count, DEFAULT_NUM_BUCKETS);

    // Show first few crossing flags
    println!("\n=== Crossing flags (first 20) ===");
    for i in 0..20.min(decrypted.crossing_flags.len()) {
        print!("{}", if decrypted.crossing_flags[i] { "1" } else { "0" });
    }
    println!();

    // Show crossing flags around expected transition
    println!("\n=== Crossing flags around bucket 50 ===");
    for i in 45..55.min(decrypted.crossing_flags.len()) {
        print!("{}:{} ", i, if decrypted.crossing_flags[i] { "T" } else { "F" });
    }
    println!();

    println!("\n=== Debug Complete ===");
}

#[cfg(not(feature = "heongpu"))]
fn main() {
    println!("This test requires the 'heongpu' feature.");
}

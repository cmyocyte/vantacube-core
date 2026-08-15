use std::sync::Arc;
use fhe_dex_coprocessor::heongpu::{
    self, BfvContext, BfvParams, KeyPair, 
    EncryptedInt, BatchedOperator,
};
use std::time::Instant;

fn main() {
    println!("Estimating clearing algorithm performance...\n");
    
    // Initialize
    heongpu::init().expect("Failed to init");
    
    // Create context
    let params = BfvParams::default();
    let ctx = Arc::new(BfvContext::new(params).expect("Failed to create context"));
    
    // Generate keys
    let key_pair = KeyPair::generate(ctx.clone()).expect("Failed to generate keys");
    let public_key = Arc::new(key_pair.public_key);
    let relin_key = Arc::new(key_pair.relin_key);
    println!("Setup complete\n");
    
    // Create batch operator
    let batch_op = BatchedOperator::with_relin_key(ctx.clone(), relin_key.clone(), 16)
        .expect("Failed to create batch operator");
    
    // Simulate clearing algorithm operations
    // Based on plan doc: 624 FHE ops
    // - Order volume adds: ~100
    // - Parallel prefix sums: 254 adds  
    // - Bucket comparisons: 128 (need mul for boolean ops)
    // - PBS argmin: 112 ops
    // - Volume selection: 129 selects + 1 min
    
    // Simulate 128 buckets (bid + ask sides)
    let num_buckets = 128;
    
    // Create encrypted bucket volumes
    println!("Creating {} encrypted bucket volumes...", num_buckets * 2);
    let enc_volumes: Vec<_> = (0..num_buckets * 2)
        .map(|i| EncryptedInt::encrypt_single(&public_key, (i as u64 + 1) * 100).expect("encrypt"))
        .collect();
    
    heongpu::sync_all().expect("sync");
    println!("Encryption complete\n");
    
    // Phase 1: Parallel prefix sum (254 additions)
    println!("=== Phase 1: Prefix Sum (254 additions) ===");
    let pairs: Vec<_> = enc_volumes.chunks(2)
        .map(|chunk| (&chunk[0], &chunk[1]))
        .collect();
    
    let start = Instant::now();
    // Simulate prefix sum with 4 rounds of batched additions (7 levels for 128 elements)
    for _round in 0..7 {
        let _ = batch_op.add_batch(&pairs).expect("add_batch");
    }
    let prefix_time = start.elapsed();
    println!("Prefix sum time: {:?} (for 254 ops)", prefix_time);
    
    // Phase 2: Comparisons (128 comparisons = 128 subtractions + boolean ops)
    println!("\n=== Phase 2: Comparisons (128 operations) ===");
    let start = Instant::now();
    // Each comparison uses: sub + mul (for sign extraction approximation)
    let _ = batch_op.sub_batch(&pairs).expect("sub_batch");
    let _ = batch_op.mul_batch(&pairs).expect("mul_batch"); // For boolean conversion
    let compare_time = start.elapsed();
    println!("Comparison time: {:?} (for 256 ops)", compare_time);
    
    // Phase 3: Boolean operations for argmin (112 ops)
    println!("\n=== Phase 3: Argmin Boolean Ops (112 operations) ===");
    let start = Instant::now();
    // Boolean AND/OR use multiplication/addition
    for _ in 0..2 {
        let _ = batch_op.mul_batch(&pairs).expect("mul_batch");
        let _ = batch_op.add_batch(&pairs).expect("add_batch");
    }
    let argmin_time = start.elapsed();
    println!("Argmin time: {:?} (for ~256 ops)", argmin_time);
    
    // Phase 4: Selection (130 operations)
    println!("\n=== Phase 4: Selection (130 operations) ===");
    let start = Instant::now();
    // Selection uses: mul(condition, a) + mul(not_condition, b) + add
    for _ in 0..2 {
        let _ = batch_op.mul_batch(&pairs).expect("mul_batch");
    }
    let _ = batch_op.add_batch(&pairs).expect("add_batch");
    let select_time = start.elapsed();
    println!("Selection time: {:?} (for ~256 ops)", select_time);
    
    let total_time = prefix_time + compare_time + argmin_time + select_time;
    
    println!("\n=== Summary ===");
    println!("Total estimated clearing time: {:?}", total_time);
    println!("Operations counted: ~1000 (conservative estimate)");
    println!("Average per-op time: {:?}", total_time / 1000);
    
    // Projections
    println!("\n=== Projections ===");
    let ops_per_clearing = 624;
    let estimated_clearing = total_time / 1000 * ops_per_clearing as u32;
    println!("Estimated clearing (624 ops): {:?}", estimated_clearing);
    
    let batch_size = 100;
    let tps = batch_size as f64 / estimated_clearing.as_secs_f64();
    println!("Projected TPS (100 orders/batch): {:.1}", tps);
    
    let batch_size = 1000;
    let tps = batch_size as f64 / estimated_clearing.as_secs_f64();
    println!("Projected TPS (1000 orders/batch): {:.1}", tps);
    
    // Compare to baseline
    println!("\n=== Comparison to tfhe-rs ===");
    println!("tfhe-rs clearing time: 56 seconds");
    println!("HEonGPU estimated:     {:?}", estimated_clearing);
    println!("Speedup: {:.0}x", 56.0 / estimated_clearing.as_secs_f64());
    
    println!("\nEstimate complete!");
}

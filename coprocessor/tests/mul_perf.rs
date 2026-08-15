use std::sync::Arc;
use fhe_dex_coprocessor::heongpu::{
    self, BfvContext, BfvParams, KeyPair, 
    EncryptedInt, BatchedOperator, BfvOperator,
};
use std::time::Instant;

fn main() {
    println!("Testing HEonGPU MULTIPLICATION batch operations...\n");
    
    // Initialize
    heongpu::init().expect("Failed to init");
    println!("HEonGPU initialized");
    
    // Create context
    let params = BfvParams::default();
    let ctx = Arc::new(BfvContext::new(params).expect("Failed to create context"));
    println!("Context created");
    
    // Generate keys
    let key_pair = KeyPair::generate(ctx.clone()).expect("Failed to generate keys");
    let public_key = Arc::new(key_pair.public_key);
    let _secret_key = Arc::new(key_pair.secret_key);
    let relin_key = Arc::new(key_pair.relin_key);
    println!("Keys generated");
    
    // Encrypt test values (64 values)
    let enc_values: Vec<_> = (0..64)
        .map(|i| EncryptedInt::encrypt_single(&public_key, i as u64 * 10).expect("encrypt"))
        .collect();
    println!("64 values encrypted");
    
    // Create operators
    let single_op = BfvOperator::with_relin_key(ctx.clone(), relin_key.clone());
    let batch_op = BatchedOperator::with_relin_key(ctx.clone(), relin_key.clone(), 8)
        .expect("Failed to create batch operator");
    
    // Force GPU sync before benchmarks
    heongpu::sync_all().expect("sync");
    
    // Benchmark single muls with device sync
    let start = Instant::now();
    for i in 0..31 {
        let _result = single_op.mul(&enc_values[i*2], &enc_values[i*2+1]).expect("mul");
        heongpu::sync_all().expect("sync");  // Force sync after each op
    }
    let single_elapsed = start.elapsed();
    println!("32 single muls (synced): {:?} ({:?}/op)", single_elapsed, single_elapsed / 32);
    
    // Benchmark batched muls (already syncs at end)
    let pairs: Vec<_> = enc_values.chunks(2)
        .map(|chunk| (&chunk[0], &chunk[1]))
        .collect();
    
    let start = Instant::now();
    let _results = batch_op.mul_batch(&pairs).expect("mul_batch");
    let batch_elapsed = start.elapsed();
    println!("32 batched muls (8 streams): {:?} ({:?}/op)", batch_elapsed, batch_elapsed / 32);
    
    println!("\nSpeedup: {:.2}x", single_elapsed.as_nanos() as f64 / batch_elapsed.as_nanos() as f64);
    
    // More iterations for stability
    println!("\n=== More iterations ===");
    
    let iters = 10;
    let mut single_total = std::time::Duration::ZERO;
    let mut batch_total = std::time::Duration::ZERO;
    
    for _ in 0..iters {
        // Single (synced)
        let start = Instant::now();
        for i in 0..31 {
            let _result = single_op.mul(&enc_values[i*2], &enc_values[i*2+1]).expect("mul");
            heongpu::sync_all().expect("sync");
        }
        single_total += start.elapsed();
        
        // Batched
        let start = Instant::now();
        let _results = batch_op.mul_batch(&pairs).expect("mul_batch");
        batch_total += start.elapsed();
    }
    
    println!("Average single (32 ops): {:?} ({:?}/op)", 
        single_total / iters, single_total / iters / 32);
    println!("Average batched (32 ops): {:?} ({:?}/op)",
        batch_total / iters, batch_total / iters / 32);
    println!("\nAverage speedup: {:.2}x", 
        single_total.as_nanos() as f64 / batch_total.as_nanos() as f64);
    
    println!("\nTest complete!");
}

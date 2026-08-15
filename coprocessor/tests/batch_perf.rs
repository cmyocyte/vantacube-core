use std::sync::Arc;
use fhe_dex_coprocessor::heongpu::{
    self, BfvContext, BfvParams, KeyPair, 
    EncryptedInt, BatchedOperator, BfvOperator,
};
use std::time::Instant;

fn main() {
    println!("Testing HEonGPU batch operations at scale...\n");
    
    // Initialize
    heongpu::init().expect("Failed to init");
    
    // Create context
    let params = BfvParams::default();
    let ctx = Arc::new(BfvContext::new(params).expect("Failed to create context"));
    
    // Generate keys
    let key_pair = KeyPair::generate(ctx.clone()).expect("Failed to generate keys");
    let public_key = Arc::new(key_pair.public_key);
    let relin_key = Arc::new(key_pair.relin_key);
    println!("Setup complete");
    
    // Create operators
    let single_op = BfvOperator::with_relin_key(ctx.clone(), relin_key.clone());
    let batch_op = BatchedOperator::with_relin_key(ctx.clone(), relin_key.clone(), 16)
        .expect("Failed to create batch operator");
    
    // Test with different batch sizes
    for batch_size in [16, 32, 64, 128, 256] {
        println!("\n=== Batch size: {} ===", batch_size);
        
        // Encrypt values
        let enc_values: Vec<_> = (0..batch_size*2)
            .map(|i| EncryptedInt::encrypt_single(&public_key, i as u64 * 10).expect("encrypt"))
            .collect();
        
        // Force sync
        heongpu::sync_all().expect("sync");
        
        // Single adds (synced)
        let start = Instant::now();
        for i in 0..batch_size-1 {
            let _result = single_op.add(&enc_values[i*2], &enc_values[i*2+1]).expect("add");
            heongpu::sync_all().expect("sync");
        }
        let single_elapsed = start.elapsed();
        
        // Batched adds
        let pairs: Vec<_> = enc_values.chunks(2)
            .take(batch_size)
            .map(|chunk| (&chunk[0], &chunk[1]))
            .collect();
        
        let start = Instant::now();
        let _results = batch_op.add_batch(&pairs).expect("add_batch");
        let batch_elapsed = start.elapsed();
        
        let speedup = single_elapsed.as_nanos() as f64 / batch_elapsed.as_nanos() as f64;
        
        println!("ADD - Single: {:?}/op, Batched: {:?}/op, Speedup: {:.2}x",
            single_elapsed / (batch_size as u32 - 1),
            batch_elapsed / batch_size as u32,
            speedup);
        
        // Single muls (synced)
        let start = Instant::now();
        for i in 0..batch_size-1 {
            let _result = single_op.mul(&enc_values[i*2], &enc_values[i*2+1]).expect("mul");
            heongpu::sync_all().expect("sync");
        }
        let single_elapsed = start.elapsed();
        
        // Batched muls
        let start = Instant::now();
        let _results = batch_op.mul_batch(&pairs).expect("mul_batch");
        let batch_elapsed = start.elapsed();
        
        let speedup = single_elapsed.as_nanos() as f64 / batch_elapsed.as_nanos() as f64;
        
        println!("MUL - Single: {:?}/op, Batched: {:?}/op, Speedup: {:.2}x",
            single_elapsed / (batch_size as u32 - 1),
            batch_elapsed / batch_size as u32,
            speedup);
    }
    
    println!("\nTest complete!");
}

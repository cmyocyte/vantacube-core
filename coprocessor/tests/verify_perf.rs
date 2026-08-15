use std::sync::Arc;
use fhe_dex_coprocessor::heongpu::{
    self, BfvContext, BfvParams, KeyPair, 
    EncryptedInt, BatchedOperator, BfvOperator,
};
use std::time::Instant;

fn main() {
    println!("Verifying HEonGPU FHE operations...\n");
    
    // Initialize
    heongpu::init().expect("Failed to init");
    
    // Create context
    let params = BfvParams::default();
    let ctx = Arc::new(BfvContext::new(params).expect("Failed to create context"));
    
    // Generate keys
    let key_pair = KeyPair::generate(ctx.clone()).expect("Failed to generate keys");
    let public_key = Arc::new(key_pair.public_key);
    let secret_key = Arc::new(key_pair.secret_key);
    let relin_key = Arc::new(key_pair.relin_key);
    println!("Setup complete");
    
    // Create operators
    let single_op = BfvOperator::with_relin_key(ctx.clone(), relin_key.clone());
    let batch_op = BatchedOperator::with_relin_key(ctx.clone(), relin_key.clone(), 8)
        .expect("Failed to create batch operator");
    
    // Test single operations with verification
    println!("\n=== Single Operation Verification ===");
    
    let a = EncryptedInt::encrypt_single(&public_key, 100).expect("encrypt");
    let b = EncryptedInt::encrypt_single(&public_key, 42).expect("encrypt");
    
    // Time add with sync
    let start = Instant::now();
    let sum = single_op.add(&a, &b).expect("add");
    heongpu::sync_all().expect("sync");
    let add_time = start.elapsed();
    
    // Decrypt and verify
    let sum_result = sum.decrypt(&secret_key).expect("decrypt");
    println!("100 + 42 = {} (expected 142)", sum_result[0]);
    println!("ADD time: {:?}", add_time);
    assert_eq!(sum_result[0], 142, "ADD verification failed!");
    
    // Time mul with sync
    let start = Instant::now();
    let prod = single_op.mul(&a, &b).expect("mul");
    heongpu::sync_all().expect("sync");
    let mul_time = start.elapsed();
    
    let prod_result = prod.decrypt(&secret_key).expect("decrypt");
    println!("100 * 42 = {} (expected 4200)", prod_result[0]);
    println!("MUL time: {:?}", mul_time);
    assert_eq!(prod_result[0], 4200, "MUL verification failed!");
    
    // Test batch operations with verification
    println!("\n=== Batch Operation Verification ===");
    
    let values = vec![10u64, 20, 30, 40, 50, 60, 70, 80];
    let enc_values: Vec<_> = values.iter()
        .map(|&v| EncryptedInt::encrypt_single(&public_key, v).expect("encrypt"))
        .collect();
    
    let pairs: Vec<_> = enc_values.chunks(2)
        .map(|chunk| (&chunk[0], &chunk[1]))
        .collect();
    
    let start = Instant::now();
    let add_results = batch_op.add_batch(&pairs).expect("add_batch");
    let add_time = start.elapsed();
    
    println!("\nBatch add of {} pairs:", pairs.len());
    for (i, result) in add_results.iter().enumerate() {
        let decrypted = result.decrypt(&secret_key).expect("decrypt");
        let expected = values[i*2] + values[i*2+1];
        println!("  {} + {} = {} (expected {})", 
            values[i*2], values[i*2+1], decrypted[0], expected);
        assert_eq!(decrypted[0], expected, "Batch ADD verification failed!");
    }
    println!("Batch ADD time: {:?} ({:?}/op)", add_time, add_time / pairs.len() as u32);
    
    let start = Instant::now();
    let mul_results = batch_op.mul_batch(&pairs).expect("mul_batch");
    let mul_time = start.elapsed();
    
    println!("\nBatch mul of {} pairs:", pairs.len());
    for (i, result) in mul_results.iter().enumerate() {
        let decrypted = result.decrypt(&secret_key).expect("decrypt");
        let expected = values[i*2] * values[i*2+1];
        println!("  {} * {} = {} (expected {})", 
            values[i*2], values[i*2+1], decrypted[0], expected);
        assert_eq!(decrypted[0], expected, "Batch MUL verification failed!");
    }
    println!("Batch MUL time: {:?} ({:?}/op)", mul_time, mul_time / pairs.len() as u32);
    
    println!("\n✓ All verifications passed!");
}

//! Fuzz target: MatchProof Borsh deserialization
//!
//! Tests that arbitrary byte sequences don't cause panics when deserialized
//! as MatchProof structs. This catches buffer overflows, OOM, and
//! integer overflow issues in the deserialization path.
//!
//! Run: cargo +nightly fuzz run fuzz_match_proof

#![no_main]
use libfuzzer_sys::fuzz_target;
use borsh::BorshDeserialize;

/// Mirror of the on-chain MatchProof struct for deserialization testing.
/// Must match programs/fhe_orderbook/src/lib.rs MatchProof exactly.
#[derive(BorshDeserialize, Debug)]
struct MatchProof {
    bid_commitment: [u8; 32],
    ask_commitment: [u8; 32],
    decrypted_amount: u64,
    decrypted_price: u64,
    signers: [[u8; 32]; 3],
    num_signers: u8,
    computation_proof: [u8; 192],
}

fuzz_target!(|data: &[u8]| {
    // Should never panic, only return Ok or Err
    let _ = MatchProof::try_from_slice(data);

    // Also test partial reads at various offsets
    if data.len() > 4 {
        let offset = (data[0] as usize) % data.len();
        let _ = MatchProof::try_from_slice(&data[offset..]);
    }

    // Test that valid-length inputs don't overflow
    if data.len() >= 369 {
        // 32+32+8+8+96+1+192 = 369 bytes (exact MatchProof size)
        let result = MatchProof::try_from_slice(&data[..369]);
        if let Ok(proof) = result {
            // Validate business logic invariants
            assert!(proof.num_signers <= 16, "num_signers should be bounded");

            // Check for overflow in settlement calculation
            let _ = proof.decrypted_amount.checked_mul(proof.decrypted_price);
        }
    }
});

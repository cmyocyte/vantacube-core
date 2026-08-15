//! Fuzz target: Groth16 proof deserialization
//!
//! Tests that arbitrary byte sequences don't cause panics when
//! deserialized as Groth16 proofs. This is critical because proof
//! data comes from untrusted sources (the coprocessor/network).
//!
//! Run: cargo +nightly fuzz run fuzz_groth16_proof

#![no_main]
use libfuzzer_sys::fuzz_target;
use ark_serialize::CanonicalDeserialize;
use ark_groth16::Proof;
use ark_bls12_381::Bls12_381;

fuzz_target!(|data: &[u8]| {
    // Test Groth16 proof deserialization (compressed, 192 bytes canonical)
    let _ = Proof::<Bls12_381>::deserialize_compressed(data);

    // Test uncompressed deserialization (384 bytes canonical)
    let _ = Proof::<Bls12_381>::deserialize_uncompressed(data);

    // Test with validation (checks subgroup membership)
    let _ = Proof::<Bls12_381>::deserialize_with_mode(
        data,
        ark_serialize::Compress::Yes,
        ark_serialize::Validate::Full,
    );

    // Test truncated inputs at various lengths
    for len in [0, 1, 48, 96, 128, 191, 192, 193, 256, 384] {
        if data.len() >= len {
            let _ = Proof::<Bls12_381>::deserialize_compressed(&data[..len]);
        }
    }

    // If deserialization succeeds, re-serialize and verify round-trip
    if let Ok(proof) = Proof::<Bls12_381>::deserialize_compressed(data) {
        let mut buf = Vec::new();
        if ark_serialize::CanonicalSerialize::serialize_compressed(&proof, &mut buf).is_ok() {
            let proof2 = Proof::<Bls12_381>::deserialize_compressed(&buf[..])
                .expect("round-trip should succeed");

            // Verify equality by re-serializing
            let mut buf2 = Vec::new();
            ark_serialize::CanonicalSerialize::serialize_compressed(&proof2, &mut buf2)
                .expect("re-serialize should succeed");
            assert_eq!(buf, buf2, "round-trip serialization mismatch");
        }
    }
});

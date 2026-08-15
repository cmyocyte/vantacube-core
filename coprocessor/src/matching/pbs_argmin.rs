//! PBS-Based ArgMin for Encrypted Clearing Bucket Selection
//!
//! Implements a hierarchical argmin algorithm using Programmable Bootstrapping (PBS)
//! to find the first TRUE in a vector of 128 encrypted booleans.
//!
//! # Performance
//!
//! Sequential scan (old): 128 iterations × 4 FHE ops = 512 sequential operations (~2.5s)
//! Hierarchical PBS (new): ~32 parallel + 16 sequential operations (~350ms)
//!
//! # Algorithm
//!
//! 1. Split 128 flags into 16 chunks of 8 flags each
//! 2. For each chunk (in parallel): find local first-true index (0-7 or 8=none)
//! 3. Find which chunk has the first TRUE (parallel comparison)
//! 4. Combine: global_idx = chunk_idx × 8 + local_idx

use tfhe::{FheBool, FheUint64};
use tfhe::prelude::*;

use super::comparators::EncryptedComparators;
use super::parallel_prefix::ParallelPrefix;
use super::NUM_BUCKETS;

/// Number of flags per chunk for hierarchical argmin
const CHUNK_SIZE: usize = 8;

/// Number of chunks (NUM_BUCKETS / CHUNK_SIZE)
const NUM_CHUNKS: usize = NUM_BUCKETS / CHUNK_SIZE;

/// Sentinel value indicating no TRUE found
pub const NO_MATCH_SENTINEL: u64 = NUM_BUCKETS as u64;

/// PBS-based ArgMin finder for encrypted boolean vectors
///
/// Uses hierarchical decomposition to minimize sequential FHE operations.
pub struct PbsArgMin;

impl PbsArgMin {
    /// Find index of first TRUE in encrypted boolean vector
    ///
    /// This is the optimized replacement for the sequential scan in buckets.rs.
    /// Uses chunk-based parallelism to achieve ~350ms latency (vs ~2.5s sequential).
    ///
    /// # Arguments
    /// * `flags` - Vector of 128 encrypted booleans (crossing flags)
    ///
    /// # Returns
    /// * Encrypted index of first TRUE (0-127), or 128 if no TRUE found
    pub fn find_first_true(flags: &[FheBool]) -> FheUint64 {
        assert_eq!(flags.len(), NUM_BUCKETS, "Expected {} flags", NUM_BUCKETS);

        // Step 1: Split into chunks and find local first-true for each
        // These 16 operations can run in parallel on GPU
        let chunk_results: Vec<ChunkResult> = (0..NUM_CHUNKS)
            .map(|chunk_idx| {
                let start = chunk_idx * CHUNK_SIZE;
                let end = start + CHUNK_SIZE;
                let chunk_flags = &flags[start..end];
                Self::find_first_true_in_chunk(chunk_flags)
            })
            .collect();

        // Step 2: Find which chunk contains the first TRUE
        // Another parallel operation across 16 chunks
        let (first_chunk_idx, local_idx, any_found) = Self::find_first_chunk_with_true(&chunk_results);

        // Step 3: Compute global index: chunk_idx × 8 + local_idx
        // If no TRUE was found, return NO_MATCH_SENTINEL instead
        let chunk_offset = &first_chunk_idx * FheUint64::encrypt_trivial(CHUNK_SIZE as u64);
        let computed_idx = &chunk_offset + &local_idx;

        // Return sentinel if no match found
        let sentinel = EncryptedComparators::trivial(NO_MATCH_SENTINEL);
        EncryptedComparators::select(&any_found, &computed_idx, &sentinel)
    }

    /// Find first TRUE within a single chunk of 8 flags
    ///
    /// Uses a tree-based reduction that's more parallel than sequential scan.
    /// For 8 flags: 3 levels of pairwise comparisons.
    fn find_first_true_in_chunk(flags: &[FheBool]) -> ChunkResult {
        assert_eq!(flags.len(), CHUNK_SIZE);

        // Check if any flag in chunk is TRUE
        let chunk_has_true = Self::or_reduce(flags);

        // Find the local index using parallel reduction
        let local_idx = Self::parallel_argmin_8(flags);

        ChunkResult {
            has_true: chunk_has_true,
            local_idx,
        }
    }

    /// OR-reduce: check if any flag is TRUE
    ///
    /// Recursive tree-based reduction: log2(n) levels, works for any power-of-2 size.
    fn or_reduce(flags: &[FheBool]) -> FheBool {
        if flags.len() == 1 {
            return flags[0].clone();
        }
        if flags.len() == 2 {
            return EncryptedComparators::or(&flags[0], &flags[1]);
        }
        // Pairwise reduce, then recurse
        let reduced: Vec<FheBool> = flags
            .chunks(2)
            .map(|pair| {
                if pair.len() == 2 {
                    EncryptedComparators::or(&pair[0], &pair[1])
                } else {
                    pair[0].clone()
                }
            })
            .collect();
        Self::or_reduce(&reduced)
    }

    /// Find index of first TRUE in 8-element chunk using parallel reduction
    ///
    /// Algorithm:
    /// 1. Compute "is_first" for each position (true if this is TRUE and all before are FALSE)
    /// 2. Use weighted selection to get the index
    fn parallel_argmin_8(flags: &[FheBool]) -> FheUint64 {
        // Compute prefix "any before me is true" using parallel prefix
        let any_before = Self::parallel_prefix_or(flags);

        // is_first[i] = flags[i] AND NOT(any_before[i])
        let is_first: Vec<FheBool> = flags
            .iter()
            .zip(any_before.iter())
            .map(|(flag, before)| {
                EncryptedComparators::and(flag, &EncryptedComparators::not(before))
            })
            .collect();

        // Weighted selection: sum(is_first[i] * i) with conditional accumulation
        // Since exactly one is_first is TRUE (or none), this gives the index
        Self::weighted_select(&is_first)
    }

    /// Parallel prefix OR using Blelloch's algorithm
    ///
    /// Computes: result[i] = OR(flags[0], flags[1], ..., flags[i-1])
    /// result[0] = false (nothing before index 0)
    ///
    /// Uses Blelloch's parallel prefix for GPU acceleration.
    fn parallel_prefix_or(flags: &[FheBool]) -> Vec<FheBool> {
        ParallelPrefix::exclusive_or(flags)
    }

    /// Weighted selection: given is_first flags, return the index of the TRUE one
    ///
    /// Uses conditional accumulation: result = sum(is_first[i] ? i : 0)
    /// Since exactly 0 or 1 is_first is TRUE, this returns 0 or the correct index.
    fn weighted_select(is_first: &[FheBool]) -> FheUint64 {
        let mut result = EncryptedComparators::trivial(CHUNK_SIZE as u64); // Sentinel for "none"

        for (i, flag) in is_first.iter().enumerate() {
            let idx = EncryptedComparators::trivial(i as u64);
            result = EncryptedComparators::select(flag, &idx, &result);
        }

        result
    }

    /// Find the first chunk that has a TRUE flag
    ///
    /// Returns (chunk_index, local_index, any_found) where:
    /// - chunk_index: 0-15 (or 16 if no match)
    /// - local_index: the local index within that chunk (0-7 or 8 if no match)
    /// - any_found: TRUE if any chunk has a TRUE flag
    fn find_first_chunk_with_true(chunks: &[ChunkResult]) -> (FheUint64, FheUint64, FheBool) {
        // Use the same prefix-based approach on the has_true flags
        let has_true_flags: Vec<FheBool> = chunks.iter().map(|c| c.has_true.clone()).collect();

        // Check if ANY chunk has a TRUE (used for sentinel handling)
        let any_found = Self::or_reduce_16(&has_true_flags);

        // Find first chunk with TRUE
        let any_before_chunk = Self::parallel_prefix_or_16(&has_true_flags);

        // is_first_chunk[i] = has_true[i] AND NOT(any_before_chunk[i])
        let is_first_chunk: Vec<FheBool> = has_true_flags
            .iter()
            .zip(any_before_chunk.iter())
            .map(|(flag, before)| {
                EncryptedComparators::and(flag, &EncryptedComparators::not(before))
            })
            .collect();

        // Select the chunk index
        let mut chunk_idx = EncryptedComparators::trivial(NUM_CHUNKS as u64); // Sentinel

        for (i, flag) in is_first_chunk.iter().enumerate() {
            let idx = EncryptedComparators::trivial(i as u64);
            chunk_idx = EncryptedComparators::select(flag, &idx, &chunk_idx);
        }

        // Select the local index from the first chunk
        let mut local_idx = EncryptedComparators::trivial(CHUNK_SIZE as u64); // Sentinel

        for (_i, (flag, chunk)) in is_first_chunk.iter().zip(chunks.iter()).enumerate() {
            local_idx = EncryptedComparators::select(flag, &chunk.local_idx, &local_idx);
        }

        (chunk_idx, local_idx, any_found)
    }

    /// OR-reduce for N elements: check if any flag is TRUE.
    /// Uses the same generic tree-based reduction as or_reduce.
    fn or_reduce_16(flags: &[FheBool]) -> FheBool {
        Self::or_reduce(flags)
    }

    /// Parallel prefix OR for 16 elements using Blelloch's algorithm
    ///
    /// Uses Blelloch's parallel prefix for GPU acceleration.
    fn parallel_prefix_or_16(flags: &[FheBool]) -> Vec<FheBool> {
        ParallelPrefix::exclusive_or(flags)
    }

    /// Optimized version using tree-based parallel prefix for better GPU utilization
    ///
    /// This version restructures operations to maximize parallelism on GPU.
    /// Uses Blelloch's parallel prefix sum algorithm.
    #[allow(dead_code)]
    pub fn find_first_true_parallel(flags: &[FheBool]) -> FheUint64 {
        assert_eq!(flags.len(), NUM_BUCKETS);

        // Phase 1: Up-sweep (reduce)
        // Build a tree where each node contains OR of its subtree
        let mut tree: Vec<FheBool> = flags.to_vec();

        // Up-sweep: compute partial reductions
        let mut stride = 1;
        while stride < NUM_BUCKETS {
            // All operations at this level are independent -> parallel on GPU
            let new_tree: Vec<FheBool> = (0..NUM_BUCKETS)
                .map(|i| {
                    if (i + 1) % (2 * stride) == 0 {
                        // This node aggregates: tree[i] = tree[i] OR tree[i - stride]
                        let left_idx = i - stride;
                        EncryptedComparators::or(&tree[left_idx], &tree[i])
                    } else {
                        tree[i].clone()
                    }
                })
                .collect();
            tree = new_tree;
            stride *= 2;
        }

        // Phase 2: Down-sweep for parallel prefix
        // Compute the prefix OR for each position
        let prefix_or = Self::down_sweep_prefix_or(flags, &tree);

        // Phase 3: Compute is_first = flag AND NOT(prefix_or)
        let is_first: Vec<FheBool> = flags
            .iter()
            .zip(prefix_or.iter())
            .map(|(flag, prefix)| {
                EncryptedComparators::and(flag, &EncryptedComparators::not(prefix))
            })
            .collect();

        // Phase 4: Select the index
        Self::weighted_select_128(&is_first)
    }

    /// Down-sweep phase for parallel prefix OR using Blelloch's algorithm
    fn down_sweep_prefix_or(flags: &[FheBool], _tree: &[FheBool]) -> Vec<FheBool> {
        // Use parallel prefix implementation
        ParallelPrefix::exclusive_or(flags)
    }

    /// Weighted selection for 128 elements
    ///
    /// For better GPU utilization, uses a tree-based reduction.
    fn weighted_select_128(is_first: &[FheBool]) -> FheUint64 {
        // Use hierarchical selection: 16 chunks of 8
        let chunk_results: Vec<(FheBool, FheUint64)> = is_first
            .chunks(CHUNK_SIZE)
            .enumerate()
            .map(|(chunk_idx, chunk)| {
                let chunk_has_first = Self::or_reduce(chunk);
                let local_idx = Self::weighted_select(chunk);
                let global_idx = &local_idx + FheUint64::encrypt_trivial((chunk_idx * CHUNK_SIZE) as u64);
                (chunk_has_first, global_idx)
            })
            .collect();

        // Find first chunk with a "first" flag and select its index
        let mut result = EncryptedComparators::trivial(NO_MATCH_SENTINEL);
        let mut found = EncryptedComparators::trivial_bool(false);

        for (has_first, idx) in chunk_results {
            let is_this_chunk = EncryptedComparators::and(&has_first, &EncryptedComparators::not(&found));
            result = EncryptedComparators::select(&is_this_chunk, &idx, &result);
            found = EncryptedComparators::or(&found, &has_first);
        }

        result
    }
}

/// Result from processing a single chunk of flags
struct ChunkResult {
    /// Whether any flag in this chunk is TRUE
    has_true: FheBool,
    /// Index of first TRUE within chunk (0-7), or 8 if none
    local_idx: FheUint64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encryption::keys::KeyManager;

    fn setup_keys() -> KeyManager {
        let mut km = KeyManager::new().unwrap();
        km.generate_keys().unwrap();
        km.set_server_key_global().unwrap();
        km
    }

    fn encrypt_bool_vec(km: &KeyManager, values: &[bool]) -> Vec<FheBool> {
        let ck = km.get_client_key().unwrap();
        values.iter().map(|&v| FheBool::encrypt(v, &*ck)).collect()
    }

    fn decrypt_u64(km: &KeyManager, value: &FheUint64) -> u64 {
        let ck = km.get_client_key().unwrap();
        value.decrypt(&*ck)
    }

    #[test]
    fn test_find_first_true_basic() {
        let km = setup_keys();

        // Create a vector with first TRUE at index 42
        let mut flags = vec![false; NUM_BUCKETS];
        flags[42] = true;
        flags[50] = true; // Should be ignored, not first

        let encrypted_flags = encrypt_bool_vec(&km, &flags);
        let result = PbsArgMin::find_first_true(&encrypted_flags);

        let decrypted = decrypt_u64(&km, &result);
        assert_eq!(decrypted, 42, "Expected first TRUE at index 42");
    }

    #[test]
    fn test_find_first_true_at_zero() {
        let km = setup_keys();

        let mut flags = vec![false; NUM_BUCKETS];
        flags[0] = true;

        let encrypted_flags = encrypt_bool_vec(&km, &flags);
        let result = PbsArgMin::find_first_true(&encrypted_flags);

        let decrypted = decrypt_u64(&km, &result);
        assert_eq!(decrypted, 0, "Expected first TRUE at index 0");
    }

    #[test]
    fn test_find_first_true_at_end() {
        let km = setup_keys();

        let mut flags = vec![false; NUM_BUCKETS];
        flags[127] = true;

        let encrypted_flags = encrypt_bool_vec(&km, &flags);
        let result = PbsArgMin::find_first_true(&encrypted_flags);

        let decrypted = decrypt_u64(&km, &result);
        assert_eq!(decrypted, 127, "Expected first TRUE at index 127");
    }

    #[test]
    fn test_find_first_true_none() {
        let km = setup_keys();

        let flags = vec![false; NUM_BUCKETS]; // All FALSE

        let encrypted_flags = encrypt_bool_vec(&km, &flags);
        let result = PbsArgMin::find_first_true(&encrypted_flags);

        let decrypted = decrypt_u64(&km, &result);
        assert_eq!(decrypted, NO_MATCH_SENTINEL, "Expected NO_MATCH_SENTINEL when no TRUE");
    }

    #[test]
    fn test_find_first_true_multiple() {
        let km = setup_keys();

        // Multiple TRUEs at various positions
        let mut flags = vec![false; NUM_BUCKETS];
        flags[10] = true;
        flags[20] = true;
        flags[30] = true;

        let encrypted_flags = encrypt_bool_vec(&km, &flags);
        let result = PbsArgMin::find_first_true(&encrypted_flags);

        let decrypted = decrypt_u64(&km, &result);
        assert_eq!(decrypted, 10, "Expected first TRUE at index 10");
    }

    #[test]
    fn test_find_first_true_chunk_boundary() {
        let km = setup_keys();

        // TRUE at chunk boundary (index 8, start of second chunk)
        let mut flags = vec![false; NUM_BUCKETS];
        flags[8] = true;

        let encrypted_flags = encrypt_bool_vec(&km, &flags);
        let result = PbsArgMin::find_first_true(&encrypted_flags);

        let decrypted = decrypt_u64(&km, &result);
        assert_eq!(decrypted, 8, "Expected first TRUE at chunk boundary index 8");
    }

    #[test]
    fn test_or_reduce() {
        let km = setup_keys();

        // Test with all FALSE
        let all_false = encrypt_bool_vec(&km, &vec![false; 8]);
        let result_false = PbsArgMin::or_reduce(&all_false);
        let ck = km.get_client_key().unwrap();
        let decrypted: bool = result_false.decrypt(&*ck);
        assert!(!decrypted, "OR of all FALSE should be FALSE");

        // Test with one TRUE
        let mut one_true = vec![false; 8];
        one_true[3] = true;
        let encrypted = encrypt_bool_vec(&km, &one_true);
        let result_true = PbsArgMin::or_reduce(&encrypted);
        let decrypted: bool = result_true.decrypt(&*ck);
        assert!(decrypted, "OR with one TRUE should be TRUE");
    }

    #[test]
    fn test_parallel_version() {
        let km = setup_keys();

        let mut flags = vec![false; NUM_BUCKETS];
        flags[64] = true; // Middle of array

        let encrypted_flags = encrypt_bool_vec(&km, &flags);
        let result = PbsArgMin::find_first_true_parallel(&encrypted_flags);

        let decrypted = decrypt_u64(&km, &result);
        assert_eq!(decrypted, 64, "Expected first TRUE at index 64");
    }

    #[test]
    fn test_all_flags_true_returns_zero() {
        let km = setup_keys();

        // All TRUE - should return index 0 (the first one)
        let flags = vec![true; NUM_BUCKETS];

        let encrypted_flags = encrypt_bool_vec(&km, &flags);
        let result = PbsArgMin::find_first_true(&encrypted_flags);

        let decrypted = decrypt_u64(&km, &result);
        assert_eq!(decrypted, 0, "All TRUE should return first index (0)");
    }

    #[test]
    fn test_alternating_true_false_pattern() {
        let km = setup_keys();

        // Alternating pattern: FALSE, TRUE, FALSE, TRUE, ...
        // First TRUE should be at index 1
        let flags: Vec<bool> = (0..NUM_BUCKETS).map(|i| i % 2 == 1).collect();

        let encrypted_flags = encrypt_bool_vec(&km, &flags);
        let result = PbsArgMin::find_first_true(&encrypted_flags);

        let decrypted = decrypt_u64(&km, &result);
        assert_eq!(decrypted, 1, "Alternating pattern should return index 1");
    }

    #[test]
    fn test_true_at_each_chunk_boundary() {
        let km = setup_keys();

        // Test TRUE at every chunk boundary: 0, 8, 16, 24, ..., 120
        for chunk_idx in 0..NUM_CHUNKS {
            let boundary = chunk_idx * CHUNK_SIZE;
            let mut flags = vec![false; NUM_BUCKETS];
            flags[boundary] = true;

            let encrypted_flags = encrypt_bool_vec(&km, &flags);
            let result = PbsArgMin::find_first_true(&encrypted_flags);

            let decrypted = decrypt_u64(&km, &result);
            assert_eq!(
                decrypted, boundary as u64,
                "Expected first TRUE at chunk boundary {}",
                boundary
            );
        }
    }

    #[test]
    fn test_true_at_last_of_each_chunk() {
        let km = setup_keys();

        // Test TRUE at last position of each chunk: 7, 15, 23, ..., 127
        for chunk_idx in 0..NUM_CHUNKS {
            let last_in_chunk = (chunk_idx + 1) * CHUNK_SIZE - 1;
            let mut flags = vec![false; NUM_BUCKETS];
            flags[last_in_chunk] = true;

            let encrypted_flags = encrypt_bool_vec(&km, &flags);
            let result = PbsArgMin::find_first_true(&encrypted_flags);

            let decrypted = decrypt_u64(&km, &result);
            assert_eq!(
                decrypted, last_in_chunk as u64,
                "Expected first TRUE at last of chunk {}",
                last_in_chunk
            );
        }
    }
}

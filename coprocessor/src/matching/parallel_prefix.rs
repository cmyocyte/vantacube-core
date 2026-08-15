//! Parallel Prefix (Blelloch Scan) for FHE Operations
//!
//! Implements Blelloch's parallel prefix algorithm to convert O(n) sequential
//! operations into O(log n) parallel rounds. This is the standard GPU algorithm
//! for prefix sums/scans.
//!
//! # Algorithm Overview
//!
//! Sequential prefix sum (current):
//! ```text
//! cum[0] = v[0]
//! cum[1] = cum[0] + v[1]  <- depends on cum[0]
//! cum[2] = cum[1] + v[2]  <- depends on cum[1]
//! ...
//! = O(n) sequential operations
//! ```
//!
//! Blelloch parallel prefix:
//! ```text
//! Phase 1: Up-sweep (reduce)
//! - Level 0: n/2 independent pairwise operations
//! - Level 1: n/4 independent operations
//! - ...
//! - Level log(n)-1: 1 operation
//!
//! Phase 2: Down-sweep
//! - Propagate partial sums back down
//! - Each level has independent operations
//!
//! = O(log n) parallel rounds
//! ```
//!
//! For n=128 buckets:
//! - Sequential: 128 operations
//! - Blelloch: 14 parallel levels (7 up + 7 down)
//! - Speedup: ~9x

use tfhe::{FheBool, FheUint64};

use super::comparators::EncryptedComparators;

/// Parallel prefix operations for FHE values
pub struct ParallelPrefix;

impl ParallelPrefix {
    /// Compute inclusive prefix sum using Blelloch's parallel algorithm
    ///
    /// Returns: result[i] = sum(values[0..=i])
    ///
    /// This converts 128 sequential additions into ~14 parallel levels,
    /// providing ~9x speedup on GPU.
    pub fn inclusive_sum(values: &[FheUint64]) -> Vec<FheUint64> {
        let n = values.len();
        if n == 0 {
            return Vec::new();
        }
        if n == 1 {
            return vec![values[0].clone()];
        }

        // Ensure power of 2 (pad if necessary)
        let padded_len = n.next_power_of_two();
        let mut tree: Vec<FheUint64> = values.to_vec();

        // Pad with zeros to power of 2
        while tree.len() < padded_len {
            tree.push(EncryptedComparators::zero());
        }

        // Phase 1: Up-sweep (reduce)
        // Build partial sums up the tree
        // At each level d, we combine pairs with stride 2^d
        let mut d = 1;
        while d < padded_len {
            let mut new_tree = tree.clone();
            // At this level, combine elements at indices (2*d - 1), (4*d - 1), (6*d - 1), ...
            for i in (0..padded_len).step_by(2 * d) {
                let right_idx = i + 2 * d - 1;
                let left_idx = i + d - 1;
                if right_idx < padded_len {
                    new_tree[right_idx] = &tree[left_idx] + &tree[right_idx];
                }
            }
            tree = new_tree;
            d *= 2;
        }

        // Phase 2: Down-sweep
        // Save the total sum (at last position)
        let total_sum = tree[padded_len - 1].clone();

        // Set root to identity for exclusive scan
        tree[padded_len - 1] = EncryptedComparators::zero();

        // Reverse the up-sweep
        d = padded_len / 2;
        while d >= 1 {
            let mut new_tree = tree.clone();
            for i in (0..padded_len).step_by(2 * d) {
                let right_idx = i + 2 * d - 1;
                let left_idx = i + d - 1;
                if right_idx < padded_len {
                    // Swap and add
                    let temp = tree[left_idx].clone();
                    new_tree[left_idx] = tree[right_idx].clone();
                    new_tree[right_idx] = &tree[right_idx] + &temp;
                }
            }
            tree = new_tree;
            d /= 2;
        }

        // Convert exclusive to inclusive: inclusive[i] = exclusive[i] + values[i]
        let result: Vec<FheUint64> = (0..n)
            .map(|i| &tree[i] + &values[i])
            .collect();

        // Note: total_sum was computed during up-sweep but not needed
        // since result[n-1] = exclusive[n-1] + values[n-1] gives the correct inclusive sum
        let _ = total_sum;

        result
    }

    /// Compute inclusive prefix sum in reverse (suffix sum)
    ///
    /// Returns: result[i] = sum(values[i..n])
    ///
    /// Used for cumulative ask volumes where we sum from right to left.
    pub fn inclusive_suffix_sum(values: &[FheUint64]) -> Vec<FheUint64> {
        let n = values.len();
        if n == 0 {
            return Vec::new();
        }
        if n == 1 {
            return vec![values[0].clone()];
        }

        // Reverse, compute prefix sum, then reverse again
        let reversed: Vec<FheUint64> = values.iter().rev().cloned().collect();
        let prefix_sum = Self::inclusive_sum(&reversed);
        prefix_sum.into_iter().rev().collect()
    }

    /// Compute inclusive prefix OR using Blelloch's parallel algorithm
    ///
    /// Returns: result[i] = OR(values[0..=i])
    ///
    /// Used for finding first TRUE in PBS argmin.
    pub fn inclusive_or(values: &[FheBool]) -> Vec<FheBool> {
        let n = values.len();
        if n == 0 {
            return Vec::new();
        }
        if n == 1 {
            return vec![values[0].clone()];
        }

        // Ensure power of 2
        let padded_len = n.next_power_of_two();
        let mut tree: Vec<FheBool> = values.to_vec();

        // Pad with FALSE (identity for OR) to power of 2
        while tree.len() < padded_len {
            tree.push(EncryptedComparators::trivial_bool(false));
        }

        // Phase 1: Up-sweep (reduce) with OR
        let mut d = 1;
        while d < padded_len {
            let mut new_tree = tree.clone();
            for i in (0..padded_len).step_by(2 * d) {
                let right_idx = i + 2 * d - 1;
                let left_idx = i + d - 1;
                if right_idx < padded_len {
                    new_tree[right_idx] = EncryptedComparators::or(&tree[left_idx], &tree[right_idx]);
                }
            }
            tree = new_tree;
            d *= 2;
        }

        // Save total OR (not strictly needed but kept for symmetry)
        let _total_or = tree[padded_len - 1].clone();

        // Phase 2: Down-sweep
        tree[padded_len - 1] = EncryptedComparators::trivial_bool(false);

        d = padded_len / 2;
        while d >= 1 {
            let mut new_tree = tree.clone();
            for i in (0..padded_len).step_by(2 * d) {
                let right_idx = i + 2 * d - 1;
                let left_idx = i + d - 1;
                if right_idx < padded_len {
                    let temp = tree[left_idx].clone();
                    new_tree[left_idx] = tree[right_idx].clone();
                    new_tree[right_idx] = EncryptedComparators::or(&tree[right_idx], &temp);
                }
            }
            tree = new_tree;
            d /= 2;
        }

        // Convert exclusive to inclusive: inclusive[i] = exclusive[i] OR values[i]
        (0..n)
            .map(|i| EncryptedComparators::or(&tree[i], &values[i]))
            .collect()
    }

    /// Compute exclusive prefix OR (values[0..i], not including i)
    ///
    /// Returns: result[i] = OR(values[0..i])
    /// result[0] = FALSE (nothing before index 0)
    ///
    /// Used for finding "is_first" in PBS argmin:
    /// is_first[i] = values[i] AND NOT(exclusive_or[i])
    pub fn exclusive_or(values: &[FheBool]) -> Vec<FheBool> {
        let n = values.len();
        if n == 0 {
            return Vec::new();
        }

        // Ensure power of 2
        let padded_len = n.next_power_of_two();
        let mut tree: Vec<FheBool> = values.to_vec();

        // Pad with FALSE (identity for OR) to power of 2
        while tree.len() < padded_len {
            tree.push(EncryptedComparators::trivial_bool(false));
        }

        // Phase 1: Up-sweep (reduce) with OR
        let mut d = 1;
        while d < padded_len {
            let mut new_tree = tree.clone();
            for i in (0..padded_len).step_by(2 * d) {
                let right_idx = i + 2 * d - 1;
                let left_idx = i + d - 1;
                if right_idx < padded_len {
                    new_tree[right_idx] = EncryptedComparators::or(&tree[left_idx], &tree[right_idx]);
                }
            }
            tree = new_tree;
            d *= 2;
        }

        // Phase 2: Down-sweep
        // Set root to identity (FALSE) for exclusive scan
        tree[padded_len - 1] = EncryptedComparators::trivial_bool(false);

        d = padded_len / 2;
        while d >= 1 {
            let mut new_tree = tree.clone();
            for i in (0..padded_len).step_by(2 * d) {
                let right_idx = i + 2 * d - 1;
                let left_idx = i + d - 1;
                if right_idx < padded_len {
                    let temp = tree[left_idx].clone();
                    new_tree[left_idx] = tree[right_idx].clone();
                    new_tree[right_idx] = EncryptedComparators::or(&tree[right_idx], &temp);
                }
            }
            tree = new_tree;
            d /= 2;
        }

        // Return first n elements (exclusive scan result)
        tree.into_iter().take(n).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encryption::keys::KeyManager;
    use tfhe::prelude::*;

    fn setup_keys() -> KeyManager {
        let mut km = KeyManager::new().unwrap();
        km.generate_keys().unwrap();
        km.set_server_key_global().unwrap();
        km
    }

    fn encrypt_u64_vec(km: &KeyManager, values: &[u64]) -> Vec<FheUint64> {
        let ck = km.get_client_key().unwrap();
        values.iter().map(|&v| FheUint64::encrypt(v, &*ck)).collect()
    }

    fn decrypt_u64_vec(km: &KeyManager, values: &[FheUint64]) -> Vec<u64> {
        let ck = km.get_client_key().unwrap();
        values.iter().map(|v| v.decrypt(&*ck)).collect()
    }

    fn encrypt_bool_vec(km: &KeyManager, values: &[bool]) -> Vec<FheBool> {
        let ck = km.get_client_key().unwrap();
        values.iter().map(|&v| FheBool::encrypt(v, &*ck)).collect()
    }

    fn decrypt_bool_vec(km: &KeyManager, values: &[FheBool]) -> Vec<bool> {
        let ck = km.get_client_key().unwrap();
        values.iter().map(|v| v.decrypt(&*ck)).collect()
    }

    #[test]
    fn test_inclusive_sum_basic() {
        let km = setup_keys();

        let values = vec![1, 2, 3, 4];
        let encrypted = encrypt_u64_vec(&km, &values);

        let result = ParallelPrefix::inclusive_sum(&encrypted);
        let decrypted = decrypt_u64_vec(&km, &result);

        // Expected: [1, 1+2=3, 1+2+3=6, 1+2+3+4=10]
        assert_eq!(decrypted, vec![1, 3, 6, 10]);
    }

    #[test]
    fn test_inclusive_sum_power_of_two() {
        let km = setup_keys();

        let values = vec![1, 2, 3, 4, 5, 6, 7, 8];
        let encrypted = encrypt_u64_vec(&km, &values);

        let result = ParallelPrefix::inclusive_sum(&encrypted);
        let decrypted = decrypt_u64_vec(&km, &result);

        // Verify cumulative sums
        let expected: Vec<u64> = values
            .iter()
            .scan(0u64, |acc, &x| {
                *acc += x;
                Some(*acc)
            })
            .collect();

        assert_eq!(decrypted, expected);
    }

    #[test]
    fn test_inclusive_sum_single() {
        let km = setup_keys();

        let values = vec![42];
        let encrypted = encrypt_u64_vec(&km, &values);

        let result = ParallelPrefix::inclusive_sum(&encrypted);
        let decrypted = decrypt_u64_vec(&km, &result);

        assert_eq!(decrypted, vec![42]);
    }

    #[test]
    fn test_inclusive_sum_empty() {
        let km = setup_keys();
        let _ck = km.get_client_key().unwrap();

        let encrypted: Vec<FheUint64> = vec![];
        let result = ParallelPrefix::inclusive_sum(&encrypted);

        assert!(result.is_empty());
    }

    #[test]
    fn test_inclusive_suffix_sum() {
        let km = setup_keys();

        let values = vec![1, 2, 3, 4];
        let encrypted = encrypt_u64_vec(&km, &values);

        let result = ParallelPrefix::inclusive_suffix_sum(&encrypted);
        let decrypted = decrypt_u64_vec(&km, &result);

        // Expected: [1+2+3+4=10, 2+3+4=9, 3+4=7, 4]
        assert_eq!(decrypted, vec![10, 9, 7, 4]);
    }

    #[test]
    fn test_inclusive_or_basic() {
        let km = setup_keys();

        let values = vec![false, false, true, false, true];
        let encrypted = encrypt_bool_vec(&km, &values);

        let result = ParallelPrefix::inclusive_or(&encrypted);
        let decrypted = decrypt_bool_vec(&km, &result);

        // Expected: [F, F, T, T, T] (once TRUE appears, all following are TRUE)
        assert_eq!(decrypted, vec![false, false, true, true, true]);
    }

    #[test]
    fn test_inclusive_or_all_false() {
        let km = setup_keys();

        let values = vec![false, false, false, false];
        let encrypted = encrypt_bool_vec(&km, &values);

        let result = ParallelPrefix::inclusive_or(&encrypted);
        let decrypted = decrypt_bool_vec(&km, &result);

        assert_eq!(decrypted, vec![false, false, false, false]);
    }

    #[test]
    fn test_inclusive_or_first_true() {
        let km = setup_keys();

        let values = vec![true, false, false, false];
        let encrypted = encrypt_bool_vec(&km, &values);

        let result = ParallelPrefix::inclusive_or(&encrypted);
        let decrypted = decrypt_bool_vec(&km, &result);

        assert_eq!(decrypted, vec![true, true, true, true]);
    }

    #[test]
    fn test_exclusive_or_basic() {
        let km = setup_keys();

        let values = vec![false, false, true, false, true];
        let encrypted = encrypt_bool_vec(&km, &values);

        let result = ParallelPrefix::exclusive_or(&encrypted);
        let decrypted = decrypt_bool_vec(&km, &result);

        // Exclusive: result[i] = OR(values[0..i])
        // Expected: [F, F, F, T, T]
        // - index 0: nothing before -> FALSE
        // - index 1: values[0]=F -> FALSE
        // - index 2: values[0..2]=[F,F] -> FALSE
        // - index 3: values[0..3]=[F,F,T] -> TRUE
        // - index 4: values[0..4]=[F,F,T,F] -> TRUE
        assert_eq!(decrypted, vec![false, false, false, true, true]);
    }

    #[test]
    fn test_exclusive_or_for_first_detection() {
        let km = setup_keys();

        // Simulate crossing flags: TRUE at indices 3 and 5
        let values = vec![false, false, false, true, false, true, false, false];
        let encrypted = encrypt_bool_vec(&km, &values);

        let exclusive = ParallelPrefix::exclusive_or(&encrypted);
        let exclusive_dec = decrypt_bool_vec(&km, &exclusive);

        // Compute is_first = values[i] AND NOT(exclusive[i])
        let is_first: Vec<bool> = values
            .iter()
            .zip(exclusive_dec.iter())
            .map(|(&v, &e)| v && !e)
            .collect();

        // Only index 3 should be TRUE (first TRUE in values)
        assert_eq!(is_first, vec![false, false, false, true, false, false, false, false]);
    }

    #[test]
    fn test_sum_matches_sequential() {
        let km = setup_keys();

        // Test with 16 values to verify against sequential computation
        let values: Vec<u64> = (1..=16).collect();
        let encrypted = encrypt_u64_vec(&km, &values);

        let parallel_result = ParallelPrefix::inclusive_sum(&encrypted);
        let parallel_dec = decrypt_u64_vec(&km, &parallel_result);

        // Compute sequential for comparison
        let sequential: Vec<u64> = values
            .iter()
            .scan(0u64, |acc, &x| {
                *acc += x;
                Some(*acc)
            })
            .collect();

        assert_eq!(parallel_dec, sequential);
    }
}

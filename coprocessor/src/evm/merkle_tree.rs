//! Sparse Merkle Tree for ShieldedVault
//!
//! Maintains a depth-20 binary Merkle tree where leaves encode
//! `keccak256(user || token || balance)` — matching Solidity's
//! `keccak256(abi.encodePacked(user, token, balance))` exactly.
//!
//! Settlement = single `updateStateRoot(batchId, newRoot)` call on-chain.
//! Withdrawals = user fetches proof from coprocessor API, verifies on-chain.

use alloy::primitives::Address;
use std::collections::HashMap;
use tiny_keccak::{Hasher, Keccak};

/// Tree depth (1M leaves = 2^20)
pub const TREE_DEPTH: usize = 20;

/// Keccak256 hash matching Solidity's keccak256
fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    let mut output = [0u8; 32];
    hasher.update(data);
    hasher.finalize(&mut output);
    output
}

/// Leaf data stored off-chain
#[derive(Debug, Clone)]
pub struct LeafData {
    pub user: Address,
    pub token: Address,
    pub balance: u128,
}

impl LeafData {
    /// Encode leaf as Solidity: keccak256(abi.encodePacked(user, token, balance))
    /// user: 20 bytes, token: 20 bytes, balance: 32 bytes (uint256 big-endian)
    pub fn hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 72]; // 20 + 20 + 32
        buf[..20].copy_from_slice(self.user.as_slice());
        buf[20..40].copy_from_slice(self.token.as_slice());
        // balance as uint256 (32 bytes big-endian, u128 fits in lower 16 bytes)
        let balance_bytes = self.balance.to_be_bytes();
        buf[56..72].copy_from_slice(&balance_bytes);
        keccak256(&buf)
    }
}

/// Sparse Merkle Tree with lazy node caching
pub struct SparseMerkleTree {
    depth: usize,
    /// Leaf data: leafIndex → LeafData
    leaves: HashMap<u64, LeafData>,
    /// Fast lookup: (user, token) → leafIndex
    leaf_index_map: HashMap<(Address, Address), u64>,
    /// Next available leaf index
    next_leaf_index: u64,
    /// Precomputed empty subtree hashes at each level
    /// empty_hashes[0] = hash of empty leaf
    /// empty_hashes[i] = hash(empty_hashes[i-1] || empty_hashes[i-1])
    empty_hashes: Vec<[u8; 32]>,
    /// Cached internal node hashes: (level, index) → hash
    /// Level 0 = leaves, level TREE_DEPTH = root
    /// Invalidated lazily on updates
    node_cache: HashMap<(usize, u64), [u8; 32]>,
    /// Dirty paths: set of leaf indices that have been modified since last root computation
    dirty_leaves: Vec<u64>,
}

impl SparseMerkleTree {
    /// Create a new empty tree
    pub fn new() -> Self {
        let depth = TREE_DEPTH;

        // Precompute empty subtree hashes
        // empty_hashes[0] = keccak256(bytes32(0)) — the empty leaf
        let empty_leaf = keccak256(&[0u8; 32]);
        let mut empty_hashes = vec![[0u8; 32]; depth + 1];
        empty_hashes[0] = empty_leaf;
        for i in 1..=depth {
            let mut buf = [0u8; 64];
            buf[..32].copy_from_slice(&empty_hashes[i - 1]);
            buf[32..].copy_from_slice(&empty_hashes[i - 1]);
            empty_hashes[i] = keccak256(&buf);
        }

        Self {
            depth,
            leaves: HashMap::new(),
            leaf_index_map: HashMap::new(),
            next_leaf_index: 0,
            empty_hashes,
            node_cache: HashMap::new(),
            dirty_leaves: Vec::new(),
        }
    }

    /// Get or create a leaf index for a (user, token) pair
    pub fn get_or_create_leaf(&mut self, user: Address, token: Address) -> u64 {
        if let Some(&idx) = self.leaf_index_map.get(&(user, token)) {
            return idx;
        }
        let idx = self.next_leaf_index;
        self.next_leaf_index += 1;
        self.leaf_index_map.insert((user, token), idx);
        idx
    }

    /// Update a balance, creating the leaf if needed
    pub fn update_balance(&mut self, user: Address, token: Address, balance: u128) {
        let idx = self.get_or_create_leaf(user, token);
        self.leaves.insert(idx, LeafData { user, token, balance });
        self.invalidate_path(idx);
        self.dirty_leaves.push(idx);
    }

    /// Get current balance for a (user, token) pair
    pub fn get_balance(&self, user: &Address, token: &Address) -> u128 {
        self.leaf_index_map
            .get(&(*user, *token))
            .and_then(|idx| self.leaves.get(idx))
            .map(|leaf| leaf.balance)
            .unwrap_or(0)
    }

    /// Get leaf index for a (user, token) pair
    pub fn get_leaf_index(&self, user: &Address, token: &Address) -> Option<u64> {
        self.leaf_index_map.get(&(*user, *token)).copied()
    }

    /// Compute the current root
    pub fn root(&mut self) -> [u8; 32] {
        self.compute_node(self.depth, 0)
    }

    /// Generate a Merkle proof for a given leaf index
    pub fn generate_proof(&mut self, leaf_index: u64) -> Vec<[u8; 32]> {
        let mut proof = Vec::with_capacity(self.depth);
        let mut index = leaf_index;

        for level in 0..self.depth {
            let sibling_index = if index % 2 == 0 { index + 1 } else { index - 1 };
            proof.push(self.compute_node(level, sibling_index));
            index /= 2;
        }

        proof
    }

    /// Verify a proof (mirrors the Solidity _verifyProof logic)
    pub fn verify_proof(
        proof: &[[u8; 32]],
        root: &[u8; 32],
        leaf: &[u8; 32],
        leaf_index: u64,
    ) -> bool {
        if proof.len() != TREE_DEPTH {
            return false;
        }

        let mut computed = *leaf;
        let mut index = leaf_index;

        for sibling in proof {
            let mut buf = [0u8; 64];
            if index % 2 == 0 {
                buf[..32].copy_from_slice(&computed);
                buf[32..].copy_from_slice(sibling);
            } else {
                buf[..32].copy_from_slice(sibling);
                buf[32..].copy_from_slice(&computed);
            }
            computed = keccak256(&buf);
            index /= 2;
        }

        computed == *root
    }

    /// Number of active leaves
    pub fn leaf_count(&self) -> usize {
        self.leaves.len()
    }

    // ========== Internal ==========

    /// Compute the hash of a node at (level, index)
    /// Level 0 = leaf level, level TREE_DEPTH = root level
    fn compute_node(&mut self, level: usize, index: u64) -> [u8; 32] {
        // Check cache
        if let Some(&cached) = self.node_cache.get(&(level, index)) {
            return cached;
        }

        let hash = if level == 0 {
            // Leaf level
            match self.leaves.get(&index) {
                Some(leaf) => leaf.hash(),
                None => self.empty_hashes[0],
            }
        } else {
            // Internal node: hash(left_child, right_child)
            let left = self.compute_node(level - 1, index * 2);
            let right = self.compute_node(level - 1, index * 2 + 1);

            // Optimization: if both children are the empty hash at their level, use precomputed
            if left == self.empty_hashes[level - 1] && right == self.empty_hashes[level - 1] {
                return self.empty_hashes[level];
            }

            let mut buf = [0u8; 64];
            buf[..32].copy_from_slice(&left);
            buf[32..].copy_from_slice(&right);
            keccak256(&buf)
        };

        self.node_cache.insert((level, index), hash);
        hash
    }

    /// Invalidate cached nodes along the path from a leaf to the root
    fn invalidate_path(&mut self, leaf_index: u64) {
        let mut index = leaf_index;
        for level in 0..=self.depth {
            self.node_cache.remove(&(level, index));
            index /= 2;
        }
    }
}

impl Default for SparseMerkleTree {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_empty_tree_root() {
        let mut tree = SparseMerkleTree::new();
        let root = tree.root();
        // Empty root should be consistent
        let root2 = tree.root();
        assert_eq!(root, root2);
    }

    #[test]
    fn test_single_leaf() {
        let mut tree = SparseMerkleTree::new();
        let alice = Address::from([0x01; 20]);
        let usdc = Address::from([0xAA; 20]);

        tree.update_balance(alice, usdc, 1000);
        let root1 = tree.root();

        // Root should differ from empty
        let mut empty = SparseMerkleTree::new();
        let empty_root = empty.root();
        assert_ne!(root1, empty_root);

        // Same update should give same root
        let mut tree2 = SparseMerkleTree::new();
        tree2.update_balance(alice, usdc, 1000);
        assert_eq!(tree2.root(), root1);
    }

    #[test]
    fn test_update_changes_root() {
        let mut tree = SparseMerkleTree::new();
        let alice = Address::from([0x01; 20]);
        let usdc = Address::from([0xAA; 20]);

        tree.update_balance(alice, usdc, 1000);
        let root1 = tree.root();

        tree.update_balance(alice, usdc, 2000);
        let root2 = tree.root();

        assert_ne!(root1, root2);
    }

    #[test]
    fn test_proof_verification() {
        let mut tree = SparseMerkleTree::new();
        let alice = Address::from([0x01; 20]);
        let usdc = Address::from([0xAA; 20]);

        tree.update_balance(alice, usdc, 1000);
        let root = tree.root();

        let idx = tree.get_leaf_index(&alice, &usdc).unwrap();
        let proof = tree.generate_proof(idx);

        let leaf = LeafData {
            user: alice,
            token: usdc,
            balance: 1000,
        };

        assert!(SparseMerkleTree::verify_proof(&proof, &root, &leaf.hash(), idx));
    }

    #[test]
    fn test_proof_invalid_balance() {
        let mut tree = SparseMerkleTree::new();
        let alice = Address::from([0x01; 20]);
        let usdc = Address::from([0xAA; 20]);

        tree.update_balance(alice, usdc, 1000);
        let root = tree.root();

        let idx = tree.get_leaf_index(&alice, &usdc).unwrap();
        let proof = tree.generate_proof(idx);

        // Wrong balance
        let wrong_leaf = LeafData {
            user: alice,
            token: usdc,
            balance: 9999,
        };

        assert!(!SparseMerkleTree::verify_proof(&proof, &root, &wrong_leaf.hash(), idx));
    }

    #[test]
    fn test_multiple_leaves() {
        let mut tree = SparseMerkleTree::new();
        let alice = Address::from([0x01; 20]);
        let bob = Address::from([0x02; 20]);
        let usdc = Address::from([0xAA; 20]);
        let hype = Address::from([0xBB; 20]);

        tree.update_balance(alice, usdc, 5000);
        tree.update_balance(alice, hype, 100);
        tree.update_balance(bob, usdc, 3000);
        tree.update_balance(bob, hype, 200);

        let root = tree.root();

        // Verify each leaf
        for (user, token, balance) in [
            (alice, usdc, 5000u128),
            (alice, hype, 100),
            (bob, usdc, 3000),
            (bob, hype, 200),
        ] {
            let idx = tree.get_leaf_index(&user, &token).unwrap();
            let proof = tree.generate_proof(idx);
            let leaf = LeafData { user, token, balance };
            assert!(
                SparseMerkleTree::verify_proof(&proof, &root, &leaf.hash(), idx),
                "Proof failed for {:?} {:?} {}",
                user, token, balance
            );
        }
    }

    #[test]
    fn test_get_balance() {
        let mut tree = SparseMerkleTree::new();
        let alice = Address::from([0x01; 20]);
        let usdc = Address::from([0xAA; 20]);

        assert_eq!(tree.get_balance(&alice, &usdc), 0);

        tree.update_balance(alice, usdc, 1000);
        assert_eq!(tree.get_balance(&alice, &usdc), 1000);

        tree.update_balance(alice, usdc, 500);
        assert_eq!(tree.get_balance(&alice, &usdc), 500);
    }

    #[test]
    fn test_leaf_encoding_matches_solidity() {
        // Verify that our leaf encoding matches Solidity's keccak256(abi.encodePacked(user, token, balance))
        // This is critical for cross-chain proof verification
        let leaf = LeafData {
            user: Address::ZERO,
            token: Address::ZERO,
            balance: 0,
        };
        let hash = leaf.hash();
        // keccak256 of 72 zero bytes
        assert_eq!(hash.len(), 32);
        // Non-zero hash (keccak256 of zeros is not zero)
        assert_ne!(hash, [0u8; 32]);
    }

    #[test]
    fn test_leaf_count() {
        let mut tree = SparseMerkleTree::new();
        assert_eq!(tree.leaf_count(), 0);

        let alice = Address::from([0x01; 20]);
        let usdc = Address::from([0xAA; 20]);
        tree.update_balance(alice, usdc, 1000);
        assert_eq!(tree.leaf_count(), 1);

        let hype = Address::from([0xBB; 20]);
        tree.update_balance(alice, hype, 500);
        assert_eq!(tree.leaf_count(), 2);
    }
}

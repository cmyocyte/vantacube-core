use anchor_lang::prelude::*;
use sha2::{Sha256, Digest};

/// A Merkle tree for branch commitments
/// Used to commit to multiple transaction branches and prove inclusion
#[derive(Clone, Debug)]
pub struct MerkleTree {
    /// All leaves in the tree (branch hashes)
    pub leaves: Vec<[u8; 32]>,
    /// The Merkle root
    pub root: [u8; 32],
    /// Tree depth
    pub depth: usize,
}

/// A Merkle proof showing a leaf is in the tree
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Debug)]
pub struct MerkleProof {
    /// The leaf being proven
    pub leaf: [u8; 32],
    /// The sibling hashes along the path to root
    pub siblings: Vec<[u8; 32]>,
    /// The index of the leaf (u32 for Anchor serialization)
    pub index: u32,
}

impl MerkleTree {
    /// Create a new Merkle tree from leaves
    pub fn new(leaves: Vec<[u8; 32]>) -> Result<Self> {
        require!(!leaves.is_empty(), MerkleError::EmptyTree);
        require!(leaves.len() <= 256, MerkleError::TooManyLeaves);

        let depth = calculate_depth(leaves.len());
        let root = calculate_root(&leaves);

        Ok(Self {
            leaves,
            root,
            depth,
        })
    }

    /// Generate a Merkle proof for a specific leaf index
    pub fn generate_proof(&self, index: usize) -> Result<MerkleProof> {
        require!(index < self.leaves.len(), MerkleError::InvalidIndex);

        let leaf = self.leaves[index];
        let siblings = calculate_siblings(&self.leaves, index);

        Ok(MerkleProof {
            leaf,
            siblings,
            index: index as u32,
        })
    }

    /// Verify a Merkle proof against this tree's root
    pub fn verify_proof(&self, proof: &MerkleProof) -> bool {
        verify_merkle_proof(&self.root, proof)
    }
}

/// Calculate the depth needed for n leaves
fn calculate_depth(leaf_count: usize) -> usize {
    if leaf_count == 0 {
        return 0;
    }
    let mut depth = 0;
    let mut size = 1;
    while size < leaf_count {
        size *= 2;
        depth += 1;
    }
    depth
}

/// Calculate the Merkle root from leaves
fn calculate_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    if leaves.len() == 1 {
        return leaves[0];
    }

    // Build tree bottom-up
    let mut current_level: Vec<[u8; 32]> = leaves.to_vec();

    while current_level.len() > 1 {
        let mut next_level = Vec::new();

        // Hash pairs
        for chunk in current_level.chunks(2) {
            if chunk.len() == 2 {
                // Hash left and right
                next_level.push(hash_pair(&chunk[0], &chunk[1]));
            } else {
                // Odd node - hash with itself
                next_level.push(hash_pair(&chunk[0], &chunk[0]));
            }
        }

        current_level = next_level;
    }

    current_level[0]
}

/// Calculate sibling hashes for a Merkle proof
fn calculate_siblings(leaves: &[[u8; 32]], index: usize) -> Vec<[u8; 32]> {
    let mut siblings = Vec::new();
    let mut current_level: Vec<[u8; 32]> = leaves.to_vec();
    let mut current_index = index;

    while current_level.len() > 1 {
        // Get sibling at this level
        let sibling_index = if current_index % 2 == 0 {
            current_index + 1
        } else {
            current_index - 1
        };

        // Add sibling (or duplicate if no sibling exists)
        if sibling_index < current_level.len() {
            siblings.push(current_level[sibling_index]);
        } else {
            siblings.push(current_level[current_index]);
        }

        // Build next level
        let mut next_level = Vec::new();
        for chunk in current_level.chunks(2) {
            if chunk.len() == 2 {
                next_level.push(hash_pair(&chunk[0], &chunk[1]));
            } else {
                next_level.push(hash_pair(&chunk[0], &chunk[0]));
            }
        }

        current_level = next_level;
        current_index /= 2;
    }

    siblings
}

/// Verify a Merkle proof
pub fn verify_merkle_proof(root: &[u8; 32], proof: &MerkleProof) -> bool {
    let mut current_hash = proof.leaf;
    let mut current_index = proof.index as usize;

    // Walk up the tree using siblings
    for sibling in &proof.siblings {
        if current_index % 2 == 0 {
            // We're the left child
            current_hash = hash_pair(&current_hash, sibling);
        } else {
            // We're the right child
            current_hash = hash_pair(sibling, &current_hash);
        }
        current_index /= 2;
    }

    // Check if we reached the root
    current_hash == *root
}

/// Domain separation prefix for leaf nodes (H26 fix)
///
/// Prevents second-preimage attacks where an attacker crafts an internal node
/// that collides with a leaf hash. By prefixing leaves with 0x00 and internal
/// nodes with 0x01, the hash domains are separated.
const LEAF_PREFIX: u8 = 0x00;

/// Domain separation prefix for internal (branch) nodes (H26 fix)
const NODE_PREFIX: u8 = 0x01;

/// Hash two child nodes together with domain separation (H26 fix)
///
/// Format: SHA256(0x01 || left || right)
/// The 0x01 prefix separates internal node hashes from leaf hashes,
/// preventing second-preimage attacks.
pub fn hash_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([NODE_PREFIX]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Hash branch data to create a leaf with domain separation (H26 fix)
///
/// Format: SHA256(0x00 || recipient || amount)
/// The 0x00 prefix separates leaf hashes from internal node hashes.
pub fn hash_branch(recipient: &Pubkey, amount: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([LEAF_PREFIX]);
    hasher.update(recipient.as_ref());
    hasher.update(&amount.to_le_bytes());
    hasher.finalize().into()
}

#[error_code]
pub enum MerkleError {
    #[msg("Cannot create Merkle tree from empty leaves")]
    EmptyTree,
    #[msg("Too many leaves (max 256)")]
    TooManyLeaves,
    #[msg("Invalid leaf index")]
    InvalidIndex,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_single_leaf() {
        let leaf = [1u8; 32];
        let tree = MerkleTree::new(vec![leaf]).unwrap();
        
        // Single leaf tree: root = leaf
        assert_eq!(tree.root, leaf);
        assert_eq!(tree.depth, 0);
    }

    #[test]
    fn test_two_leaves() {
        let leaf1 = [1u8; 32];
        let leaf2 = [2u8; 32];
        let tree = MerkleTree::new(vec![leaf1, leaf2]).unwrap();
        
        // Root should be hash of both leaves
        let expected_root = hash_pair(&leaf1, &leaf2);
        assert_eq!(tree.root, expected_root);
        assert_eq!(tree.depth, 1);
    }

    #[test]
    fn test_merkle_proof_two_leaves() {
        let leaf1 = [1u8; 32];
        let leaf2 = [2u8; 32];
        let tree = MerkleTree::new(vec![leaf1, leaf2]).unwrap();
        
        // Proof for leaf1
        let proof = tree.generate_proof(0).unwrap();
        assert_eq!(proof.leaf, leaf1);
        assert_eq!(proof.siblings.len(), 1);
        assert_eq!(proof.siblings[0], leaf2);
        
        // Verify proof
        assert!(tree.verify_proof(&proof));
    }

    #[test]
    fn test_merkle_proof_four_leaves() {
        let leaves = vec![
            [1u8; 32],
            [2u8; 32],
            [3u8; 32],
            [4u8; 32],
        ];
        let tree = MerkleTree::new(leaves.clone()).unwrap();
        
        // Verify all proofs
        for i in 0..4 {
            let proof = tree.generate_proof(i).unwrap();
            assert!(tree.verify_proof(&proof), "Proof {} should verify", i);
        }
    }

    #[test]
    fn test_invalid_proof() {
        let leaves = vec![[1u8; 32], [2u8; 32]];
        let tree = MerkleTree::new(leaves).unwrap();
        
        // Create proof for leaf 0
        let mut proof = tree.generate_proof(0).unwrap();
        
        // Tamper with the leaf
        proof.leaf = [99u8; 32];
        
        // Should not verify
        assert!(!tree.verify_proof(&proof));
    }

    #[test]
    fn test_hash_branch() {
        let recipient = Pubkey::new_unique();
        let amount = 1000u64;
        
        let hash1 = hash_branch(&recipient, amount);
        let hash2 = hash_branch(&recipient, amount);
        
        // Same inputs = same hash
        assert_eq!(hash1, hash2);
        
        // Different amount = different hash
        let hash3 = hash_branch(&recipient, amount + 1);
        assert_ne!(hash1, hash3);
    }
}


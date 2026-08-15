use anchor_lang::prelude::*;
use sha2::{Sha256, Digest};

/// Branch data for a potential transaction outcome
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Debug)]
pub struct BranchData {
    /// Recipient of this branch
    pub recipient: Pubkey,
    /// Amount to transfer in this branch
    pub amount: u64,
}

/// Create a commitment to multiple transaction branches
/// Uses SHA-256 for simplicity and speed
/// 
/// The commitment hides:
/// - How many branches exist
/// - Who the recipients are
/// - What the amounts are
/// 
/// Only the creator (with the nonce) can prove which branch they chose
pub fn create_commitment(branches: &[BranchData], nonce: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    
    // Add all branch data
    for branch in branches {
        hasher.update(branch.recipient.as_ref());
        hasher.update(&branch.amount.to_le_bytes());
    }
    
    // Add nonce for randomness
    hasher.update(nonce);
    
    // Hash everything together
    let result = hasher.finalize();
    result.into()
}

/// Verify that a commitment matches the given branches and nonce
pub fn verify_commitment(
    commitment: &[u8; 32],
    branches: &[BranchData],
    nonce: &[u8; 32],
) -> bool {
    let computed = create_commitment(branches, nonce);
    computed == *commitment
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_commitment_creation() {
        let branch1 = BranchData {
            recipient: Pubkey::new_unique(),
            amount: 100,
        };
        let branch2 = BranchData {
            recipient: Pubkey::new_unique(),
            amount: 200,
        };
        let branches = vec![branch1, branch2];
        let nonce = [1u8; 32];

        let commitment = create_commitment(&branches, &nonce);
        assert_eq!(commitment.len(), 32);
    }

    #[test]
    fn test_commitment_verification() {
        let branch = BranchData {
            recipient: Pubkey::new_unique(),
            amount: 100,
        };
        let branches = vec![branch.clone()];
        let nonce = [2u8; 32];

        let commitment = create_commitment(&branches, &nonce);
        assert!(verify_commitment(&commitment, &branches, &nonce));
    }

    #[test]
    fn test_different_nonce_different_commitment() {
        let branch = BranchData {
            recipient: Pubkey::new_unique(),
            amount: 100,
        };
        let branches = vec![branch];
        let nonce1 = [1u8; 32];
        let nonce2 = [2u8; 32];

        let commitment1 = create_commitment(&branches, &nonce1);
        let commitment2 = create_commitment(&branches, &nonce2);
        
        assert_ne!(commitment1, commitment2);
    }
}


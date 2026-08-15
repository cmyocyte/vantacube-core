use anchor_lang::prelude::*;
use sha2::{Sha256, Digest};

/// Generate a nullifier for a specific branch
/// 
/// A nullifier is a unique hash that:
/// 1. Identifies a specific branch of a quantum transaction
/// 2. Can only be generated once the commitment is revealed
/// 3. Prevents re-execution of that branch
/// 
/// Formula: nullifier = SHA256(commitment || branch_index || nonce)
pub fn generate_nullifier(
    commitment: &[u8; 32],
    branch_index: u8,
    nonce: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(commitment);
    hasher.update(&[branch_index]);
    hasher.update(nonce);
    hasher.finalize().into()
}

/// Generate nullifiers for all OTHER branches (not the selected one)
/// 
/// When collapsing to branch X, we generate nullifiers for all branches != X
/// This cryptographically prevents those branches from ever being executed
pub fn generate_branch_nullifiers(
    commitment: &[u8; 32],
    branch_count: u8,
    selected_branch: u8,
    nonce: &[u8; 32],
) -> Vec<[u8; 32]> {
    let mut nullifiers = Vec::new();
    
    for i in 0..branch_count {
        if i != selected_branch {
            let nullifier = generate_nullifier(commitment, i, nonce);
            nullifiers.push(nullifier);
        }
    }
    
    nullifiers
}

/// Generate a nullifier for a privacy pool deposit
/// 
/// This prevents double-spending of deposits in the privacy pool
/// Formula: nullifier = SHA256(deposit_commitment || secret)
pub fn generate_deposit_nullifier(
    deposit_commitment: &[u8; 32],
    secret: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(deposit_commitment);
    hasher.update(secret);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_nullifier() {
        let commitment = [1u8; 32];
        let nonce = [2u8; 32];
        
        let nullifier = generate_nullifier(&commitment, 0, &nonce);
        
        // Should be deterministic
        let nullifier2 = generate_nullifier(&commitment, 0, &nonce);
        assert_eq!(nullifier, nullifier2);
        
        // Different branch index = different nullifier
        let nullifier3 = generate_nullifier(&commitment, 1, &nonce);
        assert_ne!(nullifier, nullifier3);
    }

    #[test]
    fn test_generate_branch_nullifiers() {
        let commitment = [1u8; 32];
        let nonce = [2u8; 32];
        let branch_count = 5;
        let selected_branch = 2;
        
        let nullifiers = generate_branch_nullifiers(
            &commitment,
            branch_count,
            selected_branch,
            &nonce,
        );
        
        // Should generate nullifiers for all branches except selected
        assert_eq!(nullifiers.len(), (branch_count - 1) as usize);
        
        // Each nullifier should be unique
        for i in 0..nullifiers.len() {
            for j in (i + 1)..nullifiers.len() {
                assert_ne!(nullifiers[i], nullifiers[j]);
            }
        }
        
        // Verify we can recreate the same nullifiers
        let expected_0 = generate_nullifier(&commitment, 0, &nonce);
        let expected_1 = generate_nullifier(&commitment, 1, &nonce);
        let expected_3 = generate_nullifier(&commitment, 3, &nonce);
        let expected_4 = generate_nullifier(&commitment, 4, &nonce);
        
        assert_eq!(nullifiers[0], expected_0); // branch 0
        assert_eq!(nullifiers[1], expected_1); // branch 1
        assert_eq!(nullifiers[2], expected_3); // branch 3 (skipped 2)
        assert_eq!(nullifiers[3], expected_4); // branch 4
    }

    #[test]
    fn test_single_branch_selected() {
        let commitment = [1u8; 32];
        let nonce = [2u8; 32];
        
        // If branch_count = 2, selecting branch 0 generates 1 nullifier
        let nullifiers = generate_branch_nullifiers(&commitment, 2, 0, &nonce);
        assert_eq!(nullifiers.len(), 1);
        
        // Should be nullifier for branch 1
        let expected = generate_nullifier(&commitment, 1, &nonce);
        assert_eq!(nullifiers[0], expected);
    }

    #[test]
    fn test_deposit_nullifier() {
        let deposit_commitment = [1u8; 32];
        let secret = [2u8; 32];
        
        let nullifier = generate_deposit_nullifier(&deposit_commitment, &secret);
        
        // Should be deterministic
        let nullifier2 = generate_deposit_nullifier(&deposit_commitment, &secret);
        assert_eq!(nullifier, nullifier2);
        
        // Different secret = different nullifier
        let secret2 = [3u8; 32];
        let nullifier3 = generate_deposit_nullifier(&deposit_commitment, &secret2);
        assert_ne!(nullifier, nullifier3);
    }

    #[test]
    fn test_nullifier_collision_resistance() {
        let commitment1 = [1u8; 32];
        let commitment2 = [2u8; 32];
        let nonce = [3u8; 32];
        
        // Same branch index, different commitments
        let nullifier1 = generate_nullifier(&commitment1, 0, &nonce);
        let nullifier2 = generate_nullifier(&commitment2, 0, &nonce);
        
        // Should be different
        assert_ne!(nullifier1, nullifier2);
    }
}


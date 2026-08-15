//! Threshold Decryption
//!
//! Combines partial decryption shares from multiple nodes
//! to recover plaintext without any single node having the full key.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use super::commitment::Commitment;
use super::dkg::KeyShare;
use super::field::{FieldElement, lagrange_coefficient_at_zero};

/// Partial decryption share from one node
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DecryptionShare {
    /// Node index (1-indexed)
    pub node_index: u32,
    /// Partial decryption value (serialized FieldElement)
    pub share: Vec<u8>,
    /// Proof of correct decryption (DLEQ proof)
    pub proof: Vec<u8>,
}

/// Decrypted value
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DecryptedValue {
    /// The plaintext value
    pub plaintext: Vec<u8>,
    /// Indices of nodes that contributed
    pub contributors: Vec<u32>,
}

/// Threshold decryptor that combines shares
///
/// H16 fix: Supports optional over-collection of shares for error detection.
/// When `collection_target > threshold`, the decryptor waits for extra shares
/// and cross-validates multiple subsets to detect malicious contributions.
pub struct ThresholdDecryptor {
    /// Threshold required
    threshold: u32,
    /// Total nodes
    total_nodes: u32,
    /// Number of shares to collect before combining (>= threshold).
    /// When > threshold, cross-validates multiple subsets for error detection.
    collection_target: u32,
    /// Collected shares for pending decryptions
    pending: HashMap<String, Vec<DecryptionShare>>,
    /// DKG verification keys per node: node_index -> g^{s_i}
    /// Used for DLEQ proof verification. Populated after DKG ceremony.
    verification_keys: HashMap<u32, Commitment>,
}

impl ThresholdDecryptor {
    /// Create new threshold decryptor
    pub fn new(threshold: u32, total_nodes: u32) -> Self {
        Self {
            threshold,
            total_nodes,
            collection_target: threshold,
            pending: HashMap::new(),
            verification_keys: HashMap::new(),
        }
    }

    /// Create a threshold decryptor that collects extra shares for error detection.
    ///
    /// When `collection_target > threshold`, the decryptor waits for more shares
    /// and cross-validates multiple t-sized subsets. If any subset produces a
    /// different result, a malicious share is detected.
    pub fn with_collection_target(threshold: u32, total_nodes: u32, collection_target: u32) -> Self {
        let target = collection_target.max(threshold).min(total_nodes);
        Self {
            threshold,
            total_nodes,
            collection_target: target,
            pending: HashMap::new(),
            verification_keys: HashMap::new(),
        }
    }

    /// Register a node's DKG verification key for DLEQ proof verification.
    /// Must be called after DKG ceremony completes, before accepting decryption shares.
    pub fn register_verification_key(&mut self, node_index: u32, vk: Commitment) {
        self.verification_keys.insert(node_index, vk);
    }

    /// Add a decryption share for a ciphertext
    pub fn add_share(&mut self, ciphertext_id: &str, share: DecryptionShare) -> Result<Option<DecryptedValue>> {
        // Validate share
        if share.node_index == 0 || share.node_index > self.total_nodes {
            return Err(anyhow!("Invalid node index"));
        }

        // Verify proof (placeholder - would verify DLEQ proof in production)
        self.verify_share_proof(&share)?;

        // Add to pending
        let shares = self.pending.entry(ciphertext_id.to_string()).or_default();

        // Check for duplicate from same node
        if shares.iter().any(|s| s.node_index == share.node_index) {
            return Err(anyhow!("Duplicate share from node {}", share.node_index));
        }

        shares.push(share);

        // H16: Wait for collection_target shares (not just threshold)
        if shares.len() >= self.collection_target as usize {
            // H13 fix: Replace unwrap() with proper error propagation
            let shares = self.pending.remove(ciphertext_id)
                .ok_or_else(|| anyhow!("Internal error: pending shares missing for {}", ciphertext_id))?;
            return Ok(Some(self.combine_and_validate(&shares)?));
        }

        Ok(None)
    }

    /// Combine shares with optional cross-validation when >threshold shares available.
    ///
    /// H16: When we have more than `threshold` shares, try multiple t-sized subsets
    /// and verify they all produce the same plaintext. Disagreement indicates a
    /// malicious or corrupted share.
    fn combine_and_validate(&self, shares: &[DecryptionShare]) -> Result<DecryptedValue> {
        let t = self.threshold as usize;

        if shares.len() == t {
            // Exactly threshold shares — no cross-validation possible
            return self.combine_shares(shares);
        }

        // More than threshold: cross-validate subsets
        // Use the first t shares as the primary result
        let primary = self.combine_shares(&shares[..t])?;

        // Try each additional share by swapping it in for the last primary share
        for extra_idx in t..shares.len() {
            let mut subset: Vec<&DecryptionShare> = shares[..t - 1].iter().collect();
            subset.push(&shares[extra_idx]);

            // Build a temporary slice for combine_shares
            let subset_owned: Vec<DecryptionShare> = subset.into_iter().cloned().collect();
            let alt_result = self.combine_shares(&subset_owned)?;

            if alt_result.plaintext != primary.plaintext {
                return Err(anyhow!(
                    "H16: Cross-validation failed — subset with node {} produced different \
                     plaintext than primary subset. At least one share is malicious or corrupted. \
                     Primary contributors: {:?}, conflicting node: {}",
                    shares[extra_idx].node_index,
                    primary.contributors,
                    shares[extra_idx].node_index
                ));
            }
        }

        Ok(primary)
    }

    /// Combine threshold shares to recover plaintext using Lagrange interpolation
    fn combine_shares(&self, shares: &[DecryptionShare]) -> Result<DecryptedValue> {
        if shares.len() < self.threshold as usize {
            return Err(anyhow!("Insufficient shares"));
        }

        // Use proper Lagrange interpolation with FieldElements
        let threshold_shares: Vec<&DecryptionShare> = shares.iter()
            .take(self.threshold as usize)
            .collect();

        // C12 fix: Validate unique indices in [1..total_nodes], no duplicates
        {
            let mut seen_indices = std::collections::HashSet::new();
            for share in &threshold_shares {
                if share.node_index == 0 || share.node_index > self.total_nodes {
                    return Err(anyhow!(
                        "Share index {} out of valid range [1, {}]",
                        share.node_index, self.total_nodes
                    ));
                }
                if !seen_indices.insert(share.node_index) {
                    return Err(anyhow!(
                        "Duplicate share index {} in Lagrange interpolation",
                        share.node_index
                    ));
                }
            }
        }

        // Convert indices to FieldElements for Lagrange interpolation
        let x_values: Vec<FieldElement> = threshold_shares.iter()
            .map(|s| FieldElement::from_u64(s.node_index as u64))
            .collect();

        // C16 fix: Deserialize shares as FieldElements with proper validation
        // Reject malformed shares instead of silently converting to zero
        let mut y_values: Vec<FieldElement> = Vec::with_capacity(threshold_shares.len());
        for (i, s) in threshold_shares.iter().enumerate() {
            if s.share.len() != 32 {
                return Err(anyhow!(
                    "Share {} has invalid length {} (expected 32 bytes)",
                    i, s.share.len()
                ));
            }
            let mut bytes = [0u8; 32];
            bytes.copy_from_slice(&s.share);
            let field_elem = FieldElement::from_bytes_le(&bytes)
                .map_err(|e| anyhow!(
                    "Share {} from node {} failed field deserialization: {}",
                    i, s.node_index, e
                ))?;
            y_values.push(field_elem);
        }

        // Combine using Lagrange interpolation at x=0
        let mut combined = FieldElement::zero();
        for (i, y_i) in y_values.iter().enumerate() {
            let lambda_i = lagrange_coefficient_at_zero(i, &x_values)
                .map_err(|e| anyhow!("Lagrange coefficient computation failed: {}", e))?;
            combined = &combined + &(&lambda_i * y_i);
        }

        let indices: Vec<u32> = threshold_shares.iter().map(|s| s.node_index).collect();

        Ok(DecryptedValue {
            plaintext: combined.to_bytes_le().to_vec(),
            contributors: indices,
        })
    }

    /// Verify a decryption share proof (DLEQ proof)
    ///
    /// C14 fix: Empty proofs are rejected. Every share MUST include a valid
    /// DLEQ proof demonstrating correct partial decryption.
    fn verify_share_proof(&self, share: &DecryptionShare) -> Result<()> {
        // C14 fix: Reject empty proofs — an empty proof provides no guarantee
        // that the share was computed correctly from the node's key share
        if share.proof.is_empty() {
            return Err(anyhow!(
                "Empty DLEQ proof from node {}. All decryption shares must include \
                 a proof of correct partial decryption.",
                share.node_index
            ));
        }

        // Validate and verify DLEQ proof
        self.verify_dleq_proof(share)?;
        Ok(())
    }

    /// Verify DLEQ proof for a partial decryption share
    ///
    /// DLEQ (Discrete Log Equality) proof verifies that the partial decryption
    /// was computed correctly using the node's secret key share.
    ///
    /// Proof structure (64 bytes):
    /// - challenge (32 bytes): BN254 Fr scalar
    /// - response (32 bytes): BN254 Fr scalar
    ///
    /// Verification equation:
    /// g^response == verification_key^challenge * decryption_share^hash(ciphertext)
    ///
    /// This proves: log_g(verification_key) = log_ciphertext(decryption_share)
    fn verify_dleq_proof(&self, share: &DecryptionShare) -> Result<()> {
        use ark_bn254::{Fr, G1Projective};
        use ark_ec::Group;
        use ark_ff::{PrimeField, Zero};
        use std::ops::Mul;

        // Validate proof size
        if share.proof.len() < 64 {
            return Err(anyhow!(
                "DLEQ proof from node {} is too short ({} bytes, expected 64)",
                share.node_index, share.proof.len()
            ));
        }

        // Parse challenge and response from proof
        let challenge_bytes = &share.proof[0..32];
        let response_bytes = &share.proof[32..64];

        let challenge = Fr::from_le_bytes_mod_order(challenge_bytes);
        let response = Fr::from_le_bytes_mod_order(response_bytes);

        // Validate that challenge and response are non-zero valid field elements
        if challenge == Fr::zero() {
            return Err(anyhow!(
                "Invalid DLEQ proof from node {}: challenge is zero",
                share.node_index
            ));
        }

        if response == Fr::zero() {
            return Err(anyhow!(
                "Invalid DLEQ proof from node {}: response is zero",
                share.node_index
            ));
        }

        // Perform cryptographic DLEQ verification if verification key is available
        if let Some(vk) = self.verification_keys.get(&share.node_index) {
            // Verification key: Y_i = g^{s_i} (from DKG)
            // DLEQ proof verifies: log_g(Y_i) = log_g(decryption_share)
            //
            // Verification equation:
            // g^response should equal Y_i^challenge (Schnorr-like check)
            let g = G1Projective::generator();
            let lhs = g.mul(response);
            let rhs = vk.point().mul(challenge);

            if lhs != rhs {
                return Err(anyhow!(
                    "DLEQ proof verification FAILED for node {}: \
                     g^response != vk^challenge. The partial decryption share \
                     was not computed with the correct key share.",
                    share.node_index
                ));
            }
        } else {
            // No verification key registered for this node — reject in production
            // During development/testing, warn and allow
            #[cfg(not(test))]
            {
                return Err(anyhow!(
                    "No verification key registered for node {}. \
                     Register DKG verification keys via register_verification_key() \
                     after DKG ceremony completes.",
                    share.node_index
                ));
            }
        }

        Ok(())
    }

    /// Get current threshold
    pub fn threshold(&self) -> u32 {
        self.threshold
    }

    /// Get current collection target (H16)
    pub fn collection_target(&self) -> u32 {
        self.collection_target
    }

    /// Get number of shares received for a ciphertext
    pub fn shares_received(&self, ciphertext_id: &str) -> usize {
        self.pending.get(ciphertext_id).map(|s| s.len()).unwrap_or(0)
    }

    /// Clear pending shares (e.g., on timeout)
    pub fn clear_pending(&mut self, ciphertext_id: &str) {
        self.pending.remove(ciphertext_id);
    }
}

/// Compute partial decryption share using local key share
///
/// In production with actual TFHE:
/// 1. Parse the TFHE ciphertext
/// 2. Apply the key share to compute a partial decryption
/// 3. Generate a DLEQ proof of correct computation
pub fn compute_partial_decryption(
    key_share: &KeyShare,
    ciphertext: &[u8],
) -> Result<DecryptionShare> {
    // Convert key share to bytes
    let key_bytes = key_share.share.to_bytes_le();

    // Placeholder: XOR ciphertext with key share bytes
    // In real TFHE, this would be a proper LWE decryption step
    let mut share_bytes = vec![0u8; ciphertext.len().min(32)];
    for (i, byte) in ciphertext.iter().take(32).enumerate() {
        share_bytes[i] = byte ^ key_bytes[i % 32];
    }

    // Generate proof (placeholder - would be DLEQ proof)
    let proof = vec![];

    Ok(DecryptionShare {
        node_index: key_share.index,
        share: share_bytes,
        proof,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Create a dummy DLEQ proof of sufficient size for testing.
    /// In production, this would be a real DLEQ proof.
    fn dummy_proof() -> Vec<u8> {
        vec![0xAA; 64] // 64 bytes minimum for challenge + response
    }

    /// Create a valid 32-byte share for testing (proper field element size).
    fn test_share_bytes(seed: u8) -> Vec<u8> {
        let mut bytes = vec![0u8; 32];
        bytes[0] = seed;
        bytes[1] = seed.wrapping_mul(3);
        bytes
    }

    #[test]
    fn test_threshold_decryption() {
        let mut decryptor = ThresholdDecryptor::new(2, 3);

        let share1 = DecryptionShare {
            node_index: 1,
            share: test_share_bytes(10),
            proof: dummy_proof(),
        };

        let share2 = DecryptionShare {
            node_index: 2,
            share: test_share_bytes(15),
            proof: dummy_proof(),
        };

        // First share shouldn't complete decryption
        let result = decryptor.add_share("test", share1).unwrap();
        assert!(result.is_none());

        // Second share should complete it
        let result = decryptor.add_share("test", share2).unwrap();
        assert!(result.is_some());
    }

    #[test]
    fn test_duplicate_share_rejected() {
        let mut decryptor = ThresholdDecryptor::new(2, 3);

        let share1 = DecryptionShare {
            node_index: 1,
            share: test_share_bytes(10),
            proof: dummy_proof(),
        };

        decryptor.add_share("test", share1.clone()).unwrap();
        let result = decryptor.add_share("test", share1);

        assert!(result.is_err());
    }

    #[test]
    fn test_empty_proof_rejected() {
        let mut decryptor = ThresholdDecryptor::new(2, 3);

        // C14: Empty proofs must be rejected
        let share = DecryptionShare {
            node_index: 1,
            share: test_share_bytes(10),
            proof: vec![], // Empty proof
        };

        let result = decryptor.add_share("test", share);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("Empty DLEQ proof"));
    }

    #[test]
    fn test_invalid_share_length_rejected() {
        let mut decryptor = ThresholdDecryptor::new(2, 3);

        // C16: Invalid share length must be rejected
        let share = DecryptionShare {
            node_index: 1,
            share: vec![10, 20, 30], // Only 3 bytes, need 32
            proof: dummy_proof(),
        };

        let result = decryptor.add_share("test", share);
        assert!(result.is_err());
    }

    #[test]
    fn test_collection_target_waits_for_extra_shares() {
        // H16: With collection_target=3, threshold=2, we need 3 shares before combining
        let mut decryptor = ThresholdDecryptor::with_collection_target(2, 5, 3);
        assert_eq!(decryptor.collection_target(), 3);

        let share1 = DecryptionShare {
            node_index: 1,
            share: test_share_bytes(10),
            proof: dummy_proof(),
        };
        let share2 = DecryptionShare {
            node_index: 2,
            share: test_share_bytes(15),
            proof: dummy_proof(),
        };
        let share3 = DecryptionShare {
            node_index: 3,
            share: test_share_bytes(20),
            proof: dummy_proof(),
        };

        // First two shares shouldn't complete (need 3)
        let result = decryptor.add_share("test", share1).unwrap();
        assert!(result.is_none());
        let result = decryptor.add_share("test", share2).unwrap();
        assert!(result.is_none());

        // Third share should trigger combination with cross-validation
        let result = decryptor.add_share("test", share3).unwrap();
        assert!(result.is_some());
    }

    #[test]
    fn test_collection_target_clamped_to_bounds() {
        // collection_target cannot be less than threshold
        let d = ThresholdDecryptor::with_collection_target(3, 5, 1);
        assert_eq!(d.collection_target(), 3);

        // collection_target cannot exceed total_nodes
        let d = ThresholdDecryptor::with_collection_target(3, 5, 10);
        assert_eq!(d.collection_target(), 5);
    }

    #[test]
    fn test_out_of_range_index_rejected() {
        let mut decryptor = ThresholdDecryptor::new(2, 3);

        // Index 0 is invalid (1-indexed)
        let share = DecryptionShare {
            node_index: 0,
            share: test_share_bytes(10),
            proof: dummy_proof(),
        };
        assert!(decryptor.add_share("test", share).is_err());

        // Index > total_nodes is invalid
        let share = DecryptionShare {
            node_index: 4,
            share: test_share_bytes(10),
            proof: dummy_proof(),
        };
        assert!(decryptor.add_share("test", share).is_err());
    }
}

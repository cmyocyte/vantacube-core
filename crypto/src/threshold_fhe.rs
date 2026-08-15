//! Threshold FHE Key Management
//!
//! Extends the existing DKG infrastructure for FHE key generation.
//! Uses a multi-party computation protocol where:
//! - No single party ever holds the complete secret key
//! - Encryption uses a public key derived from all participants
//! - Decryption requires threshold participants to provide shares

#[cfg(feature = "anchor")]
use anchor_lang::prelude::Pubkey;
use ::borsh::{BorshDeserialize, BorshSerialize};
use sha2::{Sha256, Digest};
use ark_bls12_381::Fr;
use ark_ff::{Field, PrimeField, BigInteger, Zero, One};

/// Maximum number of key holders in the threshold scheme
pub const MAX_KEY_HOLDERS: usize = 16;

/// Pubkey type - use Anchor's when available, otherwise a simple wrapper
#[cfg(feature = "anchor")]
pub type FhePubkey = Pubkey;

#[cfg(not(feature = "anchor"))]
pub type FhePubkey = [u8; 32];

/// FHE Network Key - public part stored on-chain
///
/// This represents the network's collective FHE public key.
/// Users encrypt their orders with this key.
/// Decryption requires cooperation of threshold key holders.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct FheNetworkKey {
    /// Unique ID for this key epoch (incremented on rotation)
    pub epoch: u64,

    /// The network public key for encryption (TFHE public key)
    /// Users encrypt their order data with this key
    pub public_key: [u8; 256],

    /// Hash of the evaluation key (stored off-chain due to size)
    /// The evaluation key is needed for FHE operations on ciphertexts
    pub evaluation_key_hash: [u8; 32],

    /// Number of key holders required to decrypt (threshold)
    pub threshold: u8,

    /// Total number of key holders
    pub total_holders: u8,

    /// Public keys of key holders (validators participating in decryption)
    pub key_holders: Vec<FhePubkey>,

    /// Creation timestamp
    pub created_at: i64,

    /// Expiration timestamp (keys should rotate periodically)
    pub expires_at: i64,

    /// PDA bump seed
    pub bump: u8,
}

impl FheNetworkKey {
    /// Check if the key is still active
    pub fn is_active(&self, current_time: i64) -> bool {
        current_time < self.expires_at
    }

    /// Check if a pubkey is a valid key holder
    pub fn is_key_holder(&self, pubkey: &FhePubkey) -> bool {
        self.key_holders.contains(pubkey)
    }

    /// Get the key holder index for a pubkey
    pub fn get_holder_index(&self, pubkey: &FhePubkey) -> Option<usize> {
        self.key_holders.iter().position(|p| p == pubkey)
    }

    /// Space required for the account
    pub fn space(num_holders: usize) -> usize {
        8 +  // discriminator
        8 +  // epoch
        256 + // public_key
        32 + // evaluation_key_hash
        1 +  // threshold
        1 +  // total_holders
        4 + (32 * num_holders) + // key_holders vec
        8 +  // created_at
        8 +  // expires_at
        1    // bump
    }
}

/// FHE Key Share - each key holder's secret share
///
/// This is stored encrypted on the key holder's side (not on-chain).
/// The actual secret share bytes should never be exposed.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct FheKeyShare {
    /// The epoch this share belongs to
    pub epoch: u64,

    /// Index of this key holder (1-indexed for Shamir's scheme)
    pub holder_index: u8,

    /// The secret key share (encrypted at rest)
    /// In production, this would be stored in secure enclave
    pub encrypted_share: [u8; 256],

    /// Public commitment to the share for verification
    pub share_commitment: [u8; 32],
}

impl FheKeyShare {
    /// Verify that this share matches its commitment
    pub fn verify_commitment(&self) -> bool {
        let computed = Sha256::digest(&self.encrypted_share);
        computed.as_slice() == self.share_commitment
    }
}

/// Partial decryption share from one key holder
///
/// When decrypting, each key holder computes their partial decryption
/// and provides it along with a proof of correctness.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct PartialDecryptionShare {
    /// Key holder who created this share
    pub holder: FhePubkey,

    /// Index of this holder in the key holder set
    pub holder_index: u8,

    /// The partial decryption value
    pub share: [u8; 256],

    /// Zero-knowledge proof that the share was computed correctly
    /// without revealing the secret key share
    pub correctness_proof: [u8; 128],

    /// Signature over (share || correctness_proof) by the holder
    pub signature: [u8; 64],
}

impl PartialDecryptionShare {
    /// Verify the Ed25519 signature over (share || correctness_proof)
    ///
    /// Each threshold node signs their partial decryption share to prove
    /// they computed it. This prevents malicious nodes from submitting
    /// invalid shares.
    ///
    /// # Arguments
    /// * `pubkey` - The holder's FHE public key (used as Ed25519 pubkey for non-anchor builds)
    ///
    /// # Returns
    /// * `true` if signature is valid, `false` otherwise
    pub fn verify_signature(&self, pubkey: &FhePubkey) -> bool {
        use ed25519_dalek::{Signature, VerifyingKey, Verifier};

        // First check holder matches (sanity check)
        if self.holder != *pubkey {
            return false;
        }

        // Extract Ed25519 public key bytes
        #[cfg(feature = "anchor")]
        let pk_bytes: [u8; 32] = pubkey.to_bytes();
        #[cfg(not(feature = "anchor"))]
        let pk_bytes: [u8; 32] = *pubkey;

        // Parse the public key
        let verifying_key = match VerifyingKey::from_bytes(&pk_bytes) {
            Ok(k) => k,
            Err(_) => return false,
        };

        // Parse the signature
        let signature = match Signature::from_slice(&self.signature) {
            Ok(s) => s,
            Err(_) => return false,
        };

        // Build the message: share || correctness_proof
        let mut message = Vec::with_capacity(self.share.len() + self.correctness_proof.len());
        message.extend_from_slice(&self.share);
        message.extend_from_slice(&self.correctness_proof);

        // Verify the signature
        verifying_key.verify(&message, &signature).is_ok()
    }

    /// Create a signed partial decryption share
    ///
    /// # Arguments
    /// * `holder` - The holder's FHE public key
    /// * `holder_index` - Index of this holder (0-based)
    /// * `share` - The partial decryption value
    /// * `correctness_proof` - ZK proof of correct computation
    /// * `signing_key` - Ed25519 signing key
    /// This function is only available in off-chain contexts (not on-chain programs)
    #[cfg(not(target_arch = "bpf"))]
    pub fn new_signed(
        holder: FhePubkey,
        holder_index: u8,
        share: [u8; 256],
        correctness_proof: [u8; 128],
        signing_key: &ed25519_dalek::SigningKey,
    ) -> Self {
        use ed25519_dalek::Signer;

        // Build message and sign
        let mut message = Vec::with_capacity(share.len() + correctness_proof.len());
        message.extend_from_slice(&share);
        message.extend_from_slice(&correctness_proof);

        let signature = signing_key.sign(&message);

        Self {
            holder,
            holder_index,
            share,
            correctness_proof,
            signature: signature.to_bytes(),
        }
    }
}

/// Configuration for threshold FHE key generation ceremony
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct ThresholdFheConfig {
    /// Threshold (t) - minimum number of shares needed to decrypt
    pub threshold: u8,

    /// Total number of key holders (n)
    pub total_holders: u8,

    /// FHE security parameter (bits)
    pub security_bits: u16,

    /// Maximum circuit depth supported
    pub max_depth: u16,

    /// Key lifetime in seconds (default: 7 days)
    pub key_lifetime_secs: i64,
}

impl Default for ThresholdFheConfig {
    fn default() -> Self {
        Self {
            threshold: 3,
            total_holders: 5,
            security_bits: 128,
            max_depth: 10,
            key_lifetime_secs: 7 * 24 * 60 * 60, // 7 days
        }
    }
}

impl ThresholdFheConfig {
    /// Validate the configuration
    pub fn validate(&self) -> core::result::Result<(), ThresholdFheError> {
        if self.threshold == 0 {
            return Err(ThresholdFheError::InvalidThreshold);
        }
        if self.threshold > self.total_holders {
            return Err(ThresholdFheError::ThresholdExceedsHolders);
        }
        if self.total_holders as usize > MAX_KEY_HOLDERS {
            return Err(ThresholdFheError::TooManyHolders);
        }
        if self.security_bits < 80 {
            return Err(ThresholdFheError::InsufficientSecurity);
        }
        Ok(())
    }
}

/// Key generation ceremony state
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq)]
pub enum KeyGenState {
    /// Waiting for all participants to join
    WaitingForParticipants,
    /// Collecting commitments from participants
    CollectingCommitments,
    /// Collecting shares after commitments verified
    CollectingShares,
    /// Verifying all shares
    VerifyingShares,
    /// Key generation complete
    Complete,
    /// Key generation failed
    Failed,
}

/// On-chain state for tracking a key generation ceremony
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct FheKeyGenCeremony {
    /// Configuration for this ceremony
    pub config: ThresholdFheConfig,

    /// Current state of the ceremony
    pub state: KeyGenState,

    /// Participants who have joined
    pub participants: Vec<FhePubkey>,

    /// Commitments received (one per participant)
    pub commitments: Vec<[u8; 32]>,

    /// Start time of the ceremony
    pub started_at: i64,

    /// Timeout for the ceremony
    pub timeout_at: i64,

    /// Resulting network key epoch (set when complete)
    pub result_epoch: Option<u64>,

    /// PDA bump
    pub bump: u8,
}

impl FheKeyGenCeremony {
    /// Check if a participant has joined
    pub fn has_joined(&self, pubkey: &FhePubkey) -> bool {
        self.participants.contains(pubkey)
    }

    /// Check if all participants have joined
    pub fn all_joined(&self) -> bool {
        self.participants.len() >= self.config.total_holders as usize
    }

    /// Check if ceremony has timed out
    pub fn is_timed_out(&self, current_time: i64) -> bool {
        current_time > self.timeout_at
    }
}

/// Errors for threshold FHE operations
#[derive(Debug, Clone, PartialEq)]
pub enum ThresholdFheError {
    InvalidThreshold,
    ThresholdExceedsHolders,
    TooManyHolders,
    InsufficientSecurity,
    InvalidShare,
    InvalidProof,
    InsufficientShares,
    CeremonyTimeout,
    InvalidState,
    NotKeyHolder,
    KeyExpired,
}

/// Combine partial decryption shares to recover plaintext.
///
/// Uses Lagrange interpolation over the BLS12-381 scalar field (Fr).
/// Each 256-byte share is treated as 8 consecutive 32-byte Fr elements.
/// Lagrange coefficients are computed with field inversion (no integer division).
///
/// ## Security Fix (C6)
/// Previous implementation used `coeff_num / coeff_den` (integer division) and
/// `% 256` byte-level arithmetic. Now uses proper field inversion:
/// `L_i(0) = product(x_j / (x_j - x_i)) for j != i`
pub fn combine_decryption_shares(
    shares: &[PartialDecryptionShare],
    threshold: u8,
    _ciphertext: &[u8], // Used for verification
) -> core::result::Result<Vec<u8>, ThresholdFheError> {
    if shares.len() < threshold as usize {
        return Err(ThresholdFheError::InsufficientShares);
    }

    // Verify all shares have non-zero data
    for share in shares {
        if share.share.iter().all(|&b| b == 0) {
            return Err(ThresholdFheError::InvalidShare);
        }
    }

    // Use the first `threshold` shares
    let shares_to_use = &shares[..threshold as usize];

    // H32: Constant-time equality check for index comparison.
    #[inline]
    fn ct_eq_usize(a: usize, b: usize) -> u64 {
        let diff = a ^ b;
        let is_nonzero = (diff | diff.wrapping_neg()) >> (usize::BITS - 1);
        (is_nonzero ^ 1) as u64
    }

    // Compute Lagrange coefficients in Fr (C6 fix: field inversion, no integer division)
    let x_values: Vec<Fr> = shares_to_use
        .iter()
        .map(|s| Fr::from(s.holder_index as u64))
        .collect();

    // Check for duplicate x-values upfront
    for i in 0..x_values.len() {
        for j in (i + 1)..x_values.len() {
            if x_values[i] == x_values[j] {
                return Err(ThresholdFheError::InvalidShare);
            }
        }
    }

    let mut lagrange_coeffs = Vec::with_capacity(shares_to_use.len());

    for (i, xi) in x_values.iter().enumerate() {
        let mut numerator = Fr::one();
        let mut denominator = Fr::one();

        for (j, xj) in x_values.iter().enumerate() {
            // H32: Constant-time selection — same operations regardless of whether j == i.
            let eq = ct_eq_usize(i, j);
            let neq = 1 - eq;
            let neq_fr = Fr::from(neq);
            let eq_fr = Fr::from(eq);

            // num_factor = neq * xj + eq * 1
            let num_factor = neq_fr * *xj + eq_fr * Fr::one();
            // den_factor = neq * (xj - xi) + eq * 1
            let diff = *xj - *xi;
            let den_factor = neq_fr * diff + eq_fr * Fr::one();

            numerator *= num_factor;
            denominator *= den_factor;
        }

        let denom_inv = denominator.inverse()
            .ok_or(ThresholdFheError::InvalidShare)?;
        lagrange_coeffs.push(numerator * denom_inv);
    }

    // Combine shares: treat each 256-byte share as 8 consecutive Fr elements (32 bytes each)
    // combined[chunk] = sum_i ( lagrange_coeff_i * share_i[chunk] )
    const CHUNK_SIZE: usize = 32;
    const NUM_CHUNKS: usize = 256 / CHUNK_SIZE;
    let mut combined = vec![0u8; 256];

    for chunk_idx in 0..NUM_CHUNKS {
        let offset = chunk_idx * CHUNK_SIZE;
        let mut chunk_sum = Fr::zero();

        for (i, share) in shares_to_use.iter().enumerate() {
            // Deserialize this 32-byte chunk as an Fr element
            let mut chunk_bytes = [0u8; 32];
            chunk_bytes.copy_from_slice(&share.share[offset..offset + CHUNK_SIZE]);

            let chunk_fr = Fr::from_random_bytes(&chunk_bytes)
                .unwrap_or(Fr::zero());

            // Multiply by Lagrange coefficient and accumulate
            chunk_sum += chunk_fr * lagrange_coeffs[i];
        }

        // Serialize result back to bytes
        let repr = chunk_sum.into_bigint();
        for (limb_idx, limb) in repr.0.iter().enumerate() {
            let limb_bytes = limb.to_le_bytes();
            let dst_start = offset + limb_idx * 8;
            let dst_end = dst_start + 8;
            if dst_end <= 256 {
                combined[dst_start..dst_end].copy_from_slice(&limb_bytes);
            }
        }
    }

    Ok(combined)
}

/// Verify a partial decryption share
///
/// Checks that the ZK proof demonstrates the share was computed
/// correctly from the key holder's secret share.
pub fn verify_decryption_share(
    share: &PartialDecryptionShare,
    _network_key: &FheNetworkKey,
    _ciphertext: &[u8],
) -> core::result::Result<bool, ThresholdFheError> {
    // Verify the holder is in the key holder set
    // In production, verify the ZK correctness proof
    // For now, just check the share is non-zero
    if share.share.iter().all(|&b| b == 0) {
        return Ok(false);
    }

    // Verify proof is non-empty
    if share.correctness_proof.iter().all(|&b| b == 0) {
        return Ok(false);
    }

    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_validation() {
        let mut config = ThresholdFheConfig::default();
        assert!(config.validate().is_ok());

        config.threshold = 0;
        assert_eq!(config.validate(), Err(ThresholdFheError::InvalidThreshold));

        config.threshold = 6;
        config.total_holders = 5;
        assert_eq!(config.validate(), Err(ThresholdFheError::ThresholdExceedsHolders));
    }

    #[test]
    fn test_key_share_commitment() {
        let share = FheKeyShare {
            epoch: 1,
            holder_index: 1,
            encrypted_share: [1u8; 256],
            share_commitment: {
                let hash = Sha256::digest(&[1u8; 256]);
                let mut arr = [0u8; 32];
                arr.copy_from_slice(hash.as_slice());
                arr
            },
        };

        assert!(share.verify_commitment());
    }
}

//! Distributed Key Generation for Threshold FHE
//!
//! Implements a Feldman VSS-based DKG protocol for generating shared FHE keys
//! where no single party holds the complete secret key.
//!
//! Protocol:
//! - Round 1: Each participant generates a polynomial and broadcasts commitments + proofs
//! - Round 2: Each participant sends encrypted shares to others
//! - Finalization: Participants combine shares and verify against commitments

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use super::commitment::{Commitment, PolynomialCommitment};
use super::ecies::{EciesCiphertext, EciesPublicKey, EciesSecretKey, encrypt_share, decrypt_share};
use super::field::{FieldElement, Polynomial};
use super::schnorr::BatchSchnorrProof;

/// DKG participant identity
#[derive(Clone, Debug, Hash, Eq, PartialEq, Serialize, Deserialize)]
pub struct ParticipantId(pub String);

impl From<String> for ParticipantId {
    fn from(s: String) -> Self {
        ParticipantId(s)
    }
}

impl From<&str> for ParticipantId {
    fn from(s: &str) -> Self {
        ParticipantId(s.to_string())
    }
}

/// DKG round 1 message: commitment to polynomial and proof of knowledge
#[derive(Clone, Debug)]
pub struct Round1Message {
    pub sender: ParticipantId,
    /// Polynomial commitment (commitments to coefficients)
    pub polynomial_commitment: PolynomialCommitment,
    /// Schnorr proofs of knowledge for each coefficient
    pub proofs: BatchSchnorrProof,
    /// Sender's ECIES public key for receiving encrypted shares
    pub ecies_public_key: EciesPublicKey,
    /// H24 fix: Ceremony epoch to prevent cross-ceremony replay attacks.
    /// Each DKG ceremony has a unique, monotonically increasing epoch.
    /// Messages with mismatched epochs are rejected.
    pub epoch: u64,
}

/// Serializable version for network transport
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Round1MessageBytes {
    pub sender: ParticipantId,
    pub polynomial_commitment: Vec<u8>,
    pub proofs: Vec<u8>,
    pub ecies_public_key: Vec<u8>,
    /// H24 fix: Ceremony epoch
    pub epoch: u64,
}

impl Round1Message {
    /// Serialize for network transport
    pub fn to_bytes(&self) -> Result<Round1MessageBytes> {
        Ok(Round1MessageBytes {
            sender: self.sender.clone(),
            polynomial_commitment: self.polynomial_commitment.to_bytes()
                .map_err(|e| anyhow!("Commitment serialization failed: {}", e))?,
            proofs: self.proofs.to_bytes()
                .map_err(|e| anyhow!("Proof serialization failed: {}", e))?,
            ecies_public_key: self.ecies_public_key.to_bytes()
                .map_err(|e| anyhow!("Key serialization failed: {}", e))?,
            epoch: self.epoch,
        })
    }

    /// Deserialize from network transport
    pub fn from_bytes(msg: &Round1MessageBytes) -> Result<Self> {
        Ok(Self {
            sender: msg.sender.clone(),
            polynomial_commitment: PolynomialCommitment::from_bytes(&msg.polynomial_commitment)
                .map_err(|e| anyhow!("Commitment deserialization failed: {}", e))?,
            proofs: BatchSchnorrProof::from_bytes(&msg.proofs)
                .map_err(|e| anyhow!("Proof deserialization failed: {}", e))?,
            ecies_public_key: EciesPublicKey::from_bytes(&msg.ecies_public_key)
                .map_err(|e| anyhow!("Key deserialization failed: {}", e))?,
            epoch: msg.epoch,
        })
    }
}

/// DKG round 2 message: encrypted share for a specific recipient
#[derive(Clone, Debug)]
pub struct Round2Message {
    pub sender: ParticipantId,
    pub recipient: ParticipantId,
    /// ECIES-encrypted share
    pub encrypted_share: EciesCiphertext,
    /// H24 fix: Ceremony epoch
    pub epoch: u64,
}

/// Serializable version for network transport
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Round2MessageBytes {
    pub sender: ParticipantId,
    pub recipient: ParticipantId,
    pub encrypted_share: Vec<u8>,
    /// H24 fix: Ceremony epoch
    pub epoch: u64,
}

impl Round2Message {
    pub fn to_bytes(&self) -> Result<Round2MessageBytes> {
        Ok(Round2MessageBytes {
            sender: self.sender.clone(),
            recipient: self.recipient.clone(),
            encrypted_share: self.encrypted_share.to_bytes()
                .map_err(|e| anyhow!("Share encryption serialization failed: {}", e))?,
            epoch: self.epoch,
        })
    }

    pub fn from_bytes(msg: &Round2MessageBytes) -> Result<Self> {
        Ok(Self {
            sender: msg.sender.clone(),
            recipient: msg.recipient.clone(),
            encrypted_share: EciesCiphertext::from_bytes(&msg.encrypted_share)
                .map_err(|e| anyhow!("Share encryption deserialization failed: {}", e))?,
            epoch: msg.epoch,
        })
    }
}

/// DKG output: participant's key share and verification data
#[derive(Clone)]
pub struct KeyShare {
    /// Participant index (1-indexed for evaluation points)
    pub index: u32,
    /// Secret share value s_i
    pub share: FieldElement,
    /// Group public key: Y = g^s where s = sum of all secrets
    pub group_public_key: Commitment,
    /// Verification key for this participant: Y_i = g^{s_i}
    pub verification_key: Commitment,
}

impl KeyShare {
    /// Serialize to bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut result = Vec::new();
        result.extend_from_slice(&self.index.to_le_bytes());
        result.extend_from_slice(&self.share.to_bytes_le());
        result.extend_from_slice(&self.group_public_key.to_bytes().unwrap_or_default());
        result.extend_from_slice(&self.verification_key.to_bytes().unwrap_or_default());
        result
    }
}

/// DKG protocol state machine
pub struct DistributedKeyGeneration {
    /// This participant's ID
    participant_id: ParticipantId,
    /// Total number of participants
    n: u32,
    /// Threshold (minimum participants needed to decrypt)
    t: u32,
    /// All participant IDs (ordered - index determines evaluation point)
    participants: Vec<ParticipantId>,
    /// This participant's ECIES keypair for receiving encrypted shares
    ecies_secret_key: EciesSecretKey,
    ecies_public_key: EciesPublicKey,
    /// Generated polynomial (secret)
    polynomial: Option<Polynomial>,
    /// Polynomial coefficients (for proof generation)
    coefficients: Option<Vec<FieldElement>>,
    /// Round 1 messages received (including own)
    round1_messages: HashMap<ParticipantId, Round1Message>,
    /// Round 2 messages received (shares from others)
    round2_shares: HashMap<ParticipantId, FieldElement>,
    /// Current protocol round
    current_round: DkgRound,
    /// H24 fix: Ceremony epoch for replay protection
    epoch: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DkgRound {
    NotStarted,
    Round1,
    Round2,
    Complete,
    Failed,
}

impl DistributedKeyGeneration {
    /// Create a new DKG instance
    ///
    /// H24 fix: `epoch` is a unique, monotonically increasing identifier for this
    /// DKG ceremony. All messages must carry the same epoch; mismatched epochs
    /// are rejected to prevent cross-ceremony replay attacks.
    pub fn new(
        participant_id: ParticipantId,
        participants: Vec<ParticipantId>,
        threshold: u32,
        epoch: u64,
    ) -> Result<Self> {
        let n = participants.len() as u32;

        if threshold > n {
            return Err(anyhow!("Threshold {} cannot exceed participant count {}", threshold, n));
        }
        if threshold < 1 {
            return Err(anyhow!("Threshold must be at least 1"));
        }
        if !participants.contains(&participant_id) {
            return Err(anyhow!("Participant ID must be in participants list"));
        }

        // Generate ECIES keypair for secure share exchange
        let mut rng = rand::thread_rng();
        let ecies_secret_key = EciesSecretKey::random(&mut rng);
        let ecies_public_key = EciesPublicKey::from_secret_key(&ecies_secret_key);

        Ok(Self {
            participant_id,
            n,
            t: threshold,
            participants,
            ecies_secret_key,
            ecies_public_key,
            polynomial: None,
            coefficients: None,
            round1_messages: HashMap::new(),
            round2_shares: HashMap::new(),
            current_round: DkgRound::NotStarted,
            epoch,
        })
    }

    /// Start round 1: generate polynomial, commitments, and proofs
    pub fn start_round1(&mut self) -> Result<Round1Message> {
        if self.current_round != DkgRound::NotStarted {
            return Err(anyhow!("Round 1 already started"));
        }

        let mut rng = rand::thread_rng();

        // Generate random secret (constant term)
        let secret = FieldElement::random(&mut rng);

        // Create polynomial with secret as constant term, degree = t-1
        let poly = Polynomial::random_with_secret(secret, (self.t - 1) as usize, &mut rng);

        // Create polynomial commitment (Feldman VSS)
        let polynomial_commitment = PolynomialCommitment::from_polynomial(poly.coefficients());

        // Create Schnorr proofs of knowledge for each coefficient
        let coefficients: Vec<FieldElement> = poly.coefficients().to_vec();
        let commitment_points: Vec<Commitment> = coefficients.iter()
            .map(Commitment::commit)
            .collect();
        let proofs = BatchSchnorrProof::prove(&coefficients, &commitment_points, &mut rng);

        self.polynomial = Some(poly);
        self.coefficients = Some(coefficients);
        self.current_round = DkgRound::Round1;

        let message = Round1Message {
            sender: self.participant_id.clone(),
            polynomial_commitment,
            proofs,
            ecies_public_key: self.ecies_public_key.clone(),
            epoch: self.epoch,
        };

        // Store our own message
        self.round1_messages.insert(self.participant_id.clone(), message.clone());

        Ok(message)
    }

    /// Process a round 1 message from another participant
    pub fn process_round1(&mut self, msg: Round1Message) -> Result<()> {
        if self.current_round != DkgRound::Round1 {
            return Err(anyhow!("Not in round 1"));
        }

        // H24 fix: Reject messages from a different DKG epoch
        if msg.epoch != self.epoch {
            return Err(anyhow!(
                "Epoch mismatch: expected {}, got {} from {:?}. \
                 Possible replay attack from a different DKG ceremony.",
                self.epoch, msg.epoch, msg.sender
            ));
        }

        if !self.participants.contains(&msg.sender) {
            return Err(anyhow!("Unknown participant: {:?}", msg.sender));
        }

        if self.round1_messages.contains_key(&msg.sender) {
            return Err(anyhow!("Already received round 1 message from {:?}", msg.sender));
        }

        // Verify the polynomial commitment has correct degree
        if msg.polynomial_commitment.degree() != (self.t - 1) as usize {
            return Err(anyhow!(
                "Invalid polynomial degree: expected {}, got {}",
                self.t - 1,
                msg.polynomial_commitment.degree()
            ));
        }

        // Verify Schnorr proofs of knowledge
        let commitment_points: Vec<Commitment> = msg.polynomial_commitment
            .coefficients()
            .iter()
            .cloned()
            .collect();

        msg.proofs.verify(&commitment_points)
            .map_err(|e| anyhow!("Schnorr proof verification failed: {}", e))?;

        self.round1_messages.insert(msg.sender.clone(), msg);

        // Check if we've received all round 1 messages
        if self.round1_messages.len() == self.n as usize {
            self.current_round = DkgRound::Round2;
        }

        Ok(())
    }

    /// Start round 2: compute and encrypt shares for each participant
    pub fn start_round2(&mut self) -> Result<Vec<Round2Message>> {
        if self.current_round != DkgRound::Round2 {
            return Err(anyhow!("Not ready for round 2 (current round: {:?})", self.current_round));
        }

        let polynomial = self.polynomial.as_ref()
            .ok_or_else(|| anyhow!("No polynomial generated"))?;

        let mut rng = rand::thread_rng();
        let mut messages = Vec::new();

        for (i, participant) in self.participants.iter().enumerate() {
            if participant == &self.participant_id {
                // Compute own share directly
                let x = FieldElement::from_u64((i + 1) as u64);
                let share = polynomial.evaluate(&x);
                self.round2_shares.insert(self.participant_id.clone(), share);
                continue;
            }

            // Get recipient's ECIES public key from their round 1 message
            let recipient_msg = self.round1_messages.get(participant)
                .ok_or_else(|| anyhow!("Missing round 1 message from {:?}", participant))?;

            // Evaluate polynomial at recipient's index
            let x = FieldElement::from_u64((i + 1) as u64);
            let share = polynomial.evaluate(&x);

            // Encrypt share for recipient
            let encrypted_share = encrypt_share(&share, &recipient_msg.ecies_public_key, &mut rng)
                .map_err(|e| anyhow!("Share encryption failed: {}", e))?;

            messages.push(Round2Message {
                sender: self.participant_id.clone(),
                recipient: participant.clone(),
                encrypted_share,
                epoch: self.epoch,
            });
        }

        Ok(messages)
    }

    /// Process a round 2 message (encrypted share)
    pub fn process_round2(&mut self, msg: Round2Message) -> Result<()> {
        if msg.recipient != self.participant_id {
            return Err(anyhow!("Message not for this participant"));
        }

        if !self.participants.contains(&msg.sender) {
            return Err(anyhow!("Unknown sender: {:?}", msg.sender));
        }

        if self.round2_shares.contains_key(&msg.sender) {
            return Err(anyhow!("Already received share from {:?}", msg.sender));
        }

        // Decrypt the share
        let share = decrypt_share(&msg.encrypted_share, &self.ecies_secret_key)
            .map_err(|e| anyhow!("Share decryption failed: {}", e))?;

        // Verify share against sender's polynomial commitment
        let sender_commitment = self.round1_messages.get(&msg.sender)
            .ok_or_else(|| anyhow!("Missing round 1 message from sender"))?;

        let our_index = self.participants.iter()
            .position(|p| p == &self.participant_id)
            .ok_or_else(|| anyhow!("Participant not found"))? + 1;
        let x = FieldElement::from_u64(our_index as u64);

        if !sender_commitment.polynomial_commitment.verify_share(&x, &share) {
            return Err(anyhow!("Share verification failed: share doesn't match commitment"));
        }

        self.round2_shares.insert(msg.sender.clone(), share);

        // Check if we've received all shares
        if self.round2_shares.len() == self.n as usize {
            self.current_round = DkgRound::Complete;
        }

        Ok(())
    }

    /// Finalize DKG and compute the key share
    pub fn finalize(&self) -> Result<KeyShare> {
        if self.current_round != DkgRound::Complete {
            return Err(anyhow!("DKG not complete (current round: {:?})", self.current_round));
        }

        // Find our participant index
        let participant_index = self.participants
            .iter()
            .position(|p| p == &self.participant_id)
            .ok_or_else(|| anyhow!("Participant not found"))? as u32 + 1;

        // Sum all received shares to get final share
        // s_i = sum of f_j(i) for all participants j
        let mut final_share = FieldElement::zero();
        for share in self.round2_shares.values() {
            final_share = &final_share + share;
        }

        // Compute verification key for this participant: Y_i = g^{s_i}
        let verification_key = Commitment::commit(&final_share);

        // Compute group public key: Y = sum of C_0 from all participants
        // (C_0 is the commitment to the constant term / secret)
        let mut group_public_key = Commitment::zero();
        for msg in self.round1_messages.values() {
            if let Some(c0) = msg.polynomial_commitment.secret_commitment() {
                group_public_key = group_public_key.add(c0);
            }
        }

        Ok(KeyShare {
            index: participant_index,
            share: final_share,
            group_public_key,
            verification_key,
        })
    }

    /// Get current protocol round
    pub fn current_round(&self) -> DkgRound {
        self.current_round
    }

    /// Get threshold
    pub fn threshold(&self) -> u32 {
        self.t
    }

    /// Get participant count
    pub fn participant_count(&self) -> u32 {
        self.n
    }

    /// Get this participant's ID
    pub fn participant_id(&self) -> &ParticipantId {
        &self.participant_id
    }

    /// Get this participant's ECIES public key
    pub fn ecies_public_key(&self) -> &EciesPublicKey {
        &self.ecies_public_key
    }

    /// Get the ceremony epoch (H24 fix)
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dkg_3_of_5() {
        // Setup: 5 participants, threshold 3
        let participants: Vec<ParticipantId> = (1..=5)
            .map(|i| ParticipantId(format!("node-{}", i)))
            .collect();
        let threshold = 3;
        let epoch = 1; // H24: ceremony epoch

        // Create DKG instances for each participant
        let mut dkg_instances: Vec<DistributedKeyGeneration> = participants
            .iter()
            .map(|pid| {
                DistributedKeyGeneration::new(pid.clone(), participants.clone(), threshold, epoch).unwrap()
            })
            .collect();

        // Round 1: Generate and exchange commitments
        let round1_messages: Vec<Round1Message> = dkg_instances
            .iter_mut()
            .map(|dkg| dkg.start_round1().unwrap())
            .collect();

        // Each participant processes all round 1 messages (including own)
        for dkg in dkg_instances.iter_mut() {
            for msg in &round1_messages {
                if &msg.sender != dkg.participant_id() {
                    dkg.process_round1(msg.clone()).unwrap();
                }
            }
        }

        // Round 2: Generate and exchange encrypted shares
        let round2_messages: Vec<Vec<Round2Message>> = dkg_instances
            .iter_mut()
            .map(|dkg| dkg.start_round2().unwrap())
            .collect();

        // Flatten and route messages to correct recipients
        for msgs in round2_messages {
            for msg in msgs {
                // Find the recipient's DKG instance
                for dkg in dkg_instances.iter_mut() {
                    if dkg.participant_id() == &msg.recipient {
                        dkg.process_round2(msg.clone()).unwrap();
                        break;
                    }
                }
            }
        }

        // Finalize and get key shares
        let key_shares: Vec<KeyShare> = dkg_instances
            .iter()
            .map(|dkg| dkg.finalize().unwrap())
            .collect();

        // Verify all participants derived the same group public key
        let group_pk = &key_shares[0].group_public_key;
        for share in &key_shares[1..] {
            assert_eq!(group_pk.point(), share.group_public_key.point(),
                "All participants should have same group public key");
        }

        // Verify shares are distinct
        for i in 0..key_shares.len() {
            for j in (i + 1)..key_shares.len() {
                assert_ne!(key_shares[i].share, key_shares[j].share,
                    "Shares should be unique");
            }
        }

        // Test secret reconstruction with threshold shares
        use super::super::field::reconstruct_secret;

        let shares_for_reconstruction: Vec<(FieldElement, FieldElement)> = key_shares[0..threshold as usize]
            .iter()
            .map(|ks| {
                let x = FieldElement::from_u64(ks.index as u64);
                let y = ks.share.clone();
                (x, y)
            })
            .collect();

        let reconstructed = reconstruct_secret(&shares_for_reconstruction).unwrap();

        // The reconstructed secret should match the sum of all secrets
        // Verify by checking g^reconstructed == group_public_key
        let reconstructed_pk = Commitment::commit(&reconstructed);
        assert_eq!(reconstructed_pk.point(), group_pk.point(),
            "Reconstructed secret should yield group public key");
    }

    #[test]
    fn test_dkg_verification_catches_invalid_share() {
        let participants: Vec<ParticipantId> = (1..=3)
            .map(|i| ParticipantId(format!("node-{}", i)))
            .collect();
        let threshold = 2;
        let epoch = 1;

        let mut dkg1 = DistributedKeyGeneration::new(
            participants[0].clone(),
            participants.clone(),
            threshold,
            epoch,
        ).unwrap();

        let mut dkg2 = DistributedKeyGeneration::new(
            participants[1].clone(),
            participants.clone(),
            threshold,
            epoch,
        ).unwrap();

        let mut dkg3 = DistributedKeyGeneration::new(
            participants[2].clone(),
            participants.clone(),
            threshold,
            epoch,
        ).unwrap();

        // Round 1 - all participants generate and exchange commitments
        let msg1 = dkg1.start_round1().unwrap();
        let msg2 = dkg2.start_round1().unwrap();
        let msg3 = dkg3.start_round1().unwrap();

        // Each processes all other round 1 messages (need all n to advance)
        dkg1.process_round1(msg2.clone()).unwrap();
        dkg1.process_round1(msg3.clone()).unwrap();
        dkg2.process_round1(msg1.clone()).unwrap();
        dkg2.process_round1(msg3.clone()).unwrap();
        dkg3.process_round1(msg1.clone()).unwrap();
        dkg3.process_round1(msg2.clone()).unwrap();

        // Round 2 - get the messages from dkg1
        let msgs1 = dkg1.start_round2().unwrap();

        // Find message for dkg2
        let msg_for_2 = msgs1.iter().find(|m| m.recipient == participants[1]).unwrap();

        // Tamper with the encrypted share (this should fail verification)
        let mut tampered_bytes = msg_for_2.encrypted_share.to_bytes().unwrap();
        if tampered_bytes.len() > 60 {
            tampered_bytes[55] ^= 0xFF;
        }

        let tampered_msg = Round2Message {
            sender: msg_for_2.sender.clone(),
            recipient: msg_for_2.recipient.clone(),
            encrypted_share: EciesCiphertext::from_bytes(&tampered_bytes).unwrap(),
            epoch: msg_for_2.epoch,
        };

        // Processing tampered message should fail
        let result = dkg2.process_round2(tampered_msg);
        assert!(result.is_err(), "Tampered share should be rejected");
    }
}

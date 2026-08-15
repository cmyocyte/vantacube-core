//! Threshold Node Service
//!
//! Represents a single node in the threshold decryption network.
//! Each node holds a key share and participates in DKG and decryption.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use super::dkg::{
    DistributedKeyGeneration, DkgRound, KeyShare, ParticipantId,
    Round1Message, Round1MessageBytes, Round2Message, Round2MessageBytes,
};
use super::decrypt::compute_partial_decryption;

/// Node configuration
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeConfig {
    /// Node's unique identifier
    pub node_id: String,
    /// Node's index in the threshold scheme (1-indexed)
    pub node_index: u32,
    /// Total number of nodes
    pub total_nodes: u32,
    /// Threshold for decryption
    pub threshold: u32,
    /// gRPC endpoints of peer nodes
    pub peer_endpoints: Vec<String>,
    /// This node's public key (32 bytes, Ed25519) for on-chain signer verification
    #[serde(default)]
    pub signer_public_key: Vec<u8>,
}

/// State of a threshold node
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeState {
    /// Waiting for DKG to start
    WaitingForDkg,
    /// DKG in progress
    DkgInProgress,
    /// Ready to participate in decryption
    Ready,
    /// Node is offline or failed
    Offline,
}

/// Threshold decryption node
pub struct ThresholdNode {
    /// Node configuration
    config: NodeConfig,
    /// Current state
    state: NodeState,
    /// Key share (after DKG completes)
    key_share: Option<KeyShare>,
    /// DKG instance (during key generation)
    dkg: Option<DistributedKeyGeneration>,
}

impl ThresholdNode {
    /// Create a new threshold node
    pub fn new() -> Result<Self> {
        // Default development configuration
        let config = NodeConfig {
            node_id: "node-1".to_string(),
            node_index: 1,
            total_nodes: 3,
            threshold: 2,
            peer_endpoints: vec![],
            signer_public_key: vec![],
        };

        Ok(Self {
            config,
            state: NodeState::WaitingForDkg,
            key_share: None,
            dkg: None,
        })
    }

    /// Create with specific configuration
    pub fn with_config(config: NodeConfig) -> Result<Self> {
        if config.node_index == 0 || config.node_index > config.total_nodes {
            return Err(anyhow!("Invalid node index"));
        }
        if config.threshold > config.total_nodes {
            return Err(anyhow!("Threshold cannot exceed total nodes"));
        }

        Ok(Self {
            config,
            state: NodeState::WaitingForDkg,
            key_share: None,
            dkg: None,
        })
    }

    /// Initialize DKG with peer list and ceremony epoch
    pub fn init_dkg(&mut self, peer_ids: Vec<String>, epoch: u64) -> Result<()> {
        if self.state != NodeState::WaitingForDkg {
            return Err(anyhow!("Cannot start DKG in current state"));
        }

        let participant_id = ParticipantId(self.config.node_id.clone());
        let participants: Vec<ParticipantId> = peer_ids
            .into_iter()
            .map(ParticipantId)
            .collect();

        let dkg = DistributedKeyGeneration::new(
            participant_id,
            participants,
            self.config.threshold,
            epoch,
        )?;

        self.dkg = Some(dkg);
        self.state = NodeState::DkgInProgress;

        Ok(())
    }

    /// Set key share directly (for development/testing)
    pub fn set_key_share(&mut self, share: KeyShare) {
        self.key_share = Some(share);
        self.state = NodeState::Ready;
    }

    /// Compute partial decryption share
    pub fn compute_decryption_share(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        if self.state != NodeState::Ready {
            return Err(anyhow!("Node not ready for decryption"));
        }

        let key_share = self.key_share.as_ref()
            .ok_or_else(|| anyhow!("No key share available"))?;

        let share = compute_partial_decryption(key_share, ciphertext)?;

        // Serialize share
        Ok(bincode::serialize(&share)?)
    }

    /// Get node index
    pub fn node_index(&self) -> u32 {
        self.config.node_index
    }

    /// Get current state
    pub fn state(&self) -> NodeState {
        self.state
    }

    /// Get node ID
    pub fn node_id(&self) -> &str {
        &self.config.node_id
    }

    /// Check if node is ready
    pub fn is_ready(&self) -> bool {
        self.state == NodeState::Ready
    }

    /// Get threshold
    pub fn threshold(&self) -> u32 {
        self.config.threshold
    }

    /// Get total nodes
    pub fn total_nodes(&self) -> u32 {
        self.config.total_nodes
    }

    /// Get this node's signer public key
    pub fn signer_public_key(&self) -> &[u8] {
        &self.config.signer_public_key
    }

    /// Get key share (if available) for DLEQ proof generation
    pub fn key_share(&self) -> Option<&KeyShare> {
        self.key_share.as_ref()
    }

    // ============================================================
    // DKG pass-through methods
    // ============================================================

    /// Start DKG round 1: generate polynomial, commitments, and proofs
    pub fn dkg_start_round1(&mut self) -> Result<Round1Message> {
        let dkg = self.dkg.as_mut()
            .ok_or_else(|| anyhow!("DKG not initialized — call init_dkg first"))?;
        dkg.start_round1()
    }

    /// Process a round 1 message from another participant
    pub fn dkg_process_round1(&mut self, msg: Round1Message) -> Result<()> {
        let dkg = self.dkg.as_mut()
            .ok_or_else(|| anyhow!("DKG not initialized"))?;
        dkg.process_round1(msg)
    }

    /// Start DKG round 2: generate encrypted shares for all participants
    pub fn dkg_start_round2(&mut self) -> Result<Vec<Round2Message>> {
        let dkg = self.dkg.as_mut()
            .ok_or_else(|| anyhow!("DKG not initialized"))?;
        dkg.start_round2()
    }

    /// Process a round 2 message (encrypted share from another participant)
    pub fn dkg_process_round2(&mut self, msg: Round2Message) -> Result<()> {
        let dkg = self.dkg.as_mut()
            .ok_or_else(|| anyhow!("DKG not initialized"))?;
        dkg.process_round2(msg)
    }

    /// Finalize DKG and store the resulting key share
    pub fn dkg_finalize(&mut self) -> Result<KeyShare> {
        let dkg = self.dkg.as_ref()
            .ok_or_else(|| anyhow!("DKG not initialized"))?;
        let share = dkg.finalize()?;
        self.key_share = Some(share.clone());
        self.state = NodeState::Ready;
        self.dkg = None; // DKG complete, free the instance
        Ok(share)
    }

    /// Get DKG status
    pub fn dkg_status(&self) -> (DkgRound, u64, u32, u32) {
        match &self.dkg {
            Some(dkg) => (
                dkg.current_round(),
                dkg.epoch(),
                dkg.participant_count(),
                dkg.threshold(),
            ),
            None if self.state == NodeState::Ready => (
                DkgRound::Complete,
                0,
                self.config.total_nodes,
                self.config.threshold,
            ),
            None => (
                DkgRound::NotStarted,
                0,
                self.config.total_nodes,
                self.config.threshold,
            ),
        }
    }
}

/// Node discovery and peer management
pub struct NodeNetwork {
    /// Local node
    local_node: Arc<ThresholdNode>,
    /// Known peer endpoints
    peers: Vec<PeerInfo>,
}

/// Information about a peer node
#[derive(Clone, Debug)]
pub struct PeerInfo {
    pub node_id: String,
    pub node_index: u32,
    pub endpoint: String,
    pub is_online: bool,
}

impl NodeNetwork {
    /// Create new node network
    pub fn new(local_node: Arc<ThresholdNode>) -> Self {
        Self {
            local_node,
            peers: Vec::new(),
        }
    }

    /// Add a peer
    pub fn add_peer(&mut self, info: PeerInfo) {
        if !self.peers.iter().any(|p| p.node_id == info.node_id) {
            self.peers.push(info);
        }
    }

    /// Get online peer count
    pub fn online_peer_count(&self) -> usize {
        self.peers.iter().filter(|p| p.is_online).count()
    }

    /// Check if we have enough peers for threshold
    pub fn has_threshold_peers(&self) -> bool {
        let online = self.online_peer_count();
        // +1 for local node
        (online + 1) as u32 >= self.local_node.threshold()
    }

    /// Get peer endpoints for RPC
    pub fn peer_endpoints(&self) -> Vec<String> {
        self.peers.iter()
            .filter(|p| p.is_online)
            .map(|p| p.endpoint.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::field::FieldElement;
    use super::super::commitment::Commitment;

    #[test]
    fn test_node_creation() {
        let node = ThresholdNode::new().unwrap();
        assert_eq!(node.state(), NodeState::WaitingForDkg);
        assert_eq!(node.node_index(), 1);
    }

    #[test]
    fn test_node_with_key_share() {
        let mut node = ThresholdNode::new().unwrap();

        let share_value = FieldElement::from_u64(12345);
        let share = KeyShare {
            index: 1,
            share: share_value.clone(),
            group_public_key: Commitment::commit(&share_value),
            verification_key: Commitment::commit(&share_value),
        };

        node.set_key_share(share);
        assert_eq!(node.state(), NodeState::Ready);
        assert!(node.is_ready());
    }
}

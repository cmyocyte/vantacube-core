//! Settlement Submission
//!
//! Submits settlement transactions to the VantaVault contract on HyperEVM
//! after FHE matching is complete and proofs are verified.

use alloy::primitives::{Address, FixedBytes, U256};
use std::sync::Arc;
use tracing::{debug, info};

use super::client::EvmClient;
use super::types::{
    IVantaVault::IVantaVaultInstance,
    IShieldedVault::IShieldedVaultInstance,
    SettlementData,
    DeltaBatch,
};

/// Settlement submitter for posting FHE match results to HyperEVM
pub struct SettlementSubmitter {
    client: Arc<EvmClient>,
    /// Maximum settlements per batch
    max_batch_size: usize,
    /// Pending settlements awaiting submission
    pending: Vec<SettlementData>,
}

impl SettlementSubmitter {
    /// Create a new settlement submitter
    pub fn new(client: Arc<EvmClient>, max_batch_size: usize) -> Self {
        Self {
            client,
            max_batch_size,
            pending: Vec::new(),
        }
    }

    /// Queue a settlement for submission
    pub fn queue_settlement(&mut self, settlement: SettlementData) {
        debug!("Queuing settlement: {:?}", settlement.settlement_id);
        self.pending.push(settlement);
    }

    /// Get count of pending settlements
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Submit a single settlement
    pub async fn submit_single(
        &self,
        settlement: SettlementData,
    ) -> Result<SubmissionResult, SettlementError> {
        if !self.client.can_write() {
            return Err(SettlementError::NoWallet);
        }

        let signer_provider = self.client
            .get_signer_provider()
            .map_err(|e| SettlementError::TransactionFailed(e.to_string()))?;

        let contract = IVantaVaultInstance::new(self.client.vault_address(), &signer_provider);

        info!(
            "Submitting settlement {:?}: {} <-> {}",
            hex::encode(&settlement.settlement_id[..8]),
            settlement.user_a,
            settlement.user_b
        );

        // Build and send transaction
        let tx = contract.settleMatch(
            FixedBytes::from(settlement.settlement_id),
            settlement.user_a,
            settlement.user_b,
            settlement.token_a,
            settlement.token_b,
            settlement.amount_a,
            settlement.amount_b,
        );

        let pending_tx = tx
            .send()
            .await
            .map_err(|e| SettlementError::TransactionFailed(e.to_string()))?;

        let tx_hash = *pending_tx.tx_hash();
        info!("Settlement tx submitted: {:?}", tx_hash);

        // Wait for confirmation
        let receipt = pending_tx
            .get_receipt()
            .await
            .map_err(|e| SettlementError::ConfirmationFailed(e.to_string()))?;

        let gas_used = receipt.gas_used;
        let block_number = receipt.block_number.unwrap_or(0);

        info!(
            "Settlement confirmed in block {} (gas: {})",
            block_number, gas_used
        );

        Ok(SubmissionResult {
            tx_hash: tx_hash.into(),
            block_number,
            gas_used,
            settlements_count: 1,
        })
    }

    /// Submit all pending settlements as a batch
    pub async fn submit_pending_batch(&mut self) -> Result<SubmissionResult, SettlementError> {
        if self.pending.is_empty() {
            return Err(SettlementError::NoPendingSettlements);
        }

        if !self.client.can_write() {
            return Err(SettlementError::NoWallet);
        }

        // Take up to max_batch_size settlements
        let batch_size = self.pending.len().min(self.max_batch_size);
        let batch: Vec<_> = self.pending.drain(..batch_size).collect();

        self.submit_batch(batch).await
    }

    /// Submit a batch of settlements
    pub async fn submit_batch(
        &self,
        settlements: Vec<SettlementData>,
    ) -> Result<SubmissionResult, SettlementError> {
        if settlements.is_empty() {
            return Err(SettlementError::NoPendingSettlements);
        }

        if settlements.len() == 1 {
            // Single settlement - use non-batch function
            return self.submit_single(settlements.into_iter().next().unwrap()).await;
        }

        if !self.client.can_write() {
            return Err(SettlementError::NoWallet);
        }

        let signer_provider = self.client
            .get_signer_provider()
            .map_err(|e| SettlementError::TransactionFailed(e.to_string()))?;

        let contract = IVantaVaultInstance::new(self.client.vault_address(), &signer_provider);

        info!("Submitting batch of {} settlements", settlements.len());

        // Convert to arrays
        let mut settlement_ids: Vec<FixedBytes<32>> = Vec::with_capacity(settlements.len());
        let mut users_a: Vec<Address> = Vec::with_capacity(settlements.len());
        let mut users_b: Vec<Address> = Vec::with_capacity(settlements.len());
        let mut tokens_a: Vec<Address> = Vec::with_capacity(settlements.len());
        let mut tokens_b: Vec<Address> = Vec::with_capacity(settlements.len());
        let mut amounts_a: Vec<U256> = Vec::with_capacity(settlements.len());
        let mut amounts_b: Vec<U256> = Vec::with_capacity(settlements.len());

        for s in &settlements {
            settlement_ids.push(FixedBytes::from(s.settlement_id));
            users_a.push(s.user_a);
            users_b.push(s.user_b);
            tokens_a.push(s.token_a);
            tokens_b.push(s.token_b);
            amounts_a.push(s.amount_a);
            amounts_b.push(s.amount_b);
        }

        // Build and send batch transaction
        let tx = contract.batchSettleMatches(
            settlement_ids,
            users_a,
            users_b,
            tokens_a,
            tokens_b,
            amounts_a,
            amounts_b,
        );

        let pending_tx = tx
            .send()
            .await
            .map_err(|e| SettlementError::TransactionFailed(e.to_string()))?;

        let tx_hash = *pending_tx.tx_hash();
        info!("Batch settlement tx submitted: {:?}", tx_hash);

        // Wait for confirmation
        let receipt = pending_tx
            .get_receipt()
            .await
            .map_err(|e| SettlementError::ConfirmationFailed(e.to_string()))?;

        let gas_used = receipt.gas_used;
        let block_number = receipt.block_number.unwrap_or(0);
        let count = settlements.len();

        info!(
            "Batch settlement confirmed in block {} (gas: {}, settlements: {})",
            block_number, gas_used, count
        );

        Ok(SubmissionResult {
            tx_hash: tx_hash.into(),
            block_number,
            gas_used,
            settlements_count: count,
        })
    }

    /// Submit a batch of net balance deltas (Level 1 privacy: no counterparty linkage)
    pub async fn submit_deltas(
        &self,
        batch: DeltaBatch,
    ) -> Result<SubmissionResult, SettlementError> {
        if !self.client.can_write() {
            return Err(SettlementError::NoWallet);
        }

        let signer_provider = self.client
            .get_signer_provider()
            .map_err(|e| SettlementError::TransactionFailed(e.to_string()))?;

        let contract = IVantaVaultInstance::new(self.client.vault_address(), &signer_provider);

        let delta_count = batch.deltas.len();
        let (batch_id, users, tokens, amounts, is_positive) = batch.into_arrays();

        info!(
            "Submitting delta batch {:?} with {} entries",
            hex::encode(&batch_id[..8]),
            delta_count
        );

        let tx = contract.applyBalanceDeltas(
            FixedBytes::from(batch_id),
            users,
            tokens,
            amounts,
            is_positive,
        );

        let pending_tx = tx
            .send()
            .await
            .map_err(|e| SettlementError::TransactionFailed(e.to_string()))?;

        let tx_hash = *pending_tx.tx_hash();
        info!("Delta batch tx submitted: {:?}", tx_hash);

        let receipt = pending_tx
            .get_receipt()
            .await
            .map_err(|e| SettlementError::ConfirmationFailed(e.to_string()))?;

        let gas_used = receipt.gas_used;
        let block_number = receipt.block_number.unwrap_or(0);

        info!(
            "Delta batch confirmed in block {} (gas: {}, deltas: {})",
            block_number, gas_used, delta_count
        );

        Ok(SubmissionResult {
            tx_hash: tx_hash.into(),
            block_number,
            gas_used,
            settlements_count: delta_count,
        })
    }

    /// Submit a Merkle state root update to ShieldedVault (Level 3 privacy)
    pub async fn submit_state_root(
        &self,
        batch_id: [u8; 32],
        new_root: [u8; 32],
        shielded_vault_address: Address,
    ) -> Result<SubmissionResult, SettlementError> {
        if !self.client.can_write() {
            return Err(SettlementError::NoWallet);
        }

        let signer_provider = self.client
            .get_signer_provider()
            .map_err(|e| SettlementError::TransactionFailed(e.to_string()))?;

        let contract = IShieldedVaultInstance::new(shielded_vault_address, &signer_provider);

        info!(
            "Submitting state root update: batch={}, root={}",
            hex::encode(&batch_id[..8]),
            hex::encode(&new_root[..8])
        );

        let tx = contract.updateStateRoot(
            FixedBytes::from(batch_id),
            FixedBytes::from(new_root),
        );

        let pending_tx = tx
            .send()
            .await
            .map_err(|e| SettlementError::TransactionFailed(e.to_string()))?;

        let tx_hash = *pending_tx.tx_hash();
        info!("State root update tx submitted: {:?}", tx_hash);

        let receipt = pending_tx
            .get_receipt()
            .await
            .map_err(|e| SettlementError::ConfirmationFailed(e.to_string()))?;

        let gas_used = receipt.gas_used;
        let block_number = receipt.block_number.unwrap_or(0);

        info!(
            "State root update confirmed in block {} (gas: {})",
            block_number, gas_used
        );

        Ok(SubmissionResult {
            tx_hash: tx_hash.into(),
            block_number,
            gas_used,
            settlements_count: 1,
        })
    }

    /// Verify settlement hasn't already been processed
    pub async fn is_already_settled(&self, settlement_id: [u8; 32]) -> Result<bool, SettlementError> {
        self.client
            .is_settlement_processed(settlement_id)
            .await
            .map_err(|e| SettlementError::VerificationFailed(e.to_string()))
    }
}

/// Result of a settlement submission
#[derive(Debug, Clone)]
pub struct SubmissionResult {
    /// Transaction hash
    pub tx_hash: [u8; 32],
    /// Block number where tx was included
    pub block_number: u64,
    /// Gas used
    pub gas_used: u64,
    /// Number of settlements in this submission
    pub settlements_count: usize,
}

/// Settlement errors
#[derive(Debug, thiserror::Error)]
pub enum SettlementError {
    #[error("No wallet configured for settlements")]
    NoWallet,

    #[error("No pending settlements to submit")]
    NoPendingSettlements,

    #[error("Transaction failed: {0}")]
    TransactionFailed(String),

    #[error("Confirmation failed: {0}")]
    ConfirmationFailed(String),

    #[error("Verification failed: {0}")]
    VerificationFailed(String),

    #[error("Settlement already processed")]
    AlreadySettled,
}

//! EVM Client
//!
//! Provides connectivity to HyperEVM for reading contract state and submitting transactions.

use alloy::{
    network::{Ethereum, EthereumWallet},
    primitives::{Address, U256},
    providers::{Provider, ProviderBuilder},
    signers::local::PrivateKeySigner,
};
use std::sync::Arc;
use tracing::{info, warn};

use super::config::EvmConfig;
use super::types::IVantaVault::IVantaVaultInstance;

/// EVM Client for interacting with HyperEVM
#[derive(Clone)]
pub struct EvmClient {
    /// Configuration
    config: EvmConfig,
    /// RPC URL for creating providers
    rpc_url: String,
    /// Wallet (if private key configured)
    wallet: Option<EthereumWallet>,
}

impl EvmClient {
    /// Create a new EVM client from configuration
    pub async fn new(config: EvmConfig) -> Result<Self, EvmClientError> {
        info!("Connecting to HyperEVM at {}", config.rpc_url);

        let url = config.rpc_url.parse().map_err(|_| EvmClientError::InvalidRpcUrl)?;

        // Create HTTP provider for testing connection
        let provider = ProviderBuilder::new().connect_http(url);

        // Create wallet if private key is configured
        let wallet = if let Some(ref pk) = config.private_key {
            let signer: PrivateKeySigner = pk
                .parse()
                .map_err(|_| EvmClientError::InvalidPrivateKey)?;
            Some(EthereumWallet::from(signer))
        } else {
            warn!("No private key configured - settlement submissions will fail");
            None
        };

        // Verify connection
        let chain_id = provider
            .get_chain_id()
            .await
            .map_err(|e| EvmClientError::ConnectionFailed(e.to_string()))?;

        info!("Connected to chain ID: {}", chain_id);

        if chain_id != config.chain_id {
            warn!(
                "Chain ID mismatch: expected {}, got {}",
                config.chain_id, chain_id
            );
        }

        let rpc_url = config.rpc_url.clone();

        Ok(Self {
            config,
            rpc_url,
            wallet,
        })
    }

    /// Get the vault contract address
    pub fn vault_address(&self) -> Address {
        self.config.vault_address
    }

    /// Create a provider for read operations
    fn create_provider(&self) -> Result<impl Provider<Ethereum>, EvmClientError> {
        let url = self.rpc_url.parse().map_err(|_| EvmClientError::InvalidRpcUrl)?;
        Ok(ProviderBuilder::new().connect_http(url))
    }

    /// Get a user's balance in the vault
    pub async fn get_balance(&self, user: Address, token: Address) -> Result<U256, EvmClientError> {
        let provider = self.create_provider()?;
        let contract = IVantaVaultInstance::new(self.config.vault_address, &provider);

        let balance = contract
            .getBalance(user, token)
            .call()
            .await
            .map_err(|e| EvmClientError::ContractCallFailed(e.to_string()))?;

        Ok(balance)
    }

    /// Check if an order commitment exists
    pub async fn is_order_committed(&self, order_hash: [u8; 32]) -> Result<bool, EvmClientError> {
        let provider = self.create_provider()?;
        let contract = IVantaVaultInstance::new(self.config.vault_address, &provider);

        let committed = contract
            .orderCommitments(order_hash.into())
            .call()
            .await
            .map_err(|e| EvmClientError::ContractCallFailed(e.to_string()))?;

        Ok(committed)
    }

    /// Check if a settlement has been processed
    pub async fn is_settlement_processed(
        &self,
        settlement_id: [u8; 32],
    ) -> Result<bool, EvmClientError> {
        let provider = self.create_provider()?;
        let contract = IVantaVaultInstance::new(self.config.vault_address, &provider);

        let processed = contract
            .isSettlementProcessed(settlement_id.into())
            .call()
            .await
            .map_err(|e| EvmClientError::ContractCallFailed(e.to_string()))?;

        Ok(processed)
    }

    /// Get the current coprocessor authority address
    pub async fn get_coprocessor_authority(&self) -> Result<Address, EvmClientError> {
        let provider = self.create_provider()?;
        let contract = IVantaVaultInstance::new(self.config.vault_address, &provider);

        let authority = contract
            .coprocessorAuthority()
            .call()
            .await
            .map_err(|e| EvmClientError::ContractCallFailed(e.to_string()))?;

        Ok(authority)
    }

    /// Get the current block number
    pub async fn get_block_number(&self) -> Result<u64, EvmClientError> {
        let provider = self.create_provider()?;
        provider
            .get_block_number()
            .await
            .map_err(|e| EvmClientError::ConnectionFailed(e.to_string()))
    }

    /// Check if write operations are available
    pub fn can_write(&self) -> bool {
        self.wallet.is_some()
    }

    /// Get a signer provider for write operations
    pub fn get_signer_provider(&self) -> Result<impl Provider<Ethereum>, EvmClientError> {
        let wallet = self.wallet.clone().ok_or(EvmClientError::NoWalletConfigured)?;
        let url = self.rpc_url.parse().map_err(|_| EvmClientError::InvalidRpcUrl)?;
        
        Ok(ProviderBuilder::new()
            .wallet(wallet)
            .connect_http(url))
    }

    /// Get the configuration
    pub fn config(&self) -> &EvmConfig {
        &self.config
    }
}

/// EVM Client errors
#[derive(Debug, thiserror::Error)]
pub enum EvmClientError {
    #[error("Invalid RPC URL")]
    InvalidRpcUrl,

    #[error("Invalid private key format")]
    InvalidPrivateKey,

    #[error("Connection failed: {0}")]
    ConnectionFailed(String),

    #[error("Contract call failed: {0}")]
    ContractCallFailed(String),

    #[error("No wallet configured for write operations")]
    NoWalletConfigured,

    #[error("Transaction failed: {0}")]
    TransactionFailed(String),
}

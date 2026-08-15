//! EVM Configuration
//!
//! Configuration for connecting to HyperEVM and the VantaVault contract.

use alloy::primitives::Address;
use std::str::FromStr;

/// Configuration for EVM connectivity
#[derive(Debug, Clone)]
pub struct EvmConfig {
    /// HyperEVM RPC endpoint URL
    pub rpc_url: String,

    /// WebSocket endpoint for event subscription (optional)
    pub ws_url: Option<String>,

    /// VantaVault contract address
    pub vault_address: Address,

    /// Chain ID for HyperEVM
    pub chain_id: u64,

    /// Private key for the coprocessor authority (hex encoded, no 0x prefix)
    /// This key is used to submit settlement transactions
    pub private_key: Option<String>,

    /// Block confirmation count before processing events
    pub confirmations: u64,

    /// Polling interval for events (milliseconds)
    pub poll_interval_ms: u64,

    /// Maximum gas price willing to pay (in gwei)
    pub max_gas_price_gwei: u64,

    /// PerpVault contract address (optional — only needed when perpetuals are enabled)
    pub perp_vault_address: Address,
}

impl Default for EvmConfig {
    fn default() -> Self {
        Self {
            // HyperEVM mainnet RPC (placeholder)
            rpc_url: "https://rpc.hyperliquid.xyz/evm".to_string(),
            ws_url: Some("wss://rpc.hyperliquid.xyz/evm/ws".to_string()),
            // Placeholder address - must be set after deployment
            vault_address: Address::ZERO,
            // HyperEVM chain ID (placeholder - check actual value)
            chain_id: 999,
            private_key: None,
            confirmations: 1,
            poll_interval_ms: 1000,
            max_gas_price_gwei: 100,
            perp_vault_address: Address::ZERO,
        }
    }
}

impl EvmConfig {
    /// Create configuration from environment variables
    pub fn from_env() -> Result<Self, ConfigError> {
        let rpc_url = std::env::var("HYPEREVM_RPC_URL")
            .unwrap_or_else(|_| "https://rpc.hyperliquid.xyz/evm".to_string());

        let ws_url = std::env::var("HYPEREVM_WS_URL").ok();

        let vault_address_str = std::env::var("VANTA_VAULT_ADDRESS")
            .or_else(|_| std::env::var("NEXUS_VAULT_ADDRESS"))
            .map_err(|_| ConfigError::MissingEnvVar("VANTA_VAULT_ADDRESS"))?;

        let vault_address = Address::from_str(&vault_address_str)
            .map_err(|_| ConfigError::InvalidAddress(vault_address_str))?;

        let chain_id = std::env::var("HYPEREVM_CHAIN_ID")
            .unwrap_or_else(|_| "999".to_string())
            .parse()
            .map_err(|_| ConfigError::InvalidChainId)?;

        let private_key = std::env::var("COPROCESSOR_PRIVATE_KEY").ok();

        let confirmations = std::env::var("EVM_CONFIRMATIONS")
            .unwrap_or_else(|_| "1".to_string())
            .parse()
            .unwrap_or(1);

        let poll_interval_ms = std::env::var("EVM_POLL_INTERVAL_MS")
            .unwrap_or_else(|_| "1000".to_string())
            .parse()
            .unwrap_or(1000);

        let max_gas_price_gwei = std::env::var("MAX_GAS_PRICE_GWEI")
            .unwrap_or_else(|_| "100".to_string())
            .parse()
            .unwrap_or(100);

        let perp_vault_address = std::env::var("PERP_VAULT_ADDRESS")
            .ok()
            .and_then(|s| Address::from_str(&s).ok())
            .unwrap_or(Address::ZERO);

        Ok(Self {
            rpc_url,
            ws_url,
            vault_address,
            chain_id,
            private_key,
            confirmations,
            poll_interval_ms,
            max_gas_price_gwei,
            perp_vault_address,
        })
    }

    /// Create a testnet configuration
    pub fn testnet(vault_address: Address) -> Self {
        Self {
            rpc_url: "https://rpc.hyperliquid-testnet.xyz/evm".to_string(),
            ws_url: Some("wss://rpc.hyperliquid-testnet.xyz/evm/ws".to_string()),
            vault_address,
            chain_id: 998, // Testnet chain ID (placeholder)
            private_key: None,
            confirmations: 1,
            poll_interval_ms: 500,
            max_gas_price_gwei: 50,
            perp_vault_address: Address::ZERO,
        }
    }
}

/// Configuration errors
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("Missing environment variable: {0}")]
    MissingEnvVar(&'static str),

    #[error("Invalid address format: {0}")]
    InvalidAddress(String),

    #[error("Invalid chain ID")]
    InvalidChainId,
}

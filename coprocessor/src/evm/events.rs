//! Event Listening
//!
//! Listens to VantaVault events on HyperEVM to track deposits,
//! order commitments, and other relevant state changes.

use alloy::primitives::{Address, U256};
use alloy::providers::Provider;
use alloy::rpc::types::Filter;
use std::sync::Arc;
use tokio::sync::mpsc;
use tracing::{debug, error, info};

use super::client::EvmClient;
use super::types::IVantaVault;

/// Events emitted by the VantaVault contract
#[derive(Debug, Clone)]
pub enum VaultEvent {
    /// User deposited tokens
    Deposited {
        user: Address,
        token: Address,
        amount: U256,
        block_number: u64,
    },
    /// User withdrew tokens
    Withdrawn {
        user: Address,
        token: Address,
        amount: U256,
        block_number: u64,
    },
    /// User committed an order hash
    OrderCommitted {
        order_hash: [u8; 32],
        user: Address,
        nonce: U256,
        block_number: u64,
    },
    /// User cancelled an order
    OrderCancelled {
        order_hash: [u8; 32],
        user: Address,
        block_number: u64,
    },
    /// Batch of settlements completed (opaque — no counterparty details)
    BatchSettled {
        batch_id: [u8; 32],
        count: U256,
        timestamp: U256,
        block_number: u64,
    },
}

/// Event listener for VantaVault contract
pub struct EventListener {
    client: Arc<EvmClient>,
    /// Channel for sending parsed events
    event_tx: mpsc::Sender<VaultEvent>,
    /// Last processed block
    last_block: u64,
    /// Shutdown signal
    shutdown: tokio::sync::watch::Receiver<bool>,
}

impl EventListener {
    /// Create a new event listener
    pub fn new(
        client: Arc<EvmClient>,
        event_tx: mpsc::Sender<VaultEvent>,
        start_block: u64,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Self {
        Self {
            client,
            event_tx,
            last_block: start_block,
            shutdown,
        }
    }

    /// Start listening for events
    pub async fn run(&mut self) -> Result<(), EventListenerError> {
        info!(
            "Starting event listener from block {} for vault {}",
            self.last_block,
            self.client.vault_address()
        );

        let poll_interval =
            std::time::Duration::from_millis(self.client.config().poll_interval_ms);

        loop {
            // Check for shutdown
            if *self.shutdown.borrow() {
                info!("Event listener shutting down");
                break;
            }

            // Get current block
            let current_block = match self.client.get_block_number().await {
                Ok(b) => b,
                Err(e) => {
                    error!("Failed to get block number: {}", e);
                    tokio::time::sleep(poll_interval).await;
                    continue;
                }
            };

            // Apply confirmation delay
            let safe_block = current_block.saturating_sub(self.client.config().confirmations);

            if safe_block <= self.last_block {
                tokio::time::sleep(poll_interval).await;
                continue;
            }

            // Fetch events from last_block + 1 to safe_block
            let from_block = self.last_block + 1;
            let to_block = safe_block;

            debug!("Fetching events from block {} to {}", from_block, to_block);

            if let Err(e) = self.fetch_and_process_events(from_block, to_block).await {
                error!("Failed to process events: {}", e);
                tokio::time::sleep(poll_interval).await;
                continue;
            }

            self.last_block = to_block;
            tokio::time::sleep(poll_interval).await;
        }

        Ok(())
    }

    /// Fetch and process events for a block range
    async fn fetch_and_process_events(
        &self,
        from_block: u64,
        to_block: u64,
    ) -> Result<(), EventListenerError> {
        let vault_address = self.client.vault_address();

        // Create filter for all vault events
        let filter = Filter::new()
            .address(vault_address)
            .from_block(from_block)
            .to_block(to_block);

        // Create provider and fetch logs
        let provider = self.client
            .get_signer_provider()
            .map_err(|e| EventListenerError::FetchFailed(e.to_string()))?;
        
        let logs = provider
            .get_logs(&filter)
            .await
            .map_err(|e| EventListenerError::FetchFailed(e.to_string()))?;

        debug!("Fetched {} logs", logs.len());

        for log in logs {
            let block_number = log.block_number.unwrap_or(0);

            // Try to decode each event type
            if let Ok(event) = log.log_decode::<IVantaVault::Deposited>() {
                let inner = event.inner;
                let vault_event = VaultEvent::Deposited {
                    user: inner.user,
                    token: inner.token,
                    amount: inner.amount,
                    block_number,
                };
                self.send_event(vault_event).await?;
            } else if let Ok(event) = log.log_decode::<IVantaVault::Withdrawn>() {
                let inner = event.inner;
                let vault_event = VaultEvent::Withdrawn {
                    user: inner.user,
                    token: inner.token,
                    amount: inner.amount,
                    block_number,
                };
                self.send_event(vault_event).await?;
            } else if let Ok(event) = log.log_decode::<IVantaVault::OrderCommitted>() {
                let inner = event.inner;
                let vault_event = VaultEvent::OrderCommitted {
                    order_hash: inner.orderHash.into(),
                    user: inner.user,
                    nonce: inner.nonce,
                    block_number,
                };
                self.send_event(vault_event).await?;
            } else if let Ok(event) = log.log_decode::<IVantaVault::OrderCancelled>() {
                let inner = event.inner;
                let vault_event = VaultEvent::OrderCancelled {
                    order_hash: inner.orderHash.into(),
                    user: inner.user,
                    block_number,
                };
                self.send_event(vault_event).await?;
            } else if let Ok(event) = log.log_decode::<IVantaVault::BatchSettled>() {
                let inner = event.inner;
                let vault_event = VaultEvent::BatchSettled {
                    batch_id: inner.batchId.into(),
                    count: inner.count,
                    timestamp: inner.timestamp,
                    block_number,
                };
                self.send_event(vault_event).await?;
            }
            // Ignore other events (sovereign withdrawal, etc.)
        }

        Ok(())
    }

    /// Send an event to the channel
    async fn send_event(&self, event: VaultEvent) -> Result<(), EventListenerError> {
        debug!("Sending event: {:?}", event);
        self.event_tx
            .send(event)
            .await
            .map_err(|_| EventListenerError::ChannelClosed)?;
        Ok(())
    }
}

/// Event listener errors
#[derive(Debug, thiserror::Error)]
pub enum EventListenerError {
    #[error("Failed to fetch events: {0}")]
    FetchFailed(String),

    #[error("Event channel closed")]
    ChannelClosed,

    #[error("Failed to decode event: {0}")]
    DecodeFailed(String),
}

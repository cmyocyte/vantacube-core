//! EVM / HyperEVM Integration Module
//!
//! This module provides connectivity to HyperEVM for the Nexus privacy layer:
//! - Event listening (deposits, order commitments)
//! - Settlement transaction submission
//! - Balance tracking
//!
//! # Architecture
//!
//! ```text
//! ┌─────────────────┐     ┌──────────────────┐     ┌─────────────────┐
//! │   HyperEVM      │────▶│   EvmConnector   │────▶│   Coprocessor   │
//! │   (Events)      │     │   (This Module)  │     │   (FHE Engine)  │
//! └─────────────────┘     └──────────────────┘     └─────────────────┘
//!                                  │
//!                                  ▼
//!                         ┌──────────────────┐
//!                         │   VantaVault     │
//!                         │   (Settlement)   │
//!                         └──────────────────┘
//! ```

pub mod client;
pub mod config;
pub mod events;
pub mod merkle_tree;
pub mod perp_vault;
pub mod settlement;
pub mod settlement_pipeline;
pub mod token_registry;
pub mod types;

pub use client::EvmClient;
pub use config::EvmConfig;
pub use events::{EventListener, VaultEvent};
pub use settlement::SettlementSubmitter;
pub use settlement_pipeline::SettlementPipeline;
pub use merkle_tree::SparseMerkleTree;
pub use token_registry::TokenRegistry;
pub use types::*;

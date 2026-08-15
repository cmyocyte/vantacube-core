//! FHE DEX Coprocessor Library
//!
//! Core components for Fully Homomorphic Encryption operations.
//! This library provides encrypted order matching, threshold decryption,
//! and ZK proof generation capabilities.
//!
//! # HyperEVM Integration
//!
//! The `evm` module provides connectivity to HyperEVM for the Nexus privacy layer:
//! - Event listening (deposits, order commitments)
//! - Settlement transaction submission
//! - Balance tracking

pub mod config;
pub mod error;
pub mod evm;
pub mod health;
pub mod metrics;
pub mod proofs;
pub mod telemetry;
pub mod threshold;

// tfhe-rs backend modules (legacy, requires tfhe-backend feature)
#[cfg(feature = "tfhe-backend")]
pub mod encryption;
#[cfg(feature = "tfhe-backend")]
pub mod matching;
#[cfg(feature = "tfhe-backend")]
pub mod gpu;

// Compile-time guard: at least one FHE backend must be enabled
#[cfg(all(not(feature = "heongpu"), not(feature = "tfhe-backend")))]
compile_error!("Enable at least one FHE backend: 'heongpu' or 'tfhe-backend'");

// Re-export error types for convenience
pub use error::{FheDexError, Result};

// Re-export health types
pub use health::HealthStatus;

// Re-export metrics for instrumentation
pub use metrics::{
    gather_metrics, record_order_submitted, record_order_status,
    record_clearing, record_fhe_operation, record_fhe_error,
    record_grpc_request, set_clearing_in_progress, set_pending_orders,
    record_batch_timing, BatchCycleTiming,
    Timer,
};

// Re-export EVM types for HyperEVM integration
pub use evm::{EvmClient, EvmConfig, EventListener, SettlementSubmitter, VaultEvent};

// HEonGPU native integration for true GPU parallelism
#[cfg(feature = "heongpu")]
pub mod heongpu;

/// Generated gRPC protobuf types and client/server stubs.
/// Re-exported from lib so integration tests can use the client.
pub mod proto {
    tonic::include_proto!("fhe_coprocessor");
}

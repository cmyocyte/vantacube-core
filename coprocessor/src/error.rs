//! FHE DEX Coprocessor Error Types
//!
//! Centralized error definitions for the coprocessor service.
//! Uses thiserror for ergonomic error handling.

use thiserror::Error;

/// Main error type for the FHE DEX Coprocessor
#[derive(Error, Debug)]
pub enum FheDexError {
    // Configuration errors
    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Invalid environment variable {var}: {reason}")]
    InvalidEnvVar { var: String, reason: String },

    #[error("Missing required environment variable: {0}")]
    MissingEnvVar(String),

    // FHE operation errors
    #[error("FHE operation failed: {0}")]
    Fhe(String),

    #[error("Encryption failed: {0}")]
    Encryption(String),

    #[error("Decryption failed: {0}")]
    Decryption(String),

    #[error("Key generation failed: {0}")]
    KeyGeneration(String),

    #[error("Invalid ciphertext: {0}")]
    InvalidCiphertext(String),

    // GPU errors
    #[error("GPU error: {0}")]
    Gpu(String),

    #[error("GPU out of memory: requested {requested} bytes, available {available} bytes")]
    GpuOutOfMemory { requested: u64, available: u64 },

    #[error("GPU device not found: device {0}")]
    GpuDeviceNotFound(i32),

    #[error("CUDA error: {0}")]
    Cuda(String),

    // Matching errors
    #[error("Matching error: {0}")]
    Matching(String),

    #[error("Invalid bucket index: {0} (max: {1})")]
    InvalidBucketIndex(usize, usize),

    #[error("Clearing failed: {0}")]
    ClearingFailed(String),

    #[error("No matching orders found")]
    NoMatchingOrders,

    // Order errors
    #[error("Order not found: {0}")]
    OrderNotFound(String),

    #[error("Invalid order: {0}")]
    InvalidOrder(String),

    #[error("Order expired: {0}")]
    OrderExpired(String),

    #[error("Duplicate order ID: {0}")]
    DuplicateOrder(String),

    // Proof errors
    #[error("Proof generation failed: {0}")]
    ProofGeneration(String),

    #[error("Proof verification failed: {0}")]
    ProofVerification(String),

    #[error("Invalid proof: {0}")]
    InvalidProof(String),

    // Serialization errors
    #[error("Serialization error: {0}")]
    Serialization(#[from] bincode::Error),

    #[error("JSON serialization error: {0}")]
    JsonSerialization(#[from] serde_json::Error),

    // IO errors
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    // gRPC errors
    #[error("gRPC error: {0}")]
    Grpc(String),

    #[error("Connection failed: {0}")]
    ConnectionFailed(String),

    // Internal errors
    #[error("Internal error: {0}")]
    Internal(String),

    #[error("Not implemented: {0}")]
    NotImplemented(String),

    #[error("Operation timeout after {0:?}")]
    Timeout(std::time::Duration),

    // Wrapper for anyhow errors (for gradual migration)
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

/// Convenience type alias for Results using FheDexError
pub type Result<T> = std::result::Result<T, FheDexError>;

impl FheDexError {
    /// Create a configuration error
    pub fn config(msg: impl Into<String>) -> Self {
        Self::Config(msg.into())
    }

    /// Create an FHE operation error
    pub fn fhe(msg: impl Into<String>) -> Self {
        Self::Fhe(msg.into())
    }

    /// Create a GPU error
    pub fn gpu(msg: impl Into<String>) -> Self {
        Self::Gpu(msg.into())
    }

    /// Create a matching error
    pub fn matching(msg: impl Into<String>) -> Self {
        Self::Matching(msg.into())
    }

    /// Create an internal error
    pub fn internal(msg: impl Into<String>) -> Self {
        Self::Internal(msg.into())
    }

    /// Check if this error is recoverable (transient)
    pub fn is_recoverable(&self) -> bool {
        matches!(
            self,
            Self::Timeout(_)
                | Self::ConnectionFailed(_)
                | Self::Grpc(_)
                | Self::GpuOutOfMemory { .. }
        )
    }

    /// Check if this is a client error (bad input)
    pub fn is_client_error(&self) -> bool {
        matches!(
            self,
            Self::InvalidOrder(_)
                | Self::InvalidCiphertext(_)
                | Self::InvalidBucketIndex(_, _)
                | Self::InvalidProof(_)
                | Self::OrderExpired(_)
                | Self::DuplicateOrder(_)
        )
    }

    /// Convert to a gRPC status code
    pub fn to_grpc_status(&self) -> tonic::Status {
        use tonic::{Code, Status};

        match self {
            // Invalid argument errors
            Self::InvalidOrder(msg) => Status::new(Code::InvalidArgument, msg),
            Self::InvalidCiphertext(msg) => Status::new(Code::InvalidArgument, msg),
            Self::InvalidBucketIndex(idx, max) => {
                Status::new(Code::InvalidArgument, format!("Invalid bucket {}/{}", idx, max))
            }
            Self::InvalidProof(msg) => Status::new(Code::InvalidArgument, msg),

            // Not found errors
            Self::OrderNotFound(id) => Status::new(Code::NotFound, format!("Order not found: {}", id)),

            // Already exists errors
            Self::DuplicateOrder(id) => {
                Status::new(Code::AlreadyExists, format!("Duplicate order: {}", id))
            }

            // Failed precondition errors
            Self::OrderExpired(id) => {
                Status::new(Code::FailedPrecondition, format!("Order expired: {}", id))
            }
            Self::NoMatchingOrders => Status::new(Code::FailedPrecondition, "No matching orders"),

            // Resource exhausted errors
            Self::GpuOutOfMemory { requested, available } => Status::new(
                Code::ResourceExhausted,
                format!("GPU OOM: requested {}, available {}", requested, available),
            ),
            Self::Timeout(duration) => {
                Status::new(Code::DeadlineExceeded, format!("Timeout after {:?}", duration))
            }

            // Unavailable errors
            Self::ConnectionFailed(msg) => Status::new(Code::Unavailable, msg),
            Self::GpuDeviceNotFound(id) => {
                Status::new(Code::Unavailable, format!("GPU device {} not found", id))
            }

            // Unimplemented errors
            Self::NotImplemented(msg) => Status::new(Code::Unimplemented, msg),

            // Internal errors (default)
            _ => Status::new(Code::Internal, self.to_string()),
        }
    }
}

/// Extension trait for adding context to errors
pub trait ErrorContext<T> {
    /// Add context to an error
    fn context(self, msg: impl Into<String>) -> Result<T>;

    /// Add context using a closure (lazy evaluation)
    fn with_context<F: FnOnce() -> String>(self, f: F) -> Result<T>;
}

impl<T, E: Into<FheDexError>> ErrorContext<T> for std::result::Result<T, E> {
    fn context(self, msg: impl Into<String>) -> Result<T> {
        self.map_err(|e| {
            let inner = e.into();
            FheDexError::Internal(format!("{}: {}", msg.into(), inner))
        })
    }

    fn with_context<F: FnOnce() -> String>(self, f: F) -> Result<T> {
        self.map_err(|e| {
            let inner = e.into();
            FheDexError::Internal(format!("{}: {}", f(), inner))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_display() {
        let err = FheDexError::Config("test error".to_string());
        assert_eq!(err.to_string(), "Configuration error: test error");

        let err = FheDexError::GpuOutOfMemory {
            requested: 1024,
            available: 512,
        };
        assert!(err.to_string().contains("requested 1024"));
        assert!(err.to_string().contains("available 512"));
    }

    #[test]
    fn test_error_classification() {
        assert!(FheDexError::Timeout(std::time::Duration::from_secs(1)).is_recoverable());
        assert!(FheDexError::ConnectionFailed("test".to_string()).is_recoverable());
        assert!(!FheDexError::InvalidOrder("test".to_string()).is_recoverable());

        assert!(FheDexError::InvalidOrder("test".to_string()).is_client_error());
        assert!(FheDexError::InvalidCiphertext("test".to_string()).is_client_error());
        assert!(!FheDexError::Internal("test".to_string()).is_client_error());
    }

    #[test]
    fn test_grpc_status_conversion() {
        use tonic::Code;

        let err = FheDexError::OrderNotFound("order123".to_string());
        let status = err.to_grpc_status();
        assert_eq!(status.code(), Code::NotFound);

        let err = FheDexError::InvalidOrder("bad order".to_string());
        let status = err.to_grpc_status();
        assert_eq!(status.code(), Code::InvalidArgument);

        let err = FheDexError::GpuOutOfMemory {
            requested: 1024,
            available: 512,
        };
        let status = err.to_grpc_status();
        assert_eq!(status.code(), Code::ResourceExhausted);
    }
}

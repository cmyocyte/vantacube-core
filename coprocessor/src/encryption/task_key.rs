//! Task-Local Server Key Management
//!
//! Provides a wrapper for tfhe-rs ServerKey that ensures the key is set
//! in thread-local storage before each FHE operation. This is necessary
//! because tokio async tasks may execute across different threads, and
//! tfhe-rs requires the server key to be set per-thread.
//!
//! # Problem
//!
//! ```text
//! tfhe-rs uses thread-local storage for server keys:
//!   Thread 1: set_server_key(key) -> FHE ops work
//!   Thread 2: (no key set)        -> FHE ops FAIL
//!
//! Tokio tasks can migrate between threads:
//!   Task A: starts on Thread 1 (has key)
//!        -> awaits I/O
//!        -> resumes on Thread 2 (NO key!) -> PANIC
//! ```
//!
//! # Solution
//!
//! TaskLocalServerKey ensures the key is set before each operation:
//!
//! ```ignore
//! let task_key = TaskLocalServerKey::new(server_key);
//!
//! // This ensures key is set before closure runs
//! task_key.with_key(|| {
//!     encrypted_a + encrypted_b // FHE operation
//! })
//! ```
//!
//! # Usage for Concurrent Clearing
//!
//! ```ignore
//! // Each concurrent task gets its own TaskLocalServerKey
//! let handles: Vec<_> = pairs.into_iter().map(|pair| {
//!     let task_key = task_key.clone();
//!     tokio::spawn(async move {
//!         task_key.with_key(|| {
//!             matcher.execute_clearing(&pair.0, &pair.1)
//!         })
//!     })
//! }).collect();
//! ```

use std::sync::Arc;
use tfhe::{set_server_key, ServerKey};

/// Task-local server key wrapper for concurrent FHE operations
///
/// Ensures the server key is set in thread-local storage before each
/// FHE operation, enabling safe concurrent clearing across tokio tasks.
#[derive(Clone)]
pub struct TaskLocalServerKey {
    /// The server key (Arc for cheap cloning across tasks)
    server_key: Arc<ServerKey>,
}

impl TaskLocalServerKey {
    /// Create a new task-local server key wrapper
    ///
    /// # Arguments
    /// * `server_key` - The tfhe-rs server key to use for FHE operations
    pub fn new(server_key: Arc<ServerKey>) -> Self {
        Self { server_key }
    }

    /// Execute a closure with the server key set in thread-local storage
    ///
    /// This ensures the server key is available for FHE operations
    /// regardless of which thread the current tokio task is running on.
    ///
    /// # Arguments
    /// * `f` - Closure containing FHE operations
    ///
    /// # Returns
    /// The result of the closure
    ///
    /// # Example
    /// ```ignore
    /// let result = task_key.with_key(|| {
    ///     &encrypted_a + &encrypted_b
    /// });
    /// ```
    pub fn with_key<F, R>(&self, f: F) -> R
    where
        F: FnOnce() -> R,
    {
        // Set the server key for this thread
        // Note: This clones the key into thread-local storage
        set_server_key((*self.server_key).clone());

        // Execute the closure
        f()
    }

    /// Execute a fallible closure with the server key set
    ///
    /// Same as `with_key` but for closures that return Result.
    ///
    /// # Example
    /// ```ignore
    /// let result = task_key.with_key_result(|| {
    ///     matcher.execute_clearing(&base, &quote)
    /// })?;
    /// ```
    pub fn with_key_result<F, R, E>(&self, f: F) -> Result<R, E>
    where
        F: FnOnce() -> Result<R, E>,
    {
        set_server_key((*self.server_key).clone());
        f()
    }

    /// Execute an async closure with the server key set
    ///
    /// IMPORTANT: The server key is only guaranteed to be set at the START
    /// of the async block. If the async block awaits and resumes on a different
    /// thread, you must call `ensure_key_set()` again.
    ///
    /// For complex async operations, prefer using `with_key()` around each
    /// synchronous FHE operation rather than wrapping the entire async block.
    ///
    /// # Example
    /// ```ignore
    /// task_key.with_key_async(async {
    ///     // Key is set here
    ///     let result = some_fhe_op();
    ///
    ///     // After await, key might not be set!
    ///     network_call().await;
    ///
    ///     // Need to re-ensure key for subsequent FHE ops
    ///     task_key.ensure_key_set();
    ///     another_fhe_op();
    /// }).await
    /// ```
    pub async fn with_key_async<F, Fut, R>(&self, f: F) -> R
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = R>,
    {
        // Set key at start of async block
        set_server_key((*self.server_key).clone());
        f().await
    }

    /// Ensure the server key is set in the current thread
    ///
    /// Call this after any await point if you need to perform FHE operations.
    pub fn ensure_key_set(&self) {
        set_server_key((*self.server_key).clone());
    }

    /// Get a reference to the underlying server key
    pub fn server_key(&self) -> &Arc<ServerKey> {
        &self.server_key
    }
}

/// Extension trait for KeyManager to create TaskLocalServerKey
pub trait KeyManagerExt {
    /// Create a TaskLocalServerKey from this key manager
    fn task_local_key(&self) -> anyhow::Result<TaskLocalServerKey>;
}

impl KeyManagerExt for super::keys::KeyManager {
    fn task_local_key(&self) -> anyhow::Result<TaskLocalServerKey> {
        let server_key = self.get_server_key()?;
        Ok(TaskLocalServerKey::new(server_key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tfhe::{generate_keys, ConfigBuilder, FheUint64};
    use tfhe::prelude::*;

    fn setup_keys() -> (Arc<tfhe::ClientKey>, Arc<ServerKey>) {
        let config = ConfigBuilder::default().build();
        let (client_key, server_key) = generate_keys(config);
        (Arc::new(client_key), Arc::new(server_key))
    }

    #[test]
    fn test_task_local_key_basic() {
        let (client_key, server_key) = setup_keys();
        let task_key = TaskLocalServerKey::new(server_key);

        let a: u64 = 10;
        let b: u64 = 20;

        let enc_a = FheUint64::encrypt(a, &*client_key);
        let enc_b = FheUint64::encrypt(b, &*client_key);

        let result = task_key.with_key(|| {
            &enc_a + &enc_b
        });

        let decrypted: u64 = result.decrypt(&*client_key);
        assert_eq!(decrypted, 30);
    }

    #[test]
    fn test_task_local_key_clone() {
        let (_, server_key) = setup_keys();
        let task_key = TaskLocalServerKey::new(server_key);

        // Cloning should be cheap (Arc clone)
        let _cloned = task_key.clone();
        let _cloned2 = task_key.clone();
    }

    #[test]
    fn test_with_key_result() {
        let (client_key, server_key) = setup_keys();
        let task_key = TaskLocalServerKey::new(server_key);

        let a: u64 = 5;
        let enc_a = FheUint64::encrypt(a, &*client_key);

        let result: Result<FheUint64, &str> = task_key.with_key_result(|| {
            Ok(&enc_a + &enc_a)
        });

        assert!(result.is_ok());
        let decrypted: u64 = result.unwrap().decrypt(&*client_key);
        assert_eq!(decrypted, 10);
    }

    #[test]
    fn test_ensure_key_set() {
        let (_, server_key) = setup_keys();
        let task_key = TaskLocalServerKey::new(server_key);

        // Should not panic
        task_key.ensure_key_set();
        task_key.ensure_key_set();
    }
}

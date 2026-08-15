//! Async per-user encryption worker pool.
//!
//! Moves per-user FHE fill encryption off the clearing loop's critical path.
//! The clearing loop sends (order_id, user_pk, fill_amount) via mpsc channel,
//! then continues immediately. A background worker pool encrypts fills using
//! rayon and delivers results via OrderStore + WebSocket broadcast.
//!
//! # Architecture
//!
//! ```text
//! Clearing loop ──► mpsc channel ──► spawn_blocking(rayon encrypt) ──► OrderStore + WS
//! ```
//!
//! # Performance
//!
//! Queue operation: nanoseconds (mpsc send).
//! Encryption: ~0.19ms/fill (rayon parallel, CPU) — runs in background.
//! Clearing loop TPS: freed from encryption overhead (~55% reduction).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::collections::HashMap;
use std::sync::Mutex;
use tokio::sync::mpsc;
use tracing::{info, warn};

use fhe::bfv::{BfvParametersBuilder, BfvParameters, PublicKey, Encoding, Plaintext};
use fhe_traits::{FheEncoder, FheEncrypter, Serialize as FheSerialize, DeserializeParametrized};

use super::order_store::OrderStore;
use super::perp_store::PerpStore;

/// BFV parameters matching client context (same as fhe_compat.rs)
const BFV_POLY_DEGREE: usize = 8192;
const BFV_PLAIN_MODULUS: u64 = 786433;
const BFV_MODULI_SIZES: [usize; 4] = [60, 40, 40, 60];

/// A single fill encryption task.
#[derive(Debug, Clone)]
pub struct EncryptionTask {
    /// Order ID to update after encryption.
    pub order_id: String,
    /// Owner address (lowercase) for WebSocket routing.
    pub owner: String,
    /// Match ID for context.
    pub match_id: String,
    /// User's serialized BFV public key (~205KB, fhe crate format).
    pub user_pk_bytes: Vec<u8>,
    /// Fill amount to encrypt.
    pub fill_amount: u64,
}

/// A perp position close encryption task (PnL + returned collateral).
#[derive(Debug, Clone)]
pub struct PerpEncryptionTask {
    /// Position ID to update after encryption.
    pub position_id: String,
    /// Owner address (lowercase) for WebSocket routing.
    pub owner: String,
    /// User's serialized BFV public key (~205KB, fhe crate format).
    pub user_pk_bytes: Vec<u8>,
    /// PnL amount to encrypt.
    pub pnl_amount: u64,
    /// Returned collateral to encrypt.
    pub returned_collateral: u64,
}

/// Internal enum to multiplex spot fills and perp close tasks on one channel.
enum WorkerTask {
    SpotFills(Vec<EncryptionTask>),
    PerpCloses(Vec<PerpEncryptionTask>),
}

/// Async encryption worker pool.
///
/// Receives batches of encryption tasks via mpsc, processes them on a
/// blocking thread pool (rayon), and delivers results to OrderStore/PerpStore.
pub struct EncryptionWorker {
    tx: mpsc::UnboundedSender<WorkerTask>,
    /// Monotonic counter of fills encrypted (for metrics).
    pub fills_encrypted: Arc<AtomicU64>,
    /// Monotonic counter of batches processed.
    pub batches_processed: Arc<AtomicU64>,
    /// Current queue depth (batches pending).
    queue_depth: Arc<AtomicU64>,
}

/// Shared encryption state owned by the background worker.
/// Contains BFV parameters and a PK cache (same design as FheCompatKeys).
struct WorkerEncryptionState {
    params: Arc<BfvParameters>,
    pk_cache: Mutex<HashMap<Vec<u8>, Arc<PublicKey>>>,
}

impl WorkerEncryptionState {
    fn new() -> Self {
        let params = BfvParametersBuilder::new()
            .set_degree(BFV_POLY_DEGREE)
            .set_moduli_sizes(&BFV_MODULI_SIZES)
            .set_plaintext_modulus(BFV_PLAIN_MODULUS)
            .build_arc()
            .expect("BFV parameter construction should not fail with known-good constants");
        Self {
            params,
            pk_cache: Mutex::new(HashMap::new()),
        }
    }

    /// Encrypt a batch of fills using rayon parallelism.
    /// Returns Vec<Vec<u8>> where empty vec = encryption failed/no PK.
    fn encrypt_batch(&self, tasks: &[EncryptionTask]) -> Vec<Vec<u8>> {
        use rayon::prelude::*;

        if tasks.is_empty() {
            return vec![];
        }

        // Phase 1 (serial): resolve all PKs from cache
        let resolved_pks: Vec<Option<Arc<PublicKey>>> = tasks.iter().map(|task| {
            if task.user_pk_bytes.is_empty() {
                return None;
            }
            let mut cache = self.pk_cache.lock().unwrap();
            if let Some(pk) = cache.get(&task.user_pk_bytes) {
                Some(Arc::clone(pk))
            } else {
                match PublicKey::from_bytes(&task.user_pk_bytes, &self.params) {
                    Ok(pk) => {
                        let pk = Arc::new(pk);
                        cache.insert(task.user_pk_bytes.clone(), Arc::clone(&pk));
                        Some(pk)
                    }
                    Err(_) => None,
                }
            }
        }).collect();

        let params = Arc::clone(&self.params);

        // Phase 2 (parallel): encrypt using rayon
        resolved_pks.into_par_iter()
            .zip(tasks.par_iter())
            .map(|(pk_opt, task)| {
                let pk = match pk_opt {
                    Some(pk) => pk,
                    None => return vec![],
                };
                let plaintext = match Plaintext::try_encode(
                    &[task.fill_amount], Encoding::poly(), &params
                ) {
                    Ok(pt) => pt,
                    Err(_) => return vec![],
                };
                let mut rng = rand_09::thread_rng();
                match pk.try_encrypt(&plaintext, &mut rng) {
                    Ok(ct) => ct.to_bytes(),
                    Err(_) => vec![],
                }
            })
            .collect()
    }
}

impl EncryptionWorker {
    /// Create a new encryption worker.
    ///
    /// Spawns a background tokio task that receives encryption batches and
    /// processes them on the blocking thread pool (rayon).
    pub fn new(order_store: Arc<OrderStore>, perp_store: Arc<PerpStore>) -> Self {
        let (tx, mut rx) = mpsc::unbounded_channel::<WorkerTask>();
        let fills_encrypted = Arc::new(AtomicU64::new(0));
        let batches_processed = Arc::new(AtomicU64::new(0));
        let queue_depth = Arc::new(AtomicU64::new(0));

        let fills_clone = fills_encrypted.clone();
        let batches_clone = batches_processed.clone();
        let depth_clone = queue_depth.clone();

        tokio::spawn(async move {
            info!("[EncryptionWorker] Background worker started");

            // Build BFV parameters + PK cache on the worker task
            let enc_state = Arc::new(WorkerEncryptionState::new());

            while let Some(worker_task) = rx.recv().await {
                depth_clone.fetch_sub(1, Ordering::Relaxed);

                match worker_task {
                    WorkerTask::SpotFills(tasks) => {
                        if tasks.is_empty() {
                            continue;
                        }

                        let task_count = tasks.len();
                        let enc = enc_state.clone();
                        let store = order_store.clone();
                        let fills_inner = fills_clone.clone();
                        let batches_inner = batches_clone.clone();

                        // Run encryption on the blocking thread pool (rayon inside)
                        tokio::task::spawn_blocking(move || {
                            let start = std::time::Instant::now();

                            let encrypted_results = enc.encrypt_batch(&tasks);

                            let elapsed_us = start.elapsed().as_micros() as u64;

                            // Deliver results to OrderStore
                            let mut success_count = 0u64;
                            for (i, encrypted_bytes) in encrypted_results.into_iter().enumerate() {
                                if encrypted_bytes.is_empty() {
                                    continue;
                                }

                                let task = &tasks[i];
                                let encrypted_b64 = base64::Engine::encode(
                                    &base64::engine::general_purpose::STANDARD,
                                    &encrypted_bytes,
                                );

                                store.update_encrypted_fill(
                                    &task.order_id,
                                    &task.owner,
                                    &encrypted_b64,
                                );
                                success_count += 1;
                            }

                            fills_inner.fetch_add(success_count, Ordering::Relaxed);
                            batches_inner.fetch_add(1, Ordering::Relaxed);

                            // Record Prometheus metrics
                            fhe_dex_coprocessor::metrics::ENCRYPTION_WORKER_BATCH_DURATION
                                .observe(elapsed_us as f64 / 1_000_000.0);
                            fhe_dex_coprocessor::metrics::ENCRYPTION_WORKER_FILLS_ENCRYPTED
                                .inc_by(success_count);

                            if task_count > 10 {
                                info!(
                                    "[EncryptionWorker] Encrypted {}/{} fills in {}us ({:.2}ms/fill)",
                                    success_count,
                                    task_count,
                                    elapsed_us,
                                    elapsed_us as f64 / task_count as f64 / 1000.0,
                                );
                            }
                        });
                    }

                    WorkerTask::PerpCloses(tasks) => {
                        if tasks.is_empty() {
                            continue;
                        }

                        let task_count = tasks.len();
                        let enc = enc_state.clone();
                        let pstore = perp_store.clone();
                        let batches_inner = batches_clone.clone();

                        tokio::task::spawn_blocking(move || {
                            let start = std::time::Instant::now();

                            // Each perp task needs 2 encryptions: pnl_amount + returned_collateral
                            let encrypt_tasks: Vec<EncryptionTask> = tasks.iter().flat_map(|t| {
                                vec![
                                    EncryptionTask {
                                        order_id: format!("{}_pnl", t.position_id),
                                        owner: t.owner.clone(),
                                        match_id: String::new(),
                                        user_pk_bytes: t.user_pk_bytes.clone(),
                                        fill_amount: t.pnl_amount,
                                    },
                                    EncryptionTask {
                                        order_id: format!("{}_ret", t.position_id),
                                        owner: t.owner.clone(),
                                        match_id: String::new(),
                                        user_pk_bytes: t.user_pk_bytes.clone(),
                                        fill_amount: t.returned_collateral,
                                    },
                                ]
                            }).collect();

                            let encrypted_results = enc.encrypt_batch(&encrypt_tasks);

                            let elapsed_us = start.elapsed().as_micros() as u64;

                            // Deliver results to PerpStore (2 results per task)
                            let mut success_count = 0u64;
                            for (i, task) in tasks.iter().enumerate() {
                                let pnl_bytes = encrypted_results.get(i * 2).cloned().unwrap_or_default();
                                let ret_bytes = encrypted_results.get(i * 2 + 1).cloned().unwrap_or_default();

                                if pnl_bytes.is_empty() || ret_bytes.is_empty() {
                                    continue;
                                }

                                let pnl_b64 = base64::Engine::encode(
                                    &base64::engine::general_purpose::STANDARD,
                                    &pnl_bytes,
                                );
                                let ret_b64 = base64::Engine::encode(
                                    &base64::engine::general_purpose::STANDARD,
                                    &ret_bytes,
                                );

                                pstore.update_encrypted_pnl(
                                    &task.position_id,
                                    &pnl_b64,
                                    &ret_b64,
                                );
                                success_count += 1;
                            }

                            batches_inner.fetch_add(1, Ordering::Relaxed);

                            info!(
                                "[EncryptionWorker] Encrypted {}/{} perp PnLs in {}us ({:.2}ms/task)",
                                success_count,
                                task_count,
                                elapsed_us,
                                elapsed_us as f64 / task_count.max(1) as f64 / 1000.0,
                            );
                        });
                    }
                }
            }

            info!("[EncryptionWorker] Background worker stopped");
        });

        Self {
            tx,
            fills_encrypted,
            batches_processed,
            queue_depth,
        }
    }

    /// Queue a batch of spot fill encryption tasks for background processing.
    ///
    /// Returns immediately (nanoseconds). The batch will be processed on
    /// the blocking thread pool.
    pub fn queue_batch(&self, tasks: Vec<EncryptionTask>) {
        if tasks.is_empty() {
            return;
        }
        self.queue_depth.fetch_add(1, Ordering::Relaxed);
        fhe_dex_coprocessor::metrics::ENCRYPTION_WORKER_QUEUE_DEPTH
            .set(self.queue_depth.load(Ordering::Relaxed) as i64);

        if let Err(_e) = self.tx.send(WorkerTask::SpotFills(tasks)) {
            warn!("[EncryptionWorker] Failed to queue spot fill batch: channel closed");
            self.queue_depth.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Queue a batch of perp PnL encryption tasks for background processing.
    ///
    /// Encrypts both `pnl_amount` and `returned_collateral` under the user's
    /// BFV public key. Results are delivered to PerpStore.
    pub fn queue_perp_close(&self, tasks: Vec<PerpEncryptionTask>) {
        if tasks.is_empty() {
            return;
        }
        self.queue_depth.fetch_add(1, Ordering::Relaxed);
        fhe_dex_coprocessor::metrics::ENCRYPTION_WORKER_QUEUE_DEPTH
            .set(self.queue_depth.load(Ordering::Relaxed) as i64);

        if let Err(_e) = self.tx.send(WorkerTask::PerpCloses(tasks)) {
            warn!("[EncryptionWorker] Failed to queue perp close batch: channel closed");
            self.queue_depth.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Current number of batches pending in the queue.
    pub fn pending_batches(&self) -> u64 {
        self.queue_depth.load(Ordering::Relaxed)
    }
}

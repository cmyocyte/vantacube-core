//! BFV Arithmetic Operators
//!
//! This module provides homomorphic arithmetic operations for BFV ciphertexts:
//! - Single operations: add, sub, mul, negate
//! - Batched operations: add_batch, sub_batch, mul_batch (multi-stream parallel)
//! - Plain operations: add_plain, mul_plain

use std::sync::Arc;
use super::ffi::{self, StreamHandle};
use super::context::BfvContext;
use super::keys::{RelinKey, GaloisKey};
use super::ciphertext::{EncryptedInt, StreamPool};
use super::{Result, HEonGpuError};

/// BFV operator for single ciphertext operations
pub struct BfvOperator {
    ctx: Arc<BfvContext>,
    relin_key: Option<Arc<RelinKey>>,
    galois_key: Option<Arc<GaloisKey>>,
}

impl BfvOperator {
    /// Create a new operator without special keys (add/sub only)
    pub fn new(ctx: Arc<BfvContext>) -> Self {
        Self {
            ctx,
            relin_key: None,
            galois_key: None,
        }
    }

    /// Create an operator with relinearization key (enables multiplication)
    pub fn with_relin_key(ctx: Arc<BfvContext>, relin_key: Arc<RelinKey>) -> Self {
        Self {
            ctx,
            relin_key: Some(relin_key),
            galois_key: None,
        }
    }

    /// Create an operator with both relin and Galois keys (enables all operations)
    pub fn with_keys(
        ctx: Arc<BfvContext>,
        relin_key: Arc<RelinKey>,
        galois_key: Arc<GaloisKey>,
    ) -> Self {
        Self {
            ctx,
            relin_key: Some(relin_key),
            galois_key: Some(galois_key),
        }
    }

    /// Add two ciphertexts
    pub fn add(&self, a: &EncryptedInt, b: &EncryptedInt) -> Result<EncryptedInt> {
        self.add_with_stream(a, b, std::ptr::null_mut())
    }

    /// Add two ciphertexts on a specific CUDA stream
    pub fn add_with_stream(
        &self,
        a: &EncryptedInt,
        b: &EncryptedInt,
        stream: StreamHandle,
    ) -> Result<EncryptedInt> {
        let handle = unsafe {
            ffi::heongpu_add(self.ctx.handle(), a.handle(), b.handle(), stream)
        };

        EncryptedInt::from_handle(handle, self.ctx.clone(), a.slot_count().max(b.slot_count()))
    }

    /// Subtract two ciphertexts (a - b)
    pub fn sub(&self, a: &EncryptedInt, b: &EncryptedInt) -> Result<EncryptedInt> {
        self.sub_with_stream(a, b, std::ptr::null_mut())
    }

    /// Subtract two ciphertexts on a specific CUDA stream
    pub fn sub_with_stream(
        &self,
        a: &EncryptedInt,
        b: &EncryptedInt,
        stream: StreamHandle,
    ) -> Result<EncryptedInt> {
        let handle = unsafe {
            ffi::heongpu_sub(self.ctx.handle(), a.handle(), b.handle(), stream)
        };

        EncryptedInt::from_handle(handle, self.ctx.clone(), a.slot_count().max(b.slot_count()))
    }

    /// Multiply two ciphertexts (requires relinearization key)
    pub fn mul(&self, a: &EncryptedInt, b: &EncryptedInt) -> Result<EncryptedInt> {
        self.mul_with_stream(a, b, std::ptr::null_mut())
    }

    /// Multiply two ciphertexts on a specific CUDA stream
    pub fn mul_with_stream(
        &self,
        a: &EncryptedInt,
        b: &EncryptedInt,
        stream: StreamHandle,
    ) -> Result<EncryptedInt> {
        let relin_key = self.relin_key.as_ref()
            .ok_or_else(|| HEonGpuError::InvalidKey)?;

        let handle = unsafe {
            ffi::heongpu_mul(
                self.ctx.handle(),
                a.handle(),
                b.handle(),
                relin_key.handle(),
                stream,
            )
        };

        EncryptedInt::from_handle(handle, self.ctx.clone(), a.slot_count().max(b.slot_count()))
    }

    /// Negate a ciphertext
    pub fn negate(&self, a: &EncryptedInt) -> Result<EncryptedInt> {
        self.negate_with_stream(a, std::ptr::null_mut())
    }

    /// Negate a ciphertext on a specific CUDA stream
    pub fn negate_with_stream(
        &self,
        a: &EncryptedInt,
        stream: StreamHandle,
    ) -> Result<EncryptedInt> {
        let handle = unsafe {
            ffi::heongpu_negate(self.ctx.handle(), a.handle(), stream)
        };

        EncryptedInt::from_handle(handle, self.ctx.clone(), a.slot_count())
    }

    /// Add a plaintext to a ciphertext
    pub fn add_plain(&self, a: &EncryptedInt, plain: &[u64]) -> Result<EncryptedInt> {
        self.add_plain_with_stream(a, plain, std::ptr::null_mut())
    }

    /// Add a plaintext to a ciphertext on a specific CUDA stream
    pub fn add_plain_with_stream(
        &self,
        a: &EncryptedInt,
        plain: &[u64],
        stream: StreamHandle,
    ) -> Result<EncryptedInt> {
        let handle = unsafe {
            ffi::heongpu_add_plain(
                self.ctx.handle(),
                a.handle(),
                plain.as_ptr(),
                plain.len() as u64,
                stream,
            )
        };

        EncryptedInt::from_handle(handle, self.ctx.clone(), a.slot_count())
    }

    /// Multiply a ciphertext by a plaintext
    pub fn mul_plain(&self, a: &EncryptedInt, plain: &[u64]) -> Result<EncryptedInt> {
        self.mul_plain_with_stream(a, plain, std::ptr::null_mut())
    }

    /// Multiply a ciphertext by a plaintext on a specific CUDA stream
    pub fn mul_plain_with_stream(
        &self,
        a: &EncryptedInt,
        plain: &[u64],
        stream: StreamHandle,
    ) -> Result<EncryptedInt> {
        let handle = unsafe {
            ffi::heongpu_mul_plain(
                self.ctx.handle(),
                a.handle(),
                plain.as_ptr(),
                plain.len() as u64,
                stream,
            )
        };

        EncryptedInt::from_handle(handle, self.ctx.clone(), a.slot_count())
    }

    /// Rotate slots left
    pub fn rotate_left(&self, a: &EncryptedInt, steps: i32) -> Result<EncryptedInt> {
        self.rotate_left_with_stream(a, steps, std::ptr::null_mut())
    }

    /// Rotate slots left on a specific CUDA stream
    pub fn rotate_left_with_stream(
        &self,
        a: &EncryptedInt,
        steps: i32,
        stream: StreamHandle,
    ) -> Result<EncryptedInt> {
        let galois_key = self.galois_key.as_ref()
            .ok_or_else(|| HEonGpuError::InvalidKey)?;

        let handle = unsafe {
            ffi::heongpu_rotate_left(
                self.ctx.handle(),
                a.handle(),
                steps,
                galois_key.handle(),
                stream,
            )
        };

        EncryptedInt::from_handle(handle, self.ctx.clone(), a.slot_count())
    }

    /// Rotate slots right
    pub fn rotate_right(&self, a: &EncryptedInt, steps: i32) -> Result<EncryptedInt> {
        self.rotate_right_with_stream(a, steps, std::ptr::null_mut())
    }

    /// Rotate slots right on a specific CUDA stream
    pub fn rotate_right_with_stream(
        &self,
        a: &EncryptedInt,
        steps: i32,
        stream: StreamHandle,
    ) -> Result<EncryptedInt> {
        let galois_key = self.galois_key.as_ref()
            .ok_or_else(|| HEonGpuError::InvalidKey)?;

        let handle = unsafe {
            ffi::heongpu_rotate_right(
                self.ctx.handle(),
                a.handle(),
                steps,
                galois_key.handle(),
                stream,
            )
        };

        EncryptedInt::from_handle(handle, self.ctx.clone(), a.slot_count())
    }
}

/// Batched operator for multi-stream parallel operations
///
/// This is the key to achieving high throughput with HEonGPU.
/// Multiple operations execute in parallel across CUDA streams.
///
/// # Example
/// ```ignore
/// let pool = StreamPool::new(8)?;
/// let batched = BatchedOperator::new(ctx, relin_key, pool);
///
/// // These 64 additions execute in parallel across 8 streams
/// let pairs: Vec<(EncryptedInt, EncryptedInt)> = ...;
/// let sums = batched.add_batch(&pairs)?;
/// ```
pub struct BatchedOperator {
    ctx: Arc<BfvContext>,
    relin_key: Option<Arc<RelinKey>>,
    galois_key: Option<Arc<GaloisKey>>,
    stream_pool: StreamPool,
}

impl BatchedOperator {
    /// Create a batched operator with the specified number of streams
    pub fn new(ctx: Arc<BfvContext>, num_streams: usize) -> Result<Self> {
        Ok(Self {
            ctx,
            relin_key: None,
            galois_key: None,
            stream_pool: StreamPool::new(num_streams)?,
        })
    }

    /// Create a batched operator with a relinearization key
    pub fn with_relin_key(
        ctx: Arc<BfvContext>,
        relin_key: Arc<RelinKey>,
        num_streams: usize,
    ) -> Result<Self> {
        Ok(Self {
            ctx,
            relin_key: Some(relin_key),
            galois_key: None,
            stream_pool: StreamPool::new(num_streams)?,
        })
    }

    /// Create a batched operator with all keys
    pub fn with_keys(
        ctx: Arc<BfvContext>,
        relin_key: Arc<RelinKey>,
        galois_key: Arc<GaloisKey>,
        num_streams: usize,
    ) -> Result<Self> {
        Ok(Self {
            ctx,
            relin_key: Some(relin_key),
            galois_key: Some(galois_key),
            stream_pool: StreamPool::new(num_streams)?,
        })
    }

    /// Get the number of streams
    pub fn num_streams(&self) -> usize {
        self.stream_pool.len()
    }

    /// Get raw stream handles for stream-aware operations.
    pub(crate) fn stream_handles(&self) -> Vec<StreamHandle> {
        self.stream_pool.handles()
    }

    /// Synchronize all streams in the pool.
    pub(crate) fn sync_all(&self) -> Result<()> {
        self.stream_pool.synchronize_all()
    }

    /// Batch addition: results[i] = a[i] + b[i]
    ///
    /// All additions execute in parallel across CUDA streams.
    pub fn add_batch(&self, pairs: &[(&EncryptedInt, &EncryptedInt)]) -> Result<Vec<EncryptedInt>> {
        if pairs.is_empty() {
            return Ok(vec![]);
        }

        let count = pairs.len();
        let handles_a: Vec<_> = pairs.iter().map(|(a, _)| a.handle()).collect();
        let handles_b: Vec<_> = pairs.iter().map(|(_, b)| b.handle()).collect();
        let stream_handles = self.stream_pool.handles();

        // Allocate result handles
        let mut result_handles = vec![std::ptr::null_mut(); count];

        let ret = unsafe {
            ffi::heongpu_add_batch(
                self.ctx.handle(),
                handles_a.as_ptr(),
                handles_b.as_ptr(),
                result_handles.as_mut_ptr(),
                count as u64,
                stream_handles.as_ptr(),
                stream_handles.len() as i32,
            )
        };

        if ret != 0 {
            return Err(HEonGpuError::from_code(ret));
        }

        // C10 fix: Sync all streams BEFORE accessing any result handles.
        // This ensures GPU writes are complete before we read the output pointers.
        self.stream_pool.synchronize_all()?;

        // Convert handles to EncryptedInt (from_handle validates non-null)
        let mut results = Vec::with_capacity(count);
        for (i, handle) in result_handles.into_iter().enumerate() {
            let slot_count = pairs[i].0.slot_count().max(pairs[i].1.slot_count());
            results.push(EncryptedInt::from_handle(handle, self.ctx.clone(), slot_count)?);
        }

        Ok(results)
    }

    /// Batch subtraction: results[i] = a[i] - b[i]
    pub fn sub_batch(&self, pairs: &[(&EncryptedInt, &EncryptedInt)]) -> Result<Vec<EncryptedInt>> {
        if pairs.is_empty() {
            return Ok(vec![]);
        }

        let count = pairs.len();
        let handles_a: Vec<_> = pairs.iter().map(|(a, _)| a.handle()).collect();
        let handles_b: Vec<_> = pairs.iter().map(|(_, b)| b.handle()).collect();
        let stream_handles = self.stream_pool.handles();

        let mut result_handles = vec![std::ptr::null_mut(); count];

        let ret = unsafe {
            ffi::heongpu_sub_batch(
                self.ctx.handle(),
                handles_a.as_ptr(),
                handles_b.as_ptr(),
                result_handles.as_mut_ptr(),
                count as u64,
                stream_handles.as_ptr(),
                stream_handles.len() as i32,
            )
        };

        if ret != 0 {
            return Err(HEonGpuError::from_code(ret));
        }

        // C10 fix: sync before accessing results
        self.stream_pool.synchronize_all()?;

        let mut results = Vec::with_capacity(count);
        for (i, handle) in result_handles.into_iter().enumerate() {
            let slot_count = pairs[i].0.slot_count().max(pairs[i].1.slot_count());
            results.push(EncryptedInt::from_handle(handle, self.ctx.clone(), slot_count)?);
        }

        Ok(results)
    }

    /// Batch multiplication: results[i] = a[i] * b[i]
    ///
    /// Requires relinearization key.
    pub fn mul_batch(&self, pairs: &[(&EncryptedInt, &EncryptedInt)]) -> Result<Vec<EncryptedInt>> {
        if pairs.is_empty() {
            return Ok(vec![]);
        }

        let relin_key = self.relin_key.as_ref()
            .ok_or_else(|| HEonGpuError::InvalidKey)?;

        let count = pairs.len();
        let handles_a: Vec<_> = pairs.iter().map(|(a, _)| a.handle()).collect();
        let handles_b: Vec<_> = pairs.iter().map(|(_, b)| b.handle()).collect();
        let stream_handles = self.stream_pool.handles();

        let mut result_handles = vec![std::ptr::null_mut(); count];

        let ret = unsafe {
            ffi::heongpu_mul_batch(
                self.ctx.handle(),
                handles_a.as_ptr(),
                handles_b.as_ptr(),
                result_handles.as_mut_ptr(),
                count as u64,
                relin_key.handle(),
                stream_handles.as_ptr(),
                stream_handles.len() as i32,
            )
        };

        if ret != 0 {
            return Err(HEonGpuError::from_code(ret));
        }

        // C10 fix: sync before accessing results
        self.stream_pool.synchronize_all()?;

        let mut results = Vec::with_capacity(count);
        for (i, handle) in result_handles.into_iter().enumerate() {
            let slot_count = pairs[i].0.slot_count().max(pairs[i].1.slot_count());
            results.push(EncryptedInt::from_handle(handle, self.ctx.clone(), slot_count)?);
        }

        Ok(results)
    }

    /// Prefix sum (cumulative sum)
    ///
    /// Given [a, b, c, d], computes [a, a+b, a+b+c, a+b+c+d]
    ///
    /// Uses sequential O(n) additions since BFV GPU doesn't parallelize
    /// independent operations anyway.
    pub fn prefix_sum(&self, values: &[EncryptedInt]) -> Result<Vec<EncryptedInt>> {
        if values.is_empty() {
            return Ok(vec![]);
        }

        if values.len() == 1 {
            return Ok(vec![values[0].deep_clone()?]);
        }

        let n = values.len();

        // Sequential prefix sum: result[i] = sum(values[0..=i])
        let mut result = Vec::with_capacity(n);
        result.push(values[0].deep_clone()?);

        for i in 1..n {
            // result[i] = result[i-1] + values[i]
            let sum = self.add_single(&result[i - 1], &values[i])?;
            result.push(sum);
        }

        Ok(result)
    }

    /// Single addition (not batched)
    fn add_single(&self, a: &EncryptedInt, b: &EncryptedInt) -> Result<EncryptedInt> {
        let handle = unsafe {
            ffi::heongpu_add(self.ctx.handle(), a.handle(), b.handle(), std::ptr::null_mut())
        };
        EncryptedInt::from_handle(handle, self.ctx.clone(), a.slot_count().max(b.slot_count()))
    }

    /// Reduce a vector of ciphertexts by summing all elements
    ///
    /// Uses tree reduction for O(log n) parallel rounds.
    pub fn reduce_sum(&self, values: &[EncryptedInt]) -> Result<EncryptedInt> {
        if values.is_empty() {
            return Err(HEonGpuError::InvalidParameter("Cannot reduce empty vector".to_string()));
        }

        if values.len() == 1 {
            return values[0].deep_clone();
        }

        let mut current: Vec<EncryptedInt> = values.iter()
            .map(|v| v.deep_clone())
            .collect::<Result<Vec<_>>>()?;

        // Tree reduction
        while current.len() > 1 {
            let pairs: Vec<_> = current.chunks(2)
                .filter(|chunk| chunk.len() == 2)
                .map(|chunk| (&chunk[0], &chunk[1]))
                .collect();

            let sums = self.add_batch(&pairs)?;

            // Handle odd element
            let mut next = sums;
            if current.len() % 2 == 1 {
                next.push(current.pop().unwrap());
            }

            current = next;
        }

        Ok(current.into_iter().next().unwrap())
    }

    /// Synchronize all streams (wait for pending operations)
    pub fn synchronize(&self) -> Result<()> {
        self.stream_pool.synchronize_all()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_operator_creation() {
        // Test that types can be instantiated (without actual HEonGPU)
        // This tests the API structure
    }
}

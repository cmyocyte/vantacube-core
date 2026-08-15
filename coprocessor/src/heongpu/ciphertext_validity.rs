//! BFV Ciphertext Validity Checks
//!
//! Validates BFV ciphertext wire-format bytes before GPU upload.
//! This catches malformed or corrupted ciphertexts at the network boundary,
//! before they reach HEonGPU's FFI deserialization.
//!
//! # What This Validates
//!
//! 1. **Structure**: Exactly 2 polynomials (c0, c1) in RNS form
//! 2. **Size**: Total byte count matches expected `2 * N * |Q| * 8`
//! 3. **Coefficient range**: Each RNS coefficient `c_i < 2^bits[j]`
//!    (conservative bound — actual primes are slightly smaller)
//!
//! # What This Does NOT Validate
//!
//! - RLWE structure (requires ZK proof, e.g., Greco)
//! - Noise distribution (requires statistical test or ZK proof)
//! - Encryption correctness (would require decryption)
//!
//! For full ciphertext validity, see PSE Greco (research/unaudited).

use super::{Result, HEonGpuError};

/// Validation error detail
#[derive(Debug, Clone)]
pub enum ValidationError {
    /// Data size doesn't match expected BFV ciphertext size
    SizeMismatch {
        expected: usize,
        got: usize,
    },
    /// A coefficient exceeds the modulus bound for its RNS limb
    CoefficientOutOfRange {
        poly_index: usize,
        rns_index: usize,
        coeff_index: usize,
        value: u64,
        bound: u64,
    },
    /// Data is not aligned to 8-byte boundaries
    AlignmentError {
        size: usize,
    },
}

impl std::fmt::Display for ValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ValidationError::SizeMismatch { expected, got } => {
                write!(f, "BFV ciphertext size mismatch: expected {} bytes, got {}", expected, got)
            }
            ValidationError::CoefficientOutOfRange { poly_index, rns_index, coeff_index, value, bound } => {
                write!(
                    f,
                    "BFV coefficient out of range: poly[{}].rns[{}][{}] = {} >= bound {}",
                    poly_index, rns_index, coeff_index, value, bound
                )
            }
            ValidationError::AlignmentError { size } => {
                write!(f, "BFV ciphertext data not 8-byte aligned: {} bytes", size)
            }
        }
    }
}

/// Validates BFV ciphertext wire-format bytes.
///
/// Operates on the raw ciphertext data AFTER the BFV1 wire header has been
/// stripped (i.e., the bytes that would be passed to `EncryptedInt::from_bytes`).
///
/// # RNS Layout Assumption
///
/// Assumes dense RNS polynomial layout (most common for BFV serialization):
/// ```text
/// [poly0_rns0[0..N], poly0_rns1[0..N], ..., poly0_rnsQ[0..N],
///  poly1_rns0[0..N], poly1_rns1[0..N], ..., poly1_rnsQ[0..N]]
/// ```
/// Each coefficient is a little-endian u64.
///
/// If the `fhe` crate uses a different layout (e.g., with metadata prefix),
/// set `header_offset` to skip the metadata bytes.
pub struct CiphertextValidator {
    /// Polynomial modulus degree (N)
    poly_degree: usize,
    /// Number of RNS moduli (|Q|)
    num_moduli: usize,
    /// Upper bound for each RNS limb: 2^bits[i]
    /// Conservative — actual primes are slightly smaller.
    modulus_bounds: Vec<u64>,
    /// Optional byte offset to skip metadata before RNS data
    header_offset: usize,
}

impl CiphertextValidator {
    /// Create a validator for the standard client context.
    ///
    /// N=8192, Q=[60, 40, 40, 60] bits, p=786,433.
    pub fn for_client_context() -> Self {
        Self {
            poly_degree: 8192,
            num_moduli: 4,
            modulus_bounds: vec![
                1u64 << 60,  // q0: 60-bit prime
                1u64 << 40,  // q1: 40-bit prime
                1u64 << 40,  // q2: 40-bit prime
                1u64 << 60,  // q3: 60-bit prime
            ],
            header_offset: 0,
        }
    }

    /// Create a validator for the comparison context.
    ///
    /// N=16384, Q=[60, 40, 40, 40, 40, 60] bits.
    pub fn for_comparison_context() -> Self {
        Self {
            poly_degree: 16384,
            num_moduli: 6,
            modulus_bounds: vec![
                1u64 << 60,
                1u64 << 40,
                1u64 << 40,
                1u64 << 40,
                1u64 << 40,
                1u64 << 60,
            ],
            header_offset: 0,
        }
    }

    /// Create a validator for the ranged comparison context.
    ///
    /// N=16384, Q=[60, 40, 40, 40, 40, 40, 60] bits (depth 6).
    pub fn for_ranged_comparison_context() -> Self {
        Self {
            poly_degree: 16384,
            num_moduli: 7,
            modulus_bounds: vec![
                1u64 << 60,
                1u64 << 40,
                1u64 << 40,
                1u64 << 40,
                1u64 << 40,
                1u64 << 40,
                1u64 << 60,
            ],
            header_offset: 0,
        }
    }

    /// Set a header offset to skip metadata before RNS data.
    ///
    /// Use this if the `fhe` crate's serialization includes a metadata
    /// prefix before the raw RNS polynomial coefficients.
    pub fn with_header_offset(mut self, offset: usize) -> Self {
        self.header_offset = offset;
        self
    }

    /// Expected size of the raw RNS polynomial data (excluding header).
    pub fn expected_rns_data_size(&self) -> usize {
        // 2 polynomials × N coefficients × |Q| RNS limbs × 8 bytes each
        2 * self.poly_degree * self.num_moduli * 8
    }

    /// Expected total size including header offset.
    pub fn expected_total_size(&self) -> usize {
        self.header_offset + self.expected_rns_data_size()
    }

    /// Validate ciphertext bytes.
    ///
    /// `ct_data` is the raw ciphertext bytes after the BFV1 wire header
    /// (the bytes passed to `EncryptedInt::from_bytes()`).
    ///
    /// Returns `Ok(())` if valid, `Err` with details if invalid.
    pub fn validate(&self, ct_data: &[u8]) -> Result<()> {
        let expected_total = self.expected_total_size();

        // Check alignment
        if ct_data.len() % 8 != 0 {
            return Err(HEonGpuError::SerializationError(
                ValidationError::AlignmentError { size: ct_data.len() }.to_string()
            ));
        }

        // Check size — allow exact match or slightly larger (fhe crate may append metadata)
        if ct_data.len() < expected_total {
            return Err(HEonGpuError::SerializationError(
                ValidationError::SizeMismatch {
                    expected: expected_total,
                    got: ct_data.len(),
                }.to_string()
            ));
        }

        // Parse RNS coefficients and validate ranges
        let rns_data = &ct_data[self.header_offset..self.header_offset + self.expected_rns_data_size()];
        self.validate_coefficients(rns_data)
    }

    /// Validate that all RNS coefficients are within their modulus bounds.
    fn validate_coefficients(&self, rns_data: &[u8]) -> Result<()> {
        let n = self.poly_degree;
        let q = self.num_moduli;

        // Layout: [poly_i][rns_j][coeff_k] where i in 0..2, j in 0..Q, k in 0..N
        for poly_idx in 0..2 {
            for rns_idx in 0..q {
                let bound = self.modulus_bounds[rns_idx];
                let base_offset = (poly_idx * q + rns_idx) * n * 8;

                for coeff_idx in 0..n {
                    let byte_offset = base_offset + coeff_idx * 8;
                    let value = u64::from_le_bytes(
                        rns_data[byte_offset..byte_offset + 8]
                            .try_into()
                            .unwrap()
                    );

                    if value >= bound {
                        return Err(HEonGpuError::SerializationError(
                            ValidationError::CoefficientOutOfRange {
                                poly_index: poly_idx,
                                rns_index: rns_idx,
                                coeff_index: coeff_idx,
                                value,
                                bound,
                            }.to_string()
                        ));
                    }
                }
            }
        }

        Ok(())
    }

    /// Quick size-only validation (no coefficient scanning).
    ///
    /// Use this for a fast pre-check before the more expensive
    /// coefficient-range scan.
    pub fn validate_size_only(&self, ct_data: &[u8]) -> Result<()> {
        let expected_total = self.expected_total_size();

        if ct_data.len() % 8 != 0 {
            return Err(HEonGpuError::SerializationError(
                ValidationError::AlignmentError { size: ct_data.len() }.to_string()
            ));
        }

        if ct_data.len() < expected_total {
            return Err(HEonGpuError::SerializationError(
                ValidationError::SizeMismatch {
                    expected: expected_total,
                    got: ct_data.len(),
                }.to_string()
            ));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_client_context_expected_size() {
        let v = CiphertextValidator::for_client_context();
        // 2 * 8192 * 4 * 8 = 524,288 bytes
        assert_eq!(v.expected_rns_data_size(), 524_288);
        assert_eq!(v.expected_total_size(), 524_288);
    }

    #[test]
    fn test_comparison_context_expected_size() {
        let v = CiphertextValidator::for_comparison_context();
        // 2 * 16384 * 6 * 8 = 1,572,864 bytes
        assert_eq!(v.expected_rns_data_size(), 1_572_864);
    }

    #[test]
    fn test_ranged_comparison_context_expected_size() {
        let v = CiphertextValidator::for_ranged_comparison_context();
        // 2 * 16384 * 7 * 8 = 1,835,008 bytes
        assert_eq!(v.expected_rns_data_size(), 1_835_008);
    }

    #[test]
    fn test_valid_ciphertext_bytes() {
        let v = CiphertextValidator::for_client_context();
        let size = v.expected_total_size();

        // Create valid ciphertext data: all zeros (valid — 0 < any modulus)
        let data = vec![0u8; size];
        assert!(v.validate(&data).is_ok());
    }

    #[test]
    fn test_too_small() {
        let v = CiphertextValidator::for_client_context();
        let data = vec![0u8; 1024]; // Way too small
        assert!(v.validate(&data).is_err());
    }

    #[test]
    fn test_unaligned() {
        let v = CiphertextValidator::for_client_context();
        let data = vec![0u8; 524_289]; // Not 8-byte aligned
        assert!(v.validate(&data).is_err());
    }

    #[test]
    fn test_coefficient_out_of_range() {
        let v = CiphertextValidator::for_client_context();
        let size = v.expected_total_size();
        let mut data = vec![0u8; size];

        // Set the first coefficient of RNS limb 1 (40-bit bound) to 2^40
        // RNS limb 1 starts at offset: (0 * 4 + 1) * 8192 * 8 = 65536
        let offset = 1 * 8192 * 8;
        let bad_value: u64 = 1u64 << 40; // Exactly at the bound = invalid
        data[offset..offset + 8].copy_from_slice(&bad_value.to_le_bytes());

        let result = v.validate(&data);
        assert!(result.is_err());
        let err_msg = format!("{}", result.unwrap_err());
        assert!(err_msg.contains("out of range"), "Error: {}", err_msg);
    }

    #[test]
    fn test_max_valid_coefficient() {
        let v = CiphertextValidator::for_client_context();
        let size = v.expected_total_size();
        let mut data = vec![0u8; size];

        // Set coefficient to 2^40 - 1 (max valid for 40-bit limb)
        let offset = 1 * 8192 * 8;
        let max_valid: u64 = (1u64 << 40) - 1;
        data[offset..offset + 8].copy_from_slice(&max_valid.to_le_bytes());

        assert!(v.validate(&data).is_ok());
    }

    #[test]
    fn test_with_header_offset() {
        let v = CiphertextValidator::for_client_context().with_header_offset(16);
        assert_eq!(v.expected_total_size(), 524_288 + 16);

        // Create data with 16-byte header + valid RNS data
        let mut data = vec![0u8; v.expected_total_size()];
        // Fill header with non-zero metadata (doesn't matter — skipped)
        for i in 0..16 {
            data[i] = 0xFF;
        }

        assert!(v.validate(&data).is_ok());
    }

    #[test]
    fn test_size_only_validation() {
        let v = CiphertextValidator::for_client_context();

        // Too small — fails
        assert!(v.validate_size_only(&vec![0u8; 1024]).is_err());

        // Exact size — passes
        assert!(v.validate_size_only(&vec![0u8; 524_288]).is_ok());

        // Larger — passes
        assert!(v.validate_size_only(&vec![0u8; 524_296]).is_ok());

        // Not aligned — fails
        assert!(v.validate_size_only(&vec![0u8; 524_289]).is_err());
    }
}

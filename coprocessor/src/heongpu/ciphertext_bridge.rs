//! Cross-Library Ciphertext Bridge
//!
//! Converts BFV ciphertexts between the `fhe` Rust crate's serialization format
//! and HEonGPU's raw RNS byte layout, WITHOUT decryption or key material.
//!
//! Both libraries implement standard BFV over the same polynomial ring.
//! A ciphertext is just `(c0, c1)` where each is a polynomial in RNS form.
//! If both libraries use the SAME NTT primes, the mathematical object is
//! identical — only the byte-level serialization differs.
//!
//! This bridge performs a pure byte re-arrangement:
//!   fhe crate protobuf envelope → extract raw RNS coefficients → repack
//!   into HEonGPU's dense layout → load onto GPU.
//!
//! # Serialization Format Details
//!
//! ## fhe crate (prost protobuf)
//!
//! ```text
//! CiphertextProto {
//!   c: Vec<Vec<u8>>,     // polynomials, each as protobuf Rq
//!   seed: Vec<u8>,        // ChaCha8 seed for c1 (if seed-compressed)
//!   level: u32,
//! }
//!
//! Rq {
//!   representation: i32,  // 1=PowerBasis, 2=Ntt, 3=NttShoup
//!   degree: u32,
//!   coefficients: Vec<u8>, // bit-packed per-modulus coefficients
//!   allow_variable_time: bool,
//! }
//! ```
//!
//! Polynomials are ALWAYS serialized in PowerBasis (coefficient) form,
//! regardless of their internal representation. The original representation
//! is stored in the `representation` field for restoration on deserialization.
//!
//! Coefficients are bit-packed: each modulus uses `ceil(log2(p))` bits per
//! coefficient, and all coefficients for all moduli are concatenated.
//!
//! ## HEonGPU (GPU memory)
//!
//! ```text
//! [c0_q0[0..N], c0_q1[0..N], ..., c0_qQ[0..N],
//!  c1_q0[0..N], c1_q1[0..N], ..., c1_qQ[0..N]]
//! ```
//!
//! Each coefficient is a full u64 in NTT form. Total size: `2 * N * |Q| * 8` bytes.
//!
//! ## Bridge Steps
//!
//! 1. Parse fhe crate protobuf envelope
//! 2. For each polynomial, unpack bit-packed PowerBasis coefficients → `Vec<u64>`
//! 3. Pass raw coefficient arrays to C++ FFI
//! 4. C++ loads to GPU and applies forward NTT (HEonGPU's own NTT)
//! 5. Result is a valid HEonGPU `Ciphertext<BFV>`

use std::sync::Arc;
use prost::Message;

use super::context::BfvContext;
use super::ciphertext::EncryptedInt;
use super::ffi;
use super::{Result, HEonGpuError};

// =========================================================================
// Protobuf message definitions matching fhe crate v0.1.1
// =========================================================================

/// Protobuf message for fhe crate's serialized Ciphertext.
#[derive(Clone, PartialEq, prost::Message)]
struct CiphertextProto {
    /// Serialized polynomials (each is a protobuf Rq message).
    /// For a fresh ciphertext with seed: only c0 is here.
    /// For an expanded ciphertext: both c0 and c1 are here.
    #[prost(bytes = "vec", repeated, tag = "1")]
    c: Vec<Vec<u8>>,

    /// ChaCha8 seed for regenerating c1 (32 bytes, if seed-compressed).
    #[prost(bytes = "vec", tag = "2")]
    seed: Vec<u8>,

    /// Ciphertext level (0 for fresh).
    #[prost(uint32, tag = "3")]
    level: u32,
}

/// Protobuf message for fhe crate's serialized polynomial (Rq).
#[derive(Clone, PartialEq, prost::Message)]
struct RqProto {
    /// Representation: 0=Unknown, 1=PowerBasis, 2=Ntt, 3=NttShoup
    #[prost(int32, tag = "1")]
    representation: i32,

    /// Polynomial degree (N)
    #[prost(uint32, tag = "2")]
    degree: u32,

    /// Bit-packed coefficients in PowerBasis form.
    /// Layout: [q0_coeffs_packed, q1_coeffs_packed, ..., qL_coeffs_packed]
    /// Each modulus section uses `ceil(log2(p_i))` bits per coefficient.
    #[prost(bytes = "vec", tag = "3")]
    coefficients: Vec<u8>,

    /// Whether variable-time computations are allowed
    #[prost(bool, tag = "4")]
    allow_variable_time: bool,
}

/// Representation enum matching fhe crate's Representation type.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Representation {
    Unknown = 0,
    PowerBasis = 1,
    Ntt = 2,
    NttShoup = 3,
}

// =========================================================================
// Bit-packing / unpacking (matching fhe-util's transcode functions)
// =========================================================================

/// Unpack bit-packed coefficients into full u64 values.
///
/// The fhe crate packs each coefficient using `nbits` bits.
/// This function reverses `transcode_to_bytes` from `fhe-util`.
///
/// # Arguments
/// * `packed` - Bit-packed byte array
/// * `nbits` - Bits per coefficient (e.g., 60 for a 60-bit modulus)
/// * `count` - Number of coefficients to unpack
fn transcode_from_bytes(packed: &[u8], nbits: usize, count: usize) -> Vec<u64> {
    assert!(nbits > 0 && nbits <= 64);

    let mask = if nbits == 64 {
        u64::MAX
    } else {
        (1u64 << nbits) - 1
    };

    let mut result = Vec::with_capacity(count);
    let mut bit_offset: usize = 0;

    for _ in 0..count {
        let byte_idx = bit_offset / 8;
        let bit_idx = bit_offset % 8;

        // Read enough bytes to cover nbits starting from bit_idx
        let mut value: u128 = 0;
        let bytes_needed = (bit_idx + nbits + 7) / 8;
        for j in 0..bytes_needed {
            if byte_idx + j < packed.len() {
                value |= (packed[byte_idx + j] as u128) << (j * 8);
            }
        }

        // Extract the nbits value starting from bit_idx
        let coeff = ((value >> bit_idx) as u64) & mask;
        result.push(coeff);

        bit_offset += nbits;
    }

    result
}

/// Pack u64 coefficients into bit-packed bytes (for testing).
///
/// Matches `transcode_to_bytes` from `fhe-util`.
#[cfg(test)]
fn transcode_to_bytes(coeffs: &[u64], nbits: usize) -> Vec<u8> {
    assert!(nbits > 0 && nbits <= 64);

    let mask = if nbits == 64 {
        u128::MAX
    } else {
        ((1u128) << nbits) - 1
    };

    let nbytes = (coeffs.len() * nbits + 7) / 8;
    let mut out = vec![0u8; nbytes];

    let mut current_value: u128 = 0;
    let mut current_bits: usize = 0;
    let mut byte_idx: usize = 0;

    for &coeff in coeffs {
        current_value |= ((coeff as u128) & mask) << current_bits;
        current_bits += nbits;

        while current_bits >= 8 {
            if byte_idx < out.len() {
                out[byte_idx] = current_value as u8;
            }
            current_value >>= 8;
            current_bits -= 8;
            byte_idx += 1;
        }
    }

    if current_bits > 0 && byte_idx < out.len() {
        out[byte_idx] = current_value as u8;
    }

    out
}

// =========================================================================
// Wire format v2 parsing
// =========================================================================

/// Parsed wire format v2 header from an oblivious order.
#[derive(Debug, Clone)]
pub struct WireFormatV2Header {
    pub poly_degree: u32,
    pub num_moduli: u32,
    pub version: u32,
    pub side: u8,        // 0=buy, 1=sell
    pub num_buckets: u16,
}

/// Wire format v2 header size: 8 (length) + 4 (magic) + 4 (degree) + 4 (moduli) + 4 (version) + 1 (side) + 2 (buckets) = 27
pub const WIRE_V2_HEADER_SIZE: usize = 27;

/// Parse a wire format v2 header and return (header, fhe_crate_ciphertext_bytes).
pub fn parse_wire_format_v2(wire_bytes: &[u8]) -> Result<(WireFormatV2Header, &[u8])> {
    if wire_bytes.len() < WIRE_V2_HEADER_SIZE {
        return Err(HEonGpuError::SerializationError(
            format!("Wire format v2 too short: {} bytes", wire_bytes.len()),
        ));
    }

    // Parse length prefix
    let payload_len = u64::from_le_bytes(
        wire_bytes[0..8].try_into()
            .map_err(|_| HEonGpuError::SerializationError("length parse error".into()))?,
    ) as usize;

    if wire_bytes.len() < 8 + payload_len {
        return Err(HEonGpuError::SerializationError(
            format!("Wire truncated: need {} bytes, have {}", 8 + payload_len, wire_bytes.len()),
        ));
    }

    // Verify magic
    if &wire_bytes[8..12] != b"BFV2" {
        return Err(HEonGpuError::SerializationError(
            "Invalid BFV2 magic".to_string(),
        ));
    }

    let poly_degree = u32::from_le_bytes(wire_bytes[12..16].try_into().unwrap());
    let num_moduli = u32::from_le_bytes(wire_bytes[16..20].try_into().unwrap());
    let version = u32::from_le_bytes(wire_bytes[20..24].try_into().unwrap());
    let side = wire_bytes[24];
    let num_buckets = u16::from_le_bytes(wire_bytes[25..27].try_into().unwrap());

    if version != 2 {
        return Err(HEonGpuError::SerializationError(
            format!("Expected wire format version 2, got {}", version),
        ));
    }

    let header = WireFormatV2Header {
        poly_degree,
        num_moduli,
        version,
        side,
        num_buckets,
    };

    let ct_bytes = &wire_bytes[WIRE_V2_HEADER_SIZE..8 + payload_len];

    Ok((header, ct_bytes))
}

// =========================================================================
// fhe crate ciphertext parsing
// =========================================================================

/// Parsed polynomial data: raw u64 coefficients per RNS modulus.
#[derive(Debug, Clone)]
pub struct ParsedPolynomial {
    /// Original representation stored in the protobuf
    pub representation: Representation,
    /// Polynomial degree (N)
    pub degree: usize,
    /// Coefficients per modulus: `coeffs_per_modulus[i]` has `degree` u64 values
    /// in PowerBasis (coefficient) form for modulus `i`.
    pub coeffs_per_modulus: Vec<Vec<u64>>,
}

/// Parsed ciphertext: two polynomials (c0, c1) with their raw coefficients.
#[derive(Debug, Clone)]
pub struct ParsedCiphertext {
    pub c0: ParsedPolynomial,
    pub c1: ParsedPolynomial,
    pub level: u32,
    /// Whether c1 was regenerated from a seed (seed-compressed ciphertext)
    pub was_seeded: bool,
}

/// Parse an fhe crate serialized ciphertext into raw polynomial coefficient arrays.
///
/// # Arguments
/// * `ct_bytes` - Raw fhe crate serialized ciphertext bytes (protobuf format)
/// * `modulus_bit_widths` - Bit width of each RNS modulus prime (e.g., [60, 40, 40, 40, 40, 40, 60])
/// * `poly_degree` - Expected polynomial degree (N)
///
/// # Returns
/// Parsed ciphertext with raw u64 coefficient arrays per polynomial and per modulus.
pub fn parse_fhe_crate_ciphertext(
    ct_bytes: &[u8],
    modulus_bit_widths: &[usize],
    poly_degree: usize,
) -> Result<ParsedCiphertext> {
    // Decode outer protobuf
    let ct_proto = CiphertextProto::decode(ct_bytes)
        .map_err(|e| HEonGpuError::SerializationError(
            format!("Failed to decode fhe crate CiphertextProto: {:?}", e),
        ))?;

    let was_seeded = !ct_proto.seed.is_empty();

    // We need exactly 2 polynomials (c0, c1)
    // If seed-compressed: ct_proto.c has 1 entry (c0), and c1 is regenerated from seed
    // If not compressed: ct_proto.c has 2 entries (c0, c1)
    if was_seeded {
        // Seed-compressed ciphertexts can't be bridged without the seed expansion
        // (requires the same ChaCha8 PRNG as the fhe crate).
        // For oblivious insertion, we require non-seeded ciphertexts.
        return Err(HEonGpuError::SerializationError(
            "Seed-compressed ciphertexts cannot be bridged. \
             Use non-seeded encryption (the fhe crate should produce \
             non-seeded ciphertexts when encrypting with a public key)."
                .to_string(),
        ));
    }

    if ct_proto.c.len() != 2 {
        return Err(HEonGpuError::SerializationError(
            format!("Expected 2 polynomials in ciphertext, got {}", ct_proto.c.len()),
        ));
    }

    let c0 = parse_rq_polynomial(&ct_proto.c[0], modulus_bit_widths, poly_degree)?;
    let c1 = parse_rq_polynomial(&ct_proto.c[1], modulus_bit_widths, poly_degree)?;

    Ok(ParsedCiphertext {
        c0,
        c1,
        level: ct_proto.level,
        was_seeded,
    })
}

/// Parse a single Rq polynomial protobuf message.
fn parse_rq_polynomial(
    rq_bytes: &[u8],
    modulus_bit_widths: &[usize],
    expected_degree: usize,
) -> Result<ParsedPolynomial> {
    let rq = RqProto::decode(rq_bytes)
        .map_err(|e| HEonGpuError::SerializationError(
            format!("Failed to decode Rq protobuf: {:?}", e),
        ))?;

    let degree = rq.degree as usize;
    if degree != expected_degree {
        return Err(HEonGpuError::SerializationError(
            format!("Polynomial degree mismatch: expected {}, got {}", expected_degree, degree),
        ));
    }

    let representation = match rq.representation {
        1 => Representation::PowerBasis,
        2 => Representation::Ntt,
        3 => Representation::NttShoup,
        _ => Representation::Unknown,
    };

    // Unpack bit-packed coefficients per modulus
    let mut coeffs_per_modulus = Vec::with_capacity(modulus_bit_widths.len());
    let mut byte_offset: usize = 0;

    for &nbits in modulus_bit_widths {
        // Each modulus section has `degree` coefficients packed at `nbits` each
        let packed_bytes = (degree * nbits + 7) / 8;

        if byte_offset + packed_bytes > rq.coefficients.len() {
            return Err(HEonGpuError::SerializationError(
                format!(
                    "Coefficient data too short: need {} bytes at offset {}, have {} total",
                    packed_bytes, byte_offset, rq.coefficients.len()
                ),
            ));
        }

        let packed_section = &rq.coefficients[byte_offset..byte_offset + packed_bytes];
        let coeffs = transcode_from_bytes(packed_section, nbits, degree);
        coeffs_per_modulus.push(coeffs);

        byte_offset += packed_bytes;
    }

    Ok(ParsedPolynomial {
        representation,
        degree,
        coeffs_per_modulus,
    })
}

// =========================================================================
// Full bridge: fhe crate wire format → HEonGPU EncryptedInt
// =========================================================================

/// Bridge an fhe crate SIMD ciphertext (wire format v2) to an HEonGPU EncryptedInt.
///
/// This is the main entry point for oblivious insertion. It:
/// 1. Parses the wire format v2 header
/// 2. Decodes the fhe crate protobuf ciphertext
/// 3. Unpacks bit-packed PowerBasis coefficients
/// 4. Passes raw u64 arrays to the C++ FFI for GPU upload + NTT
///
/// # Arguments
/// * `wire_bytes` - Complete wire format v2 bytes from client
/// * `simd_ctx` - HEonGPU SIMD context (N=16384, depth 6)
/// * `modulus_bit_widths` - Bit widths of each Q modulus prime
///
/// # Returns
/// `(EncryptedInt, side, num_buckets)` — the GPU ciphertext + order metadata
pub fn bridge_fhe_crate_to_heongpu(
    wire_bytes: &[u8],
    simd_ctx: Arc<BfvContext>,
    modulus_bit_widths: &[usize],
) -> Result<(EncryptedInt, u8, u16)> {
    // 1. Parse wire format v2 header
    let (header, ct_bytes) = parse_wire_format_v2(wire_bytes)?;

    let poly_degree = header.poly_degree as usize;
    let num_moduli = header.num_moduli as usize;
    let slot_count = poly_degree / 2;

    // Validate against context
    if poly_degree != simd_ctx.poly_modulus_degree() {
        return Err(HEonGpuError::InvalidParameter(
            format!(
                "Wire poly_degree {} doesn't match context {}",
                poly_degree, simd_ctx.poly_modulus_degree()
            ),
        ));
    }
    if num_moduli != modulus_bit_widths.len() {
        return Err(HEonGpuError::InvalidParameter(
            format!(
                "Wire num_moduli {} doesn't match bit_widths len {}",
                num_moduli, modulus_bit_widths.len()
            ),
        ));
    }

    // 2. Parse fhe crate protobuf
    let parsed = parse_fhe_crate_ciphertext(ct_bytes, modulus_bit_widths, poly_degree)?;

    // 3. Flatten coefficients into contiguous u64 arrays
    // Layout: [q0[0..N], q1[0..N], ..., qQ[0..N]] — one array per polynomial
    let c0_flat = flatten_coefficients(&parsed.c0, poly_degree, num_moduli)?;
    let c1_flat = flatten_coefficients(&parsed.c1, poly_degree, num_moduli)?;

    // 4. Call C++ FFI to create HEonGPU ciphertext
    let handle = unsafe {
        ffi::heongpu_ciphertext_from_coeff_polys(
            simd_ctx.handle(),
            c0_flat.as_ptr(),
            c1_flat.as_ptr(),
            poly_degree as u64,
            num_moduli as u64,
            0, // in_ntt_form = 0 (PowerBasis coefficients, need NTT)
            slot_count as u64,
        )
    };

    if handle.is_null() {
        return Err(HEonGpuError::SerializationError(
            "C++ bridge function returned null — failed to create HEonGPU ciphertext \
             from coefficient form data"
                .to_string(),
        ));
    }

    let encrypted = EncryptedInt::from_handle(handle, simd_ctx, slot_count)?;

    Ok((encrypted, header.side, header.num_buckets))
}

/// TPS Tier 1: Parsed V2 order ready for GPU upload.
/// CPU parsing is done; only the FFI upload + NTT remains.
pub struct ParsedWireV2 {
    pub c0_flat: Vec<u64>,
    pub c1_flat: Vec<u64>,
    pub poly_degree: usize,
    pub num_moduli: usize,
    pub side: u8,
    pub num_buckets: u16,
}

/// TPS Tier 1: CPU-only parsing of a wire format v2 ciphertext.
///
/// Performs steps 1-3 of the bridge (parse header, protobuf, flatten coefficients)
/// without any GPU interaction. The result can be stored and uploaded later.
pub fn parse_wire_v2_cpu(
    wire_bytes: &[u8],
    modulus_bit_widths: &[usize],
) -> Result<ParsedWireV2> {
    let (header, ct_bytes) = parse_wire_format_v2(wire_bytes)?;

    let poly_degree = header.poly_degree as usize;
    let num_moduli = header.num_moduli as usize;

    if num_moduli != modulus_bit_widths.len() {
        return Err(HEonGpuError::InvalidParameter(
            format!(
                "Wire num_moduli {} doesn't match bit_widths len {}",
                num_moduli, modulus_bit_widths.len()
            ),
        ));
    }

    let parsed = parse_fhe_crate_ciphertext(ct_bytes, modulus_bit_widths, poly_degree)?;
    let c0_flat = flatten_coefficients(&parsed.c0, poly_degree, num_moduli)?;
    let c1_flat = flatten_coefficients(&parsed.c1, poly_degree, num_moduli)?;

    Ok(ParsedWireV2 {
        c0_flat,
        c1_flat,
        poly_degree,
        num_moduli,
        side: header.side,
        num_buckets: header.num_buckets,
    })
}

/// TPS Tier 1: Upload a pre-parsed V2 ciphertext to GPU.
///
/// Takes the CPU-parsed coefficients and creates a HEonGPU ciphertext via FFI.
pub fn upload_parsed_to_gpu(
    parsed: &ParsedWireV2,
    simd_ctx: Arc<BfvContext>,
) -> Result<(EncryptedInt, u8, u16)> {
    let slot_count = parsed.poly_degree / 2;

    if parsed.poly_degree != simd_ctx.poly_modulus_degree() {
        return Err(HEonGpuError::InvalidParameter(
            format!(
                "Parsed poly_degree {} doesn't match context {}",
                parsed.poly_degree, simd_ctx.poly_modulus_degree()
            ),
        ));
    }

    let handle = unsafe {
        ffi::heongpu_ciphertext_from_coeff_polys(
            simd_ctx.handle(),
            parsed.c0_flat.as_ptr(),
            parsed.c1_flat.as_ptr(),
            parsed.poly_degree as u64,
            parsed.num_moduli as u64,
            0,
            slot_count as u64,
        )
    };

    if handle.is_null() {
        return Err(HEonGpuError::SerializationError(
            "GPU upload from parsed coefficients failed".to_string(),
        ));
    }

    let encrypted = EncryptedInt::from_handle(handle, simd_ctx, slot_count)?;
    Ok((encrypted, parsed.side, parsed.num_buckets))
}

/// TPS Tier 1: Parse multiple V2 wire ciphertexts in parallel using rayon.
///
/// CPU-bound parsing (protobuf + bit-unpack) is embarrassingly parallel.
/// Returns parsed data ready for sequential GPU upload.
pub fn parse_batch_cpu(
    wire_entries: &[(&[u8], &[usize])],
) -> Vec<Result<ParsedWireV2>> {
    use rayon::prelude::*;

    wire_entries.par_iter()
        .map(|(wire_bytes, bit_widths)| parse_wire_v2_cpu(wire_bytes, bit_widths))
        .collect()
}

// =========================================================================
// BFVS (Blind SIMD Perp) wire format parsing and bridging
// =========================================================================

/// Parsed BFVS wire format header (metadata from the envelope).
#[derive(Debug, Clone)]
pub struct BfvsWireHeader {
    /// Position side: 0 = Long, 1 = Short
    pub side: u8,
    /// Market identifier
    pub market: String,
    /// Owner address
    pub owner: String,
}

/// Parsed BFVS wire payload: header + 3 BFV2 sub-ciphertext byte slices + commitment.
pub struct ParsedBfvs<'a> {
    pub header: BfvsWireHeader,
    /// BFV2 wire bytes for encrypted size (includes 8-byte length prefix + BFV2 header + CT)
    pub size_wire: &'a [u8],
    /// BFV2 wire bytes for encrypted entry_price
    pub entry_price_wire: &'a [u8],
    /// BFV2 wire bytes for encrypted collateral
    pub collateral_wire: &'a [u8],
    /// SHA256 commitment (32 bytes)
    pub commitment: &'a [u8],
}

/// BFVS magic bytes
pub const BFVS_MAGIC: &[u8; 4] = b"BFVS";

/// Extract one BFV2 sub-ciphertext from a larger wire payload.
///
/// Each sub-ciphertext starts with an 8-byte LE length prefix followed by the payload.
/// Returns (sub_ciphertext_slice, next_offset).
fn extract_bfv2_sub(data: &[u8], off: usize) -> Result<(&[u8], usize)> {
    if data.len() < off + 8 {
        return Err(HEonGpuError::SerializationError(
            format!("BFVS truncated at BFV2 length prefix (offset {})", off),
        ));
    }
    let payload_len = u64::from_le_bytes(
        data[off..off + 8].try_into()
            .map_err(|_| HEonGpuError::SerializationError("BFV2 length parse".into()))?
    ) as usize;
    let total = 8 + payload_len;
    if data.len() < off + total {
        return Err(HEonGpuError::SerializationError(
            format!("BFVS truncated at BFV2 payload (need {}, have {} from offset {})",
                total, data.len() - off, off),
        ));
    }
    Ok((&data[off..off + total], off + total))
}

/// Parse a BFVS wire format payload into its components.
///
/// Wire format:
/// ```text
/// [4B "BFVS"][1B side][4B market_len][market][4B owner_len][owner]
/// [BFV2 wire: size][BFV2 wire: entry_price][BFV2 wire: collateral]
/// [32B commitment]
/// ```
///
/// Each BFV2 sub-ciphertext starts with an 8-byte LE length prefix.
pub fn parse_bfvs_wire_format(wire_bytes: &[u8]) -> Result<ParsedBfvs<'_>> {
    if wire_bytes.len() < 4 {
        return Err(HEonGpuError::SerializationError(
            "BFVS wire too short".to_string(),
        ));
    }

    // Verify magic
    if &wire_bytes[0..4] != BFVS_MAGIC {
        return Err(HEonGpuError::SerializationError(
            format!("Expected BFVS magic, got {:?}", &wire_bytes[0..4]),
        ));
    }

    let side = wire_bytes[4];
    if side > 1 {
        return Err(HEonGpuError::SerializationError(
            format!("Invalid side {}, expected 0 or 1", side),
        ));
    }

    // Parse market
    if wire_bytes.len() < 9 {
        return Err(HEonGpuError::SerializationError("BFVS truncated at market_len".into()));
    }
    let market_len = u32::from_le_bytes(
        wire_bytes[5..9].try_into().map_err(|_| HEonGpuError::SerializationError("market_len parse".into()))?
    ) as usize;
    let market_end = 9 + market_len;
    if wire_bytes.len() < market_end {
        return Err(HEonGpuError::SerializationError("BFVS truncated at market".into()));
    }
    let market = std::str::from_utf8(&wire_bytes[9..market_end])
        .map_err(|e| HEonGpuError::SerializationError(format!("Invalid market UTF-8: {:?}", e)))?
        .to_string();

    // Parse owner
    if wire_bytes.len() < market_end + 4 {
        return Err(HEonGpuError::SerializationError("BFVS truncated at owner_len".into()));
    }
    let owner_len = u32::from_le_bytes(
        wire_bytes[market_end..market_end + 4].try_into()
            .map_err(|_| HEonGpuError::SerializationError("owner_len parse".into()))?
    ) as usize;
    let owner_end = market_end + 4 + owner_len;
    if wire_bytes.len() < owner_end {
        return Err(HEonGpuError::SerializationError("BFVS truncated at owner".into()));
    }
    let owner = std::str::from_utf8(&wire_bytes[owner_end - owner_len..owner_end])
        .map_err(|e| HEonGpuError::SerializationError(format!("Invalid owner UTF-8: {:?}", e)))?
        .to_string();

    // Parse 3 BFV2 sub-ciphertexts by reading their 8-byte length prefixes
    let mut offset = owner_end;

    let (size_wire, next) = extract_bfv2_sub(wire_bytes, offset)?;
    offset = next;
    let (entry_price_wire, next) = extract_bfv2_sub(wire_bytes, offset)?;
    offset = next;
    let (collateral_wire, next) = extract_bfv2_sub(wire_bytes, offset)?;
    offset = next;

    // Commitment (32 bytes)
    if wire_bytes.len() < offset + 32 {
        return Err(HEonGpuError::SerializationError("BFVS truncated at commitment".into()));
    }
    let commitment = &wire_bytes[offset..offset + 32];

    Ok(ParsedBfvs {
        header: BfvsWireHeader { side, market, owner },
        size_wire,
        entry_price_wire,
        collateral_wire,
        commitment,
    })
}

/// Bridge a BFVS wire payload to 3 HEonGPU EncryptedInts WITHOUT decryption.
///
/// Parses the BFVS envelope, then bridges each of the 3 BFV2 sub-ciphertexts
/// via `bridge_fhe_crate_to_heongpu()` (byte re-arrangement + GPU NTT).
///
/// The resulting EncryptedInts are broadcast ciphertexts (constant polynomial,
/// value in ALL SIMD slots). The caller should use `mul_plain(broadcast, mask)`
/// to isolate to the target slot.
///
/// # Returns
/// `(encrypted_size, encrypted_entry_price, encrypted_collateral, header)`
pub fn bridge_bfvs_to_heongpu(
    wire_bytes: &[u8],
    simd_ctx: Arc<BfvContext>,
    modulus_bit_widths: &[usize],
) -> Result<(EncryptedInt, EncryptedInt, EncryptedInt, BfvsWireHeader)> {
    let parsed = parse_bfvs_wire_format(wire_bytes)?;

    let (enc_size, _, _) = bridge_fhe_crate_to_heongpu(
        parsed.size_wire, simd_ctx.clone(), modulus_bit_widths,
    )?;

    let (enc_entry_price, _, _) = bridge_fhe_crate_to_heongpu(
        parsed.entry_price_wire, simd_ctx.clone(), modulus_bit_widths,
    )?;

    let (enc_collateral, _, _) = bridge_fhe_crate_to_heongpu(
        parsed.collateral_wire, simd_ctx, modulus_bit_widths,
    )?;

    Ok((enc_size, enc_entry_price, enc_collateral, parsed.header))
}

/// Flatten per-modulus coefficient vectors into a single contiguous array.
fn flatten_coefficients(
    poly: &ParsedPolynomial,
    expected_degree: usize,
    expected_moduli: usize,
) -> Result<Vec<u64>> {
    if poly.coeffs_per_modulus.len() != expected_moduli {
        return Err(HEonGpuError::SerializationError(
            format!(
                "Polynomial has {} modulus groups, expected {}",
                poly.coeffs_per_modulus.len(),
                expected_moduli
            ),
        ));
    }

    let mut flat = Vec::with_capacity(expected_degree * expected_moduli);
    for (i, coeffs) in poly.coeffs_per_modulus.iter().enumerate() {
        if coeffs.len() != expected_degree {
            return Err(HEonGpuError::SerializationError(
                format!(
                    "Modulus {} has {} coefficients, expected {}",
                    i, coeffs.len(), expected_degree
                ),
            ));
        }
        flat.extend_from_slice(coeffs);
    }

    Ok(flat)
}

// =========================================================================
// Tests
// =========================================================================

/// Compute the slot permutation needed to bridge from fhe crate to HEonGPU.
///
/// Both libraries use the same CRT decomposition of Z_t[x]/(x^N+1) for SIMD,
/// but they use DIFFERENT NTT primitive roots for the plaintext modulus `t`.
/// This means a value at "slot i" in the fhe crate maps to a different slot index
/// in HEonGPU.
///
/// This function computes `perm` such that if you want value `v` at HEonGPU slot `s`,
/// you should encode it at fhe crate slot `perm[s]`.
///
/// Algorithm:
/// 1. Both use the same `matrix_reps_index_map` (generator=3, bit-reversed)
/// 2. fhe crate encode: reorder(slots) -> INTT_fhe -> coefficients
/// 3. HEonGPU decode: coefficients -> NTT_heongpu -> reorder_inv -> slots
/// 4. So: slot_heongpu = reorder_inv(NTT_heongpu(INTT_fhe(reorder(slot_fhe))))
/// 5. Permutation = identity basis vectors through the pipeline
///
/// Note: Requires `fhe-math` crate. Currently only used for diagnostics/testing.
#[cfg(test)]
pub fn compute_slot_permutation(
    plaintext_modulus: u64,
    poly_degree: usize,
) -> Result<Vec<usize>> {
    let slot_count = poly_degree / 2;

    // Compute matrix_reps_index_map (same for both libraries: generator=3, bit-reversal)
    let m = poly_degree << 1;
    let gen = 3usize;
    let mut pos = 1usize;
    let mut matrix_reps_index_map = vec![0usize; poly_degree];
    let n_power = (poly_degree as f64).log2() as u32;
    let row_size = poly_degree >> 1;

    for i in 0..row_size {
        let index1 = (pos - 1) >> 1;
        let index2 = (m - pos - 1) >> 1;
        matrix_reps_index_map[i] = index1.reverse_bits() >> (usize::BITS - n_power);
        matrix_reps_index_map[row_size | i] = index2.reverse_bits() >> (usize::BITS - n_power);
        pos = (pos * gen) & (m - 1);
    }

    // Create fhe crate NTT operator (mod plaintext_modulus)
    let t_mod = fhe_math::zq::Modulus::new(plaintext_modulus)
        .map_err(|e| HEonGpuError::SerializationError(
            format!("Invalid plaintext modulus {}: {:?}", plaintext_modulus, e),
        ))?;
    let fhe_ntt = fhe_math::ntt::NttOperator::new(&t_mod, poly_degree)
        .ok_or_else(|| HEonGpuError::SerializationError(
            format!("Plaintext modulus {} does not support NTT of degree {}", plaintext_modulus, poly_degree),
        ))?;

    // Compute HEonGPU's minimal primitive root
    let heongpu_root = find_minimal_primitive_root(2 * poly_degree as u64, plaintext_modulus);

    // Approach: encode identity in both conventions
    // For slot s, put value (s+1) at that slot (using s+1 to distinguish from 0)
    let mut identity_slots = vec![0u64; slot_count];
    for s in 0..slot_count {
        identity_slots[s] = (s + 1) as u64;
    }

    // Step 1: Encode with fhe crate convention
    // v[matrix_reps_index_map[i]] = identity_slots[i]
    let mut v_fhe = vec![0u64; poly_degree];
    for i in 0..slot_count {
        v_fhe[matrix_reps_index_map[i]] = identity_slots[i];
    }
    fhe_ntt.backward(&mut v_fhe);  // INTT with fhe crate convention -> coefficient form

    // Step 2: Decode with HEonGPU convention
    // Apply HEonGPU's NTT (mod t)
    let mut v_heongpu = v_fhe.clone();
    heongpu_ntt_forward(&mut v_heongpu, heongpu_root, plaintext_modulus, poly_degree);

    // Read slots from matrix_reps_index_map
    let mut heongpu_slots = vec![0u64; slot_count];
    for i in 0..slot_count {
        heongpu_slots[i] = v_heongpu[matrix_reps_index_map[i]];
    }

    // Step 3: Build permutation
    // heongpu_slots[j] = k means: fhe_crate slot (k-1) -> HEonGPU slot j
    // So: to put value at HEonGPU slot j, encode at fhe_crate slot (heongpu_slots[j] - 1)
    let mut perm = vec![0usize; slot_count];
    for j in 0..slot_count {
        let fhe_slot = (heongpu_slots[j] as usize).wrapping_sub(1);
        if fhe_slot >= slot_count {
            return Err(HEonGpuError::SerializationError(
                format!("Slot permutation failed: HEonGPU slot {} maps to invalid fhe slot {}", j, fhe_slot),
            ));
        }
        perm[j] = fhe_slot;
    }

    Ok(perm)
}

/// Encode SIMD slot values into polynomial coefficients using HEonGPU's convention.
///
/// This is the Rust equivalent of HEonGPU's `encoder.encode()`:
/// 1. Scatter slot values into NTT positions using `matrix_reps_index_map`
/// 2. Apply inverse NTT with HEonGPU's minimal primitive root
///
/// The resulting coefficients can be used with fhe crate's `Encoding::poly()` to produce
/// a ciphertext that HEonGPU's decoder will correctly interpret as SIMD slots.
///
/// This bypasses the fhe crate's NTT (which uses a different root) entirely.
pub fn encode_slots_for_heongpu(
    slots: &[u64],
    plaintext_modulus: u64,
    poly_degree: usize,
) -> Result<Vec<u64>> {
    let slot_count = poly_degree / 2;
    if slots.len() > slot_count {
        return Err(HEonGpuError::SerializationError(
            format!("Too many slots: {} > {}", slots.len(), slot_count),
        ));
    }

    // Step 1: Compute matrix_reps_index_map (same for both libraries)
    let m = poly_degree << 1;
    let gen = 3usize;
    let mut pos = 1usize;
    let n_power = (poly_degree as f64).log2() as u32;
    let row_size = poly_degree >> 1;
    let mut matrix_reps_index_map = vec![0usize; poly_degree];

    for i in 0..row_size {
        let index1 = (pos - 1) >> 1;
        let index2 = (m - pos - 1) >> 1;
        matrix_reps_index_map[i] = index1.reverse_bits() >> (usize::BITS - n_power);
        matrix_reps_index_map[row_size | i] = index2.reverse_bits() >> (usize::BITS - n_power);
        pos = (pos * gen) & (m - 1);
    }

    // Step 2: Scatter slot values into NTT evaluation positions
    let mut v = vec![0u64; poly_degree];
    for i in 0..slots.len() {
        v[matrix_reps_index_map[i]] = slots[i];
    }

    // Step 3: Apply INTT with HEonGPU's primitive root
    let heongpu_root = find_minimal_primitive_root(2 * poly_degree as u64, plaintext_modulus);
    heongpu_ntt_inverse(&mut v, heongpu_root, plaintext_modulus, poly_degree);

    Ok(v)
}

/// Apply forward NTT using HEonGPU's primitive root convention.
/// This is a simple O(N^2) evaluation for correctness (not performance-critical).
fn heongpu_ntt_forward(
    data: &mut [u64],
    primitive_root: u64,
    modulus: u64,
    n: usize,
) {
    let mod128 = modulus as u128;
    let psi = primitive_root;
    let n_power = (n as f64).log2() as u32;
    let mut result = vec![0u64; n];

    for k in 0..n {
        let exp = 2 * k + 1;
        let eval_point = pow_mod(psi, exp as u64, modulus);

        let mut sum = 0u128;
        let mut point_power = 1u64;
        for j in 0..n {
            sum = (sum + (data[j] as u128) * (point_power as u128)) % mod128;
            point_power = ((point_power as u128 * eval_point as u128) % mod128) as u64;
        }
        let k_rev = (k as u32).reverse_bits() >> (32 - n_power);
        result[k_rev as usize] = sum as u64;
    }

    data.copy_from_slice(&result);
}

/// Apply inverse negacyclic NTT using HEonGPU's primitive root convention.
/// O(N^2) implementation for correctness (not performance-critical).
fn heongpu_ntt_inverse(
    data: &mut [u64],
    primitive_root: u64,
    modulus: u64,
    n: usize,
) {
    let mod128 = modulus as u128;
    let n_power = (n as f64).log2() as u32;
    let psi_inv = pow_mod(primitive_root, modulus - 2, modulus);
    let n_inv = pow_mod(n as u64, modulus - 2, modulus);

    let mut result = vec![0u64; n];

    for j in 0..n {
        let mut sum = 0u128;
        for k_prime in 0..n {
            let k = (k_prime as u32).reverse_bits() >> (32 - n_power);
            let exp = (2 * k + 1) as u64;
            let total_exp = (exp as u128 * j as u128) % (2 * n as u128);
            let twiddle = pow_mod(psi_inv, total_exp as u64, modulus);
            sum = (sum + (data[k_prime] as u128) * (twiddle as u128)) % mod128;
        }
        result[j] = ((sum * n_inv as u128) % mod128) as u64;
    }

    data.copy_from_slice(&result);
}

/// Modular exponentiation.
fn pow_mod(base: u64, mut exp: u64, modulus: u64) -> u64 {
    let mut result = 1u128;
    let m = modulus as u128;
    let mut b = (base % modulus) as u128;
    while exp > 0 {
        if exp & 1 == 1 {
            result = (result * b) % m;
        }
        exp >>= 1;
        b = (b * b) % m;
    }
    result as u64
}

/// Find the minimal 2N-th primitive root of unity modulo p.
/// Matches HEonGPU's find_minimal_primitive_root() exactly.
fn find_minimal_primitive_root(degree: u64, modulus: u64) -> u64 {
    let n = degree / 2;
    let lambda = (modulus - 1) / degree;

    let mut root = 0u64;
    for g in 2..modulus {
        let r = pow_mod(g, lambda, modulus);
        if r > 1 && pow_mod(r, n, modulus) == modulus - 1 {
            root = r;
            break;
        }
    }
    assert!(root > 0, "Could not find primitive root");

    let root_sq = pow_mod(root, 2, modulus);
    let mut current = root;
    let mut min_root = root;
    for _ in (0..degree).step_by(2) {
        if current < min_root {
            min_root = current;
        }
        current = ((current as u128 * root_sq as u128) % modulus as u128) as u64;
    }

    min_root
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_transcode_roundtrip_60bit() {
        // Simulate 60-bit modulus with 8 coefficients
        let nbits = 60;
        let original: Vec<u64> = vec![
            0x0123456789ABCDEF & ((1u64 << 60) - 1),
            42,
            0,
            (1u64 << 60) - 1,
            1,
            100,
            999999,
            0xDEADBEEF & ((1u64 << 60) - 1),
        ];

        let packed = transcode_to_bytes(&original, nbits);
        let unpacked = transcode_from_bytes(&packed, nbits, original.len());

        assert_eq!(unpacked, original, "60-bit roundtrip failed");
    }

    #[test]
    fn test_transcode_roundtrip_40bit() {
        let nbits = 40;
        let mask = (1u64 << 40) - 1;
        let original: Vec<u64> = vec![
            0x1234567890 & mask,
            0,
            mask,
            42,
            1,
            12345,
            mask - 1,
            0xABCDEF & mask,
        ];

        let packed = transcode_to_bytes(&original, nbits);
        let unpacked = transcode_from_bytes(&packed, nbits, original.len());

        assert_eq!(unpacked, original, "40-bit roundtrip failed");
    }

    #[test]
    fn test_transcode_roundtrip_20bit() {
        // 20-bit modulus (like plaintext modulus 786433)
        let nbits = 20;
        let mask = (1u64 << 20) - 1;
        let original: Vec<u64> = (0..16).map(|i| (i * 12345) & mask).collect();

        let packed = transcode_to_bytes(&original, nbits);
        let unpacked = transcode_from_bytes(&packed, nbits, original.len());

        assert_eq!(unpacked, original, "20-bit roundtrip failed");
    }

    #[test]
    fn test_transcode_large_array() {
        // Simulate a real polynomial: 16384 coefficients at 60 bits
        let nbits = 60;
        let mask = (1u64 << 60) - 1;
        let count = 16384;
        let original: Vec<u64> = (0..count).map(|i| ((i as u64) * 7919 + 42) & mask).collect();

        let packed = transcode_to_bytes(&original, nbits);
        let unpacked = transcode_from_bytes(&packed, nbits, count);

        assert_eq!(unpacked, original, "Large 60-bit roundtrip failed");

        // Verify packed size
        let expected_bytes = (count * nbits + 7) / 8;
        assert_eq!(packed.len(), expected_bytes);
    }

    #[test]
    fn test_parse_wire_format_v2() {
        // Construct a minimal wire format v2 header
        let mut wire = Vec::new();

        let fake_ct = vec![0u8; 100]; // fake ciphertext data
        let payload_len = 4 + 4 + 4 + 4 + 1 + 2 + fake_ct.len();

        wire.extend_from_slice(&(payload_len as u64).to_le_bytes()); // length prefix
        wire.extend_from_slice(b"BFV2");                              // magic
        wire.extend_from_slice(&16384u32.to_le_bytes());             // poly_degree
        wire.extend_from_slice(&7u32.to_le_bytes());                 // num_moduli
        wire.extend_from_slice(&2u32.to_le_bytes());                 // version
        wire.push(0);                                                 // side = buy
        wire.extend_from_slice(&128u16.to_le_bytes());               // num_buckets
        wire.extend_from_slice(&fake_ct);                            // ciphertext

        let (header, ct_bytes) = parse_wire_format_v2(&wire).unwrap();
        assert_eq!(header.poly_degree, 16384);
        assert_eq!(header.num_moduli, 7);
        assert_eq!(header.version, 2);
        assert_eq!(header.side, 0);
        assert_eq!(header.num_buckets, 128);
        assert_eq!(ct_bytes.len(), 100);
    }

    #[test]
    fn test_parse_wire_format_v2_bad_magic() {
        let mut wire = Vec::new();
        let payload_len = 4 + 4 + 4 + 4 + 1 + 2;

        wire.extend_from_slice(&(payload_len as u64).to_le_bytes());
        wire.extend_from_slice(b"BFV1"); // Wrong magic
        wire.extend_from_slice(&16384u32.to_le_bytes());
        wire.extend_from_slice(&7u32.to_le_bytes());
        wire.extend_from_slice(&2u32.to_le_bytes());
        wire.push(0);
        wire.extend_from_slice(&128u16.to_le_bytes());

        let result = parse_wire_format_v2(&wire);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_rq_polynomial() {
        // Create a fake Rq protobuf with known coefficients
        let degree = 8;
        let modulus_bits = [60usize, 40];
        let num_moduli = modulus_bits.len();

        // Create known coefficients
        let q0_coeffs: Vec<u64> = (0..degree).map(|i| (i as u64 * 100) % ((1u64 << 60) - 1)).collect();
        let q1_coeffs: Vec<u64> = (0..degree).map(|i| (i as u64 * 50) % ((1u64 << 40) - 1)).collect();

        // Bit-pack them
        let q0_packed = transcode_to_bytes(&q0_coeffs, 60);
        let q1_packed = transcode_to_bytes(&q1_coeffs, 40);
        let mut all_packed = q0_packed;
        all_packed.extend_from_slice(&q1_packed);

        // Build Rq protobuf
        let rq = RqProto {
            representation: 2, // Ntt
            degree: degree as u32,
            coefficients: all_packed,
            allow_variable_time: false,
        };
        let rq_bytes = rq.encode_to_vec();

        // Parse it
        let parsed = parse_rq_polynomial(&rq_bytes, &modulus_bits, degree).unwrap();
        assert_eq!(parsed.degree, degree);
        assert_eq!(parsed.representation, Representation::Ntt);
        assert_eq!(parsed.coeffs_per_modulus.len(), num_moduli);
        assert_eq!(parsed.coeffs_per_modulus[0], q0_coeffs);
        assert_eq!(parsed.coeffs_per_modulus[1], q1_coeffs);
    }

    #[test]
    fn test_parse_fhe_crate_ciphertext_proto() {
        // Build a synthetic fhe crate ciphertext protobuf
        let degree = 8;
        let modulus_bits = [60usize, 40];

        // Create coefficient data for c0
        let c0_q0: Vec<u64> = (0..degree).map(|i| (i as u64 + 1) * 111).collect();
        let c0_q1: Vec<u64> = (0..degree).map(|i| (i as u64 + 1) * 22).collect();
        let c0_packed = {
            let mut p = transcode_to_bytes(&c0_q0, 60);
            p.extend_from_slice(&transcode_to_bytes(&c0_q1, 40));
            p
        };

        // Create coefficient data for c1
        let c1_q0: Vec<u64> = (0..degree).map(|i| (i as u64 + 10) * 333).collect();
        let c1_q1: Vec<u64> = (0..degree).map(|i| (i as u64 + 10) * 44).collect();
        let c1_packed = {
            let mut p = transcode_to_bytes(&c1_q0, 60);
            p.extend_from_slice(&transcode_to_bytes(&c1_q1, 40));
            p
        };

        // Build Rq protobuf messages
        let rq0 = RqProto {
            representation: 2,
            degree: degree as u32,
            coefficients: c0_packed,
            allow_variable_time: false,
        };
        let rq1 = RqProto {
            representation: 2,
            degree: degree as u32,
            coefficients: c1_packed,
            allow_variable_time: false,
        };

        // Build CiphertextProto
        let ct_proto = CiphertextProto {
            c: vec![rq0.encode_to_vec(), rq1.encode_to_vec()],
            seed: vec![],
            level: 0,
        };

        let ct_bytes = ct_proto.encode_to_vec();

        // Parse it
        let parsed = parse_fhe_crate_ciphertext(&ct_bytes, &modulus_bits, degree).unwrap();
        assert!(!parsed.was_seeded);
        assert_eq!(parsed.level, 0);

        // Verify c0
        assert_eq!(parsed.c0.coeffs_per_modulus[0], c0_q0);
        assert_eq!(parsed.c0.coeffs_per_modulus[1], c0_q1);

        // Verify c1
        assert_eq!(parsed.c1.coeffs_per_modulus[0], c1_q0);
        assert_eq!(parsed.c1.coeffs_per_modulus[1], c1_q1);
    }

    #[test]
    fn test_parse_seeded_ciphertext_rejected() {
        let ct_proto = CiphertextProto {
            c: vec![vec![1, 2, 3]], // Just c0
            seed: vec![0u8; 32],     // 32-byte seed = seed-compressed
            level: 0,
        };

        let ct_bytes = ct_proto.encode_to_vec();
        let result = parse_fhe_crate_ciphertext(&ct_bytes, &[60], 8);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("Seed-compressed"));
    }

    #[test]
    fn test_flatten_coefficients() {
        let poly = ParsedPolynomial {
            representation: Representation::PowerBasis,
            degree: 4,
            coeffs_per_modulus: vec![
                vec![1, 2, 3, 4],
                vec![5, 6, 7, 8],
                vec![9, 10, 11, 12],
            ],
        };

        let flat = flatten_coefficients(&poly, 4, 3).unwrap();
        assert_eq!(flat, vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
    }

    #[test]
    fn test_parse_real_fhe_crate_ciphertext() {
        // Use the actual fhe crate to create a ciphertext and parse it with our bridge
        use fhe::bfv::{
            BfvParametersBuilder, Encoding, Plaintext as FhePlaintext,
            SecretKey as FheSecretKey, PublicKey as FhePublicKey, Ciphertext as FheCiphertext,
        };
        use fhe_traits::{FheEncoder, FheEncrypter, FheDecrypter, FheDecoder};
        use fhe_traits::Serialize as FheSerialize;

        // Create parameters matching SIMD context
        let degree = 16384;
        let moduli_sizes: Vec<usize> = vec![60, 40, 40, 40, 40, 40, 60];

        let params = BfvParametersBuilder::new()
            .set_degree(degree)
            .set_moduli_sizes(&moduli_sizes)
            .set_plaintext_modulus(786433)
            .build_arc()
            .expect("BFV params");

        // Get actual modulus bit widths from generated primes
        let primes = params.moduli();
        let bit_widths: Vec<usize> = primes.iter().map(|p| 64 - (p - 1).leading_zeros() as usize).collect();

        // Generate keys
        let mut rng = rand_09::thread_rng();
        let sk = FheSecretKey::random(&params, &mut rng);
        let pk = FhePublicKey::new(&sk, &mut rng);

        // Create a SIMD plaintext: one-hot volume vector
        let slot_count = degree / 2; // 8192
        let mut slots = vec![0u64; slot_count];
        slots[42] = 100; // volume 100 at slot 42

        let plaintext = FhePlaintext::try_encode(&slots, Encoding::simd(), &params)
            .expect("encode");
        let ciphertext = pk.try_encrypt(&plaintext, &mut rng)
            .expect("encrypt");

        // Serialize with fhe crate
        let ct_bytes = ciphertext.to_bytes();

        // Parse with our bridge
        let parsed = parse_fhe_crate_ciphertext(&ct_bytes, &bit_widths, degree)
            .expect("bridge parse");

        assert!(!parsed.was_seeded, "Public key encryption should not be seeded");
        assert_eq!(parsed.level, 0);
        assert_eq!(parsed.c0.degree, degree);
        assert_eq!(parsed.c1.degree, degree);
        assert_eq!(parsed.c0.coeffs_per_modulus.len(), moduli_sizes.len());
        assert_eq!(parsed.c1.coeffs_per_modulus.len(), moduli_sizes.len());

        // Verify each modulus has exactly `degree` coefficients
        for (i, coeffs) in parsed.c0.coeffs_per_modulus.iter().enumerate() {
            assert_eq!(coeffs.len(), degree,
                "c0 modulus {} should have {} coeffs", i, degree);
        }
        for (i, coeffs) in parsed.c1.coeffs_per_modulus.iter().enumerate() {
            assert_eq!(coeffs.len(), degree,
                "c1 modulus {} should have {} coeffs", i, degree);
        }

        // Verify coefficients are within modulus bounds
        for (i, (coeffs, &prime)) in parsed.c0.coeffs_per_modulus.iter().zip(primes.iter()).enumerate() {
            for (j, &coeff) in coeffs.iter().enumerate() {
                assert!(coeff < prime,
                    "c0[{}][{}] = {} >= prime {} = modulus {}",
                    i, j, coeff, prime, i);
            }
        }

        // Flatten and verify sizes
        let c0_flat = flatten_coefficients(&parsed.c0, degree, moduli_sizes.len()).unwrap();
        let c1_flat = flatten_coefficients(&parsed.c1, degree, moduli_sizes.len()).unwrap();
        assert_eq!(c0_flat.len(), degree * moduli_sizes.len());
        assert_eq!(c1_flat.len(), degree * moduli_sizes.len());
    }

    /// DEFINITIVE TEST: Encrypt → parse with bridge → repack → decrypt with fhe crate.
    ///
    /// If this passes: our bit-packing roundtrip is correct, issue is in GPU upload.
    /// If this fails: we have a bit-packing bug in transcode_from_bytes/transcode_to_bytes.
    #[test]
    fn test_bridge_repack_roundtrip_decryption() {
        use fhe::bfv::{
            BfvParametersBuilder, Encoding, Plaintext as FhePlaintext,
            SecretKey as FheSecretKey, PublicKey as FhePublicKey, Ciphertext as FheCiphertext,
        };
        use fhe_traits::{FheEncoder, FheEncrypter, FheDecrypter, FheDecoder};
        use fhe_traits::{Serialize as FheSerialize, DeserializeParametrized};

        // Use 6 moduli (matching integration test's Q-only configuration)
        let degree = 16384;
        let moduli_sizes: Vec<usize> = vec![60, 40, 40, 40, 40, 40];

        let params = BfvParametersBuilder::new()
            .set_degree(degree)
            .set_moduli_sizes(&moduli_sizes)
            .set_plaintext_modulus(786433)
            .build_arc()
            .expect("BFV params");

        let primes = params.moduli();
        let bit_widths: Vec<usize> = primes.iter()
            .map(|&p| (64 - p.leading_zeros()) as usize)
            .collect();

        println!("Primes: {:?}", primes);
        println!("Bit widths: {:?}", bit_widths);

        let mut rng = rand_09::thread_rng();
        let sk = FheSecretKey::random(&params, &mut rng);
        let pk = FhePublicKey::new(&sk, &mut rng);

        // Create SIMD plaintext with known values
        let slot_count = degree / 2;
        let mut slots = vec![0u64; slot_count];
        slots[0] = 999;
        slots[42] = 100;
        slots[85] = 5;
        slots[127] = 42;

        let plaintext = FhePlaintext::try_encode(&slots, Encoding::simd(), &params)
            .expect("encode");
        let ciphertext = pk.try_encrypt(&plaintext, &mut rng)
            .expect("encrypt");

        // Step 1: Serialize with fhe crate
        let ct_bytes_original = ciphertext.to_bytes();
        println!("Original ciphertext size: {} bytes", ct_bytes_original.len());

        // Step 2: Parse with our bridge
        let parsed = parse_fhe_crate_ciphertext(&ct_bytes_original, &bit_widths, degree)
            .expect("bridge parse");

        println!("Parsed representation: c0={:?}, c1={:?}",
            parsed.c0.representation, parsed.c1.representation);
        println!("Parsed c0 moduli: {}, c1 moduli: {}",
            parsed.c0.coeffs_per_modulus.len(), parsed.c1.coeffs_per_modulus.len());

        // Print first few coefficients for diagnostic
        for (i, coeffs) in parsed.c0.coeffs_per_modulus.iter().enumerate() {
            println!("c0 modulus {} (prime {}): first 5 = {:?}",
                i, primes[i], &coeffs[0..5]);
        }

        // Step 3: Re-pack coefficients using our transcode_to_bytes
        fn repack_polynomial(poly: &ParsedPolynomial, bit_widths: &[usize]) -> Vec<u8> {
            let rq = RqProto {
                representation: match poly.representation {
                    Representation::PowerBasis => 1,
                    Representation::Ntt => 2,
                    Representation::NttShoup => 3,
                    Representation::Unknown => 0,
                },
                degree: poly.degree as u32,
                coefficients: {
                    let mut all_packed = Vec::new();
                    for (coeffs, &nbits) in poly.coeffs_per_modulus.iter().zip(bit_widths.iter()) {
                        all_packed.extend_from_slice(&transcode_to_bytes(coeffs, nbits));
                    }
                    all_packed
                },
                allow_variable_time: false,
            };
            rq.encode_to_vec()
        }

        let c0_repacked = repack_polynomial(&parsed.c0, &bit_widths);
        let c1_repacked = repack_polynomial(&parsed.c1, &bit_widths);

        // Step 4: Build CiphertextProto
        let ct_proto_repacked = CiphertextProto {
            c: vec![c0_repacked, c1_repacked],
            seed: vec![],
            level: parsed.level,
        };
        let ct_bytes_repacked = ct_proto_repacked.encode_to_vec();
        println!("Repacked ciphertext size: {} bytes", ct_bytes_repacked.len());

        // BONUS: Direct byte comparison with original
        if ct_bytes_original == ct_bytes_repacked {
            println!("EXACT byte-level match with fhe crate serialization!");
        } else {
            println!("Byte-level mismatch (sizes: {} vs {})",
                ct_bytes_original.len(), ct_bytes_repacked.len());
            // Find first difference
            let min_len = ct_bytes_original.len().min(ct_bytes_repacked.len());
            for i in 0..min_len {
                if ct_bytes_original[i] != ct_bytes_repacked[i] {
                    println!("  First byte diff at offset {}: orig={:02x}, repack={:02x}",
                        i, ct_bytes_original[i], ct_bytes_repacked[i]);
                    // Print surrounding bytes
                    let start = i.saturating_sub(4);
                    let end = (i + 5).min(min_len);
                    println!("  Original [{}-{}]: {:02x?}", start, end, &ct_bytes_original[start..end]);
                    println!("  Repacked [{}-{}]: {:02x?}", start, end, &ct_bytes_repacked[start..end]);
                    break;
                }
            }
        }

        // Step 5: Deserialize with fhe crate
        let ct_repacked = FheCiphertext::from_bytes(&ct_bytes_repacked, &params)
            .expect("fhe crate deserialization of repacked ciphertext FAILED — bit-packing bug!");

        // Step 6: Decrypt
        let pt_repacked: FhePlaintext = sk.try_decrypt(&ct_repacked)
            .expect("fhe crate decryption of repacked ciphertext FAILED");
        let decoded_repacked: Vec<u64> = Vec::<u64>::try_decode(&pt_repacked, Encoding::simd())
            .expect("fhe crate decode of repacked plaintext FAILED");

        // Step 7: Verify all slots
        println!("Repacked decrypted slot 0 = {} (expected 999)", decoded_repacked[0]);
        println!("Repacked decrypted slot 42 = {} (expected 100)", decoded_repacked[42]);
        println!("Repacked decrypted slot 85 = {} (expected 5)", decoded_repacked[85]);
        println!("Repacked decrypted slot 127 = {} (expected 42)", decoded_repacked[127]);

        assert_eq!(decoded_repacked[0], 999, "Slot 0 should be 999");
        assert_eq!(decoded_repacked[42], 100, "Slot 42 should be 100");
        assert_eq!(decoded_repacked[85], 5, "Slot 85 should be 5");
        assert_eq!(decoded_repacked[127], 42, "Slot 127 should be 42");

        for i in 0..slot_count {
            if matches!(i, 0 | 42 | 85 | 127) { continue; }
            assert_eq!(decoded_repacked[i], 0,
                "Slot {} should be 0, got {}", i, decoded_repacked[i]);
        }

        println!("PASS: Bridge repack roundtrip verified — bit-packing is correct!");
    }
}

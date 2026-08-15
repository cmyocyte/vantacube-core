//! Binary WebSocket frame parsing and encoding.
//!
//! Wire protocol for persistent binary WebSocket connections (market makers).
//! Authenticate once per connection, then submit/cancel orders via binary frames.
//!
//! # Frame format (little-endian)
//!
//! ```text
//! [2B msg_type_le][2B flags_le][4B payload_len_le][...payload]
//! ```
//!
//! Total header: 8 bytes fixed.

/// Frame header size in bytes.
pub const FRAME_HEADER_SIZE: usize = 8;

// --- Inbound message types (client → server) ---

/// Submit an encrypted order.
pub const MSG_SUBMIT_ORDER: u16 = 0x0001;
/// Cancel an existing order.
pub const MSG_CANCEL_ORDER: u16 = 0x0002;
/// Authenticate with EIP-712 signature (once per connection).
pub const MSG_AUTHENTICATE: u16 = 0x0003;

// --- Outbound message types (server → client) ---

/// Order accepted (response to MSG_SUBMIT_ORDER).
pub const MSG_ORDER_ACCEPTED: u16 = 0x8001;
/// Order rejected (response to MSG_SUBMIT_ORDER).
pub const MSG_ORDER_REJECTED: u16 = 0x8002;
/// Match notification (pushed after clearing).
pub const MSG_MATCH_NOTIFICATION: u16 = 0x8003;
/// Settlement notification (pushed after on-chain settlement).
pub const MSG_SETTLEMENT_NOTIFICATION: u16 = 0x8004;
/// Authentication succeeded.
pub const MSG_AUTH_OK: u16 = 0x8005;
/// Authentication failed.
pub const MSG_AUTH_FAILED: u16 = 0x8006;
/// Encrypted fill delivered asynchronously after matching.
pub const MSG_ENCRYPTED_FILL: u16 = 0x8007;

// --- Binary order header (same as HTTP binary: 191 bytes) ---

/// Fixed header size for the submit order payload.
const ORDER_HEADER_SIZE: usize = 42 + 42 + 42 + 64 + 1; // 191 bytes

/// Authenticate payload: [42B address][130B signature_hex][8B timestamp_le]
const AUTH_PAYLOAD_SIZE: usize = 42 + 130 + 8; // 180 bytes

/// Cancel order payload: [36B order_id_utf8_padded]
const CANCEL_PAYLOAD_SIZE: usize = 36;

/// Parsed inbound frame from a binary WebSocket message.
#[derive(Debug)]
pub enum InboundFrame {
    /// Submit an encrypted order.
    SubmitOrder {
        input_mint: String,
        output_mint: String,
        owner: String,
        commitment: String,
        order_type: u8,
        ciphertext: Vec<u8>,
    },
    /// Cancel an existing order.
    CancelOrder {
        order_id: String,
    },
    /// Authenticate with EIP-712 signature.
    Authenticate {
        address: String,
        signature: String,
        timestamp: u64,
    },
}

/// Parse a binary WebSocket frame into an `InboundFrame`.
///
/// Validates the 8-byte header, then dispatches by message type.
pub fn parse_inbound(data: &[u8]) -> Result<InboundFrame, String> {
    if data.len() < FRAME_HEADER_SIZE {
        return Err(format!(
            "Frame too small: {} bytes (min {})",
            data.len(),
            FRAME_HEADER_SIZE
        ));
    }

    let msg_type = u16::from_le_bytes([data[0], data[1]]);
    let _flags = u16::from_le_bytes([data[2], data[3]]);
    let payload_len = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize;

    let expected_len = FRAME_HEADER_SIZE + payload_len;
    if data.len() < expected_len {
        return Err(format!(
            "Frame truncated: got {} bytes, header says {} + {} = {}",
            data.len(),
            FRAME_HEADER_SIZE,
            payload_len,
            expected_len,
        ));
    }

    let payload = &data[FRAME_HEADER_SIZE..FRAME_HEADER_SIZE + payload_len];

    match msg_type {
        MSG_SUBMIT_ORDER => parse_submit_order(payload),
        MSG_CANCEL_ORDER => parse_cancel_order(payload),
        MSG_AUTHENTICATE => parse_authenticate(payload),
        _ => Err(format!("Unknown message type: 0x{:04X}", msg_type)),
    }
}

/// Parse a submit order payload.
fn parse_submit_order(payload: &[u8]) -> Result<InboundFrame, String> {
    if payload.len() < ORDER_HEADER_SIZE + 100 {
        return Err(format!(
            "Submit payload too small: {} bytes (min {})",
            payload.len(),
            ORDER_HEADER_SIZE + 100
        ));
    }

    let input_mint = trim_null(&payload[0..42]);
    let output_mint = trim_null(&payload[42..84]);
    let owner = trim_null(&payload[84..126]);
    let commitment = trim_null(&payload[126..190]);
    let order_type = payload[190];
    let ciphertext = payload[ORDER_HEADER_SIZE..].to_vec();

    Ok(InboundFrame::SubmitOrder {
        input_mint,
        output_mint,
        owner,
        commitment,
        order_type,
        ciphertext,
    })
}

/// Parse a cancel order payload.
fn parse_cancel_order(payload: &[u8]) -> Result<InboundFrame, String> {
    if payload.len() < CANCEL_PAYLOAD_SIZE {
        return Err(format!(
            "Cancel payload too small: {} bytes (min {})",
            payload.len(),
            CANCEL_PAYLOAD_SIZE
        ));
    }

    let order_id = trim_null(&payload[0..CANCEL_PAYLOAD_SIZE]);

    Ok(InboundFrame::CancelOrder { order_id })
}

/// Parse an authenticate payload.
fn parse_authenticate(payload: &[u8]) -> Result<InboundFrame, String> {
    if payload.len() < AUTH_PAYLOAD_SIZE {
        return Err(format!(
            "Auth payload too small: {} bytes (min {})",
            payload.len(),
            AUTH_PAYLOAD_SIZE
        ));
    }

    let address = trim_null(&payload[0..42]);
    let signature = trim_null(&payload[42..172]);
    let timestamp = u64::from_le_bytes(
        payload[172..180]
            .try_into()
            .map_err(|_| "Invalid timestamp bytes")?,
    );

    Ok(InboundFrame::Authenticate {
        address,
        signature,
        timestamp,
    })
}

// ============================================================
// Outbound frame encoding
// ============================================================

/// Encode the 8-byte frame header.
fn encode_header(msg_type: u16, flags: u16, payload_len: u32) -> [u8; FRAME_HEADER_SIZE] {
    let mut header = [0u8; FRAME_HEADER_SIZE];
    header[0..2].copy_from_slice(&msg_type.to_le_bytes());
    header[2..4].copy_from_slice(&flags.to_le_bytes());
    header[4..8].copy_from_slice(&payload_len.to_le_bytes());
    header
}

/// Encode an order accepted response.
pub fn encode_order_accepted(order_id: &str) -> Vec<u8> {
    let id_bytes = order_id.as_bytes();
    let payload_len = id_bytes.len();
    let header = encode_header(MSG_ORDER_ACCEPTED, 0, payload_len as u32);
    let mut frame = Vec::with_capacity(FRAME_HEADER_SIZE + payload_len);
    frame.extend_from_slice(&header);
    frame.extend_from_slice(id_bytes);
    frame
}

/// Encode an order rejected response.
pub fn encode_order_rejected(reason: &str) -> Vec<u8> {
    let reason_bytes = reason.as_bytes();
    let payload_len = 2 + reason_bytes.len();
    let header = encode_header(MSG_ORDER_REJECTED, 0, payload_len as u32);
    let mut frame = Vec::with_capacity(FRAME_HEADER_SIZE + payload_len);
    frame.extend_from_slice(&header);
    frame.extend_from_slice(&(reason_bytes.len() as u16).to_le_bytes());
    frame.extend_from_slice(reason_bytes);
    frame
}

/// Encode a match notification.
pub fn encode_match_notification(
    order_id: &str,
    match_id: &str,
    fill_amount: u64,
    clearing_price: u64,
    fully_filled: bool,
) -> Vec<u8> {
    let oid = order_id.as_bytes();
    let mid = match_id.as_bytes();
    // [36B order_id][36B match_id][8B fill_amount_le][8B clearing_price_le][1B fully_filled]
    let payload_len = 36 + 36 + 8 + 8 + 1; // 89 bytes
    let header = encode_header(MSG_MATCH_NOTIFICATION, 0, payload_len as u32);
    let mut frame = Vec::with_capacity(FRAME_HEADER_SIZE + payload_len);
    frame.extend_from_slice(&header);
    // Pad order_id to 36 bytes
    let mut oid_buf = [0u8; 36];
    let oid_len = oid.len().min(36);
    oid_buf[..oid_len].copy_from_slice(&oid[..oid_len]);
    frame.extend_from_slice(&oid_buf);
    // Pad match_id to 36 bytes
    let mut mid_buf = [0u8; 36];
    let mid_len = mid.len().min(36);
    mid_buf[..mid_len].copy_from_slice(&mid[..mid_len]);
    frame.extend_from_slice(&mid_buf);
    frame.extend_from_slice(&fill_amount.to_le_bytes());
    frame.extend_from_slice(&clearing_price.to_le_bytes());
    frame.push(if fully_filled { 1 } else { 0 });
    frame
}

/// Encode a settlement notification.
pub fn encode_settlement_notification(order_id: &str, tx_hash: &str) -> Vec<u8> {
    let oid = order_id.as_bytes();
    let txh = tx_hash.as_bytes();
    // [36B order_id][64B tx_hash_hex]
    let payload_len = 36 + 64; // 100 bytes
    let header = encode_header(MSG_SETTLEMENT_NOTIFICATION, 0, payload_len as u32);
    let mut frame = Vec::with_capacity(FRAME_HEADER_SIZE + payload_len);
    frame.extend_from_slice(&header);
    let mut oid_buf = [0u8; 36];
    let oid_len = oid.len().min(36);
    oid_buf[..oid_len].copy_from_slice(&oid[..oid_len]);
    frame.extend_from_slice(&oid_buf);
    let mut txh_buf = [0u8; 64];
    let txh_len = txh.len().min(64);
    txh_buf[..txh_len].copy_from_slice(&txh[..txh_len]);
    frame.extend_from_slice(&txh_buf);
    frame
}

/// Encode an auth OK response.
pub fn encode_auth_ok() -> Vec<u8> {
    let header = encode_header(MSG_AUTH_OK, 0, 0);
    header.to_vec()
}

/// Encode an encrypted fill notification.
///
/// Payload: [36B order_id_utf8_padded][...encrypted_fill_b64_bytes]
pub fn encode_encrypted_fill(order_id: &str, encrypted_fill_b64: &str) -> Vec<u8> {
    let oid = order_id.as_bytes();
    let fill_bytes = encrypted_fill_b64.as_bytes();
    let payload_len = 36 + fill_bytes.len();
    let header = encode_header(MSG_ENCRYPTED_FILL, 0, payload_len as u32);
    let mut frame = Vec::with_capacity(FRAME_HEADER_SIZE + payload_len);
    frame.extend_from_slice(&header);
    let mut oid_buf = [0u8; 36];
    let oid_len = oid.len().min(36);
    oid_buf[..oid_len].copy_from_slice(&oid[..oid_len]);
    frame.extend_from_slice(&oid_buf);
    frame.extend_from_slice(fill_bytes);
    frame
}

/// Encode an auth failed response.
pub fn encode_auth_failed(reason: &str) -> Vec<u8> {
    let reason_bytes = reason.as_bytes();
    let payload_len = 2 + reason_bytes.len();
    let header = encode_header(MSG_AUTH_FAILED, 0, payload_len as u32);
    let mut frame = Vec::with_capacity(FRAME_HEADER_SIZE + payload_len);
    frame.extend_from_slice(&header);
    frame.extend_from_slice(&(reason_bytes.len() as u16).to_le_bytes());
    frame.extend_from_slice(reason_bytes);
    frame
}

// ============================================================
// Helpers
// ============================================================

/// Trim null bytes and whitespace from a UTF-8 byte slice.
fn trim_null(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .trim_end_matches('\0')
        .trim()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_frame(msg_type: u16, flags: u16, payload: &[u8]) -> Vec<u8> {
        let header = encode_header(msg_type, flags, payload.len() as u32);
        let mut frame = Vec::with_capacity(FRAME_HEADER_SIZE + payload.len());
        frame.extend_from_slice(&header);
        frame.extend_from_slice(payload);
        frame
    }

    #[test]
    fn test_parse_authenticate() {
        // Build authenticate payload: [42B address][130B sig_hex][8B timestamp_le]
        let mut payload = vec![0u8; AUTH_PAYLOAD_SIZE];
        let addr = b"0x1234567890abcdef1234567890abcdef12345678";
        payload[..addr.len()].copy_from_slice(addr);
        let sig = b"0xabcdef";
        payload[42..42 + sig.len()].copy_from_slice(sig);
        let ts: u64 = 1234567890;
        payload[172..180].copy_from_slice(&ts.to_le_bytes());

        let frame = build_frame(MSG_AUTHENTICATE, 0, &payload);
        let result = parse_inbound(&frame).unwrap();

        match result {
            InboundFrame::Authenticate {
                address,
                signature,
                timestamp,
            } => {
                assert_eq!(address, "0x1234567890abcdef1234567890abcdef12345678");
                assert_eq!(signature, "0xabcdef");
                assert_eq!(timestamp, 1234567890);
            }
            _ => panic!("Expected Authenticate frame"),
        }
    }

    #[test]
    fn test_parse_cancel_order() {
        let mut payload = vec![0u8; CANCEL_PAYLOAD_SIZE];
        let id = b"order-12345";
        payload[..id.len()].copy_from_slice(id);

        let frame = build_frame(MSG_CANCEL_ORDER, 0, &payload);
        let result = parse_inbound(&frame).unwrap();

        match result {
            InboundFrame::CancelOrder { order_id } => {
                assert_eq!(order_id, "order-12345");
            }
            _ => panic!("Expected CancelOrder frame"),
        }
    }

    #[test]
    fn test_parse_submit_order() {
        // Build submit order payload: [42B input][42B output][42B owner][64B commit][1B type][...ciphertext]
        let mut payload = vec![0u8; ORDER_HEADER_SIZE + 200];
        let input = b"HYPE";
        payload[..input.len()].copy_from_slice(input);
        let output = b"USDC";
        payload[42..42 + output.len()].copy_from_slice(output);
        let owner = b"0xOwner";
        payload[84..84 + owner.len()].copy_from_slice(owner);
        let commit = b"abcdef123456";
        payload[126..126 + commit.len()].copy_from_slice(commit);
        payload[190] = 1; // Limit order type
        // Fill ciphertext with pattern
        for i in ORDER_HEADER_SIZE..payload.len() {
            payload[i] = (i % 256) as u8;
        }

        let frame = build_frame(MSG_SUBMIT_ORDER, 0, &payload);
        let result = parse_inbound(&frame).unwrap();

        match result {
            InboundFrame::SubmitOrder {
                input_mint,
                output_mint,
                owner,
                commitment,
                order_type,
                ciphertext,
            } => {
                assert_eq!(input_mint, "HYPE");
                assert_eq!(output_mint, "USDC");
                assert_eq!(owner, "0xOwner");
                assert_eq!(commitment, "abcdef123456");
                assert_eq!(order_type, 1);
                assert_eq!(ciphertext.len(), 200);
            }
            _ => panic!("Expected SubmitOrder frame"),
        }
    }

    #[test]
    fn test_frame_too_small() {
        let result = parse_inbound(&[0; 4]);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("too small"));
    }

    #[test]
    fn test_frame_truncated() {
        // Header says 100 bytes payload, but only 10 present
        let header = encode_header(MSG_SUBMIT_ORDER, 0, 100);
        let mut frame = Vec::from(header);
        frame.extend_from_slice(&[0u8; 10]);

        let result = parse_inbound(&frame);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("truncated"));
    }

    #[test]
    fn test_unknown_msg_type() {
        let frame = build_frame(0xFFFF, 0, &[0u8; 10]);
        let result = parse_inbound(&frame);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Unknown message type"));
    }

    #[test]
    fn test_encode_order_accepted() {
        let frame = encode_order_accepted("order-abc-123");
        assert!(frame.len() >= FRAME_HEADER_SIZE);
        let msg_type = u16::from_le_bytes([frame[0], frame[1]]);
        assert_eq!(msg_type, MSG_ORDER_ACCEPTED);
        let payload_len = u32::from_le_bytes([frame[4], frame[5], frame[6], frame[7]]) as usize;
        assert_eq!(payload_len, "order-abc-123".len());
        let payload = &frame[FRAME_HEADER_SIZE..];
        assert_eq!(std::str::from_utf8(payload).unwrap(), "order-abc-123");
    }

    #[test]
    fn test_encode_order_rejected() {
        let frame = encode_order_rejected("Invalid ciphertext");
        let msg_type = u16::from_le_bytes([frame[0], frame[1]]);
        assert_eq!(msg_type, MSG_ORDER_REJECTED);
        let reason_len = u16::from_le_bytes([frame[8], frame[9]]) as usize;
        assert_eq!(reason_len, "Invalid ciphertext".len());
        let reason = &frame[10..10 + reason_len];
        assert_eq!(std::str::from_utf8(reason).unwrap(), "Invalid ciphertext");
    }

    #[test]
    fn test_encode_match_notification() {
        let frame = encode_match_notification("oid-1", "mid-1", 1000, 50, true);
        let msg_type = u16::from_le_bytes([frame[0], frame[1]]);
        assert_eq!(msg_type, MSG_MATCH_NOTIFICATION);
        let payload_len = u32::from_le_bytes([frame[4], frame[5], frame[6], frame[7]]) as usize;
        assert_eq!(payload_len, 89);

        // Parse back
        let payload = &frame[FRAME_HEADER_SIZE..];
        let oid = trim_null(&payload[0..36]);
        let mid = trim_null(&payload[36..72]);
        let fill = u64::from_le_bytes(payload[72..80].try_into().unwrap());
        let price = u64::from_le_bytes(payload[80..88].try_into().unwrap());
        let fully = payload[88];
        assert_eq!(oid, "oid-1");
        assert_eq!(mid, "mid-1");
        assert_eq!(fill, 1000);
        assert_eq!(price, 50);
        assert_eq!(fully, 1);
    }

    #[test]
    fn test_encode_settlement_notification() {
        let frame = encode_settlement_notification("oid-1", "0xdeadbeef");
        let msg_type = u16::from_le_bytes([frame[0], frame[1]]);
        assert_eq!(msg_type, MSG_SETTLEMENT_NOTIFICATION);
        let payload_len = u32::from_le_bytes([frame[4], frame[5], frame[6], frame[7]]) as usize;
        assert_eq!(payload_len, 100);
    }

    #[test]
    fn test_encode_auth_ok() {
        let frame = encode_auth_ok();
        assert_eq!(frame.len(), FRAME_HEADER_SIZE);
        let msg_type = u16::from_le_bytes([frame[0], frame[1]]);
        assert_eq!(msg_type, MSG_AUTH_OK);
        let payload_len = u32::from_le_bytes([frame[4], frame[5], frame[6], frame[7]]);
        assert_eq!(payload_len, 0);
    }

    #[test]
    fn test_encode_auth_failed() {
        let frame = encode_auth_failed("Bad signature");
        let msg_type = u16::from_le_bytes([frame[0], frame[1]]);
        assert_eq!(msg_type, MSG_AUTH_FAILED);
        let reason_len = u16::from_le_bytes([frame[8], frame[9]]) as usize;
        assert_eq!(reason_len, "Bad signature".len());
    }
}

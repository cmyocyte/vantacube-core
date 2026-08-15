//! EIP-712 Signature Verification
//!
//! Verifies EIP-712 typed data signatures on order submission and cancellation.
//! Uses alloy's `sol!` macro for EIP-712 struct encoding and `k256` for ECDSA recovery.
//!
//! Domain: `{ name: "Vanta", version: "1" }` (no chainId — Phantom compat).
//! Must match the client-side domain in `useFheDex.ts` and `server/src/security.ts`.

use alloy::primitives::{Address, Signature, U256};
use alloy::sol;
use alloy::sol_types::{Eip712Domain, SolStruct};
use std::collections::HashSet;
use std::str::FromStr;
use std::sync::Mutex;
use tracing::debug;

/// EIP-712 domain for Vanta.
///
/// chainId is deliberately omitted for Phantom wallet compatibility.
/// The Phantom EVM bridge only supports domain without chainId or with chainId=1.
fn vanta_eip712_domain() -> Eip712Domain {
    Eip712Domain {
        name: Some("Vanta".into()),
        version: Some("1".into()),
        chain_id: None,
        verifying_contract: None,
        salt: None,
    }
}

// EIP-712 typed structs — alloy generates typeHash and encoding automatically.
sol! {
    /// Order submission typed data.
    /// Matches TypeScript: `{ commitment: string, nonce: uint256, expiresAt: uint256 }`
    #[derive(Debug)]
    struct Order {
        string commitment;
        uint256 nonce;
        uint256 expiresAt;
    }

    /// Cancel order typed data.
    /// Matches TypeScript: `{ orderId: string, timestamp: uint256 }`
    #[derive(Debug)]
    struct CancelOrder {
        string orderId;
        uint256 timestamp;
    }
}

/// EIP-712 authentication configuration.
#[derive(Debug, Clone)]
pub struct Eip712AuthConfig {
    /// Whether auth is required (`REQUIRE_EIP712_AUTH=true`)
    pub required: bool,
    /// Expiry window tolerance in milliseconds (default: 5 minutes)
    pub expiry_tolerance_ms: u64,
    /// Cancel timestamp tolerance in milliseconds (default: 5 minutes)
    pub cancel_timestamp_tolerance_ms: u64,
}

impl Default for Eip712AuthConfig {
    fn default() -> Self {
        Self {
            required: false,
            expiry_tolerance_ms: 5 * 60 * 1000,
            cancel_timestamp_tolerance_ms: 5 * 60 * 1000,
        }
    }
}

impl Eip712AuthConfig {
    /// Read configuration from environment variables.
    pub fn from_env() -> Self {
        Self {
            required: std::env::var("REQUIRE_EIP712_AUTH")
                .map(|v| v == "true" || v == "1")
                .unwrap_or(false),
            expiry_tolerance_ms: std::env::var("EIP712_EXPIRY_TOLERANCE_MS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(5 * 60 * 1000),
            cancel_timestamp_tolerance_ms: std::env::var("EIP712_CANCEL_TOLERANCE_MS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(5 * 60 * 1000),
        }
    }
}

/// Nonce tracker for replay protection.
///
/// In-memory `HashSet` keyed by `"owner_lowercase:nonce"`.
/// Production deployments should back this with Redis or a database.
pub struct NonceTracker {
    used: Mutex<HashSet<String>>,
}

impl NonceTracker {
    pub fn new() -> Self {
        Self {
            used: Mutex::new(HashSet::new()),
        }
    }

    /// Check and record a nonce. Returns `true` if nonce is fresh (not seen before).
    /// Returns `false` if nonce was already used (replay attack).
    pub fn check_and_record(&self, owner: &str, nonce: u64) -> bool {
        let key = format!("{}:{}", owner.to_lowercase(), nonce);
        let mut used = self.used.lock().unwrap();
        // Bounded capacity: clear if too large (simple eviction strategy)
        if used.len() > 100_000 {
            used.clear();
        }
        used.insert(key)
    }
}

/// Parse a 65-byte EIP-712 signature from hex and recover the signer address.
fn recover_signer(
    signature_hex: &str,
    signing_hash: &alloy::primitives::B256,
) -> Result<Address, String> {
    let sig_bytes = hex::decode(signature_hex.strip_prefix("0x").unwrap_or(signature_hex))
        .map_err(|_| "Invalid signature hex encoding".to_string())?;

    if sig_bytes.len() != 65 {
        return Err(format!(
            "Invalid signature length: {} (expected 65)",
            sig_bytes.len()
        ));
    }

    // v-value: Ethereum uses 27/28, convert to parity boolean
    let v = sig_bytes[64];
    let parity = if v >= 27 { v - 27 } else { v };

    let signature = Signature::new(
        U256::from_be_slice(&sig_bytes[0..32]),
        U256::from_be_slice(&sig_bytes[32..64]),
        parity != 0,
    );

    signature
        .recover_address_from_prehash(signing_hash)
        .map_err(|e| format!("Signature recovery failed: {}", e))
}

/// Verify an EIP-712 order signature.
///
/// Checks:
/// 1. Expiry not too old (within tolerance window)
/// 2. Signature recovers to the claimed owner address
pub fn verify_order_signature(
    commitment_hex: &str,
    nonce: u64,
    expires_at: u64,
    signature_hex: &str,
    owner: &str,
    config: &Eip712AuthConfig,
) -> Result<(), String> {
    // Check expiry
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    if expires_at > 0 && expires_at < now_ms.saturating_sub(config.expiry_tolerance_ms) {
        return Err("Order signature expired".into());
    }

    // Build EIP-712 struct
    let order = Order {
        commitment: commitment_hex.to_string(),
        nonce: U256::from(nonce),
        expiresAt: U256::from(expires_at),
    };

    // Compute signing hash: \x19\x01 || domainSeparator || structHash
    let domain = vanta_eip712_domain();
    let signing_hash = order.eip712_signing_hash(&domain);

    // Recover signer
    let recovered = recover_signer(signature_hex, &signing_hash)?;

    // Check match
    let expected = Address::from_str(owner).map_err(|_| "Invalid owner address".to_string())?;
    if recovered != expected {
        return Err(format!(
            "Signer mismatch: recovered {} but expected {}",
            recovered, expected
        ));
    }

    debug!("EIP-712 order signature verified for {}", owner);
    Ok(())
}

/// Verify an EIP-712 cancel order signature.
///
/// Checks:
/// 1. Timestamp is recent (within tolerance window)
/// 2. Signature recovers to the claimed owner address
pub fn verify_cancel_signature(
    order_id: &str,
    timestamp: u64,
    signature_hex: &str,
    owner: &str,
    config: &Eip712AuthConfig,
) -> Result<(), String> {
    // Check timestamp freshness
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let time_diff = if now_ms > timestamp {
        now_ms - timestamp
    } else {
        timestamp - now_ms
    };
    if time_diff > config.cancel_timestamp_tolerance_ms {
        return Err("Cancel signature timestamp too old or in the future".into());
    }

    // Build EIP-712 struct
    let cancel = CancelOrder {
        orderId: order_id.to_string(),
        timestamp: U256::from(timestamp),
    };

    let domain = vanta_eip712_domain();
    let signing_hash = cancel.eip712_signing_hash(&domain);

    let recovered = recover_signer(signature_hex, &signing_hash)?;
    let expected = Address::from_str(owner).map_err(|_| "Invalid owner address".to_string())?;

    if recovered != expected {
        return Err(format!(
            "Signer mismatch: recovered {} but expected {}",
            recovered, expected
        ));
    }

    debug!("EIP-712 cancel signature verified for {}", owner);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::signers::local::PrivateKeySigner;
    use alloy::signers::Signer;

    /// Helper: sign an Order struct with a test wallet and return (address, signature_hex).
    async fn sign_order(
        commitment: &str,
        nonce: u64,
        expires_at: u64,
    ) -> (Address, String) {
        let signer = PrivateKeySigner::random();
        let address = signer.address();

        let order = Order {
            commitment: commitment.to_string(),
            nonce: U256::from(nonce),
            expiresAt: U256::from(expires_at),
        };

        let domain = vanta_eip712_domain();
        let signing_hash = order.eip712_signing_hash(&domain);
        let signature = signer.sign_hash(&signing_hash).await.unwrap();

        let mut sig_bytes = [0u8; 65];
        sig_bytes[0..32].copy_from_slice(&signature.r().to_be_bytes::<32>());
        sig_bytes[32..64].copy_from_slice(&signature.s().to_be_bytes::<32>());
        sig_bytes[64] = if signature.v() { 28 } else { 27 };

        (address, format!("0x{}", hex::encode(sig_bytes)))
    }

    /// Helper: sign a CancelOrder struct.
    async fn sign_cancel(
        order_id: &str,
        timestamp: u64,
    ) -> (Address, String) {
        let signer = PrivateKeySigner::random();
        let address = signer.address();

        let cancel = CancelOrder {
            orderId: order_id.to_string(),
            timestamp: U256::from(timestamp),
        };

        let domain = vanta_eip712_domain();
        let signing_hash = cancel.eip712_signing_hash(&domain);
        let signature = signer.sign_hash(&signing_hash).await.unwrap();

        let mut sig_bytes = [0u8; 65];
        sig_bytes[0..32].copy_from_slice(&signature.r().to_be_bytes::<32>());
        sig_bytes[32..64].copy_from_slice(&signature.s().to_be_bytes::<32>());
        sig_bytes[64] = if signature.v() { 28 } else { 27 };

        (address, format!("0x{}", hex::encode(sig_bytes)))
    }

    fn now_ms() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    }

    #[tokio::test]
    async fn test_verify_order_signature_valid() {
        let config = Eip712AuthConfig::default();
        let expires = now_ms() + 60_000;
        let (address, sig) = sign_order("abcdef", 1, expires).await;

        let result = verify_order_signature(
            "abcdef",
            1,
            expires,
            &sig,
            &format!("{}", address),
            &config,
        );
        assert!(result.is_ok(), "Expected Ok, got: {:?}", result);
    }

    #[tokio::test]
    async fn test_verify_order_signature_wrong_signer() {
        let config = Eip712AuthConfig::default();
        let expires = now_ms() + 60_000;
        let (_address, sig) = sign_order("abcdef", 1, expires).await;

        // Use a different address
        let wrong_addr = "0x0000000000000000000000000000000000000001";
        let result = verify_order_signature("abcdef", 1, expires, &sig, wrong_addr, &config);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Signer mismatch"));
    }

    #[tokio::test]
    async fn test_verify_order_signature_expired() {
        let config = Eip712AuthConfig {
            expiry_tolerance_ms: 1000, // 1 second tolerance
            ..Default::default()
        };
        // Expired 10 seconds ago
        let expires = now_ms() - 10_000;
        let (address, sig) = sign_order("abcdef", 1, expires).await;

        let result = verify_order_signature(
            "abcdef",
            1,
            expires,
            &sig,
            &format!("{}", address),
            &config,
        );
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("expired"));
    }

    #[tokio::test]
    async fn test_verify_cancel_signature_valid() {
        let config = Eip712AuthConfig::default();
        let ts = now_ms();
        let (address, sig) = sign_cancel("order-123", ts).await;

        let result = verify_cancel_signature(
            "order-123",
            ts,
            &sig,
            &format!("{}", address),
            &config,
        );
        assert!(result.is_ok(), "Expected Ok, got: {:?}", result);
    }

    #[tokio::test]
    async fn test_verify_cancel_signature_wrong_signer() {
        let config = Eip712AuthConfig::default();
        let ts = now_ms();
        let (_address, sig) = sign_cancel("order-123", ts).await;

        let wrong_addr = "0x0000000000000000000000000000000000000001";
        let result = verify_cancel_signature("order-123", ts, &sig, wrong_addr, &config);
        assert!(result.is_err());
    }

    #[test]
    fn test_nonce_tracker_fresh() {
        let tracker = NonceTracker::new();
        assert!(tracker.check_and_record("0xAlice", 1));
        assert!(tracker.check_and_record("0xAlice", 2));
        assert!(tracker.check_and_record("0xBob", 1));
    }

    #[test]
    fn test_nonce_tracker_replay() {
        let tracker = NonceTracker::new();
        assert!(tracker.check_and_record("0xAlice", 1));
        // Replay same nonce
        assert!(!tracker.check_and_record("0xAlice", 1));
    }

    #[test]
    fn test_nonce_tracker_case_insensitive() {
        let tracker = NonceTracker::new();
        assert!(tracker.check_and_record("0xAlice", 1));
        // Same address different case
        assert!(!tracker.check_and_record("0xalice", 1));
    }

    #[test]
    fn test_invalid_signature_hex() {
        let config = Eip712AuthConfig::default();
        let result = verify_order_signature(
            "abcdef",
            1,
            now_ms() + 60_000,
            "not-hex",
            "0x0000000000000000000000000000000000000001",
            &config,
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_signature_length() {
        let config = Eip712AuthConfig::default();
        let result = verify_order_signature(
            "abcdef",
            1,
            now_ms() + 60_000,
            "0xaabb",
            "0x0000000000000000000000000000000000000001",
            &config,
        );
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("length"));
    }
}

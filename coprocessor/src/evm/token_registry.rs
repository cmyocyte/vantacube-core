//! Token Registry
//!
//! Maps token symbols (e.g., "HYPE", "USDC") to on-chain EVM addresses.
//! Built from `TOKEN_<SYMBOL>_ADDRESS` environment variables at startup.
//! Mirrors the TypeScript `buildTokenAddresses()` pattern in `server/src/config.ts`.

use alloy::primitives::Address;
use std::collections::HashMap;
use std::str::FromStr;
use tracing::{info, warn};

/// Token registry: maps token symbols to EVM contract addresses.
///
/// Built once at startup from environment variables. Immutable after creation.
/// Wrap in `Arc` for shared access across tasks.
#[derive(Debug, Clone)]
pub struct TokenRegistry {
    by_symbol: HashMap<String, Address>,
}

impl TokenRegistry {
    /// Build from environment variables matching `TOKEN_<SYMBOL>_ADDRESS`.
    ///
    /// Example: `TOKEN_HYPE_ADDRESS=0x1234...` registers symbol "HYPE".
    pub fn from_env() -> Self {
        let mut by_symbol = HashMap::new();
        for (key, value) in std::env::vars() {
            if let Some(symbol) = key
                .strip_prefix("TOKEN_")
                .and_then(|s| s.strip_suffix("_ADDRESS"))
            {
                if symbol.is_empty() {
                    continue;
                }
                match Address::from_str(&value) {
                    Ok(addr) => {
                        info!("Token registry: {} -> {}", symbol, addr);
                        by_symbol.insert(symbol.to_string(), addr);
                    }
                    Err(_) => {
                        warn!("Token registry: invalid address for {}: {}", symbol, value);
                    }
                }
            }
        }
        info!("Token registry loaded {} symbols", by_symbol.len());
        Self { by_symbol }
    }

    /// Create an empty registry (for testing or when no tokens configured).
    pub fn empty() -> Self {
        Self {
            by_symbol: HashMap::new(),
        }
    }

    /// Create a registry from an explicit map (for testing).
    pub fn from_map(map: HashMap<String, Address>) -> Self {
        Self { by_symbol: map }
    }

    /// Resolve a token string to an Address.
    ///
    /// 1. Exact symbol match (case-sensitive): "HYPE" → registered address
    /// 2. Fallback: parse as hex address directly (e.g., "0x1234...")
    pub fn resolve(&self, token: &str) -> Option<Address> {
        if let Some(addr) = self.by_symbol.get(token) {
            return Some(*addr);
        }
        // Fallback: treat as hex address
        Address::from_str(token).ok()
    }

    /// Resolve or return `Address::ZERO` with a warning.
    pub fn resolve_or_warn(&self, token: &str) -> Address {
        self.resolve(token).unwrap_or_else(|| {
            warn!("Token registry: cannot resolve '{}', using ZERO", token);
            Address::ZERO
        })
    }

    /// Number of registered symbols.
    pub fn len(&self) -> usize {
        self.by_symbol.len()
    }

    /// Whether the registry is empty.
    pub fn is_empty(&self) -> bool {
        self.by_symbol.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_symbol() {
        let addr = Address::from_str("0x1234567890abcdef1234567890abcdef12345678").unwrap();
        let mut map = HashMap::new();
        map.insert("HYPE".to_string(), addr);
        let registry = TokenRegistry::from_map(map);

        assert_eq!(registry.resolve("HYPE"), Some(addr));
        assert_eq!(registry.resolve("USDC"), None);
    }

    #[test]
    fn test_resolve_hex_fallback() {
        let registry = TokenRegistry::empty();
        let addr = Address::from_str("0xabcdefabcdefabcdefabcdefabcdefabcdefabcd").unwrap();

        // Direct hex address should work as fallback
        assert_eq!(
            registry.resolve("0xabcdefabcdefabcdefabcdefabcdefabcdefabcd"),
            Some(addr)
        );
    }

    #[test]
    fn test_resolve_or_warn() {
        let registry = TokenRegistry::empty();

        // Unknown symbol with no hex fallback → ZERO
        assert_eq!(registry.resolve_or_warn("UNKNOWN"), Address::ZERO);

        // Valid hex → parsed address
        let addr = Address::from_str("0x1111111111111111111111111111111111111111").unwrap();
        assert_eq!(
            registry.resolve_or_warn("0x1111111111111111111111111111111111111111"),
            addr
        );
    }

    #[test]
    fn test_empty_registry() {
        let registry = TokenRegistry::empty();
        assert!(registry.is_empty());
        assert_eq!(registry.len(), 0);
    }

    #[test]
    fn test_from_map() {
        let addr1 = Address::from_str("0x1111111111111111111111111111111111111111").unwrap();
        let addr2 = Address::from_str("0x2222222222222222222222222222222222222222").unwrap();
        let mut map = HashMap::new();
        map.insert("HYPE".to_string(), addr1);
        map.insert("USDC".to_string(), addr2);
        let registry = TokenRegistry::from_map(map);

        assert_eq!(registry.len(), 2);
        assert_eq!(registry.resolve("HYPE"), Some(addr1));
        assert_eq!(registry.resolve("USDC"), Some(addr2));
    }
}

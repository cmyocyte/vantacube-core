//! Mark Price Oracle — polls Hyperliquid API for mid prices.
//!
//! Background tokio task that fetches `allMids` every N seconds and updates
//! `PerpPositionManager::update_mark_price()` for each configured market.

use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{RwLock, watch};
use tracing::{info, warn, debug};

/// Mapping from perp market name to Hyperliquid asset name.
/// Extend this as more markets are added.
const MARKET_TO_ASSET: &[(&str, &str)] = &[
    ("HYPE-PERP", "HYPE"),
    ("ETH-PERP", "ETH"),
    ("BTC-PERP", "BTC"),
    ("SOL-PERP", "SOL"),
    ("ARB-PERP", "ARB"),
    ("DOGE-PERP", "DOGE"),
    ("AVAX-PERP", "AVAX"),
    ("LINK-PERP", "LINK"),
    ("WIF-PERP", "WIF"),
    ("PEPE-PERP", "PEPE"),
    ("SUI-PERP", "SUI"),
    ("OP-PERP", "OP"),
    ("TIA-PERP", "TIA"),
    ("SEI-PERP", "SEI"),
    ("INJ-PERP", "INJ"),
    ("JUP-PERP", "JUP"),
];

pub struct MarkPriceOracle {
    /// Current prices: market -> price (USD float)
    prices: RwLock<HashMap<String, f64>>,
    /// Markets to track
    markets: Vec<String>,
    /// Hyperliquid API URL
    api_url: String,
    /// Reusable HTTP client
    client: reqwest::Client,
    /// Asset name lookup (reversed from MARKET_TO_ASSET)
    market_to_asset: HashMap<String, String>,
}

impl MarkPriceOracle {
    pub fn new(markets: Vec<String>) -> Self {
        let mut market_to_asset = HashMap::new();
        for (market, asset) in MARKET_TO_ASSET {
            market_to_asset.insert(market.to_string(), asset.to_string());
        }
        // Auto-derive: "FOO-PERP" → "FOO"
        for m in &markets {
            if !market_to_asset.contains_key(m) {
                if let Some(asset) = m.strip_suffix("-PERP") {
                    market_to_asset.insert(m.clone(), asset.to_string());
                }
            }
        }

        Self {
            prices: RwLock::new(HashMap::new()),
            markets,
            api_url: "https://api.hyperliquid.xyz/info".to_string(),
            client: reqwest::Client::new(),
            market_to_asset,
        }
    }

    /// Get the raw float price for a market (e.g., 25.47 for HYPE).
    pub async fn get_price(&self, market: &str) -> Option<f64> {
        self.prices.read().await.get(market).copied()
    }

    /// Get price in integer ticks (cents) for the coprocessor.
    /// e.g., $25.47 → 2547. Well within BFV plaintext modulus (786,433).
    pub async fn get_price_ticks(&self, market: &str) -> Option<u64> {
        self.prices.read().await.get(market)
            .map(|p| (p * 100.0).round() as u64)
    }

    /// Poll Hyperliquid for all mid prices. Returns (market, price_ticks) pairs that changed.
    async fn poll(&self) -> Vec<(String, f64)> {
        let body = serde_json::json!({"type": "allMids"});

        let resp = match self.client.post(&self.api_url).json(&body).send().await {
            Ok(r) => r,
            Err(e) => {
                warn!("[Oracle] HTTP error: {}", e);
                return Vec::new();
            }
        };

        let data: HashMap<String, String> = match resp.json().await {
            Ok(d) => d,
            Err(e) => {
                warn!("[Oracle] JSON parse error: {}", e);
                return Vec::new();
            }
        };

        let mut updates = Vec::new();
        let current = self.prices.read().await;

        for market in &self.markets {
            let asset = match self.market_to_asset.get(market) {
                Some(a) => a,
                None => continue,
            };

            let price_str = match data.get(asset.as_str()) {
                Some(s) => s,
                None => continue,
            };

            let price: f64 = match price_str.parse() {
                Ok(p) => p,
                Err(_) => continue,
            };

            // Only report if changed by > 0.001
            let changed = match current.get(market) {
                Some(old) => (price - old).abs() > 0.001,
                None => true,
            };

            if changed {
                updates.push((market.clone(), price));
            }
        }

        drop(current);

        // Write updated prices
        if !updates.is_empty() {
            let mut prices = self.prices.write().await;
            for (market, price) in &updates {
                prices.insert(market.clone(), *price);
            }
        }

        updates
    }

    /// Background poll loop. Spawned via `tokio::spawn`.
    ///
    /// On each tick, polls Hyperliquid for mid prices, then updates the
    /// `PerpPositionManager` mark price for each market that changed.
    pub async fn run<F>(
        self: Arc<Self>,
        poll_ms: u64,
        on_update: F,
        mut shutdown_rx: watch::Receiver<bool>,
    )
    where
        F: Fn(&str, u64) + Send + Sync + 'static,
    {
        let interval = std::time::Duration::from_millis(poll_ms);
        let mut timer = tokio::time::interval(interval);
        // Don't burst-fire missed ticks
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        info!("[Oracle] Started polling {} markets every {}ms", self.markets.len(), poll_ms);

        loop {
            tokio::select! {
                _ = timer.tick() => {
                    let updates = self.poll().await;
                    for (market, price) in &updates {
                        let ticks = (price * 100.0).round() as u64;
                        debug!("[Oracle] {} = ${:.4} ({}t)", market, price, ticks);
                        on_update(market, ticks);
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        info!("[Oracle] Shutting down");
                        break;
                    }
                }
            }
        }
    }
}

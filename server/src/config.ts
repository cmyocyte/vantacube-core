/**
 * Vanta Server Configuration
 *
 * Environment-based configuration for the Vanta server.
 * Supports Hyperliquid testnet and mainnet.
 */

import type { Address } from 'viem';

export interface ServerConfig {
  // Server
  port: number;
  nodeEnv: string;

  // EVM/Hyperliquid
  rpcUrl: string;
  chainId: number;
  vaultAddress: Address;

  // Coprocessor
  coprocessorUrl: string;
  coprocessorUrls: string[];       // All coprocessor node URLs (for multi-node threshold)
  decryptionThreshold: number;     // Minimum nodes needed for threshold decryption
  singleNodeMode: boolean;         // Skip threshold decryption, read plaintext from coprocessor

  // Batch processing
  batchIntervalMs: number;
  batchMinIntervalMs: number;     // TPS Tier 1: Minimum cooldown between batches
  batchMaxIntervalMs: number;     // TPS Tier 1: Maximum batch interval (upper bound for jitter)
  batchTriggerSize: number;       // TPS Tier 1: Clear immediately when this many orders queued
  batchRandomize: boolean;        // TPS Tier 1: Randomize batch timing to prevent gaming [Budish '15]
  minBatchSize: number;
  maxBatchSize: number;

  // Security
  tlsCertPath?: string;
  tlsKeyPath?: string;
  tlsCaPath?: string;
  tlsReverseProxy: boolean;

  // Database
  dbHost?: string;
  dbPort: number;
  dbName: string;
  dbUser: string;
  dbPassword?: string;

  // Redis (for rate limiting and nonce tracking)
  redisUrl?: string;

  // Operator wallet
  operatorPrivateKey?: string;

  // Settlement batching (Frontier 5A)
  settlementBufferSize: number;
  settlementFlushIntervalMs: number;

  // Frontier 2B: Threshold peek
  thresholdPeekEnabled: boolean;

  // Frontier 3: Matching mode
  matchingMode: 'batch' | 'continuous';

  // Gap Step 3: Per-user encrypted fills
  perUserEncryptedFills: boolean;

  // Token address registry (symbol → EVM address)
  tokenAddresses: Record<string, Address>;

  // TPS Tier 2: Streaming gRPC order submission
  useStreamingSubmit: boolean;

  // Settlement Privacy
  useDeltaSettlement: boolean;     // Level 1: net delta settlement
  privacyFixedBatchSize: number;   // Level 2: obfuscation batch size (0 = disabled)
  shieldedVaultAddress: Address;   // Level 3: ShieldedVault contract address

  // Frontier 6: Perpetual futures
  perpetualsEnabled: boolean;
  perpVaultAddress: Address;
  marginCheckIntervalMs: number;
  fundingRateIntervalMs: number;
  perpMarkets: string[];  // e.g., ["ETH-PERP", "BTC-PERP"]
}

// Hyperliquid chain configurations
export const CHAINS = {
  hyperliquidTestnet: {
    id: 998,
    name: 'Hyperliquid Testnet',
    rpcUrl: 'https://api.hyperliquid-testnet.xyz/evm',
  },
  hyperliquidMainnet: {
    id: 999,
    name: 'Hyperliquid',
    rpcUrl: 'https://api.hyperliquid.xyz/evm',
  },
  anvil: {
    id: 31337,
    name: 'Anvil Local',
    rpcUrl: 'http://127.0.0.1:8545',
  },
} as const;

function getChainConfig(network: string) {
  switch (network) {
    case 'mainnet':
      return CHAINS.hyperliquidMainnet;
    case 'testnet':
      return CHAINS.hyperliquidTestnet;
    case 'local':
    case 'anvil':
      return CHAINS.anvil;
    default:
      return CHAINS.hyperliquidTestnet;
  }
}

function buildTokenAddresses(): Record<string, Address> {
  const addresses: Record<string, Address> = {};
  const prefix = 'TOKEN_';
  const suffix = '_ADDRESS';
  for (const [key, value] of Object.entries(process.env)) {
    if (key.startsWith(prefix) && key.endsWith(suffix) && value) {
      const symbol = key.slice(prefix.length, key.length - suffix.length);
      addresses[symbol] = value as Address;
    }
  }
  return addresses;
}

export function loadConfig(): ServerConfig {
  const network = process.env.NETWORK || 'testnet';
  const chain = getChainConfig(network);

  return {
    // Server
    port: parseInt(process.env.PORT || '3003'),
    nodeEnv: process.env.NODE_ENV || 'development',

    // EVM/Hyperliquid
    rpcUrl: process.env.RPC_URL || chain.rpcUrl,
    chainId: parseInt(process.env.CHAIN_ID || String(chain.id)),
    vaultAddress: (process.env.VANTA_VAULT_ADDRESS || process.env.NEXUS_VAULT_ADDRESS || '0x0000000000000000000000000000000000000000') as Address,

    // Coprocessor
    coprocessorUrl: process.env.COPROCESSOR_URL || 'localhost:50051',
    coprocessorUrls: (process.env.COPROCESSOR_URLS || '')
      .split(',')
      .map(u => u.trim())
      .filter(Boolean),
    decryptionThreshold: parseInt(process.env.DECRYPTION_THRESHOLD || '3'),
    singleNodeMode: process.env.SINGLE_NODE_MODE === 'true',

    // Batch processing
    batchIntervalMs: parseInt(process.env.BATCH_INTERVAL_MS || '500'),
    batchMinIntervalMs: parseInt(process.env.BATCH_MIN_INTERVAL_MS || '5'),
    batchMaxIntervalMs: parseInt(process.env.BATCH_MAX_INTERVAL_MS || '10'),
    batchTriggerSize: parseInt(process.env.BATCH_TRIGGER_SIZE || '10'),
    batchRandomize: process.env.BATCH_RANDOMIZE !== 'false', // default ON
    minBatchSize: parseInt(process.env.MIN_BATCH_SIZE || '2'),
    maxBatchSize: parseInt(process.env.MAX_BATCH_SIZE || '100'),

    // Security
    tlsCertPath: process.env.TLS_CERT_PATH,
    tlsKeyPath: process.env.TLS_KEY_PATH,
    tlsCaPath: process.env.TLS_CA_PATH,
    tlsReverseProxy: process.env.TLS_REVERSE_PROXY === 'true',

    // Database
    dbHost: process.env.DB_HOST,
    dbPort: parseInt(process.env.DB_PORT || '5432'),
    dbName: process.env.DB_NAME || 'nexus',
    dbUser: process.env.DB_USER || 'nexus',
    dbPassword: process.env.DB_PASSWORD,

    // Redis
    redisUrl: process.env.REDIS_URL,

    // Operator wallet
    operatorPrivateKey: process.env.OPERATOR_PRIVATE_KEY,

    // Settlement batching (Frontier 5A)
    settlementBufferSize: parseInt(process.env.SETTLEMENT_BUFFER_SIZE || '50'),
    settlementFlushIntervalMs: parseInt(process.env.SETTLEMENT_FLUSH_INTERVAL || '5000'),

    // Frontier 2B: Threshold peek
    thresholdPeekEnabled: process.env.THRESHOLD_PEEK_ENABLED === 'true',

    // Frontier 3: Matching mode ('batch' = timer-driven, 'continuous' = match on arrival via CLOB)
    matchingMode: (process.env.MATCHING_MODE || 'batch') as 'batch' | 'continuous',

    // Gap Step 3: Per-user encrypted fills (encrypt fill amounts to user's BFV public key)
    perUserEncryptedFills: process.env.PER_USER_ENCRYPTED_FILLS === 'true',

    // TPS Tier 2: Streaming gRPC order submission
    useStreamingSubmit: process.env.USE_STREAMING_SUBMIT === 'true',

    // Settlement Privacy
    useDeltaSettlement: process.env.USE_DELTA_SETTLEMENT === 'true',
    privacyFixedBatchSize: parseInt(process.env.PRIVACY_FIXED_BATCH_SIZE || '0'),
    shieldedVaultAddress: (process.env.SHIELDED_VAULT_ADDRESS || '0x0000000000000000000000000000000000000000') as Address,

    // Token addresses: TOKEN_<SYMBOL>_ADDRESS env vars
    tokenAddresses: buildTokenAddresses(),

    // Frontier 6: Perpetual futures
    perpetualsEnabled: process.env.PERPETUALS_ENABLED === 'true',
    perpVaultAddress: (process.env.PERP_VAULT_ADDRESS || '0x0000000000000000000000000000000000000000') as Address,
    marginCheckIntervalMs: parseInt(process.env.MARGIN_CHECK_INTERVAL_MS || '5000'),
    fundingRateIntervalMs: parseInt(process.env.FUNDING_RATE_INTERVAL_MS || '3600000'), // 1 hour
    perpMarkets: (process.env.PERP_MARKETS || '').split(',').map(s => s.trim()).filter(Boolean),
  };
}

export const config = loadConfig();

// Validate required configuration
export function validateConfig(cfg: ServerConfig): void {
  if (cfg.nodeEnv === 'production') {
    if (!cfg.vaultAddress || cfg.vaultAddress === '0x0000000000000000000000000000000000000000') {
      throw new Error('VANTA_VAULT_ADDRESS is required in production');
    }

    if (!cfg.operatorPrivateKey) {
      throw new Error('OPERATOR_PRIVATE_KEY is required in production');
    }

    if (!cfg.tlsCertPath && !cfg.tlsReverseProxy) {
      throw new Error('TLS configuration or TLS_REVERSE_PROXY=true required in production');
    }

    if (!cfg.dbHost) {
      throw new Error('DB_HOST is required in production (PostgreSQL required)');
    }

    if (!cfg.redisUrl) {
      throw new Error('REDIS_URL is required in production (nonce tracking + rate limiting)');
    }

    if (!cfg.coprocessorUrl || cfg.coprocessorUrl === 'localhost:50051') {
      throw new Error('COPROCESSOR_URL must be explicitly set in production');
    }

    if (cfg.coprocessorUrls.length < cfg.decryptionThreshold) {
      throw new Error(
        `COPROCESSOR_URLS must have at least ${cfg.decryptionThreshold} nodes ` +
        `(DECRYPTION_THRESHOLD) in production. Found ${cfg.coprocessorUrls.length}.`
      );
    }
  }
}

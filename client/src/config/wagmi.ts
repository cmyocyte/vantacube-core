import type { Chain } from 'viem/chains';

// Define Anvil local chain (for development via SSH tunnel to GH200)
export const anvilChain: Chain = {
  id: 31337,
  name: 'Anvil (Local)',
  nativeCurrency: {
    decimals: 18,
    name: 'Ether',
    symbol: 'ETH',
  },
  rpcUrls: {
    default: { http: ['http://localhost:8545'] },
  },
  testnet: true,
};

// Define Hyperliquid Testnet chain
export const hyperliquidTestnet: Chain = {
  id: 998,
  name: 'Hyperliquid Testnet',
  nativeCurrency: {
    decimals: 18,
    name: 'HYPE',
    symbol: 'HYPE',
  },
  rpcUrls: {
    default: { http: ['https://api.hyperliquid-testnet.xyz/evm'] },
  },
  blockExplorers: {
    default: { name: 'Hyperliquid Explorer', url: 'https://testnet.hyperliquid.xyz' },
  },
  testnet: true,
};

// Define Hyperliquid Mainnet chain
export const hyperliquidMainnet: Chain = {
  id: 999,
  name: 'Hyperliquid',
  nativeCurrency: {
    decimals: 18,
    name: 'HYPE',
    symbol: 'HYPE',
  },
  rpcUrls: {
    default: { http: ['https://api.hyperliquid.xyz/evm'] },
  },
  blockExplorers: {
    default: { name: 'Hyperliquid Explorer', url: 'https://hyperliquid.xyz' },
  },
  testnet: false,
};

// Environment configuration
const isTestnet = import.meta.env.VITE_NETWORK === 'testnet';
export const ACTIVE_CHAIN = isTestnet ? hyperliquidTestnet : hyperliquidMainnet;

// Default vault address (can be overridden via env)
export const VANTA_VAULT_ADDRESS = (import.meta.env.VITE_VANTA_VAULT_ADDRESS || import.meta.env.VITE_NEXUS_VAULT_ADDRESS) as `0x${string}` || '0x0000000000000000000000000000000000000000';

// Server URLs
export const SERVER_URL = import.meta.env.VITE_SERVER_URL || 'http://localhost:3003';
export const WS_URL = import.meta.env.VITE_WS_URL || 'ws://localhost:3003/ws';

// Token definitions for Hyperliquid
// Addresses sourced from Hyperliquid spotMeta API + official docs
// Override via VITE_USDC_ADDRESS etc. for custom deployments
const HL_USDC_MAINNET = '0xb88339CB7199b77E23DB6E890353E22632Ba630f';
const HL_USDC_TESTNET = '0x2B3370eE501B4a559b57D449569354196457D8Ab';
const HL_USDT_MAINNET = '0xb8ce59fc3717ada4c02eadf9682a9e934f625ebb'; // USDT0 bridged
const HL_UETH_MAINNET = '0xbe6727b535545c67d5caa73dea54865b92cf7907'; // Unit Ethereum
const HL_UETH_TESTNET = '0x5a1a1339ad9e52b7a4df78452d5c18e8690746f3'; // Unit Ethereum (testnet)

export const TOKENS = {
  HYPE: {
    symbol: 'HYPE',
    address: (import.meta.env.VITE_HYPE_ADDRESS || '0x0000000000000000000000000000000000000000') as `0x${string}`,
    decimals: 18,
  },
  USDC: {
    symbol: 'USDC',
    address: (import.meta.env.VITE_USDC_ADDRESS || (isTestnet ? HL_USDC_TESTNET : HL_USDC_MAINNET)) as `0x${string}`,
    decimals: Number(import.meta.env.VITE_USDC_DECIMALS || '6'),
  },
  USDT: {
    symbol: 'USDT',
    address: (import.meta.env.VITE_USDT_ADDRESS || HL_USDT_MAINNET) as `0x${string}`,
    decimals: 6,
  },
  WETH: {
    symbol: 'WETH',
    address: (import.meta.env.VITE_WETH_ADDRESS || (isTestnet ? HL_UETH_TESTNET : HL_UETH_MAINNET)) as `0x${string}`,
    decimals: 18,
  },
} as const;

export type TokenSymbol = keyof typeof TOKENS;
export type TradingPair = `${string}/USDC`;
export const DEFAULT_PAIR: TradingPair = 'HYPE/USDC';

// Coins that can settle on-chain via VantaVault (have EVM addresses)
export const SETTLEABLE_COINS = new Set(
  Object.keys(TOKENS).filter(k => k !== 'USDC' && k !== 'USDT')
);

export function isSettleable(coin: string): boolean {
  return SETTLEABLE_COINS.has(coin);
}

export function getTokenForCoin(coin: string): typeof TOKENS[keyof typeof TOKENS] | null {
  return (TOKENS as Record<string, typeof TOKENS[keyof typeof TOKENS]>)[coin] ?? null;
}

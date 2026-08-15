/**
 * Vanta SDK
 *
 * SDK for interacting with Vanta - the privacy layer for Hyperliquid.
 *
 * @example
 * ```typescript
 * import { NexusClient, NexusWebSocket, OrderSide } from '@nexus/sdk';
 * import { createWalletClient, custom } from 'viem';
 *
 * // Create wallet client (e.g., from MetaMask)
 * const walletClient = createWalletClient({
 *   transport: custom(window.ethereum),
 * });
 *
 * // Initialize Nexus client
 * const nexus = new NexusClient({
 *   serverUrl: 'https://api.nexus.xyz',
 *   vaultAddress: '0x...',
 * }, walletClient);
 *
 * // Deposit funds into the privacy pool
 * await nexus.vault.deposit({
 *   token: USDC_ADDRESS,
 *   amount: parseUnits('1000', 6),
 * });
 *
 * // Create and submit encrypted order
 * const order = await nexus.createOrder({
 *   side: OrderSide.Buy,
 *   inputMint: USDC_ADDRESS,
 *   outputMint: HYPE_ADDRESS,
 *   amount: parseUnits('100', 6),
 *   price: 2000, // basis points
 *   minOutput: parseUnits('0.04', 18),
 * });
 *
 * // Sign order message
 * const message = buildOrderSignMessage(order.orderHash, Date.now(), order.expiresAt);
 * const signature = await walletClient.signMessage({ message });
 *
 * // Submit order
 * const result = await nexus.submitOrder(order, signature);
 * console.log('Order submitted:', result.orderId);
 * ```
 */

// Main client for REST API
export { NexusClient, buildOrderSignMessage, type RetryConfig } from './client';

// Vault contract bindings
export { VantaVault, VANTA_VAULT_ABI, ERC20_ABI } from './vault';

// Order batching for efficient submission
export { OrderBatcher, createBatcher, type BatchConfig } from './batch';

// WebSocket client for real-time updates
export {
  NexusWebSocket,
  ConnectionState,
  type NexusWebSocketConfig,
  type SettlementSignRequest,
  type SettlementCompleteEvent,
  type SettlementRefundedEvent,
  type MatchFoundEvent,
  type OrderSubmittedEvent,
  type OrderCancelledEvent,
} from './websocket';

// Encryption utilities
export {
  encryptOrder,
  generateCommitment,
  sha256,
  initializeWasm,
  initializeBfvWasm,
  isWasmAvailable,
  setEncryptionBackend,
  getEncryptionBackend,
  EncryptionBackend,
  generateBfvKeyPair,
  decryptFill,
  initializeBfvSimd,
  isBfvSimdAvailable,
  encryptObliviousOrder,
  encryptTriggerPrice,
  type BfvKeyPair,
} from './encryption';

// Settlement utilities
export {
  formatTokenAmount,
  parseTokenAmount,
  calculateExpectedOutput,
  calculateMinOutput,
  TOKENS,
  TOKEN_DECIMALS,
  type SettlementResult,
} from './settlement';

// Type definitions
export * from './types';

// Re-export commonly used viem types for convenience
export type { Address, Hash, Hex } from 'viem';

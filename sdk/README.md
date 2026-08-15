# FHE DEX SDK

TypeScript SDK for integrating with the FHE DEX protocol - a private order matching exchange on HyperEVM (Hyperliquid) using Fully Homomorphic Encryption.

## Installation

```bash
npm install @fhe-dex/sdk
# or
pnpm add @fhe-dex/sdk
```

## Quick Start

```typescript
import { FheDexClient, FheDexWebSocket, OrderSide } from '@fhe-dex/sdk';


// Initialize the client
const client = new FheDexClient({
  serverUrl: 'http://localhost:3003',
  rpcUrl: 'http://localhost:8545',
});

// Fetch network FHE public key
const networkKey = await client.fetchNetworkKey();

// Create an encrypted order
const order = await client.createOrder({
  side: OrderSide.Buy,
  price: 100, // Price in basis points
  amount: '1000000000', // 1 HYPE (18 decimals)
  minOutput: '950000000', // Min output for slippage
  inputToken: '0x0000000000000000000000000000000000000000', // HYPE native
  outputToken: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', // USDC
});

// Submit the order
const walletAddress = '0xYOUR_WALLET_ADDRESS';
const result = await client.submitOrder(order, walletAddress);
console.log('Order ID:', result.orderId);

// Check order status
const status = await client.getOrderStatus(result.orderId);
console.log('Status:', status);
```

## WebSocket for Real-Time Updates

```typescript
import { FheDexWebSocket, ConnectionState } from '@fhe-dex/sdk';

const ws = new FheDexWebSocket({
  serverUrl: 'ws://localhost:3003/ws',
  autoReconnect: true,
});

// Connection events
ws.on('connected', () => console.log('Connected to server'));
ws.on('disconnected', () => console.log('Disconnected'));
ws.on('error', (err) => console.error('Error:', err));

// Order events
ws.on('orderSubmitted', (event) => {
  console.log('Order submitted:', event.orderId);
});

ws.on('matchFound', (event) => {
  console.log('Match found for order:', event.orderId);
});

// Settlement events
ws.on('settlementSignRequest', (request) => {
  console.log('Sign request for match:', request.matchId);
  // User signs the transaction and sends it back
  ws.sendSignedSettlement(request.matchId, signedTransactionBase64);
});

ws.on('settlementComplete', (event) => {
  console.log('Settlement complete:', event.txSignature);
});

ws.on('settlementRefunded', (event) => {
  console.log('Settlement refunded:', event.reason);
});

// Connect with user's public key
ws.connect(walletPubkey.toBase58());
```

## API Reference

### FheDexClient

Main client for interacting with the FHE DEX server.

#### Constructor

```typescript
new FheDexClient(config: FheDexConfig)
```

| Parameter | Type | Description |
|-----------|------|-------------|
| `serverUrl` | `string` | FHE DEX server URL |
| `rpcUrl` | `string?` | EVM RPC URL (optional) |

#### Methods

| Method | Returns | Description |
|--------|---------|-------------|
| `fetchNetworkKey()` | `Promise<NetworkKey>` | Fetch the network FHE public key |
| `createOrder(params)` | `Promise<EncryptedOrder>` | Create an encrypted order |
| `submitOrder(order, owner)` | `Promise<SubmitOrderResult>` | Submit order to the server |
| `cancelOrder(orderId, signature)` | `Promise<string>` | Cancel an order |
| `getOrderStatus(orderId)` | `Promise<OrderStatus>` | Get order status |
| `getOrder(orderId)` | `Promise<OrderDetails \| null>` | Get full order details |
| `getOrdersByOwner(pubkey)` | `Promise<OrderSummary[]>` | Get all orders for a user |
| `getStats()` | `Promise<PoolStats>` | Get pool statistics |
| `waitForMatch(orderId, timeout?)` | `Promise<MatchResult>` | Wait for order to be matched |

### FheDexWebSocket

WebSocket client for real-time updates.

#### Constructor

```typescript
new FheDexWebSocket(config: FheDexWebSocketConfig)
```

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `serverUrl` | `string` | - | WebSocket server URL |
| `autoReconnect` | `boolean` | `true` | Auto-reconnect on disconnect |
| `reconnectDelay` | `number` | `3000` | Reconnect delay (ms) |
| `maxReconnectAttempts` | `number` | `10` | Max reconnect attempts |

#### Methods

| Method | Description |
|--------|-------------|
| `connect(userPubkey)` | Connect and subscribe to user events |
| `disconnect()` | Disconnect from server |
| `sendSignedSettlement(matchId, signedTx)` | Send signed settlement transaction |

#### Events

| Event | Payload | Description |
|-------|---------|-------------|
| `connected` | - | Connection established |
| `disconnected` | `{code, reason}` | Connection lost |
| `error` | `Error` | Error occurred |
| `orderSubmitted` | `{orderId, status}` | Order was submitted |
| `orderCancelled` | `{orderId}` | Order was cancelled |
| `matchFound` | `{orderId, counterparty}` | Match found for order |
| `settlementSignRequest` | `SettlementSignRequest` | Server requests signature |
| `settlementSignedAck` | `{matchId, txSignature}` | Signature confirmed |
| `settlementSignedError` | `{matchId, error}` | Signature failed |
| `settlementComplete` | `SettlementCompleteEvent` | Settlement finished |
| `settlementRefunded` | `SettlementRefundedEvent` | Settlement refunded |

### Settlement Helpers

Utilities for handling settlement transactions.

```typescript
import {
  decodeSettlementTransaction,
  verifySettlementTransaction,
  signSettlementTransaction,
  formatTokenAmount,
} from '@fhe-dex/sdk';

// Decode base64 transaction
const tx = decodeSettlementTransaction(request.transaction);

// Verify transaction is safe to sign
const result = verifySettlementTransaction(tx, userPubkey);
if (!result.safe) {
  console.error('Transaction verification failed:', result.reason);
}

// Sign transaction with wallet
const signedTx = await signSettlementTransaction(tx, signTransaction);

// Format token amount for display
const formatted = formatTokenAmount('1000000000', 9); // "1.00"
```

## Types

### OrderSide

```typescript
enum OrderSide {
  Buy = 'buy',
  Sell = 'sell',
}
```

### OrderStatus

```typescript
enum OrderStatus {
  Pending = 'pending',
  Matched = 'matched',
  Settled = 'settled',
  Cancelled = 'cancelled',
  Expired = 'expired',
}
```

### CreateOrderParams

```typescript
interface CreateOrderParams {
  side: OrderSide;
  price: number;
  amount: string;
  minOutput: string;
  inputMint: string;
  outputMint: string;
  expiresAt?: number;
}
```

### SettlementSignRequest

```typescript
interface SettlementSignRequest {
  matchId: string;
  transaction: string; // Base64 encoded
  amount: string;
  inputMint: string;
  outputMint: string;
}
```

## Testing

```bash
npm test
```

## License

MIT

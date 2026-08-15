# FHE DEX Client

React dapp for the FHE DEX protocol - a private order matching exchange on HyperEVM (Hyperliquid) using Fully Homomorphic Encryption.

## Features

- **Private Swap Interface**: Submit encrypted orders for private order matching
- **Real-Time Updates**: WebSocket connection for live order and settlement updates
- **Wallet Integration**: Support for MetaMask and WalletConnect
- **Settlement Modal**: Secure transaction signing with verification
- **Order History**: View your orders and their status
- **Pool Statistics**: Real-time stats on pending orders and settlements

## Setup

### Prerequisites

- Node.js 18+
- pnpm (recommended) or npm
- An EVM wallet (MetaMask)

### Installation

```bash
# From the fhe-dex root directory
pnpm install

# Or install client only
cd client
pnpm install
```

### Environment Configuration

Create a `.env` file in the client directory:

```env
# HyperEVM RPC endpoint
VITE_RPC_URL=http://localhost:8545

# FHE DEX server URL
VITE_SERVER_URL=http://localhost:3003

# WebSocket URL
VITE_WS_URL=ws://localhost:3003/ws
```

### Development

```bash
# Start development server
pnpm dev
```

The client will be available at `http://localhost:5173`.

### Production Build

```bash
pnpm build
pnpm preview
```

## Architecture

### Components

| Component | Description |
|-----------|-------------|
| `App.tsx` | Main application with wallet providers |
| `SwapForm.tsx` | Order creation form with encryption |
| `OrderBook.tsx` | Pool statistics display |
| `History.tsx` | User's order history |
| `SettlementModal.tsx` | Settlement transaction signing |

### Hooks

| Hook | Description |
|------|-------------|
| `useWebSocket` | WebSocket connection management |

### Data Flow

```
User Input → Encryption → Server Submission
                              ↓
                         FHE Matching
                              ↓
Server Event ← WebSocket ← Match Found
      ↓
Settlement Request → User Signs → Atomic Swap
```

## Testing

```bash
# Run tests
pnpm test

# Run tests in watch mode
pnpm test:watch
```

## Component Details

### SwapForm

Handles order creation with client-side encryption.

```tsx
<SwapForm serverUrl="http://localhost:3003" />
```

**Props:**
- `serverUrl`: FHE DEX server URL

**Features:**
- Token selection (HYPE/USDC)
- Amount and price input
- Slippage protection
- Order encryption using network FHE key
- Commitment generation

### History

Displays user's order history with real-time updates.

```tsx
<History serverUrl="http://localhost:3003" />
```

**Props:**
- `serverUrl`: FHE DEX server URL

**Features:**
- Order list with status badges
- Cancel pending orders
- Auto-refresh on interval
- Order ID display

### OrderBook (Pool Stats)

Shows pool statistics from the server.

```tsx
<OrderBook serverUrl="http://localhost:3003" />
```

**Props:**
- `serverUrl`: FHE DEX server URL

**Displays:**
- Pending orders count
- Total matched orders
- Total settled orders
- MEV captured

### SettlementModal

Modal for signing settlement transactions.

```tsx
<SettlementModal
  request={settlementRequest}
  onSign={(matchId, signedTx) => handleSign(matchId, signedTx)}
  onCancel={() => handleCancel()}
/>
```

**Props:**
- `request`: Settlement sign request from WebSocket
- `onSign`: Callback with signed transaction
- `onCancel`: Callback when user cancels

**Features:**
- Transaction verification
- Deposit amount display
- Token symbols
- Sign & Deposit button
- Error handling

## WebSocket Integration

The `useWebSocket` hook manages real-time updates:

```tsx
const {
  isConnected,
  pendingSettlement,
  sendSignedSettlement,
  clearPendingSettlement,
  error,
} = useWebSocket({
  serverUrl: 'ws://localhost:3003/ws',
  autoConnect: true,
  onMatchFound: (event) => console.log('Match:', event),
  onSettlementComplete: (event) => console.log('Done:', event),
});
```

## Styling

The client uses Tailwind CSS for styling. Configuration is in `tailwind.config.js`.

Key color scheme:
- Background: `gray-900`
- Cards: `gray-800`
- Borders: `gray-700`
- Primary: `blue-600`
- Success: `green-400`
- Warning: `yellow-400`
- Error: `red-400`

## Dependencies

| Package | Purpose |
|---------|---------|
| `@fhe-dex/sdk` | FHE DEX SDK |
| `wagmi` | Wallet connection |
| `viem` | EVM interactions |
| `@rainbow-me/rainbowkit` | Wallet UI |
| `react` | UI framework |
| `vite` | Build tool |
| `tailwindcss` | CSS framework |

## License

MIT

# FHE DEX Architecture

## System Overview

The FHE DEX is a privacy-preserving decentralized exchange built on Solana. It uses Fully Homomorphic Encryption (FHE) to enable order matching on encrypted data, ensuring that order details remain private until a match is found.

## Components

### 1. Client Layer

**Location**: `fhe-dex/client/` and `fhe-dex/sdk/`

Responsibilities:
- Fetch network FHE public key
- Encrypt orders locally before submission
- Generate commitment hashes
- Submit encrypted orders via Tor (optional)
- Track order status and settlement

Key Files:
- `client/src/lib/fhe/encryption.ts` - Client-side FHE encryption
- `client/src/lib/fhe/network-key.ts` - Network key fetching
- `sdk/src/client.ts` - SDK client for integrators

### 2. Server Layer (Intent Pool)

**Location**: `fhe-dex/server/`

Responsibilities:
- Receive encrypted orders from clients
- Store orders indexed by trading pair
- Coordinate with coprocessor for matching
- Trigger threshold decryption after matches
- Submit settlement transactions on-chain

Key Files:
- `server/src/index.ts` - Express + WebSocket server
- `server/src/encrypted-store.ts` - Encrypted order storage
- `server/src/fhe-coordinator.ts` - Bridge to coprocessor (gRPC)
- `server/src/settlement-client.ts` - On-chain settlement

### 3. FHE Coprocessor

**Location**: `fhe-dex/coprocessor/`

Responsibilities:
- Generate and manage FHE keys
- Perform matching on encrypted orders
- Generate ZK proofs of correct computation
- Serve gRPC API for server communication

Key Files:
- `coprocessor/src/encryption/keys.rs` - FHE key management (tfhe-rs)
- `coprocessor/src/encryption/order.rs` - Encrypted order structures
- `coprocessor/src/matching/batch.rs` - Batch matching algorithm
- `coprocessor/src/matching/comparators.rs` - FHE comparison operations
- `coprocessor/src/threshold/` - Threshold decryption protocol

### 4. Threshold Decryption Network

**Location**: `fhe-dex/coprocessor/src/threshold/`

Responsibilities:
- Distributed key generation (DKG)
- Partial decryption share computation
- Share combination via Lagrange interpolation
- Correctness proof generation

Key Files:
- `threshold/dkg.rs` - Distributed key generation protocol
- `threshold/decrypt.rs` - Threshold decryption and share combination
- `threshold/node.rs` - Individual node service

### 5. Solana Programs

**Location**: `fhe-dex/programs/`

#### fhe_orderbook

Manages the on-chain orderbook state:
- Register order commitments (not encrypted data)
- Verify ZK proofs of correct matching
- Track nullifiers for spent orders
- Store FHE network key metadata

Instructions:
- `initialize` - Create orderbook with threshold config
- `register_commitment` - Register new order commitment
- `execute_match` - Verify and execute a match
- `cancel_order` - Cancel pending order
- `update_network_key` - Rotate FHE keys

#### fhe_settlement

Handles atomic token swaps:
- Create settlement escrows
- Collect deposits from both parties
- Execute atomic swap when both deposit
- Refund on timeout or cancellation

Instructions:
- `create_settlement` - Create escrow for matched trade
- `sign_settlement` - Deposit tokens to escrow
- `execute_settlement` - Perform atomic swap
- `refund_settlement` - Refund after timeout
- `cancel_settlement` - Cancel before both deposit

## Data Flow

### Order Submission

```
1. Client generates order (side, price, amount, min_output)
2. Client fetches network FHE public key
3. Client encrypts order fields using FHE
4. Client computes commitment = SHA256(order_data)
5. Client submits (encrypted_order, commitment, metadata) to server
6. Server stores encrypted order, indexed by (input_mint, output_mint)
7. Server registers commitment on-chain
```

### Order Matching

```
1. Server collects orders for trading pair (base, quote)
2. Server sends encrypted orders to coprocessor via gRPC
3. Coprocessor performs batch matching on ciphertexts:
   - For each (bid, ask) pair:
     - Check prices_cross = bid.price >= ask.price
     - Calculate match_amount = min(bid.amount, ask.amount)
     - Check slippage constraints
     - Compute clearing_price = (bid.price + ask.price) / 2
4. Coprocessor returns encrypted match results
5. Server initiates threshold decryption
```

### Threshold Decryption

```
1. Server broadcasts decryption request to threshold nodes
2. Each node (3-of-5):
   - Computes partial share using local key share
   - Generates DLEQ proof of correct computation
   - Signs and returns share
3. Server collects >= 3 valid shares
4. Server combines shares via Lagrange interpolation
5. Server generates ZK proof of correct combination
6. Server has plaintext: (match_amount, clearing_price)
```

### Settlement

```
1. Server creates settlement on-chain with decrypted values:
   - match_id, user1, user2, amount1, amount2, clearing_price
2. User1 signs and deposits tokens to escrow
3. User2 signs and deposits tokens to escrow
4. Anyone can execute (atomic swap):
   - User1's tokens → User2
   - User2's tokens → User1
5. Commitments are nullified (marked as spent)
```

## FHE Operations

### Key Types

| Key | Purpose | Location |
|-----|---------|----------|
| Client Key | Decryption | Threshold nodes (split) |
| Server Key | Homomorphic operations | Coprocessor |
| Compact Public Key | Encryption | Clients |

### Supported Operations

| Operation | FHE Function | Use Case |
|-----------|--------------|----------|
| Comparison (>=) | `FheUint64::ge()` | Price crossing |
| Minimum | `FheUint64::min()` | Match amount |
| Maximum | `FheUint64::max()` | Unused currently |
| Addition | `FheUint64::add()` | Clearing price |
| Bit shift | `FheUint64 >> 1` | Division by 2 |
| Conditional | `FheBool::if_then_else()` | Zero on no-match |
| AND/OR/NOT | `FheBool` operators | Combined conditions |

### Performance Targets

| Operation | Target Latency |
|-----------|----------------|
| Single comparison | < 500ms |
| Single match (pair) | < 2s |
| Batch of 10 matches | < 15s |
| Key generation | < 30s |

## Security Considerations

### Threat Model

**Protected against:**
- Order information leakage (prices, amounts)
- Front-running by observers
- Server learning order contents
- Single node compromising privacy

**Not protected against:**
- Timing analysis (mitigated by batching)
- Traffic analysis (mitigated by Tor)
- 3+ threshold nodes colluding

### Mitigations

1. **Order Privacy**: FHE encryption with LWE security
2. **Matching Integrity**: ZK proofs verify computation
3. **Decryption Security**: 3-of-5 threshold prevents single-party access
4. **Settlement Atomicity**: On-chain escrow prevents partial fills
5. **Replay Prevention**: Nullifier set tracks spent commitments

## State Diagram

```
Order Lifecycle:

  ┌─────────────┐
  │   Created   │
  └──────┬──────┘
         │ submit
  ┌──────▼──────┐
  │   Pending   │◄───────────────────┐
  └──────┬──────┘                    │
         │ match found               │ no match
  ┌──────▼──────┐     ┌──────────────┘
  │   Matched   │     │
  └──────┬──────┘     │
         │ decrypt    │
  ┌──────▼──────┐     │
  │  Decrypted  │     │
  └──────┬──────┘     │
         │ settle     │
  ┌──────▼──────┐     │
  │   Settled   │     │
  └─────────────┘     │
                      │
  ┌─────────────┐     │
  │  Cancelled  │◄────┤ user cancel / timeout
  └─────────────┘     │
                      │
  ┌─────────────┐     │
  │   Expired   │◄────┘ expiration time
  └─────────────┘
```

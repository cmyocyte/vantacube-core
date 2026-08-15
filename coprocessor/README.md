# FHE Coprocessor

Off-chain FHE engine for the FHE DEX. Performs order matching on encrypted data using tfhe-rs.

## Overview

The coprocessor handles:
- FHE key generation and management
- Order encryption/decryption
- Encrypted order matching
- Threshold decryption coordination
- gRPC API for server communication

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                    FHE Coprocessor                       │
├─────────────────────────────────────────────────────────┤
│                                                         │
│  ┌─────────────┐     ┌─────────────┐     ┌───────────┐ │
│  │ gRPC Server │────►│  Matching   │────►│ Threshold │ │
│  │  (tonic)    │     │   Engine    │     │  Decrypt  │ │
│  └─────────────┘     └─────────────┘     └───────────┘ │
│         │                   │                   │       │
│         ▼                   ▼                   ▼       │
│  ┌─────────────────────────────────────────────────┐   │
│  │              tfhe-rs FHE Operations              │   │
│  │  • ClientKey • ServerKey • CompactPublicKey      │   │
│  │  • FheUint64 • FheBool • Comparisons             │   │
│  └─────────────────────────────────────────────────┘   │
│                                                         │
└─────────────────────────────────────────────────────────┘
```

## Modules

### encryption/

FHE key and order management.

- `keys.rs` - KeyManager for generating, loading, and serving FHE keys
- `order.rs` - PlaintextOrder, EncryptedOrder structures

### matching/

Encrypted order matching engine.

- `comparators.rs` - FHE comparison operations (ge, min, max, select)
- `batch.rs` - BatchMatcher for matching multiple orders
- `orderbook.rs` - EncryptedOrderbook for storing and matching orders

### threshold/

Threshold decryption protocol.

- `dkg.rs` - Distributed key generation
- `decrypt.rs` - Partial decryption and share combination
- `node.rs` - Individual threshold node service

### proofs/

ZK proof generation for FHE computations.

- `computation.rs` - Proof of correct FHE computation

## API

The coprocessor exposes a gRPC API defined in `proto/fhe_coprocessor.proto`:

```protobuf
service FheCoprocessor {
    rpc SubmitOrder(SubmitOrderRequest) returns (SubmitOrderResponse);
    rpc CancelOrder(CancelOrderRequest) returns (CancelOrderResponse);
    rpc RunMatching(RunMatchingRequest) returns (RunMatchingResponse);
    rpc RequestDecryption(DecryptionRequest) returns (DecryptionResponse);
    rpc GetPublicKey(GetPublicKeyRequest) returns (GetPublicKeyResponse);
    rpc GetEvaluationKey(GetEvaluationKeyRequest) returns (GetEvaluationKeyResponse);
    rpc HealthCheck(HealthCheckRequest) returns (HealthCheckResponse);
}
```

## Usage

### Build

```bash
cargo build --release
```

### Run

```bash
# Start gRPC server on port 50051
cargo run --release

# With custom port
cargo run --release -- --port 50052
```

### Test

```bash
# Run all tests (slow - FHE key generation)
cargo test --release

# Run specific module tests
cargo test --release encryption::
cargo test --release matching::
```

## Key Operations

### Key Generation

```rust
use fhe_dex_coprocessor::encryption::KeyManager;

let mut km = KeyManager::new()?;
km.generate_keys()?;  // Generates ClientKey, ServerKey, CompactPublicKey
km.set_server_key_global()?;  // Required before any FHE operations
```

### Order Encryption

```rust
use fhe_dex_coprocessor::encryption::{PlaintextOrder, OrderSide};

let order = PlaintextOrder::new(
    OrderSide::Buy,
    100,  // price
    50,   // amount
    45,   // min_output
    "SOL".to_string(),
    "USDC".to_string(),
    "owner_pubkey".to_string(),
    1704067200,  // expires_at
);

let public_key = km.get_public_key()?;
let encrypted = order.encrypt(&public_key)?;
```

### Order Matching

```rust
use fhe_dex_coprocessor::matching::BatchMatcher;

let matcher = BatchMatcher::new(100);  // max batch size

let (amount, price, valid) = BatchMatcher::match_pair(&bid, &ask);

// Decrypt results
let client_key = km.get_client_key()?;
let dec_amount: u64 = amount.decrypt(&client_key);
let dec_price: u64 = price.decrypt(&client_key);
let dec_valid: bool = valid.decrypt(&client_key);
```

## Performance

FHE operations are computationally expensive. Typical latencies:

| Operation | Latency |
|-----------|---------|
| Key generation | 10-30s |
| Encrypt order | 1-2s |
| Single comparison | 200-500ms |
| Single match (pair) | 1-2s |
| Batch of 10 matches | 10-15s |

### Optimization Tips

1. **Use release mode**: `cargo build --release`
2. **Enable native CPU features**: `RUSTFLAGS="-C target-cpu=native"`
3. **Cache keys**: Generate once, load from file
4. **Batch operations**: Match multiple orders in one call

## Dependencies

```toml
[dependencies]
tfhe = { version = "0.8", features = ["integer", "shortint", "x86_64-unix"] }
tokio = { version = "1", features = ["full"] }
tonic = "0.12"
prost = "0.13"
```

## Configuration

Environment variables:

```bash
RUST_LOG=info          # Logging level
FHE_PORT=50051         # gRPC server port
FHE_KEYS_PATH=./keys   # Key storage directory
```

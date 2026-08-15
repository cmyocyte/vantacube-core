/**
 * FHE DEX SDK Integration Tests
 *
 * These tests verify SDK functionality at different integration levels:
 * - Unit: Type exports, basic encryption logic
 * - Integration: Server communication (requires server)
 * - E2E: Full flow (requires all services)
 *
 * Run with: pnpm test tests/sdk.test.ts
 *
 * For full E2E tests with WASM encryption:
 * 1. Build WASM: cd tfhe-wasm && ./build.sh
 * 2. Start services: docker-compose up -d
 * 3. Run tests: pnpm test tests/sdk.test.ts
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { OrderSide, initializeWasm, isWasmAvailable, sha256, setEncryptionBackend, EncryptionBackend, encryptOrder, generateCommitment } from '@fhe-dex/sdk';

describe('FHE DEX SDK', () => {
  describe('Types', () => {
    it('should have correct OrderSide enum values', () => {
      expect(OrderSide.Buy).toBe(0);
      expect(OrderSide.Sell).toBe(1);
    });

    it('should export both OrderSide values', () => {
      expect(Object.keys(OrderSide)).toContain('Buy');
      expect(Object.keys(OrderSide)).toContain('Sell');
    });
  });

  describe('Cryptographic Primitives', () => {
    it('should compute SHA-256 correctly', async () => {
      const data = new Uint8Array([1, 2, 3, 4]);
      const hash = await sha256(data);
      expect(hash.length).toBe(32);
    });

    it('should produce known hash for empty input', async () => {
      const data = new Uint8Array([]);
      const hash = await sha256(data);
      // SHA-256 of empty string
      const expectedHex = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
      const actualHex = Array.from(hash)
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
      expect(actualHex).toBe(expectedHex);
    });
  });

  describe('Order Encryption (mock backend)', () => {
    beforeAll(() => {
      setEncryptionBackend(EncryptionBackend.MOCK);
    });

    it('should report WASM available in mock mode', () => {
      expect(isWasmAvailable()).toBe(true);
    });

    it('should encrypt order with mock backend', async () => {
      const networkKey = {
        epoch: 1,
        publicKey: new Uint8Array(256).fill(1),
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
      };

      const encrypted = await encryptOrder(
        {
          side: OrderSide.Buy,
          price: 100,
          amount: '1000000000',
          minOutput: '900000000',
          inputMint: 'mint1',
          outputMint: 'mint2',
        },
        networkKey
      );

      expect(encrypted.ciphertextList).toBeInstanceOf(Uint8Array);
      expect(encrypted.ciphertextList.length).toBe(25);
      expect(encrypted.commitmentNonce.length).toBe(32);
    });

    it('should generate valid commitment from encrypted order', async () => {
      const networkKey = {
        epoch: 1,
        publicKey: new Uint8Array(256).fill(1),
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
      };

      const encrypted = await encryptOrder(
        {
          side: OrderSide.Buy,
          price: 100,
          amount: '1000000000',
          minOutput: '900000000',
          inputMint: 'mint1',
          outputMint: 'mint2',
        },
        networkKey
      );

      const commitment = await generateCommitment(encrypted);
      expect(commitment.length).toBe(32);
    });
  });

  describe('Order Encryption (requires bfv-wasm)', () => {
    // These tests require bfv-wasm to be built
    // Skip in CI unless WASM is available

    it.skip('should initialize BFV WASM module', async () => {
      // await initializeBfvWasm(publicKeyBytes);
      // expect(isBfvAvailable()).toBe(true);
    });

    it.skip('should encrypt order with real BFV', async () => {
      // Requires bfv-wasm built + valid BFV public key from server
    });
  });

  describe('Client API (requires server)', () => {
    // These tests require the server to be running
    // Skip in CI unless server is available

    const SERVER_URL = process.env.FHE_DEX_SERVER_URL || 'http://localhost:3001';

    it.skip('should connect to server health endpoint', async () => {
      const response = await fetch(`${SERVER_URL}/health`);
      expect(response.ok).toBe(true);
    });

    it.skip('should fetch network key', async () => {
      // const client = new FheDexClient({ serverUrl: SERVER_URL });
      // const networkKey = await client.fetchNetworkKey();
      // expect(networkKey.epoch).toBeGreaterThan(0);
      // expect(networkKey.publicKey).toBeDefined();
    });

    it.skip('should fetch orderbook', async () => {
      // const client = new FheDexClient({ serverUrl: SERVER_URL });
      // const orderbook = await client.fetchOrderBook('mint1', 'mint2');
      // expect(Array.isArray(orderbook.bids)).toBe(true);
      // expect(Array.isArray(orderbook.asks)).toBe(true);
    });
  });
});

describe('Coprocessor Integration (requires coprocessor)', () => {
  // These tests require the coprocessor gRPC server

  it.skip('should receive encrypted orders via gRPC', async () => {
    // Requires coprocessor running on localhost:50051
  });

  it.skip('should match orders on encrypted ciphertexts', async () => {
    // Requires FHE key setup and matching logic
  });

  it.skip('should perform threshold decryption', async () => {
    // Requires multiple threshold nodes (3-of-5)
  });
});

describe('Settlement Integration (requires Solana)', () => {
  // These tests require Solana localnet or devnet

  it.skip('should create settlement escrow from match', async () => {
    // Requires settlement program deployed
  });

  it.skip('should execute atomic swap on settlement', async () => {
    // Requires both users to sign
  });

  it.skip('should refund on settlement timeout', async () => {
    // Requires timeout scenario
  });
});

describe('End-to-End Flow', () => {
  it.skip('should complete full private swap', async () => {
    /**
     * Full E2E test flow:
     *
     * 1. Initialize WASM encryption
     * 2. Fetch network FHE key
     * 3. User A encrypts buy order (e.g., buy 1 SOL at 180 USDC)
     * 4. User B encrypts sell order (e.g., sell 1 SOL at 175 USDC)
     * 5. Both orders submitted to server
     * 6. Server forwards to coprocessor
     * 7. Coprocessor performs FHE matching (bid >= ask? amount overlap?)
     * 8. Match found - threshold decryption reveals clearing price & amount
     * 9. Settlement created on-chain with escrow
     * 10. Both users sign settlement transaction
     * 11. Atomic swap executes
     * 12. Verify: User A has SOL, User B has USDC
     *
     * Expected time: ~5-10s for encryption, ~2s for matching, ~1s for settlement
     */
  });

  it.skip('should handle partial fills correctly', async () => {
    /**
     * Test partial fill scenario:
     *
     * 1. User A: buy 10 SOL
     * 2. User B: sell 3 SOL
     * 3. Match should execute for 3 SOL
     * 4. User A's remaining 7 SOL order stays in pool
     */
  });

  it.skip('should distribute MEV surplus to users', async () => {
    /**
     * Test MEV distribution:
     *
     * 1. Two orders match with price improvement
     * 2. Verify surplus calculated correctly
     * 3. Check 60% goes to users, 25% to stakers, etc.
     */
  });
});

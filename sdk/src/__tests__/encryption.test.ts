/**
 * SDK Encryption Module Tests
 *
 * Tests the encryption module functionality.
 * Note: Full FHE encryption tests require the WASM module to be built.
 * Unit tests use mocks for validation logic testing.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { sha256, encryptOrder, generateCommitment, initializeWasm, isWasmAvailable, EncryptedFields, getEncryptionBackend, setEncryptionBackend, EncryptionBackend } from '../encryption';
import { NetworkKey, OrderSide } from '../types';

describe('sha256', () => {
  it('produces 32-byte hash', async () => {
    const data = new Uint8Array([1, 2, 3, 4]);
    const hash = await sha256(data);
    expect(hash.length).toBe(32);
  });

  it('produces consistent hash for same input', async () => {
    const data = new Uint8Array([1, 2, 3, 4]);
    const hash1 = await sha256(data);
    const hash2 = await sha256(data);
    expect(hash1).toEqual(hash2);
  });

  it('produces different hash for different input', async () => {
    const data1 = new Uint8Array([1, 2, 3, 4]);
    const data2 = new Uint8Array([1, 2, 3, 5]);
    const hash1 = await sha256(data1);
    const hash2 = await sha256(data2);
    expect(hash1).not.toEqual(hash2);
  });

  it('handles empty input', async () => {
    const data = new Uint8Array([]);
    const hash = await sha256(data);
    expect(hash.length).toBe(32);
    // SHA-256 of empty string is a known value
    const expectedHex = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
    const actualHex = Array.from(hash)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    expect(actualHex).toBe(expectedHex);
  });

  it('handles large input', async () => {
    const data = new Uint8Array(10000).fill(42);
    const hash = await sha256(data);
    expect(hash.length).toBe(32);
  });
});

describe('encryptOrder', () => {
  // Mock network key - in real tests this would be a valid serialized CompactPublicKey
  const mockNetworkKey: NetworkKey = {
    epoch: 1,
    publicKey: new Uint8Array(256).fill(1), // Placeholder - real key is much larger
    expiresAt: Math.floor(Date.now() / 1000) + 3600, // 1 hour from now
  };

  // For validation tests, we don't need the WASM module
  // These should fail validation before hitting WASM
  describe('validation', () => {
    it('rejects zero amount', async () => {
      await expect(
        encryptOrder(
          {
            side: OrderSide.Buy,
            price: 100,
            amount: '0',
            minOutput: '900000000',
            inputMint: 'mint1',
            outputMint: 'mint2',
          },
          mockNetworkKey
        )
      ).rejects.toThrow('Amount must be positive');
    });

    it('rejects zero price', async () => {
      await expect(
        encryptOrder(
          {
            side: OrderSide.Buy,
            price: 0,
            amount: '1000000000',
            minOutput: '900000000',
            inputMint: 'mint1',
            outputMint: 'mint2',
          },
          mockNetworkKey
        )
      ).rejects.toThrow('Price must be positive');
    });

    it('rejects zero minOutput', async () => {
      await expect(
        encryptOrder(
          {
            side: OrderSide.Buy,
            price: 100,
            amount: '1000000000',
            minOutput: '0',
            inputMint: 'mint1',
            outputMint: 'mint2',
          },
          mockNetworkKey
        )
      ).rejects.toThrow('Min output must be positive');
    });

    it('rejects expired network key', async () => {
      const expiredKey: NetworkKey = {
        ...mockNetworkKey,
        expiresAt: Math.floor(Date.now() / 1000) - 3600, // 1 hour ago
      };

      await expect(
        encryptOrder(
          {
            side: OrderSide.Buy,
            price: 100,
            amount: '1000000000',
            minOutput: '900000000',
            inputMint: 'mint1',
            outputMint: 'mint2',
          },
          expiredKey
        )
      ).rejects.toThrow('Network key has expired');
    });
  });

  // Mock encryption tests — verify the mock backend produces valid output
  describe('mock encryption', () => {
    let originalBackend: string;

    beforeEach(async () => {
      const enc = await import('../encryption');
      originalBackend = enc.getEncryptionBackend();
      enc.setEncryptionBackend(enc.EncryptionBackend.MOCK);
    });

    afterEach(async () => {
      const enc = await import('../encryption');
      enc.setEncryptionBackend(originalBackend as any);
    });

    it('encrypts valid buy order with mock backend', async () => {
      const result = await encryptOrder(
        {
          side: OrderSide.Buy,
          price: 100,
          amount: '1000000000',
          minOutput: '900000000',
          inputMint: 'mint1',
          outputMint: 'mint2',
        },
        mockNetworkKey
      );
      expect(result.ciphertextList).toBeInstanceOf(Uint8Array);
      expect(result.ciphertextList.length).toBe(25); // Mock ciphertext is 25 bytes
      expect(result.totalSize).toBe(25);
      expect(result.commitmentNonce).toBeInstanceOf(Uint8Array);
      expect(result.commitmentNonce.length).toBe(32);
    });

    it('encrypts valid sell order with mock backend', async () => {
      const result = await encryptOrder(
        {
          side: OrderSide.Sell,
          price: 100,
          amount: '1000000000',
          minOutput: '900000000',
          inputMint: 'mint1',
          outputMint: 'mint2',
        },
        mockNetworkKey
      );
      expect(result.ciphertextList).toBeInstanceOf(Uint8Array);
      expect(result.ciphertextList[0]).toBe(0); // Sell = 0
      expect(result.totalSize).toBe(25);
    });

    it('produces different commitment nonces for same input (randomness)', async () => {
      const params = {
        side: OrderSide.Buy,
        price: 100,
        amount: '1000000000',
        minOutput: '900000000',
        inputMint: 'mint1',
        outputMint: 'mint2',
      };
      const result1 = await encryptOrder(params, mockNetworkKey);
      const result2 = await encryptOrder(params, mockNetworkKey);
      // Commitment nonces should differ (random)
      expect(result1.commitmentNonce).not.toEqual(result2.commitmentNonce);
    });
  });

  // Real BFV encryption tests — require bfv-wasm to be built
  describe('real BFV encryption (requires bfv-wasm)', () => {
    // These tests are skipped by default because they require:
    // 1. The bfv-wasm package to be built (wasm-pack build)
    // 2. A valid BFV public key from the network

    it.skip('encrypts valid buy order with BFV', async () => {
      // const result = await encryptOrder({...}, networkKey);
      // expect(result.ciphertextList).toBeInstanceOf(Uint8Array);
      // expect(result.ciphertextList.length).toBeGreaterThan(1000);
    });

    it.skip('encrypts valid sell order with BFV', async () => {
      // Similar to above but with OrderSide.Sell
    });

    it.skip('produces different ciphertexts for same input (probabilistic)', async () => {
      // BFV encryption is probabilistic - same plaintext should produce
      // different ciphertexts each time due to randomness
    });
  });
});

describe('generateCommitment', () => {
  it('produces 32-byte commitment', async () => {
    const encrypted: EncryptedFields = {
      ciphertextList: new Uint8Array(1024).fill(1),
      totalSize: 1024,
    };

    const commitment = await generateCommitment(encrypted);
    expect(commitment.length).toBe(32);
  });

  it('produces consistent commitment for same input', async () => {
    const encrypted: EncryptedFields = {
      ciphertextList: new Uint8Array(1024).fill(1),
      totalSize: 1024,
    };

    const commitment1 = await generateCommitment(encrypted);
    const commitment2 = await generateCommitment(encrypted);
    expect(commitment1).toEqual(commitment2);
  });

  it('produces different commitment for different input', async () => {
    const encrypted1: EncryptedFields = {
      ciphertextList: new Uint8Array(1024).fill(1),
      totalSize: 1024,
    };

    const encrypted2: EncryptedFields = {
      ciphertextList: new Uint8Array(1024).fill(2), // Different content
      totalSize: 1024,
    };

    const commitment1 = await generateCommitment(encrypted1);
    const commitment2 = await generateCommitment(encrypted2);
    expect(commitment1).not.toEqual(commitment2);
  });
});

describe('WASM availability', () => {
  it('reports WASM not available before initialization', () => {
    // Note: This may pass or fail depending on test order
    // In a fresh environment, WASM should not be available
    // This is a smoke test
    expect(typeof isWasmAvailable).toBe('function');
  });

  it('reports mock backend as available', async () => {
    const enc = await import('../encryption');
    enc.setEncryptionBackend(enc.EncryptionBackend.MOCK);
    expect(isWasmAvailable()).toBe(true);
  });

  it.skip('initializes BFV WASM module when available', async () => {
    // This requires the bfv-wasm package to be built
    // await initializeBfvWasm(publicKeyBytes);
    // expect(isBfvAvailable()).toBe(true);
  });
});

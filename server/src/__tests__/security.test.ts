/**
 * Security Module Tests
 *
 * Tests for input validation, EVM signature verification, and rate limiting.
 * Uses EVM (EIP-191 personal_sign) signature verification.
 */

import { describe, it, expect } from 'vitest';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import type { Hex } from 'viem';
import {
  validateOrderSubmission,
  validateOrderCancellation,
  validateSettlementSigned,
  validateCiphertextFormat,
  verifyOrderSignature,
  verifyCancelSignature,
  verifyEvmSignature,
} from '../security.js';

// Helper: generate a random EVM wallet
function randomWallet() {
  const privateKey = generatePrivateKey();
  const account = privateKeyToAccount(privateKey);
  return { account, address: account.address };
}

describe('Security Module', () => {
  describe('validateOrderSubmission', () => {
    const validSubmission = {
      ciphertextList: Buffer.from('test-ciphertext').toString('base64'),
      ciphertextSize: 256,
      inputMint: '0x1111111111111111111111111111111111111111',
      outputMint: '0x2222222222222222222222222222222222222222',
      owner: '0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266',
      commitment: '0'.repeat(64),
      signature: '0x' + 'ab'.repeat(65), // 130 hex chars = 65 bytes EVM sig
      nonce: 12345,
      expiresAt: Date.now() + 60000,
    };

    it('should accept valid order submission', () => {
      const result = validateOrderSubmission(validSubmission);
      expect(result.success).toBe(true);
    });

    it('should reject zero ciphertextSize', () => {
      const result = validateOrderSubmission({
        ...validSubmission,
        ciphertextSize: 0,
      });
      expect(result.success).toBe(false);
    });

    it('should reject negative ciphertextSize', () => {
      const result = validateOrderSubmission({
        ...validSubmission,
        ciphertextSize: -100,
      });
      expect(result.success).toBe(false);
    });

    it('should reject invalid inputMint', () => {
      const result = validateOrderSubmission({
        ...validSubmission,
        inputMint: 'not-a-valid-address',
      });
      expect(result.success).toBe(false);
    });

    it('should reject invalid outputMint', () => {
      const result = validateOrderSubmission({
        ...validSubmission,
        outputMint: 'too-short',
      });
      expect(result.success).toBe(false);
    });

    it('should accept optional encryptionEpoch', () => {
      const result = validateOrderSubmission({
        ...validSubmission,
        encryptionEpoch: 5,
      });
      expect(result.success).toBe(true);
    });

    it('should accept optional commitmentProof', () => {
      const result = validateOrderSubmission({
        ...validSubmission,
        commitmentProof: 'some-proof-string',
      });
      expect(result.success).toBe(true);
    });
  });

  describe('validateOrderCancellation', () => {
    const validCancellation = {
      signature: '0x' + 'ab'.repeat(65),
      timestamp: Date.now(),
    };

    it('should accept valid cancellation', () => {
      const result = validateOrderCancellation(validCancellation);
      expect(result.success).toBe(true);
    });

    it('should reject missing signature', () => {
      const result = validateOrderCancellation({
        timestamp: Date.now(),
      });
      expect(result.success).toBe(false);
    });

    it('should reject missing timestamp', () => {
      const result = validateOrderCancellation({
        signature: '0x' + 'ab'.repeat(65),
      });
      expect(result.success).toBe(false);
    });
  });

  describe('validateCiphertextFormat', () => {
    function createMockCiphertext(size: number): Buffer {
      const buf = Buffer.alloc(size);
      for (let i = 0; i < size; i++) {
        buf[i] = (i * 17 + 31) % 256;
      }
      return buf;
    }

    it('should accept valid ciphertext', () => {
      const validCiphertext = createMockCiphertext(1024).toString('base64');
      const result = validateCiphertextFormat(validCiphertext, 1024);
      expect(result.valid).toBe(true);
    });

    it('should reject size mismatch', () => {
      const ciphertext = createMockCiphertext(100).toString('base64');
      const result = validateCiphertextFormat(ciphertext, 500);
      expect(result.valid).toBe(false);
      if (!result.valid) {
        expect(result.error).toContain('mismatch');
      }
    });

    it('should reject ciphertext that is too large', () => {
      const largeCiphertext = createMockCiphertext(11 * 1024 * 1024).toString('base64');
      const result = validateCiphertextFormat(largeCiphertext, 11 * 1024 * 1024);
      expect(result.valid).toBe(false);
      if (!result.valid) {
        expect(result.error).toContain('too large');
      }
    });

    it('should reject ciphertext that is too small', () => {
      const smallCiphertext = createMockCiphertext(16).toString('base64');
      const result = validateCiphertextFormat(smallCiphertext, 16);
      expect(result.valid).toBe(false);
      if (!result.valid) {
        expect(result.error).toContain('too small');
      }
    });
  });

  describe('verifyEvmSignature (EIP-191)', () => {
    it('should verify valid EIP-191 signature', async () => {
      const { account, address } = randomWallet();
      const message = 'Hello, Nexus!';
      const signature = await account.signMessage({ message });

      const result = await verifyEvmSignature(message, signature, address);
      expect(result).toBe(true);
    });

    it('should reject signature from different wallet', async () => {
      const wallet1 = randomWallet();
      const wallet2 = randomWallet();
      const message = 'Hello, Nexus!';
      const signature = await wallet1.account.signMessage({ message });

      const result = await verifyEvmSignature(message, signature, wallet2.address);
      expect(result).toBe(false);
    });

    it('should reject signature for different message', async () => {
      const { account, address } = randomWallet();
      const signature = await account.signMessage({ message: 'Message A' });

      const result = await verifyEvmSignature('Message B', signature, address);
      expect(result).toBe(false);
    });

    it('should handle invalid signature gracefully', async () => {
      const { address } = randomWallet();
      const result = await verifyEvmSignature('test', '0xdeadbeef' as Hex, address);
      expect(result).toBe(false);
    });
  });

  describe('verifyOrderSignature', () => {
    const testNonce = 99999;
    const testExpiresAt = 1700000000000;

    it('should verify valid order signature', async () => {
      const { account, address } = randomWallet();
      const commitment = Buffer.alloc(32, 1);
      const commitmentHex = commitment.toString('hex');
      const message = `Nexus Privacy Layer Order\nCommitment: ${commitmentHex}\nNonce: ${testNonce}\nExpires: ${testExpiresAt}`;

      const signature = await account.signMessage({ message });

      const result = await verifyOrderSignature(
        commitment,
        signature,
        address,
        testNonce,
        testExpiresAt
      );
      expect(result).toBe(true);
    });

    it('should reject signature from different wallet', async () => {
      const wallet1 = randomWallet();
      const wallet2 = randomWallet();
      const commitment = Buffer.alloc(32, 1);
      const commitmentHex = commitment.toString('hex');
      const message = `Nexus Privacy Layer Order\nCommitment: ${commitmentHex}\nNonce: ${testNonce}\nExpires: ${testExpiresAt}`;

      const signature = await wallet1.account.signMessage({ message });

      const result = await verifyOrderSignature(
        commitment,
        signature,
        wallet2.address,
        testNonce,
        testExpiresAt
      );
      expect(result).toBe(false);
    });

    it('should reject signature for wrong commitment', async () => {
      const { account, address } = randomWallet();
      const commitment1 = Buffer.alloc(32, 1);
      const commitment2 = Buffer.alloc(32, 2);

      const commitmentHex = commitment1.toString('hex');
      const message = `Nexus Privacy Layer Order\nCommitment: ${commitmentHex}\nNonce: ${testNonce}\nExpires: ${testExpiresAt}`;
      const signature = await account.signMessage({ message });

      const result = await verifyOrderSignature(
        commitment2,
        signature,
        address,
        testNonce,
        testExpiresAt
      );
      expect(result).toBe(false);
    });

    it('should reject signature with wrong nonce (C18 binding)', async () => {
      const { account, address } = randomWallet();
      const commitment = Buffer.alloc(32, 1);
      const commitmentHex = commitment.toString('hex');
      const message = `Nexus Privacy Layer Order\nCommitment: ${commitmentHex}\nNonce: ${testNonce}\nExpires: ${testExpiresAt}`;

      const signature = await account.signMessage({ message });

      const result = await verifyOrderSignature(
        commitment,
        signature,
        address,
        testNonce + 1,
        testExpiresAt
      );
      expect(result).toBe(false);
    });

    it('should reject non-EVM address', async () => {
      const commitment = Buffer.alloc(32, 1);
      const result = await verifyOrderSignature(
        commitment,
        '0x' + 'ab'.repeat(65),
        'not-an-evm-address',
        testNonce,
        testExpiresAt
      );
      expect(result).toBe(false);
    });
  });

  describe('verifyCancelSignature', () => {
    it('should verify valid cancel signature', async () => {
      const { account, address } = randomWallet();
      const orderId = 'test-order-123';
      const timestamp = Date.now();
      const message = `Cancel order: ${orderId}`;
      const signature = await account.signMessage({ message });

      const result = await verifyCancelSignature(orderId, timestamp, signature, address);
      expect(result).toBe(true);
    });

    it('should reject cancel signature with wrong orderId', async () => {
      const { account, address } = randomWallet();
      const orderId = 'test-order-123';
      const timestamp = Date.now();
      const message = `Cancel order: ${orderId}`;
      const signature = await account.signMessage({ message });

      const result = await verifyCancelSignature('wrong-order', timestamp, signature, address);
      expect(result).toBe(false);
    });

    it('should reject cancel signature with expired timestamp', async () => {
      const { account, address } = randomWallet();
      const orderId = 'test-order-123';
      const oldTimestamp = Date.now() - 10 * 60 * 1000; // 10 min ago (>5 min window)
      const message = `Cancel order: ${orderId}`;
      const signature = await account.signMessage({ message });

      const result = await verifyCancelSignature(orderId, oldTimestamp, signature, address);
      expect(result).toBe(false);
    });
  });

  describe('validateSettlementSigned', () => {
    it('should accept valid settlement signed message', () => {
      const result = validateSettlementSigned({
        matchId: 'abc123',
        signature: '0x' + 'ab'.repeat(65),
      });
      expect(result.success).toBe(true);
    });

    it('should reject missing matchId', () => {
      const result = validateSettlementSigned({
        signature: '0x' + 'ab'.repeat(65),
      });
      expect(result.success).toBe(false);
    });

    it('should reject missing signature', () => {
      const result = validateSettlementSigned({
        matchId: 'abc123',
      });
      expect(result.success).toBe(false);
    });
  });
});

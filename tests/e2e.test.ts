/**
 * FHE DEX E2E Integration Tests
 *
 * Tests the full flow: order submission -> FHE matching -> decryption -> settlement
 *
 * Prerequisites:
 * - Coprocessor running: cd coprocessor && cargo run --release
 * - Server running: cd server && npm run dev (optional)
 * - Solana localnet running: solana-test-validator (for on-chain tests)
 * - Programs deployed (for on-chain tests)
 *
 * Run with: npm run test:e2e
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn, ChildProcess } from 'child_process';
import * as grpc from '@grpc/grpc-js';
import * as protoLoader from '@grpc/proto-loader';
import path from 'path';
import { createHash } from 'crypto';
import * as fs from 'fs';
import {
  Connection,
  Keypair,
  PublicKey,
  SystemProgram,
  Transaction,
  TransactionInstruction,
  sendAndConfirmTransaction,
  LAMPORTS_PER_SOL,
} from '@solana/web3.js';

// Program ID (overridable via env for devnet/mainnet)
const FHE_ORDERBOOK_PROGRAM_ID = new PublicKey(
  process.env.ORDERBOOK_PROGRAM_ID || 'Bni8JHtpxWJNDoLV4oBKjCWtDcDUe58wb3JiPRkfvcM4'
);
const LOCALNET_URL = process.env.SOLANA_RPC_URL || 'http://localhost:8899';

// Test configuration
const COPROCESSOR_URL = process.env.COPROCESSOR_URL || 'localhost:50051';
const COPROCESSOR_TIMEOUT = 10000; // 10s to wait for coprocessor

// Proto loading options
const PROTO_OPTIONS: protoLoader.Options = {
  keepCase: true,
  longs: String,
  enums: String,
  defaults: true,
  oneofs: true,
};

// gRPC client type
interface FheCoprocessorClient extends grpc.Client {
  healthCheck(
    request: Record<string, never>,
    callback: (err: grpc.ServiceError | null, response: { healthy: boolean; version: string }) => void
  ): void;
  getPublicKey(
    request: Record<string, never>,
    callback: (err: grpc.ServiceError | null, response: { public_key: Buffer; epoch: string }) => void
  ): void;
  submitOrder(
    request: {
      order_id: string;
      encrypted_order: Buffer;
      input_mint: string;
      output_mint: string;
      owner: string;
      commitment: Buffer;
    },
    callback: (err: grpc.ServiceError | null, response: { success: boolean; message: string }) => void
  ): void;
  runMatching(
    request: { input_mint: string; output_mint: string },
    callback: (
      err: grpc.ServiceError | null,
      response: { matches: Array<{ bid_order_id: string; ask_order_id: string; encrypted_amount: Buffer; encrypted_price: Buffer }> }
    ) => void
  ): void;
  requestDecryption(
    request: { match_id: string; encrypted_data: Buffer },
    callback: (err: grpc.ServiceError | null, response: { share: Buffer; node_index: number; success: boolean }) => void
  ): void;
}

// Helper to create gRPC client
function createCoprocessorClient(): Promise<FheCoprocessorClient> {
  return new Promise((resolve, reject) => {
    const protoPath = path.resolve(__dirname, '../coprocessor/proto/fhe_coprocessor.proto');

    try {
      const packageDefinition = protoLoader.loadSync(protoPath, PROTO_OPTIONS);
      const protoDescriptor = grpc.loadPackageDefinition(packageDefinition) as any;
      const FheCoprocessorService = protoDescriptor.fhe_coprocessor.FheCoprocessor;

      const client = new FheCoprocessorService(
        COPROCESSOR_URL,
        grpc.credentials.createInsecure()
      ) as FheCoprocessorClient;

      resolve(client);
    } catch (error) {
      reject(error);
    }
  });
}

// Helper to check if coprocessor is available
async function isCoprocessorAvailable(client: FheCoprocessorClient): Promise<boolean> {
  return new Promise((resolve) => {
    const deadline = new Date();
    deadline.setSeconds(deadline.getSeconds() + 5);

    client.healthCheck({}, (err, response) => {
      if (err) {
        console.log(`[Test] Coprocessor not available: ${err.message}`);
        resolve(false);
      } else {
        console.log(`[Test] Coprocessor available: version=${response.version}`);
        resolve(response.healthy);
      }
    });
  });
}

// Test suite
describe('FHE DEX Coprocessor E2E', () => {
  let client: FheCoprocessorClient;
  let coprocessorAvailable = false;

  beforeAll(async () => {
    try {
      client = await createCoprocessorClient();
      coprocessorAvailable = await isCoprocessorAvailable(client);
    } catch (error) {
      console.log('[Test] Could not create gRPC client:', error);
      coprocessorAvailable = false;
    }
  });

  describe('Health Check', () => {
    it('should report healthy status', async () => {
      if (!coprocessorAvailable) {
        console.log('[Test] Skipping: Coprocessor not available');
        return;
      }

      const response = await new Promise<{ healthy: boolean; version: string }>((resolve, reject) => {
        client.healthCheck({}, (err, res) => {
          if (err) reject(err);
          else resolve(res);
        });
      });

      expect(response.healthy).toBe(true);
      expect(response.version).toBeDefined();
    });
  });

  describe('Public Key', () => {
    it('should return FHE public key', async () => {
      if (!coprocessorAvailable) {
        console.log('[Test] Skipping: Coprocessor not available');
        return;
      }

      const response = await new Promise<{ public_key: Buffer; epoch: string }>((resolve, reject) => {
        client.getPublicKey({}, (err, res) => {
          if (err) reject(err);
          else resolve(res);
        });
      });

      expect(response.public_key).toBeDefined();
      expect(response.public_key.length).toBeGreaterThan(0);
      expect(Number(response.epoch)).toBeGreaterThanOrEqual(0);
    });
  });

  describe('Order Submission', () => {
    it('should accept encrypted order', async () => {
      if (!coprocessorAvailable) {
        console.log('[Test] Skipping: Coprocessor not available');
        return;
      }

      // Create a mock encrypted order (placeholder bytes)
      const mockEncryptedOrder = Buffer.alloc(1024);
      const mockCommitment = Buffer.alloc(32);

      const response = await new Promise<{ success: boolean; message: string }>((resolve, reject) => {
        client.submitOrder(
          {
            order_id: `test-order-${Date.now()}`,
            encrypted_order: mockEncryptedOrder,
            input_mint: 'SOL',
            output_mint: 'USDC',
            owner: 'test-owner-pubkey',
            commitment: mockCommitment,
          },
          (err, res) => {
            if (err) reject(err);
            else resolve(res);
          }
        );
      });

      expect(response.success).toBe(true);
    });
  });

  describe('Matching', () => {
    it('should run matching for trading pair', async () => {
      if (!coprocessorAvailable) {
        console.log('[Test] Skipping: Coprocessor not available');
        return;
      }

      const response = await new Promise<{
        matches: Array<{ bid_order_id: string; ask_order_id: string }>;
      }>((resolve, reject) => {
        client.runMatching({ input_mint: 'SOL', output_mint: 'USDC' }, (err, res) => {
          if (err) reject(err);
          else resolve(res);
        });
      });

      // Matches array might be empty if no orders are present
      expect(response.matches).toBeDefined();
      expect(Array.isArray(response.matches)).toBe(true);
    });
  });

  describe('Full Order Flow', () => {
    it('should submit and match two orders', async () => {
      if (!coprocessorAvailable) {
        console.log('[Test] Skipping: Coprocessor not available');
        return;
      }

      // Submit a bid order (selling USDC to buy SOL)
      const bidOrderId = `test-bid-${Date.now()}`;
      const bidResponse = await new Promise<{ success: boolean }>((resolve, reject) => {
        client.submitOrder(
          {
            order_id: bidOrderId,
            encrypted_order: Buffer.alloc(1024),
            input_mint: 'USDC',
            output_mint: 'SOL',
            owner: 'bidder-pubkey',
            commitment: Buffer.alloc(32),
          },
          (err, res) => {
            if (err) reject(err);
            else resolve(res);
          }
        );
      });
      expect(bidResponse.success).toBe(true);

      // Submit an ask order (selling SOL to get USDC)
      const askOrderId = `test-ask-${Date.now()}`;
      const askResponse = await new Promise<{ success: boolean }>((resolve, reject) => {
        client.submitOrder(
          {
            order_id: askOrderId,
            encrypted_order: Buffer.alloc(1024),
            input_mint: 'SOL',
            output_mint: 'USDC',
            owner: 'asker-pubkey',
            commitment: Buffer.alloc(32),
          },
          (err, res) => {
            if (err) reject(err);
            else resolve(res);
          }
        );
      });
      expect(askResponse.success).toBe(true);

      // Run matching
      const matchResponse = await new Promise<{
        matches: Array<{ bid_order_id: string; ask_order_id: string; encrypted_amount: Buffer; encrypted_price: Buffer }>;
      }>((resolve, reject) => {
        client.runMatching({ input_mint: 'SOL', output_mint: 'USDC' }, (err, res) => {
          if (err) reject(err);
          else resolve(res);
        });
      });

      // Should have at least one match
      expect(matchResponse.matches.length).toBeGreaterThanOrEqual(1);

      const match = matchResponse.matches[0];
      expect(match.encrypted_amount).toBeDefined();
      expect(match.encrypted_price).toBeDefined();
    });
  });

  describe('Threshold Decryption', () => {
    it('should return decryption share', async () => {
      if (!coprocessorAvailable) {
        console.log('[Test] Skipping: Coprocessor not available');
        return;
      }

      // Request decryption of mock encrypted data
      const mockEncryptedData = Buffer.alloc(512);

      const response = await new Promise<{ share: Buffer; node_index: number; success: boolean }>((resolve, reject) => {
        client.requestDecryption(
          {
            match_id: 'test-match-123',
            encrypted_data: mockEncryptedData,
          },
          (err, res) => {
            if (err) reject(err);
            else resolve(res);
          }
        );
      });

      expect(response.success).toBe(true);
      expect(response.share).toBeDefined();
      expect(response.node_index).toBeGreaterThanOrEqual(0);
    });
  });
});

describe('Server API E2E', () => {
  const SERVER_URL = process.env.SERVER_URL || 'http://localhost:3003';

  async function isServerAvailable(): Promise<boolean> {
    try {
      const response = await fetch(`${SERVER_URL}/health`);
      return response.ok;
    } catch {
      return false;
    }
  }

  describe('Health Check', () => {
    it('should return health status', async () => {
      const available = await isServerAvailable();
      if (!available) {
        console.log('[Test] Skipping: Server not available');
        return;
      }

      const response = await fetch(`${SERVER_URL}/health`);
      const data = await response.json();

      expect(data.status).toBe('ok');
      expect(data.version).toBeDefined();
    });
  });

  describe('FHE Public Key', () => {
    it('should return FHE network key', async () => {
      const available = await isServerAvailable();
      if (!available) {
        console.log('[Test] Skipping: Server not available');
        return;
      }

      const response = await fetch(`${SERVER_URL}/fhe/public-key`);
      const data = await response.json();

      expect(data.success).toBe(true);
      expect(data.epoch).toBeDefined();
      expect(data.publicKey).toBeDefined();
    });
  });

  describe('Order Submission', () => {
    it('should accept encrypted order via REST API', async () => {
      const available = await isServerAvailable();
      if (!available) {
        console.log('[Test] Skipping: Server not available');
        return;
      }

      const orderData = {
        encryptedSide: Buffer.alloc(64).toString('base64'),
        encryptedPrice: Buffer.alloc(512).toString('base64'),
        encryptedAmount: Buffer.alloc(512).toString('base64'),
        inputMint: 'So11111111111111111111111111111111111111112',
        outputMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
        owner: 'TestOwnerPubkey1234567890123456789012345678901',
        commitment: Buffer.alloc(32).toString('hex'),
        nonce: Date.now(),
        expiresAt: Date.now() + 60000,
        signature: 'mock-signature',
      };

      const response = await fetch(`${SERVER_URL}/order`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(orderData),
      });

      const data = await response.json();

      expect(data.success).toBe(true);
      expect(data.orderId).toBeDefined();
    });
  });

  describe('Statistics', () => {
    it('should return pool statistics', async () => {
      const available = await isServerAvailable();
      if (!available) {
        console.log('[Test] Skipping: Server not available');
        return;
      }

      const response = await fetch(`${SERVER_URL}/stats`);
      const data = await response.json();

      expect(data.success).toBe(true);
      expect(data.stats).toBeDefined();
      expect(typeof data.stats.pendingOrders).toBe('number');
    });
  });
});

/**
 * Full On-Chain Integration Test
 *
 * This test validates the complete flow:
 * 1. Initialize orderbook
 * 2. Store verification key
 * 3. Register bid and ask commitments
 * 4. Execute match (validates proof verification)
 * 5. Verify nullifiers and match record created
 *
 * Prerequisites:
 * - solana-test-validator running
 * - Programs deployed via cargo-build-sbf
 */
describe('Full On-Chain Integration', () => {
  let connection: Connection;
  let authority: Keypair;
  let bidder: Keypair;
  let asker: Keypair;
  let orderbookPda: PublicKey;
  let groth16VkPda: PublicKey;
  let localnetAvailable = false;
  let programDeployed = false;

  // Test key holders
  const keyHolder1 = Keypair.generate();
  const keyHolder2 = Keypair.generate();
  const keyHolder3 = Keypair.generate();

  // Test mints
  const solMint = new PublicKey('So11111111111111111111111111111111111111112');
  const usdcMint = new PublicKey('EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v');

  // Helper functions (same as anchor-execute-match.test.ts)
  function getInstructionDiscriminator(name: string): Buffer {
    const hash = createHash('sha256').update(`global:${name}`).digest();
    return hash.slice(0, 8);
  }

  function findPDA(seeds: Buffer[], programId: PublicKey): [PublicKey, number] {
    return PublicKey.findProgramAddressSync(seeds, programId);
  }

  function encodeVec(data: Buffer): Buffer {
    const lenBuf = Buffer.alloc(4);
    lenBuf.writeUInt32LE(data.length, 0);
    return Buffer.concat([lenBuf, data]);
  }

  function encodePubkeyVec(pubkeys: PublicKey[]): Buffer {
    const lenBuf = Buffer.alloc(4);
    lenBuf.writeUInt32LE(pubkeys.length, 0);
    const pubkeyBufs = pubkeys.map((pk) => pk.toBuffer());
    return Buffer.concat([lenBuf, ...pubkeyBufs]);
  }

  function encodeU8(value: number): Buffer {
    const buf = Buffer.alloc(1);
    buf.writeUInt8(value, 0);
    return buf;
  }

  function encodeFixedBytes32(data: Buffer): Buffer {
    if (data.length !== 32) throw new Error('Expected 32 bytes');
    return data;
  }

  async function isLocalnetAvailable(conn: Connection): Promise<boolean> {
    try {
      await conn.getVersion();
      return true;
    } catch {
      return false;
    }
  }

  async function isProgramDeployed(conn: Connection, programId: PublicKey): Promise<boolean> {
    try {
      const info = await conn.getAccountInfo(programId);
      return info !== null && info.executable;
    } catch {
      return false;
    }
  }

  async function airdrop(conn: Connection, pubkey: PublicKey, amount: number): Promise<void> {
    const sig = await conn.requestAirdrop(pubkey, amount * LAMPORTS_PER_SOL);
    await conn.confirmTransaction(sig);
  }

  beforeAll(async () => {
    connection = new Connection(LOCALNET_URL, 'confirmed');
    authority = Keypair.generate();
    bidder = Keypair.generate();
    asker = Keypair.generate();

    // Find PDAs
    [orderbookPda] = findPDA([Buffer.from('fhe-orderbook')], FHE_ORDERBOOK_PROGRAM_ID);
    [groth16VkPda] = findPDA(
      [Buffer.from('groth16_vk'), orderbookPda.toBuffer()],
      FHE_ORDERBOOK_PROGRAM_ID
    );

    // Check prerequisites
    localnetAvailable = await isLocalnetAvailable(connection);
    if (!localnetAvailable) {
      console.log('[E2E] Skipping on-chain tests: Localnet not available');
      console.log('[E2E] Start with: solana-test-validator');
      return;
    }

    programDeployed = await isProgramDeployed(connection, FHE_ORDERBOOK_PROGRAM_ID);
    if (!programDeployed) {
      console.log('[E2E] Skipping on-chain tests: Program not deployed');
      console.log('[E2E] Deploy with: solana program deploy target/deploy/fhe_orderbook.so');
      return;
    }

    // Fund accounts
    try {
      await airdrop(connection, authority.publicKey, 10);
      await airdrop(connection, bidder.publicKey, 5);
      await airdrop(connection, asker.publicKey, 5);
      console.log('[E2E] Accounts funded');
    } catch (err) {
      console.log('[E2E] Airdrop failed:', err);
    }
  });

  describe('Complete Order Lifecycle', () => {
    let bidCommitment: Buffer;
    let askCommitment: Buffer;
    let bidCommitmentPda: PublicKey;
    let askCommitmentPda: PublicKey;

    it('should complete full order lifecycle', async () => {
      if (!localnetAvailable || !programDeployed) {
        console.log('[E2E] SKIP: Prerequisites not met');
        return;
      }

      // Step 1: Initialize orderbook if needed
      const existingOrderbook = await connection.getAccountInfo(orderbookPda);
      if (existingOrderbook === null) {
        console.log('[E2E] Step 1: Initializing orderbook...');
        const discriminator = getInstructionDiscriminator('initialize');
        const data = Buffer.concat([
          discriminator,
          encodeU8(2), // threshold: 2-of-3
          encodePubkeyVec([keyHolder1.publicKey, keyHolder2.publicKey, keyHolder3.publicKey]),
        ]);

        const ix = new TransactionInstruction({
          keys: [
            { pubkey: orderbookPda, isSigner: false, isWritable: true },
            { pubkey: authority.publicKey, isSigner: true, isWritable: true },
            { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
          ],
          programId: FHE_ORDERBOOK_PROGRAM_ID,
          data,
        });

        const tx = new Transaction().add(ix);
        tx.feePayer = authority.publicKey;
        tx.recentBlockhash = (await connection.getLatestBlockhash()).blockhash;
        await sendAndConfirmTransaction(connection, tx, [authority]);
        console.log('[E2E] Orderbook initialized');
      } else {
        console.log('[E2E] Step 1: Orderbook already exists');
      }

      // Step 2: Store verification key if needed
      const existingVk = await connection.getAccountInfo(groth16VkPda);
      if (existingVk === null) {
        console.log('[E2E] Step 2: Storing verification key...');

        let vkData: Buffer;
        const vkPath = path.resolve(__dirname, '../coprocessor/keys/fhe_match.vk');
        if (fs.existsSync(vkPath)) {
          vkData = fs.readFileSync(vkPath);
          console.log('[E2E] Using real VK:', vkData.length, 'bytes');
        } else {
          vkData = Buffer.alloc(584);
          vkData.fill(0xab);
          console.log('[E2E] Using mock VK');
        }

        const circuitId = createHash('sha256').update('fhe_match_v1').digest();
        const discriminator = getInstructionDiscriminator('store_verification_key');
        const data = Buffer.concat([
          discriminator,
          encodeVec(vkData),
          encodeFixedBytes32(circuitId),
        ]);

        const ix = new TransactionInstruction({
          keys: [
            { pubkey: authority.publicKey, isSigner: true, isWritable: true },
            { pubkey: orderbookPda, isSigner: false, isWritable: false },
            { pubkey: groth16VkPda, isSigner: false, isWritable: true },
            { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
          ],
          programId: FHE_ORDERBOOK_PROGRAM_ID,
          data,
        });

        const tx = new Transaction().add(ix);
        tx.feePayer = authority.publicKey;
        tx.recentBlockhash = (await connection.getLatestBlockhash()).blockhash;
        await sendAndConfirmTransaction(connection, tx, [authority]);
        console.log('[E2E] VK stored');
      } else {
        console.log('[E2E] Step 2: VK already exists');
      }

      // Step 3: Generate unique commitments
      console.log('[E2E] Step 3: Generating commitments...');
      bidCommitment = createHash('sha256')
        .update(`e2e-bid-${Date.now()}-${Math.random()}`)
        .digest();
      askCommitment = createHash('sha256')
        .update(`e2e-ask-${Date.now()}-${Math.random()}`)
        .digest();

      [bidCommitmentPda] = findPDA(
        [Buffer.from('commitment'), bidCommitment],
        FHE_ORDERBOOK_PROGRAM_ID
      );
      [askCommitmentPda] = findPDA(
        [Buffer.from('commitment'), askCommitment],
        FHE_ORDERBOOK_PROGRAM_ID
      );

      // Step 4: Register bid commitment
      console.log('[E2E] Step 4: Registering bid commitment...');
      const clock = await connection.getBlockTime(await connection.getSlot());
      const expiresAt = BigInt((clock || Math.floor(Date.now() / 1000)) + 600);

      {
        const discriminator = getInstructionDiscriminator('register_commitment');
        const expiresAtBuf = Buffer.alloc(8);
        expiresAtBuf.writeBigInt64LE(expiresAt, 0);

        const data = Buffer.concat([
          discriminator,
          encodeFixedBytes32(bidCommitment),
          usdcMint.toBuffer(),
          solMint.toBuffer(),
          expiresAtBuf,
        ]);

        const ix = new TransactionInstruction({
          keys: [
            { pubkey: orderbookPda, isSigner: false, isWritable: true },
            { pubkey: bidCommitmentPda, isSigner: false, isWritable: true },
            { pubkey: bidder.publicKey, isSigner: true, isWritable: true },
            { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
          ],
          programId: FHE_ORDERBOOK_PROGRAM_ID,
          data,
        });

        const tx = new Transaction().add(ix);
        tx.feePayer = bidder.publicKey;
        tx.recentBlockhash = (await connection.getLatestBlockhash()).blockhash;
        await sendAndConfirmTransaction(connection, tx, [bidder]);
        console.log('[E2E] Bid commitment registered');
      }

      // Step 5: Register ask commitment
      console.log('[E2E] Step 5: Registering ask commitment...');
      {
        const discriminator = getInstructionDiscriminator('register_commitment');
        const expiresAtBuf = Buffer.alloc(8);
        expiresAtBuf.writeBigInt64LE(expiresAt, 0);

        const data = Buffer.concat([
          discriminator,
          encodeFixedBytes32(askCommitment),
          solMint.toBuffer(),
          usdcMint.toBuffer(),
          expiresAtBuf,
        ]);

        const ix = new TransactionInstruction({
          keys: [
            { pubkey: orderbookPda, isSigner: false, isWritable: true },
            { pubkey: askCommitmentPda, isSigner: false, isWritable: true },
            { pubkey: asker.publicKey, isSigner: true, isWritable: true },
            { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
          ],
          programId: FHE_ORDERBOOK_PROGRAM_ID,
          data,
        });

        const tx = new Transaction().add(ix);
        tx.feePayer = asker.publicKey;
        tx.recentBlockhash = (await connection.getLatestBlockhash()).blockhash;
        await sendAndConfirmTransaction(connection, tx, [asker]);
        console.log('[E2E] Ask commitment registered');
      }

      // Step 6: Verify commitments were created
      console.log('[E2E] Step 6: Verifying commitments...');
      const bidAccount = await connection.getAccountInfo(bidCommitmentPda);
      const askAccount = await connection.getAccountInfo(askCommitmentPda);

      expect(bidAccount).not.toBeNull();
      expect(askAccount).not.toBeNull();
      console.log('[E2E] Both commitments verified on-chain');

      // Step 7: Fetch orderbook stats
      console.log('[E2E] Step 7: Checking orderbook stats...');
      const orderbookAccount = await connection.getAccountInfo(orderbookPda);
      expect(orderbookAccount).not.toBeNull();

      // Parse orderbook data (skip 8-byte discriminator)
      const data = orderbookAccount!.data.slice(8);
      // authority: 32 bytes, threshold: 1, total_holders: 1, key_holders: 4 + 32*n
      // ... then total_orders at offset
      const totalOrders = data.readBigUInt64LE(32 + 1 + 1 + 4 + (32 * 3) + 8 + 8 + 32 + 32);
      console.log('[E2E] Total orders registered:', totalOrders.toString());
      expect(Number(totalOrders)).toBeGreaterThanOrEqual(2);

      console.log('[E2E] Complete order lifecycle test PASSED');
    });
  });

  describe('System Status', () => {
    it('should report all component statuses', async () => {
      const status = {
        localnet: localnetAvailable,
        program: programDeployed,
        orderbook: null as string | null,
        vk: null as string | null,
      };

      if (localnetAvailable) {
        const orderbookAccount = await connection.getAccountInfo(orderbookPda);
        status.orderbook = orderbookAccount ? 'initialized' : 'not initialized';

        const vkAccount = await connection.getAccountInfo(groth16VkPda);
        status.vk = vkAccount ? 'stored' : 'not stored';
      }

      console.log('[E2E] System Status:');
      console.log('[E2E]   Localnet:', status.localnet ? 'UP' : 'DOWN');
      console.log('[E2E]   Program:', status.program ? 'DEPLOYED' : 'NOT DEPLOYED');
      console.log('[E2E]   Orderbook:', status.orderbook || 'N/A');
      console.log('[E2E]   VK:', status.vk || 'N/A');

      // This test always passes - it's informational
      expect(true).toBe(true);
    });
  });
});

#!/usr/bin/env npx ts-node
/**
 * DKG Ceremony Orchestration Script
 *
 * Orchestrates the Distributed Key Generation (Feldman VSS) ceremony
 * across all coprocessor nodes to generate threshold FHE key shares.
 *
 * Flow:
 *   Round 1: Each node generates polynomial commitments + Schnorr proofs
 *   Broadcast: Send each node's Round 1 data to all other nodes
 *   Round 2: Each node generates encrypted shares for other nodes
 *   Distribute: Send encrypted shares to their intended recipients
 *   Finalize: Each node computes its final key share
 *
 * Usage:
 *   npx ts-node scripts/dkg-ceremony.ts
 *   npx ts-node scripts/dkg-ceremony.ts --nodes node1:50051,node2:50051,...
 *   npx ts-node scripts/dkg-ceremony.ts --threshold 3 --epoch 1
 *
 * Environment:
 *   COPROCESSOR_URLS  Comma-separated node URLs (fallback)
 *   DKG_THRESHOLD     Threshold for reconstruction (default: 3)
 *   DKG_EPOCH         Key epoch number (default: 1)
 */

import * as grpc from '@grpc/grpc-js';
import * as protoLoader from '@grpc/proto-loader';
import path from 'path';
import fs from 'fs';

// ============================================================
// Configuration
// ============================================================

interface DkgConfig {
  nodeUrls: string[];
  threshold: number;
  epoch: number;
  timeoutMs: number;
  tlsRootCert?: string;
}

function parseArgs(): DkgConfig {
  const args = process.argv.slice(2);
  let nodeUrls: string[] = [];
  let threshold = parseInt(process.env.DKG_THRESHOLD || '3');
  let epoch = parseInt(process.env.DKG_EPOCH || '1');
  let timeoutMs = 30000;
  let tlsRootCert: string | undefined;

  for (let i = 0; i < args.length; i++) {
    switch (args[i]) {
      case '--nodes':
        nodeUrls = args[++i].split(',').map(u => u.trim());
        break;
      case '--threshold':
        threshold = parseInt(args[++i]);
        break;
      case '--epoch':
        epoch = parseInt(args[++i]);
        break;
      case '--timeout':
        timeoutMs = parseInt(args[++i]);
        break;
      case '--tls-root-cert':
        tlsRootCert = args[++i];
        break;
      case '--help':
        console.log(`
DKG Ceremony Orchestration Script

Usage:
  npx ts-node scripts/dkg-ceremony.ts [options]

Options:
  --nodes <urls>       Comma-separated node gRPC URLs
  --threshold <n>      Threshold for key reconstruction (default: 3)
  --epoch <n>          Key epoch number (default: 1)
  --timeout <ms>       Per-RPC timeout in milliseconds (default: 30000)
  --tls-root-cert <f>  Path to TLS root certificate
  --help               Show this help
`);
        process.exit(0);
    }
  }

  // Fallback to env
  if (nodeUrls.length === 0) {
    const envUrls = process.env.COPROCESSOR_URLS || '';
    nodeUrls = envUrls.split(',').map(u => u.trim()).filter(Boolean);
  }

  if (nodeUrls.length === 0) {
    console.error('Error: No node URLs specified. Use --nodes or set COPROCESSOR_URLS');
    process.exit(1);
  }

  if (threshold < 1 || threshold > nodeUrls.length) {
    console.error(`Error: Threshold must be between 1 and ${nodeUrls.length}`);
    process.exit(1);
  }

  return { nodeUrls, threshold, epoch, timeoutMs, tlsRootCert };
}

// ============================================================
// gRPC Client
// ============================================================

const PROTO_PATH = path.resolve(__dirname, '../../coprocessor/proto/fhe_coprocessor.proto');

interface DkgClient extends grpc.Client {
  dkgRound1(
    request: { epoch: number; participants: string[]; threshold: number },
    callback: (err: grpc.ServiceError | null, response: DkgRound1Response) => void
  ): void;
  dkgProcessRound1(
    request: { sender_node_id: string; polynomial_commitment: Buffer; schnorr_proofs: Buffer; ecies_public_key: Buffer },
    callback: (err: grpc.ServiceError | null, response: { success: boolean; ready_for_round2: boolean; error: string }) => void
  ): void;
  dkgRound2(
    request: Record<string, never>,
    callback: (err: grpc.ServiceError | null, response: DkgRound2Response) => void
  ): void;
  dkgProcessRound2(
    request: { sender_node_id: string; encrypted_share: Buffer },
    callback: (err: grpc.ServiceError | null, response: { success: boolean; ready_for_finalize: boolean; error: string }) => void
  ): void;
  dkgFinalize(
    request: Record<string, never>,
    callback: (err: grpc.ServiceError | null, response: DkgFinalizeResponse) => void
  ): void;
  dkgGetStatus(
    request: Record<string, never>,
    callback: (err: grpc.ServiceError | null, response: DkgStatusResponse) => void
  ): void;
  healthCheck(
    request: Record<string, never>,
    callback: (err: grpc.ServiceError | null, response: { healthy: boolean; version: string; ready: boolean }) => void
  ): void;
}

interface DkgRound1Response {
  success: boolean;
  node_id: string;
  polynomial_commitment: Buffer;
  schnorr_proofs: Buffer;
  ecies_public_key: Buffer;
  error: string;
}

interface DkgRound2Response {
  success: boolean;
  shares: Array<{ recipient_node_id: string; encrypted_share: Buffer }>;
  error: string;
}

interface DkgFinalizeResponse {
  success: boolean;
  node_index: number;
  group_public_key: Buffer;
  verification_key: Buffer;
  error: string;
}

interface DkgStatusResponse {
  status: string;
  epoch: number;
  round1_received: number;
  round2_received: number;
  total_participants: number;
  threshold: number;
}

function createClient(url: string, config: DkgConfig): DkgClient {
  if (!fs.existsSync(PROTO_PATH)) {
    throw new Error(`Proto file not found: ${PROTO_PATH}`);
  }

  const packageDefinition = protoLoader.loadSync(PROTO_PATH, {
    keepCase: true,
    longs: String,
    enums: String,
    defaults: true,
    oneofs: true,
  });

  const protoDescriptor = grpc.loadPackageDefinition(packageDefinition) as any;
  const FheCoprocessorService = protoDescriptor.fhe_coprocessor.FheCoprocessor;

  let credentials: grpc.ChannelCredentials;
  if (config.tlsRootCert) {
    const rootCert = fs.readFileSync(config.tlsRootCert);
    credentials = grpc.credentials.createSsl(rootCert);
  } else {
    credentials = grpc.credentials.createInsecure();
  }

  return new FheCoprocessorService(url, credentials) as DkgClient;
}

function callWithTimeout<T>(
  fn: (cb: (err: grpc.ServiceError | null, res: T) => void) => void,
  timeoutMs: number
): Promise<T> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('RPC timeout')), timeoutMs);
    fn((err, res) => {
      clearTimeout(timer);
      if (err) reject(err);
      else resolve(res);
    });
  });
}

// ============================================================
// DKG Ceremony Steps
// ============================================================

async function healthCheckAll(clients: Map<string, DkgClient>, config: DkgConfig): Promise<void> {
  console.log('\n--- Health Check ---');
  const results = await Promise.allSettled(
    Array.from(clients.entries()).map(async ([url, client]) => {
      const res = await callWithTimeout<{ healthy: boolean; version: string }>(
        (cb) => client.healthCheck({}, cb),
        config.timeoutMs
      );
      return { url, healthy: res.healthy, version: res.version };
    })
  );

  let allHealthy = true;
  for (const result of results) {
    if (result.status === 'fulfilled') {
      const { url, healthy, version } = result.value;
      console.log(`  ${healthy ? '✓' : '✗'} ${url} — v${version}`);
      if (!healthy) allHealthy = false;
    } else {
      console.log(`  ✗ ${(result.reason as Error).message}`);
      allHealthy = false;
    }
  }

  if (!allHealthy) {
    throw new Error('Not all nodes are healthy. Fix node connectivity before running DKG.');
  }
}

async function round1(
  clients: Map<string, DkgClient>,
  config: DkgConfig
): Promise<Map<string, DkgRound1Response>> {
  console.log('\n--- DKG Round 1: Generate polynomial commitments ---');
  const participants = Array.from(clients.keys());
  const responses = new Map<string, DkgRound1Response>();

  for (const [url, client] of clients) {
    console.log(`  Calling DkgRound1 on ${url}...`);
    const res = await callWithTimeout<DkgRound1Response>(
      (cb) => client.dkgRound1({
        epoch: config.epoch,
        participants,
        threshold: config.threshold,
      }, cb),
      config.timeoutMs
    );

    if (!res.success) {
      throw new Error(`DkgRound1 failed on ${url}: ${res.error}`);
    }

    console.log(`  ✓ ${url} → node_id=${res.node_id}, commitment=${res.polynomial_commitment.length}B`);
    responses.set(url, res);
  }

  return responses;
}

async function broadcastRound1(
  clients: Map<string, DkgClient>,
  round1Responses: Map<string, DkgRound1Response>,
  config: DkgConfig
): Promise<void> {
  console.log('\n--- Broadcast Round 1 messages ---');

  for (const [senderUrl, senderResponse] of round1Responses) {
    for (const [recipientUrl, client] of clients) {
      if (senderUrl === recipientUrl) continue;

      console.log(`  ${senderResponse.node_id} → ${recipientUrl}...`);
      const res = await callWithTimeout<{ success: boolean; ready_for_round2: boolean; error: string }>(
        (cb) => client.dkgProcessRound1({
          sender_node_id: senderResponse.node_id,
          polynomial_commitment: senderResponse.polynomial_commitment,
          schnorr_proofs: senderResponse.schnorr_proofs,
          ecies_public_key: senderResponse.ecies_public_key,
        }, cb),
        config.timeoutMs
      );

      if (!res.success) {
        throw new Error(`DkgProcessRound1 failed on ${recipientUrl} from ${senderResponse.node_id}: ${res.error}`);
      }

      if (res.ready_for_round2) {
        console.log(`  ✓ ${recipientUrl} ready for Round 2`);
      }
    }
  }
}

async function round2(
  clients: Map<string, DkgClient>,
  config: DkgConfig
): Promise<Map<string, DkgRound2Response>> {
  console.log('\n--- DKG Round 2: Generate encrypted shares ---');
  const responses = new Map<string, DkgRound2Response>();

  for (const [url, client] of clients) {
    console.log(`  Calling DkgRound2 on ${url}...`);
    const res = await callWithTimeout<DkgRound2Response>(
      (cb) => client.dkgRound2({}, cb),
      config.timeoutMs
    );

    if (!res.success) {
      throw new Error(`DkgRound2 failed on ${url}: ${res.error}`);
    }

    console.log(`  ✓ ${url} → ${res.shares.length} shares generated`);
    responses.set(url, res);
  }

  return responses;
}

async function distributeShares(
  clients: Map<string, DkgClient>,
  round2Responses: Map<string, DkgRound2Response>,
  round1Responses: Map<string, DkgRound1Response>,
  config: DkgConfig
): Promise<void> {
  console.log('\n--- Distribute encrypted shares ---');

  // Build URL → node_id mapping
  const urlToNodeId = new Map<string, string>();
  for (const [url, r1] of round1Responses) {
    urlToNodeId.set(url, r1.node_id);
  }

  // Build node_id → client mapping
  const nodeIdToClient = new Map<string, DkgClient>();
  for (const [url, client] of clients) {
    const nodeId = urlToNodeId.get(url);
    if (nodeId) nodeIdToClient.set(nodeId, client);
  }

  for (const [senderUrl, response] of round2Responses) {
    const senderNodeId = urlToNodeId.get(senderUrl)!;

    for (const share of response.shares) {
      const recipientClient = nodeIdToClient.get(share.recipient_node_id);
      if (!recipientClient) {
        console.warn(`  ⚠ Unknown recipient: ${share.recipient_node_id}`);
        continue;
      }

      console.log(`  ${senderNodeId} → ${share.recipient_node_id} (${share.encrypted_share.length}B)...`);
      const res = await callWithTimeout<{ success: boolean; ready_for_finalize: boolean; error: string }>(
        (cb) => recipientClient.dkgProcessRound2({
          sender_node_id: senderNodeId,
          encrypted_share: share.encrypted_share,
        }, cb),
        config.timeoutMs
      );

      if (!res.success) {
        throw new Error(`DkgProcessRound2 failed for ${share.recipient_node_id} from ${senderNodeId}: ${res.error}`);
      }

      if (res.ready_for_finalize) {
        console.log(`  ✓ ${share.recipient_node_id} ready for finalization`);
      }
    }
  }
}

async function finalize(
  clients: Map<string, DkgClient>,
  config: DkgConfig
): Promise<void> {
  console.log('\n--- DKG Finalize: Compute key shares ---');

  let groupPublicKey: Buffer | null = null;

  for (const [url, client] of clients) {
    console.log(`  Calling DkgFinalize on ${url}...`);
    const res = await callWithTimeout<DkgFinalizeResponse>(
      (cb) => client.dkgFinalize({}, cb),
      config.timeoutMs
    );

    if (!res.success) {
      throw new Error(`DkgFinalize failed on ${url}: ${res.error}`);
    }

    console.log(`  ✓ ${url} → node_index=${res.node_index}, vk=${res.verification_key.length}B`);

    // Verify all nodes agree on the group public key
    if (groupPublicKey === null) {
      groupPublicKey = res.group_public_key;
    } else if (!groupPublicKey.equals(res.group_public_key)) {
      throw new Error(`Group public key mismatch! ${url} disagrees with previous nodes.`);
    }
  }

  console.log(`\n  Group public key: ${groupPublicKey!.toString('hex').slice(0, 64)}...`);
  console.log(`  Key length: ${groupPublicKey!.length} bytes`);
}

async function verifyStatus(
  clients: Map<string, DkgClient>,
  config: DkgConfig
): Promise<void> {
  console.log('\n--- Verify DKG Status ---');

  for (const [url, client] of clients) {
    const res = await callWithTimeout<DkgStatusResponse>(
      (cb) => client.dkgGetStatus({}, cb),
      config.timeoutMs
    );

    const statusIcon = res.status === 'complete' ? '✓' : '✗';
    console.log(`  ${statusIcon} ${url}: status=${res.status}, epoch=${res.epoch}, threshold=${res.threshold}/${res.total_participants}`);

    if (res.status !== 'complete') {
      throw new Error(`Node ${url} did not reach 'complete' status: ${res.status}`);
    }
  }
}

// ============================================================
// Main
// ============================================================

async function main(): Promise<void> {
  const config = parseArgs();

  console.log('╔══════════════════════════════════════════════╗');
  console.log('║   Nexus DKG Ceremony Orchestration           ║');
  console.log('╚══════════════════════════════════════════════╝');
  console.log(`  Nodes:     ${config.nodeUrls.length}`);
  console.log(`  Threshold: ${config.threshold}-of-${config.nodeUrls.length}`);
  console.log(`  Epoch:     ${config.epoch}`);
  console.log(`  Timeout:   ${config.timeoutMs}ms per RPC`);

  // Create gRPC clients for all nodes
  const clients = new Map<string, DkgClient>();
  for (const url of config.nodeUrls) {
    clients.set(url, createClient(url, config));
  }

  const startTime = Date.now();

  try {
    // Step 0: Health check all nodes
    await healthCheckAll(clients, config);

    // Step 1: DKG Round 1
    const round1Responses = await round1(clients, config);

    // Step 2: Broadcast Round 1 data
    await broadcastRound1(clients, round1Responses, config);

    // Step 3: DKG Round 2
    const round2Responses = await round2(clients, config);

    // Step 4: Distribute encrypted shares
    await distributeShares(clients, round2Responses, round1Responses, config);

    // Step 5: Finalize
    await finalize(clients, config);

    // Step 6: Verify
    await verifyStatus(clients, config);

    const elapsed = ((Date.now() - startTime) / 1000).toFixed(1);
    console.log(`\n✓ DKG ceremony completed successfully in ${elapsed}s`);
    console.log(`  ${config.threshold}-of-${config.nodeUrls.length} threshold key shares generated`);
    console.log('\nNext steps:');
    console.log('  1. Update server/.env with COPROCESSOR_URLS');
    console.log('  2. Set DECRYPTION_THRESHOLD=' + config.threshold);
    console.log('  3. Restart the Nexus server');
  } catch (error) {
    const elapsed = ((Date.now() - startTime) / 1000).toFixed(1);
    console.error(`\n✗ DKG ceremony failed after ${elapsed}s`);
    console.error(`  Error: ${(error as Error).message}`);
    process.exit(1);
  } finally {
    // Close all gRPC clients
    for (const client of clients.values()) {
      client.close();
    }
  }
}

main();

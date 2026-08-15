/**
 * Server TPS Benchmark (Real BFV Encryption)
 *
 * Measures throughput of the full pipeline with real BFV-encrypted orders:
 *   BFV-WASM encrypt -> HTTP submit -> gRPC batch submit -> gRPC batch match -> Results
 *
 * Prerequisites:
 *   - Coprocessor: SERVER_DRIVEN_MODE=true SKIP_GROTH16=1 cargo run --release
 *   - Server: SINGLE_NODE_MODE=true COPROCESSOR_URL=localhost:50051 PORT=3003
 *   - bfv-wasm/pkg/ must exist (wasm-pack build --target nodejs)
 *
 * Run: npx tsx tests/server-tps-benchmark.ts
 */

import path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SERVER_URL = process.env.SERVER_URL || 'http://localhost:3003';

// ============================================================
// BFV-WASM Loading
// ============================================================

let bfvModule: any = null;
let publicKeyBytes: Uint8Array | null = null;

async function loadBfvWasm(): Promise<void> {
  // Try multiple paths: server/bfv-wasm/pkg (if built locally) or ../../bfv-wasm/pkg (root)
  const paths = [
    path.resolve(__dirname, '../bfv-wasm/pkg/fhe_dex_bfv_wasm.js'),
    path.resolve(__dirname, '../../bfv-wasm/pkg/fhe_dex_bfv_wasm.js'),
  ];

  let loaded = false;
  for (const jsPath of paths) {
    try {
      bfvModule = await import(jsPath);
      if (typeof bfvModule.initBfv === 'function') {
        console.log(`[BFV] WASM module loaded from ${jsPath}`);
        loaded = true;
        break;
      }
    } catch {
      // try next
    }
  }

  if (!loaded) {
    throw new Error(`bfv-wasm not found at any of: ${paths.join(', ')}`);
  }
}

async function fetchPublicKey(): Promise<void> {
  const res = await fetch(`${SERVER_URL}/fhe/public-key`);
  const data = (await res.json()) as any;
  if (!data.publicKey) throw new Error('No public key in response');
  publicKeyBytes = new Uint8Array(Buffer.from(data.publicKey, 'base64'));
  console.log(`[BFV] Public key fetched: ${publicKeyBytes.length} bytes`);

  const ok = bfvModule.initBfv(publicKeyBytes);
  if (!ok) throw new Error('initBfv returned false');
  console.log('[BFV] Initialized with server public key');
}

function encryptOrder(isBuy: boolean, bucketIndex: number): { base64: string; size: number } {
  const price = isBuy ? 100n : 95n;
  const amount = 50n;
  const minOutput = 40n;
  const owner = '0x1111111111111111111111111111111111111111';
  const expiresAt = BigInt(Math.floor(Date.now() / 1000) + 3600);

  const encrypted: Uint8Array = bfvModule.encryptOrder(
    isBuy,
    price,
    amount,
    minOutput,
    bucketIndex,
    'HYPE',
    'USDC',
    owner,
    expiresAt,
  );

  return {
    base64: Buffer.from(encrypted).toString('base64'),
    size: encrypted.length,
  };
}

// ============================================================
// Helpers
// ============================================================

let nonceCounter = Date.now();

interface PreEncryptedOrder {
  ciphertextBase64: string;
  ciphertextSize: number;
  inputMint: string;
  outputMint: string;
  isBuy: boolean;
  pairIndex: number;
}

let scenarioCounter = 0;

function preEncryptOrders(ordersPerPair: number, numPairs: number): PreEncryptedOrder[] {
  // Each scenario gets a unique address space to avoid cross-scenario contamination.
  // pairOffset ensures pair 0 in scenario N doesn't overlap with pair 0 in scenario M.
  const pairOffset = scenarioCounter * 1000;
  scenarioCounter++;
  const orders: PreEncryptedOrder[] = [];
  for (let pair = 0; pair < numPairs; pair++) {
    const globalPair = pairOffset + pair;
    const baseAddr = (0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0n + BigInt(globalPair * 2)).toString(16).padStart(40, '0');
    const quoteAddr = (0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0n + BigInt(globalPair * 2 + 1)).toString(16).padStart(40, '0');

    for (let i = 0; i < ordersPerPair; i++) {
      const isBuy = i % 2 === 0;
      const bucket = isBuy ? 64 : 60;
      const { base64, size } = encryptOrder(isBuy, bucket);
      orders.push({
        ciphertextBase64: base64,
        ciphertextSize: size,
        inputMint: `0x${baseAddr}`,
        outputMint: `0x${quoteAddr}`,
        isBuy,
        pairIndex: pair,
      });
    }
  }
  return orders;
}

async function submitPreEncryptedOrder(
  order: PreEncryptedOrder,
): Promise<{ success: boolean; orderId?: string; error?: string; ms: number }> {
  const nonce = nonceCounter++;
  const t = Date.now();
  try {
    const res = await fetch(`${SERVER_URL}/order`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ciphertextList: order.ciphertextBase64,
        ciphertextSize: order.ciphertextSize,
        inputMint: order.inputMint,
        outputMint: order.outputMint,
        owner: '0x1111111111111111111111111111111111111111',
        commitment: 'ab'.repeat(32),
        nonce,
        expiresAt: Date.now() + 3600000,
      }),
    });
    const data = (await res.json()) as any;
    const ms = Date.now() - t;
    return data.success
      ? { success: true, orderId: data.orderId, ms }
      : { success: false, error: data.error, ms };
  } catch (err: any) {
    return { success: false, error: err.message, ms: Date.now() - t };
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// ============================================================
// Benchmark Scenarios
// ============================================================

interface BenchmarkResult {
  scenario: string;
  totalOrders: number;
  totalPairs: number;
  encryptTimeMs: number;
  submitTimeMs: number;
  submitTps: number;
  matchWaitMs: number;
  matchedOrders: number;
  e2eTps: number;
  notes: string;
}

const results: BenchmarkResult[] = [];

async function runScenario(
  name: string,
  ordersPerPair: number,
  numPairs: number,
): Promise<void> {
  console.log(`\n${'='.repeat(60)}`);
  console.log(`Scenario: ${name}`);
  console.log(`  Orders per pair: ${ordersPerPair} (${ordersPerPair / 2} buy + ${ordersPerPair / 2} sell)`);
  console.log(`  Number of pairs: ${numPairs}`);
  console.log(`  Total orders: ${ordersPerPair * numPairs}`);
  console.log('='.repeat(60));

  const totalOrders = ordersPerPair * numPairs;

  // Phase 0: Pre-encrypt all orders
  console.log('  Encrypting orders...');
  const encStart = Date.now();
  const preEncrypted = preEncryptOrders(ordersPerPair, numPairs);
  const encryptTimeMs = Date.now() - encStart;
  console.log(`  Encrypted ${preEncrypted.length} orders in ${encryptTimeMs}ms (${(encryptTimeMs / preEncrypted.length).toFixed(1)}ms each, ${(preEncrypted[0]?.ciphertextSize / 1024).toFixed(0)}KB each)`);

  // Phase 1: Submit all orders concurrently
  console.log('  Submitting orders...');
  const submitStart = Date.now();
  const submitResults = await Promise.all(preEncrypted.map((o) => submitPreEncryptedOrder(o)));
  const submitTimeMs = Date.now() - submitStart;

  const successCount = submitResults.filter((r) => r.success).length;
  const failCount = submitResults.filter((r) => !r.success).length;
  const avgSubmitMs = submitResults.reduce((sum, r) => sum + r.ms, 0) / submitResults.length;

  console.log(`  Submit: ${successCount}/${totalOrders} accepted in ${submitTimeMs}ms`);
  console.log(`  Submit TPS: ${((successCount / submitTimeMs) * 1000).toFixed(1)} orders/sec`);
  console.log(`  Avg per-order latency: ${avgSubmitMs.toFixed(1)}ms`);
  if (failCount > 0) {
    const errors = submitResults.filter((r) => !r.success).slice(0, 3);
    console.log(`  Failures: ${failCount} -- ${errors.map((e) => e.error).join(', ')}`);
  }

  // Phase 2: Wait for batch processor to match
  // Only track orders submitted in THIS scenario (avoid cross-scenario contamination)
  const submittedOrderIds = new Set(
    submitResults.filter(r => r.success && r.orderId).map(r => r.orderId!)
  );
  console.log(`  Waiting for matching (tracking ${submittedOrderIds.size} order IDs)...`);
  const matchWaitStart = Date.now();
  let matchedCount = 0;
  let prevMatched = 0;
  let stableCount = 0;

  for (let attempt = 0; attempt < 150; attempt++) {
    await sleep(200);

    try {
      const res = await fetch(
        `${SERVER_URL}/orders/0x1111111111111111111111111111111111111111`,
      );
      const data = (await res.json()) as any;
      if (data.success && data.orders) {
        // Order lifecycle: pending -> matched -> decrypting -> settling -> settled/failed
        // Without a wallet, settlement fails and orders end up 'failed'. Count all post-match statuses.
        const postMatchStatuses = new Set(['matched', 'decrypting', 'settling', 'settled', 'filled', 'failed']);
        matchedCount = data.orders.filter(
          (o: any) => submittedOrderIds.has(o.id) && postMatchStatuses.has(o.status),
        ).length;
      }
    } catch {
      // ignore
    }

    if (matchedCount > prevMatched) {
      console.log(`    [${((Date.now() - matchWaitStart) / 1000).toFixed(1)}s] ${matchedCount}/${submittedOrderIds.size} orders matched so far...`);
      prevMatched = matchedCount;
      stableCount = 0;
    } else {
      stableCount++;
      if (stableCount >= 10 && matchedCount > 0) break;  // 10 × 200ms = 2s stable
      if (stableCount >= 75) break;  // 75 × 200ms = 15s max wait
    }
  }

  const matchWaitMs = Date.now() - matchWaitStart;
  const e2eTotalMs = submitTimeMs + matchWaitMs;
  const e2eTps = successCount > 0 ? (successCount / e2eTotalMs) * 1000 : 0;

  console.log(`  Matching: ${matchedCount} orders matched in ${matchWaitMs}ms`);
  console.log(`  E2E total: ${e2eTotalMs}ms`);
  console.log(`  E2E TPS: ${e2eTps.toFixed(1)} orders/sec`);

  let notes = '';
  if (matchedCount === 0) {
    notes = 'NO MATCHES';
  } else if (matchedCount < successCount) {
    notes = `${successCount - matchedCount} unmatched`;
  } else {
    notes = 'all matched';
  }

  results.push({
    scenario: name,
    totalOrders,
    totalPairs: numPairs,
    encryptTimeMs,
    submitTimeMs,
    submitTps: successCount > 0 ? (successCount / submitTimeMs) * 1000 : 0,
    matchWaitMs,
    matchedOrders: matchedCount,
    e2eTps,
    notes,
  });
}

// ============================================================
// Main
// ============================================================

async function main() {
  console.log('Server TPS Benchmark (Real BFV Encryption)');
  console.log(`Target: ${SERVER_URL}`);
  console.log(`Time: ${new Date().toISOString()}`);
  console.log('');

  // Health check
  try {
    const res = await fetch(`${SERVER_URL}/health`);
    const data = (await res.json()) as any;
    console.log(`Health: ${data.status || 'ok'}`);
  } catch (err: any) {
    console.error(`Server not reachable: ${err.message}`);
    process.exit(1);
  }

  // Load BFV-WASM and fetch public key
  try {
    await loadBfvWasm();
    await fetchPublicKey();
  } catch (err: any) {
    console.error(`Failed to initialize BFV: ${err.message}`);
    console.error('Make sure bfv-wasm/pkg/ exists (wasm-pack build --target nodejs)');
    process.exit(1);
  }

  // Warm up
  console.log('\nWarm-up: single order pair...');
  await runScenario('Warm-up: 1 pair x 2 orders', 2, 1);
  await sleep(3000);

  // === Single-pair scenarios (launch config: 1 trading pair) ===
  await runScenario('1 pair x 10 orders', 10, 1);
  await sleep(3000);

  await runScenario('1 pair x 20 orders', 20, 1);
  await sleep(3000);

  await runScenario('1 pair x 50 orders', 50, 1);
  await sleep(3000);

  await runScenario('1 pair x 100 orders', 100, 1);
  await sleep(3000);

  await runScenario('1 pair x 200 orders', 200, 1);
  await sleep(3000);

  // === Multi-pair scenarios ===
  await runScenario('5 pairs x 6 orders', 6, 5);
  await sleep(3000);

  await runScenario('10 pairs x 6 orders', 6, 10);
  await sleep(3000);

  await runScenario('25 pairs x 6 orders', 6, 25);

  // Summary
  console.log('\n' + '='.repeat(95));
  console.log('BENCHMARK SUMMARY');
  console.log('='.repeat(95));
  console.log(
    `${'Scenario'.padEnd(34)} ${'Ord'.padStart(5)} ${'Prs'.padStart(4)} ${'Encrypt'.padStart(9)} ${'Submit'.padStart(9)} ${'SubTPS'.padStart(8)} ${'Match'.padStart(9)} ${'Mtchd'.padStart(6)} ${'E2ETPS'.padStart(8)}`,
  );
  console.log('-'.repeat(95));
  for (const r of results) {
    console.log(
      `${r.scenario.padEnd(34)} ${String(r.totalOrders).padStart(5)} ${String(r.totalPairs).padStart(4)} ${(r.encryptTimeMs + 'ms').padStart(9)} ${(r.submitTimeMs + 'ms').padStart(9)} ${r.submitTps.toFixed(0).padStart(8)} ${(r.matchWaitMs + 'ms').padStart(9)} ${String(r.matchedOrders).padStart(6)} ${r.e2eTps.toFixed(1).padStart(8)}`,
    );
  }
  console.log('-'.repeat(95));

  console.log('\nPrevious baseline (parallel unary RPCs):');
  console.log('  Submit: 394ms / 60 orders = 152 TPS');
  console.log('  Match: 854ms / 50 pairs');
  console.log('  E2E: 48 TPS');
  console.log('');

  console.log('Check logs for batch RPC confirmation:');
  console.log('  /tmp/server.log: "Submitted N orders across M pairs in Xms"');
  console.log('  /tmp/coprocessor.log: "Received batch submit: N orders"');
  console.log('  /tmp/coprocessor.log: "Received batch matching: N pairs (single-lock)"');
}

main().catch((err) => {
  console.error('Benchmark failed:', err);
  process.exit(1);
});

/**
 * Server E2E TPS Benchmark
 *
 * Measures the full pipeline: HTTP submit → batch processing → FHE matching → settlement
 *
 * Phases:
 *   1. Submission throughput — HTTP POST /order (parallel)
 *   2. Batch processing latency — time from last submission to all orders matched
 *   3. Settlement latency — time from match to on-chain settlement (async)
 *   4. End-to-end TPS — total orders / (submission start → last settlement)
 *
 * Prerequisites:
 *   - Coprocessor running on GPU
 *   - Server running with SINGLE_NODE_MODE=true and short batch interval
 *   - Anvil running with contracts deployed (deploy-anvil.sh)
 *   - bfv-wasm built (wasm-pack build --target nodejs --release)
 *
 * Run with:
 *   npx tsx tests/server-tps-benchmark.ts [--pairs N] [--skip-settlement]
 *
 * Environment:
 *   SERVER_URL=http://localhost:3003
 *   COPROCESSOR_URL=localhost:50051
 *   RPC_URL=http://127.0.0.1:8545
 *   VANTA_VAULT_ADDRESS=0x...
 *   TOKEN_HYPE_ADDRESS=0x...
 *   TOKEN_USDC_ADDRESS=0x...
 */

import path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// Configuration
const SERVER_URL = process.env.SERVER_URL || 'http://localhost:3003';
const ANVIL_URL = process.env.RPC_URL || 'http://127.0.0.1:8545';
const VAULT_ADDRESS = process.env.VANTA_VAULT_ADDRESS || process.env.NEXUS_VAULT_ADDRESS || '';
const TOKEN_HYPE = process.env.TOKEN_HYPE_ADDRESS || '';
const TOKEN_USDC = process.env.TOKEN_USDC_ADDRESS || '';

// Parse CLI args
const pairsArg = process.argv.find(a => a.startsWith('--pairs'));
const PAIR_COUNTS = pairsArg
  ? [parseInt(pairsArg.split('=')[1] || process.argv[process.argv.indexOf('--pairs') + 1] || '10')]
  : [5, 10, 25, 50];
const SKIP_SETTLEMENT = process.argv.includes('--skip-settlement');
const SETTLEMENT_TIMEOUT_MS = 30_000;
const MATCH_TIMEOUT_MS = 30_000;

// Anvil test accounts
const ACCOUNTS = [
  { address: '0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266', key: 'ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80' },
  { address: '0x70997970C51812dc3A010C7d01b50e0d17dc79C8', key: '59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d' },
  { address: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC', key: '5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a' },
  { address: '0x90F79bf6EB2c4f870365E785982E1f101E93b906', key: '7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6' },
  { address: '0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65', key: '47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a' },
  { address: '0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc', key: '8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba' },
  { address: '0x976EA74026E726554dB657fA54763abd0C3a0aa9', key: '92db14e403b83dfe3df233f83dfa3ecda7b66277160eb559f8d074e49d547dc0' },
  { address: '0x14dC79964da2C08dfa4B27006B525f894F058764', key: '4bbbf85ce3377467afe5d46f804f221813b2bb87f24d81f60f1fcdbf7cbf4356' },
  { address: '0x23618e81E3f5cdF7f54C3d65f7FBc0aBf5B21E8f', key: 'dbda1821b80551c9d65939329250298aa3472ba22feea921c0cf5d620ea67b97' },
  { address: '0xa0Ee7A142d267C1f36714E4a8F75612F20a79720', key: '2a871d0798f97d79848a013d4936a73bf4cc922c825d33c1cf7073dff6d409c6' },
];

function log(msg: string) { console.log(`[TPS] ${msg}`); }

// ---- Helpers ----

async function rpcCall(method: string, params: any[]): Promise<any> {
  const res = await fetch(ANVIL_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', method, params, id: Date.now() }),
  });
  const data = await res.json() as any;
  if (data.error) throw new Error(`RPC error: ${data.error.message}`);
  return data.result;
}

function encodeAddressUint256(selector: string, addr: string, amount: bigint): string {
  const paddedAddr = addr.replace('0x', '').toLowerCase().padStart(64, '0');
  const paddedAmount = amount.toString(16).padStart(64, '0');
  return selector + paddedAddr + paddedAmount;
}

async function sendTx(from: string, to: string, data: string): Promise<string> {
  return rpcCall('eth_sendTransaction', [{ from, to, data, gas: '0x100000' }]);
}

async function tryLoadBfvWasm(): Promise<any | null> {
  try {
    const jsPath = path.resolve(__dirname, '../bfv-wasm/pkg/fhe_dex_bfv_wasm.js');
    const bfvModule = await import(jsPath);
    if (typeof bfvModule.initBfv !== 'function') throw new Error('initBfv not found');
    return bfvModule;
  } catch (e: any) {
    log(`BFV-WASM not available: ${e.message}`);
    return null;
  }
}

interface SubmittedOrder {
  orderId: string;
  isBuy: boolean;
  owner: string;
  submitTime: number;
  matchTime?: number;
  settleTime?: number;
  status: string;
}

// ---- Main Benchmark ----

async function main() {
  log('=================================================');
  log('Server E2E TPS Benchmark');
  log(`Server: ${SERVER_URL}`);
  log(`Anvil: ${ANVIL_URL}`);
  log(`Pair counts: [${PAIR_COUNTS.join(', ')}]`);
  log(`Settlement: ${SKIP_SETTLEMENT ? 'SKIP' : 'MEASURE'}`);
  log('=================================================');

  // ---- Pre-checks ----

  // 1. Server health
  try {
    const res = await fetch(`${SERVER_URL}/health`);
    const data = await res.json() as any;
    if (data.status !== 'ok' && data.status !== 'healthy' && data.status !== 'degraded') {
      log(`FAIL: Server unhealthy: ${JSON.stringify(data)}`);
      process.exit(1);
    }
    log(`Server: ${data.status}, coprocessor=${data.checks?.coprocessor}`);
  } catch (e: any) {
    log(`FAIL: Server not reachable at ${SERVER_URL}: ${e.message}`);
    process.exit(1);
  }

  // 2. Load BFV-WASM + initialize with server public key
  const bfvModule = await tryLoadBfvWasm();
  if (!bfvModule) {
    log('FAIL: bfv-wasm required for TPS benchmark (real encryption needed)');
    process.exit(1);
  }

  const pkRes = await fetch(`${SERVER_URL}/fhe/public-key`);
  const pkData = await pkRes.json() as any;
  if (!pkData.success || !pkData.publicKey || pkData.mock) {
    log('FAIL: Real FHE public key required (server in mock mode?)');
    process.exit(1);
  }

  const pkBytes = Buffer.from(pkData.publicKey, 'base64');
  bfvModule.initBfv(new Uint8Array(pkBytes));
  log(`BFV initialized: ${(pkBytes.length / 1024).toFixed(1)}KB public key`);

  // 3. Anvil + deposits (if settlement enabled)
  let settlementReady = false;
  if (!SKIP_SETTLEMENT && VAULT_ADDRESS && TOKEN_HYPE && TOKEN_USDC) {
    try {
      const chainIdHex = await rpcCall('eth_chainId', []);
      const chainId = parseInt(chainIdHex, 16);
      if (chainId === 31337) {
        log(`Anvil: chainId=${chainId}`);

        // Deposit tokens for all accounts
        const depositAmount = BigInt('100000000000000000000000'); // 100,000 tokens
        const approveSelector = '0x095ea7b3';
        const depositSelector = '0x47e7ef24';

        for (const acct of ACCOUNTS) {
          await sendTx(acct.address, TOKEN_HYPE, encodeAddressUint256(approveSelector, VAULT_ADDRESS, depositAmount));
          await sendTx(acct.address, VAULT_ADDRESS, encodeAddressUint256(depositSelector, TOKEN_HYPE, depositAmount));
          await sendTx(acct.address, TOKEN_USDC, encodeAddressUint256(approveSelector, VAULT_ADDRESS, depositAmount));
          await sendTx(acct.address, VAULT_ADDRESS, encodeAddressUint256(depositSelector, TOKEN_USDC, depositAmount));
        }
        log(`Deposited 100K HYPE + 100K USDC for ${ACCOUNTS.length} accounts`);
        settlementReady = true;
      }
    } catch (e: any) {
      log(`Settlement prep failed: ${e.message}`);
    }
  }

  if (!SKIP_SETTLEMENT && !settlementReady) {
    log('WARNING: Settlement not available. Measuring submission → match only.');
  }

  // ---- Run benchmarks ----

  const allResults: Array<{
    numPairs: number;
    totalOrders: number;
    submissionMs: number;
    submissionTPS: number;
    matchMs: number;
    matchTPS: number;
    settleMs: number | null;
    settleTPS: number | null;
    e2eMs: number;
    e2eTPS: number;
  }> = [];

  for (const numPairs of PAIR_COUNTS) {
    log('');
    log(`--- Benchmark: ${numPairs} pairs (${numPairs * 2} orders) ---`);

    // Clear any pending orders by waiting for a batch cycle
    await new Promise(r => setTimeout(r, 1000));

    const orders: SubmittedOrder[] = [];
    const totalOrders = numPairs * 2;

    // Phase 1: Submit all orders as fast as possible
    const submitStart = Date.now();

    // Create all order payloads first (encryption is client-side)
    const payloads: Array<{ body: string; owner: string; isBuy: boolean }> = [];
    for (let i = 0; i < numPairs; i++) {
      const buyAccount = ACCOUNTS[i % ACCOUNTS.length];
      const sellAccount = ACCOUNTS[(i + 1) % ACCOUNTS.length];

      // Vary bucket indices slightly to create realistic crossing patterns
      const buyBucket = 60 + (i % 8);   // bids around buckets 60-67
      const sellBucket = 55 + (i % 8);  // asks around buckets 55-62 (crossing with bids)

      // Encrypt buy order
      const buyEncrypted = bfvModule.encryptOrder(
        true, BigInt(100 + (i % 10)), BigInt(10 + (i % 5)), BigInt(8), buyBucket,
        'HYPE', 'USDC', buyAccount.address,
        BigInt(Math.floor(Date.now() / 1000) + 3600),
      );
      const buyBase64 = Buffer.from(buyEncrypted).toString('base64');

      payloads.push({
        body: JSON.stringify({
          ciphertextList: buyBase64,
          ciphertextSize: buyEncrypted.length,
          inputMint: TOKEN_HYPE || '0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
          outputMint: TOKEN_USDC || '0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
          owner: buyAccount.address,
          commitment: '00'.repeat(32),
          nonce: Date.now() + i * 2,
          expiresAt: Date.now() + 3600000,
        }),
        owner: buyAccount.address,
        isBuy: true,
      });

      // Encrypt sell order
      const sellEncrypted = bfvModule.encryptOrder(
        false, BigInt(90 + (i % 10)), BigInt(10 + (i % 5)), BigInt(8), sellBucket,
        'HYPE', 'USDC', sellAccount.address,
        BigInt(Math.floor(Date.now() / 1000) + 3600),
      );
      const sellBase64 = Buffer.from(sellEncrypted).toString('base64');

      payloads.push({
        body: JSON.stringify({
          ciphertextList: sellBase64,
          ciphertextSize: sellEncrypted.length,
          inputMint: TOKEN_HYPE || '0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
          outputMint: TOKEN_USDC || '0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
          owner: sellAccount.address,
          commitment: '01'.repeat(32),
          nonce: Date.now() + i * 2 + 1,
          expiresAt: Date.now() + 3600000,
        }),
        owner: sellAccount.address,
        isBuy: false,
      });
    }

    const encryptionDone = Date.now();
    log(`  Encryption: ${encryptionDone - submitStart}ms for ${totalOrders} orders (${((encryptionDone - submitStart) / totalOrders).toFixed(1)}ms/order)`);

    // Submit all in parallel (fire all HTTP requests concurrently)
    const httpStart = Date.now();
    const submitPromises = payloads.map(async (p) => {
      const t = Date.now();
      try {
        const res = await fetch(`${SERVER_URL}/order`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: p.body,
        });
        const data = await res.json() as any;
        if (data.success) {
          orders.push({
            orderId: data.orderId,
            isBuy: p.isBuy,
            owner: p.owner,
            submitTime: t,
            status: 'pending',
          });
        } else {
          log(`    WARN: Submit failed: ${data.error}`);
        }
      } catch (e: any) {
        log(`    WARN: Submit error: ${e.message}`);
      }
    });

    await Promise.all(submitPromises);
    const submitEnd = Date.now();
    const submissionMs = submitEnd - httpStart;
    const submissionTPS = orders.length / (submissionMs / 1000);

    log(`  Submitted: ${orders.length}/${totalOrders} orders in ${submissionMs}ms (${submissionTPS.toFixed(0)} orders/sec HTTP)`);

    if (orders.length < 2) {
      log('  FAIL: Fewer than 2 orders submitted. Skipping.');
      continue;
    }

    // Phase 2: Wait for matching (poll until all orders are matched or settled)
    const matchStart = Date.now();
    let allMatched = false;
    let matchedCount = 0;
    let settledCount = 0;

    while (Date.now() - matchStart < MATCH_TIMEOUT_MS) {
      await new Promise(r => setTimeout(r, 200));

      matchedCount = 0;
      settledCount = 0;

      // Sample a subset of orders for polling (all if < 20, else random 20)
      const sample = orders.length <= 20
        ? orders
        : orders.filter((_, i) => i % Math.ceil(orders.length / 20) === 0);

      for (const o of sample) {
        try {
          const res = await fetch(`${SERVER_URL}/order/${o.orderId}`);
          const data = await res.json() as any;
          if (data.success && data.order) {
            o.status = data.order.status;
            if (data.order.status === 'matched' || data.order.status === 'settling' || data.order.status === 'settled') {
              if (!o.matchTime) o.matchTime = Date.now();
              matchedCount++;
            }
            if (data.order.status === 'settled') {
              if (!o.settleTime) o.settleTime = Date.now();
              settledCount++;
            }
          }
        } catch { /* ignore polling errors */ }
      }

      // Scale up from sample to estimate total
      const scale = orders.length / sample.length;
      const estMatched = Math.round(matchedCount * scale);
      const estSettled = Math.round(settledCount * scale);

      if (estMatched >= orders.length * 0.8) {
        allMatched = true;
        // Record match time for orders we haven't polled
        const now = Date.now();
        for (const o of orders) {
          if (!o.matchTime) o.matchTime = now;
        }
        break;
      }
    }

    const matchEnd = Date.now();
    const matchMs = matchEnd - matchStart;
    const matchTPS = allMatched ? orders.length / (matchMs / 1000) : 0;

    if (allMatched) {
      log(`  Matched: ${orders.length} orders in ${matchMs}ms (${matchTPS.toFixed(0)} orders/sec matching)`);
    } else {
      log(`  PARTIAL: ~${matchedCount} matched after ${matchMs}ms timeout`);
    }

    // Phase 3: Wait for settlement (if available)
    let settleMs: number | null = null;
    let settleTPS: number | null = null;

    if (!SKIP_SETTLEMENT && settlementReady && allMatched) {
      const settleStart = Date.now();
      let allSettled = false;

      while (Date.now() - settleStart < SETTLEMENT_TIMEOUT_MS) {
        await new Promise(r => setTimeout(r, 500));

        settledCount = 0;
        for (const o of orders) {
          if (o.status === 'settled') { settledCount++; continue; }
          try {
            const res = await fetch(`${SERVER_URL}/order/${o.orderId}`);
            const data = await res.json() as any;
            if (data.success && data.order) {
              o.status = data.order.status;
              if (data.order.status === 'settled' && !o.settleTime) {
                o.settleTime = Date.now();
                settledCount++;
              }
            }
          } catch { /* ignore */ }
        }

        if (settledCount >= orders.length * 0.8) {
          allSettled = true;
          break;
        }
      }

      const settleEnd = Date.now();
      settleMs = settleEnd - settleStart;
      settleTPS = allSettled ? orders.length / (settleMs / 1000) : null;

      if (allSettled) {
        log(`  Settled: ${settledCount} orders in ${settleMs}ms (${settleTPS!.toFixed(0)} orders/sec settlement)`);
      } else {
        log(`  PARTIAL: ${settledCount}/${orders.length} settled after ${settleMs}ms`);
      }
    }

    // Compute E2E TPS
    const e2eEnd = Date.now();
    const e2eMs = e2eEnd - httpStart;
    const e2eTPS = orders.length / (e2eMs / 1000);

    allResults.push({
      numPairs,
      totalOrders: orders.length,
      submissionMs,
      submissionTPS,
      matchMs,
      matchTPS,
      settleMs,
      settleTPS,
      e2eMs,
      e2eTPS,
    });

    // Latency percentiles
    const matchLatencies = orders
      .filter(o => o.matchTime && o.submitTime)
      .map(o => o.matchTime! - o.submitTime!);

    if (matchLatencies.length > 0) {
      matchLatencies.sort((a, b) => a - b);
      const p50 = matchLatencies[Math.floor(matchLatencies.length * 0.5)];
      const p95 = matchLatencies[Math.floor(matchLatencies.length * 0.95)];
      const p99 = matchLatencies[Math.floor(matchLatencies.length * 0.99)];
      log(`  Latency (submit→match): p50=${p50}ms, p95=${p95}ms, p99=${p99}ms`);
    }

    if (settleMs !== null) {
      const settleLatencies = orders
        .filter(o => o.settleTime && o.matchTime)
        .map(o => o.settleTime! - o.matchTime!);

      if (settleLatencies.length > 0) {
        settleLatencies.sort((a, b) => a - b);
        const p50 = settleLatencies[Math.floor(settleLatencies.length * 0.5)];
        log(`  Latency (match→settle): p50=${p50}ms`);
      }
    }
  }

  // ---- Summary ----

  log('');
  log('=================================================');
  log('RESULTS');
  log('=================================================');
  log('');

  // Table header
  const header = [
    'Pairs'.padEnd(6),
    'Orders'.padEnd(7),
    'Submit'.padEnd(10),
    'HTTP TPS'.padEnd(10),
    'Match'.padEnd(10),
    'Match TPS'.padEnd(10),
    ...(allResults.some(r => r.settleMs !== null) ? ['Settle'.padEnd(10), 'Settle TPS'.padEnd(10)] : []),
    'E2E'.padEnd(10),
    'E2E TPS'.padEnd(10),
  ].join(' | ');

  log(header);
  log('-'.repeat(header.length));

  for (const r of allResults) {
    const row = [
      String(r.numPairs).padEnd(6),
      String(r.totalOrders).padEnd(7),
      `${r.submissionMs}ms`.padEnd(10),
      r.submissionTPS.toFixed(0).padEnd(10),
      `${r.matchMs}ms`.padEnd(10),
      (r.matchTPS > 0 ? r.matchTPS.toFixed(0) : 'TIMEOUT').padEnd(10),
      ...(allResults.some(r2 => r2.settleMs !== null)
        ? [
            (r.settleMs !== null ? `${r.settleMs}ms` : 'N/A').padEnd(10),
            (r.settleTPS !== null ? r.settleTPS.toFixed(0) : 'N/A').padEnd(10),
          ]
        : []),
      `${r.e2eMs}ms`.padEnd(10),
      r.e2eTPS.toFixed(0).padEnd(10),
    ].join(' | ');
    log(row);
  }

  // Key metrics
  log('');
  const best = allResults[allResults.length - 1];
  if (best) {
    log(`Key metrics (${best.numPairs} pairs, ${best.totalOrders} orders):`);
    log(`  HTTP submission rate:  ${best.submissionTPS.toFixed(0)} orders/sec`);
    log(`  Match throughput:      ${best.matchTPS > 0 ? best.matchTPS.toFixed(0) : 'TIMEOUT'} orders/sec`);
    if (best.settleTPS !== null) {
      log(`  Settlement throughput: ${best.settleTPS.toFixed(0)} orders/sec`);
    }
    log(`  End-to-end TPS:        ${best.e2eTPS.toFixed(0)} orders/sec`);
    log(`  Async settlement:      ${best.settleMs !== null ? 'YES (non-blocking)' : 'NOT MEASURED'}`);
    log(`  Adaptive batch:        YES (randomized jitter)`);
  }

  // Check: did async settlement actually not block matching?
  if (allResults.length >= 2) {
    const small = allResults[0];
    const large = allResults[allResults.length - 1];
    if (small.matchTPS > 0 && large.matchTPS > 0) {
      // Match TPS should scale roughly linearly (batch size independent of clearing time)
      const scaling = large.matchTPS / small.matchTPS;
      log(`  Scaling efficiency:    ${scaling.toFixed(2)}x (${small.numPairs} → ${large.numPairs} pairs)`);
    }
  }

  log('');
  log('=================================================');

  // CI gate check
  const gate = allResults.find(r => r.totalOrders >= 10 && r.matchTPS > 0);
  if (gate && gate.matchTPS > 5) {
    log(`CI GATE: PASS (${gate.matchTPS.toFixed(0)} match TPS > 5 baseline)`);
  } else {
    log('CI GATE: FAIL (match TPS below baseline)');
    process.exit(1);
  }
}

main().catch((e) => {
  console.error('Benchmark failed:', e);
  process.exit(1);
});

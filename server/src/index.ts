/**
 * Vanta Privacy Layer Server
 *
 * Main entry point for the Vanta FHE privacy layer on HyperEVM.
 * Handles encrypted order submission, FHE matching coordination,
 * and settlement execution via VantaVault contract.
 */

import express from 'express';
import cors from 'cors';
import { WebSocketServer, WebSocket } from 'ws';
import { createServer } from 'http';
import { createServer as createHttpsServer } from 'https';
import fs from 'fs';
import { v4 as uuidv4 } from 'uuid';
import { isAddress, type Address, type Hash } from 'viem';

import { config, validateConfig } from './config.js';
import { getEvmClient, initEvmClient } from './evm-client.js';
import { FheCoordinator } from './fhe-coordinator.js';
import { EncryptedOrderStore } from './encrypted-store.js';
import { initDatabase, closeDatabase } from './db/connection.js';
import { MEVLedger } from './mev-ledger.js';
import { EncryptedOrder, OrderStatus, OrderType, PerpSide } from './types.js';
import {
  verifyOrderSignature,
  verifyCancelSignature,
  validateOrderSubmission,
  validateOrderCancellation,
  validateNonceAsync,
  validateCiphertextFormat,
  orderRateLimiter,
  apiRateLimiter,
  cancelRateLimiter,
  isValidEvmAddress,
} from './security.js';
import { initRedis } from './db/redis.js';
import {
  logger,
  logOrderSubmitted,
  logOrderCancelled,
  logError,
} from './logger.js';
import { securityLogger } from './security-logger.js';
import {
  registry,
  recordOrderSubmitted,
  recordOrderCancelled,
} from './metrics.js';
import { PerpPositionStore } from './perp-store.js';
import { MarkPriceOracle } from './mark-price-oracle.js';
import { startConditionalOrderLoop } from './conditional-orders.js';
import type { PerpPositionRecord } from './db/perp-repository.js';

// =============================================================================
// Configuration Validation
// =============================================================================

try {
  validateConfig(config);
} catch (error) {
  console.error('[Server] Configuration error:', error);
  if (config.nodeEnv === 'production') {
    process.exit(1);
  }
}

// =============================================================================
// Redis Initialization
// =============================================================================

if (config.redisUrl) {
  // Parse REDIS_URL into host/port/password for the existing Redis module
  const redisUrl = new URL(config.redisUrl);
  initRedis({
    host: redisUrl.hostname,
    port: parseInt(redisUrl.port || '6379'),
    password: redisUrl.password || undefined,
  }).catch((err) => {
    console.error('[Server] Redis initialization failed:', err);
    if (config.nodeEnv === 'production') process.exit(1);
  });
} else if (config.nodeEnv !== 'production') {
  console.log('[Server] No REDIS_URL configured, using in-memory stores (dev mode)');
}

// =============================================================================
// Server Setup
// =============================================================================

const app: express.Application = express();
app.use(cors({
  origin: process.env.CORS_ORIGIN || '*',
  methods: ['GET', 'POST', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization'],
}));
app.use(express.json({ limit: '10mb' })); // Encrypted orders can be large

// Apply rate limiting
app.use('/order', orderRateLimiter);
app.use('/orders', apiRateLimiter);
app.use('/fhe', apiRateLimiter);
app.use('/stats', apiRateLimiter);

// Create HTTP or HTTPS server based on TLS configuration
const isTlsConfigured = config.tlsCertPath && config.tlsKeyPath;

const server = isTlsConfigured
  ? createHttpsServer(
      {
        cert: fs.readFileSync(config.tlsCertPath!),
        key: fs.readFileSync(config.tlsKeyPath!),
        ...(config.tlsCaPath ? { ca: fs.readFileSync(config.tlsCaPath) } : {}),
      },
      app
    )
  : createServer(app);
const wss = new WebSocketServer({ server, path: '/ws' });

// Initialize EVM client
const evmClient = initEvmClient({
  rpcUrl: config.rpcUrl,
  vaultAddress: config.vaultAddress,
  operatorPrivateKey: config.operatorPrivateKey,
});

// Core components
const orderStore = new EncryptedOrderStore();
const mevLedger = new MEVLedger();
const perpStore = new PerpPositionStore();

// FHE coordinator (connects to coprocessor)
const fheCoordinator = new FheCoordinator({
  coprocessorUrl: config.coprocessorUrl,
  batchIntervalMs: config.batchIntervalMs,
  minBatchSize: config.minBatchSize,
  maxBatchSize: config.maxBatchSize,
  thresholdNodes: config.coprocessorUrls.length > 0
    ? config.coprocessorUrls
    : [config.coprocessorUrl],
  decryptionThreshold: config.decryptionThreshold,
  nodeEnv: config.nodeEnv,
  singleNodeMode: config.singleNodeMode,
  tokenAddresses: config.tokenAddresses,
  perUserEncryptedFills: config.perUserEncryptedFills,
  batchMinIntervalMs: config.batchMinIntervalMs,
  batchMaxIntervalMs: config.batchMaxIntervalMs,
  batchTriggerSize: config.batchTriggerSize,
  batchRandomize: config.batchRandomize,
  useStreamingSubmit: config.useStreamingSubmit,
}, evmClient, orderStore, mevLedger);

// WebSocket clients by user address
const wsClients = new Map<string, Set<WebSocket>>();

// =============================================================================
// REST API Routes
// =============================================================================

/**
 * Health check
 */
app.get('/health', async (req, res) => {
  const checks = {
    server: true,
    coprocessor: await checkCoprocessorHealth(),
    evm: await checkEvmHealth(),
  };

  const healthy = Object.values(checks).every(Boolean);

  res.status(healthy ? 200 : 503).json({
    status: healthy ? 'healthy' : 'degraded',
    checks,
    version: '0.2.0',
    uptime: process.uptime(),
    timestamp: new Date().toISOString(),
  });
});

/**
 * Prometheus metrics endpoint
 */
app.get('/metrics', async (req, res) => {
  try {
    res.set('Content-Type', registry.contentType);
    res.end(await registry.metrics());
  } catch (error) {
    res.status(500).end();
  }
});

// Health check helpers
async function checkCoprocessorHealth(): Promise<boolean> {
  try {
    return fheCoordinator.isCoprocessorConnected();
  } catch {
    return false;
  }
}

async function checkEvmHealth(): Promise<boolean> {
  try {
    return evmClient.isHealthy();
  } catch {
    return false;
  }
}

/**
 * Get FHE network public key for order encryption
 */
app.get('/fhe/public-key', async (req, res) => {
  try {
    const isCoprocessorConnected = fheCoordinator.isCoprocessorConnected();

    if (!isCoprocessorConnected && config.nodeEnv === 'production') {
      return res.status(503).json({
        success: false,
        error: 'Service temporarily unavailable: FHE coprocessor offline',
      });
    }

    const networkKey = await fheCoordinator.getNetworkPublicKey();

    res.json({
      success: true,
      epoch: networkKey.epoch,
      publicKey: Buffer.from(networkKey.publicKey).toString('base64'),
      expiresAt: networkKey.expiresAt,
      mock: !isCoprocessorConnected,
      capabilities: {
        perUserEncryptedFills: config.perUserEncryptedFills,
        obliviousInsertion: !!networkKey.simdPublicKey,
      },
      // SIMD public key for oblivious insertion (base64, ~900KB)
      ...(networkKey.simdPublicKey ? {
        simdPublicKey: Buffer.from(networkKey.simdPublicKey).toString('base64'),
        numBuckets: networkKey.numBuckets ?? 128,
      } : {}),
    });
  } catch (error) {
    console.error('[API] Failed to get FHE public key:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to get FHE public key',
    });
  }
});

/**
 * Submit an encrypted order
 */
app.post('/order', async (req, res) => {
  try {
    // Validate input with Zod schema
    const validation = validateOrderSubmission(req.body);
    if (!validation.success) {
      return res.status(400).json({
        success: false,
        error: validation.error,
      });
    }

    const {
      ciphertextList,
      ciphertextSize,
      inputMint,
      outputMint,
      owner,
      commitment,
      commitmentProof,
      nonce,
      expiresAt,
      signature,
      orderType,
      userPublicKey,
    } = validation.data;

    // Verify signature over commitment
    const commitmentBuffer = Buffer.from(commitment, 'hex');

    if (signature) {
      const sigValid = await verifyOrderSignature(
        commitmentBuffer,
        signature,
        owner,
        nonce ?? Date.now(),
        expiresAt
      );
      
      if (!sigValid) {
        securityLogger.authFailure('Invalid order signature', req.ip, owner);
        return res.status(401).json({
          success: false,
          error: 'Invalid order signature',
        });
      }
    }

    // Validate nonce for replay protection
    if (nonce && !await validateNonceAsync(owner, nonce)) {
      securityLogger.replayAttack(String(nonce), req.ip, owner);
      return res.status(409).json({
        success: false,
        error: 'Duplicate nonce detected - possible replay attack',
      });
    }

    // Validate ciphertext format
    const isCoprocessorUp = fheCoordinator.isCoprocessorConnected();
    if (!isCoprocessorUp && config.nodeEnv === 'production') {
      return res.status(503).json({
        success: false,
        error: 'Service temporarily unavailable: coprocessor offline',
      });
    }
    
    if (isCoprocessorUp) {
      const ciphertextValidation = validateCiphertextFormat(ciphertextList, ciphertextSize);
      if (!ciphertextValidation.valid) {
        securityLogger.invalidCiphertext(ciphertextValidation.error || 'unknown', req.ip, owner);
        return res.status(400).json({
          success: false,
          error: `Invalid ciphertext: ${ciphertextValidation.error}`,
        });
      }
    }

    // Get encryption epoch
    const networkKey = await fheCoordinator.getNetworkPublicKey();
    const submittedEpoch = validation.data.encryptionEpoch;
    let orderEpoch = networkKey.epoch;

    if (submittedEpoch !== undefined) {
      const epochValidation = fheCoordinator.validateOrderEpoch(submittedEpoch);
      if (!epochValidation.valid) {
        return res.status(400).json({
          success: false,
          error: epochValidation.reason || 'Invalid encryption epoch',
        });
      }
      orderEpoch = submittedEpoch;
    }

    // Create encrypted order
    const order: EncryptedOrder = {
      id: uuidv4(),
      ciphertextList: Buffer.from(ciphertextList, 'base64'),
      ciphertextSize,
      inputMint: inputMint as Address,
      outputMint: outputMint as Address,
      owner: owner as Address,
      commitment: commitmentBuffer,
      commitmentProof,
      encryptionEpoch: orderEpoch,
      nonce: nonce ?? Date.now(),
      expiresAt: expiresAt ?? Date.now() + 60 * 60 * 1000, // Default 1 hour
      orderType: orderType ?? OrderType.Limit,
      status: OrderStatus.Pending,
      createdAt: Date.now(),
      userPublicKey: userPublicKey ? Buffer.from(userPublicKey, 'base64') : undefined,
    };

    // Add to store
    const orderId = await orderStore.addOrder(order);

    // Notify connected clients
    broadcastToUser(owner, {
      type: 'order_submitted',
      orderId,
      status: OrderStatus.Pending,
    });

    // Log and record metrics
    const pair = `${inputMint.slice(0, 6)}/${outputMint.slice(0, 6)}`;
    logOrderSubmitted(orderId, owner, pair);
    recordOrderSubmitted(pair, true);

    // Pre-stage order into coprocessor's ingestion queue immediately.
    // The coprocessor deduplicates by order_id, so batch submit in
    // processBatch() safely catches any stragglers without double-counting.
    if (config.matchingMode === 'batch') {
      fheCoordinator.submitOrderAsync(order);
    }

    // Frontier 3: Continuous CLOB matching — match on arrival
    if (config.matchingMode === 'continuous' && fheCoordinator.isCoprocessorConnected()) {
      try {
        const clobResult = await fheCoordinator.matchSingleOrder(order);
        console.log(`[CLOB] Order ${orderId}: filled=${clobResult.totalFilled}, remaining=${clobResult.remaining}, ` +
          `fills=${clobResult.fills.length}, resting=${clobResult.isResting}, rejected=${clobResult.rejected}`);

        if (clobResult.rejected) {
          await orderStore.updateOrder(orderId, { status: OrderStatus.Cancelled });
          broadcastToUser(owner, { type: 'order_rejected', orderId, reason: 'PostOnly would cross' });
        } else if (clobResult.totalFilled > 0n) {
          const clobUpdate: Partial<EncryptedOrder> = {
            status: clobResult.remaining === 0n ? OrderStatus.Matched : OrderStatus.Pending,
            decryptedAmount: clobResult.totalFilled,
          };
          if (clobResult.takerEncryptedTotalFill?.length) {
            clobUpdate.encryptedFill = Buffer.from(clobResult.takerEncryptedTotalFill);
          }
          await orderStore.updateOrder(orderId, clobUpdate);
          broadcastToUser(owner, {
            type: 'match_found',
            orderId,
            totalFilled: clobResult.totalFilled.toString(),
            fills: clobResult.fills.length,
            isResting: clobResult.isResting,
            encryptedFill: clobResult.takerEncryptedTotalFill
              ? Buffer.from(clobResult.takerEncryptedTotalFill).toString('base64')
              : undefined,
          });
        } else if (clobResult.isResting) {
          // Order rests on the CLOB book — stays Pending
          console.log(`[CLOB] Order ${orderId} resting on book at price level`);
        }

        return res.json({
          success: true,
          orderId,
          status: clobResult.rejected ? OrderStatus.Cancelled : OrderStatus.Pending,
          clob: {
            totalFilled: clobResult.totalFilled.toString(),
            remaining: clobResult.remaining.toString(),
            fills: clobResult.fills.length,
            isResting: clobResult.isResting,
            rejected: clobResult.rejected,
          },
        });
      } catch (clobErr) {
        // CLOB matching failed — fall back to batch mode for this order
        console.warn(`[CLOB] matchSingleOrder failed for ${orderId}, falling back to batch:`, clobErr);
      }
    }

    res.json({
      success: true,
      orderId,
      status: OrderStatus.Pending,
    });
  } catch (error) {
    console.error('[API] Failed to submit order:', error);
    res.status(500).json({
      success: false,
      error: error instanceof Error ? error.message : 'Failed to submit order',
    });
  }
});

/**
 * Get order status
 */
app.get('/order/:orderId', async (req, res) => {
  try {
    const order = await orderStore.getOrder(req.params.orderId);
    if (!order) {
      return res.status(404).json({
        success: false,
        error: 'Order not found',
      });
    }

    res.json({
      success: true,
      order: {
        id: order.id,
        inputMint: order.inputMint,
        outputMint: order.outputMint,
        status: order.status,
        createdAt: order.createdAt,
        matchedAt: order.matchedAt,
        settledAt: order.settledAt,
        txHash: order.txHash,
        encryptedFill: order.encryptedFill
          ? Buffer.from(order.encryptedFill).toString('base64')
          : undefined,
      },
    });
  } catch (error) {
    console.error('[API] Failed to get order:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to get order',
    });
  }
});

/**
 * Frontier 3: Get CLOB order book depth
 *
 * GET /book/:baseMint/:quoteMint?maxLevels=10
 */
app.get('/book/:baseMint/:quoteMint', async (req, res) => {
  try {
    const { baseMint, quoteMint } = req.params;
    const maxLevels = parseInt(req.query.maxLevels as string || '0') || 0;

    if (!fheCoordinator.isCoprocessorConnected()) {
      return res.status(503).json({
        success: false,
        error: 'Coprocessor not connected',
      });
    }

    const depth = await fheCoordinator.getBookDepth(baseMint, quoteMint, maxLevels);

    // Serialize BigInts to strings for JSON
    res.json({
      success: true,
      bids: depth.bids.map(l => ({
        price: l.price.toString(),
        volume: l.volume.toString(),
        orderCount: l.orderCount,
      })),
      asks: depth.asks.map(l => ({
        price: l.price.toString(),
        volume: l.volume.toString(),
        orderCount: l.orderCount,
      })),
      bestBid: depth.bestBid.toString(),
      bestAsk: depth.bestAsk.toString(),
      spread: depth.spread.toString(),
      totalBidVolume: depth.totalBidVolume.toString(),
      totalAskVolume: depth.totalAskVolume.toString(),
      totalOrders: depth.totalOrders,
    });
  } catch (error) {
    console.error('[API] Failed to get book depth:', error);
    res.status(500).json({
      success: false,
      error: error instanceof Error ? error.message : 'Failed to get book depth',
    });
  }
});

/**
 * Cancel an order
 */
app.delete('/order/:orderId', cancelRateLimiter, async (req, res) => {
  try {
    const validation = validateOrderCancellation(req.body);
    if (!validation.success) {
      return res.status(400).json({
        success: false,
        error: validation.error,
      });
    }

    const { signature, timestamp } = validation.data;
    const orderId = req.params.orderId;
    const order = await orderStore.getOrder(orderId);

    if (!order) {
      return res.status(404).json({
        success: false,
        error: 'Order not found',
      });
    }

    if (order.status !== OrderStatus.Pending) {
      return res.status(400).json({
        success: false,
        error: 'Order cannot be cancelled in current state',
      });
    }

    // Verify signature from owner
    const sigValid = await verifyCancelSignature(orderId, timestamp, signature, order.owner);
    if (!sigValid) {
      securityLogger.authFailure('Invalid cancel signature', req.ip, order.owner);
      return res.status(401).json({
        success: false,
        error: 'Invalid signature or timestamp',
      });
    }

    await orderStore.cancelOrder(orderId);

    broadcastToUser(order.owner, {
      type: 'order_cancelled',
      orderId: order.id,
    });

    logOrderCancelled(orderId, order.owner);
    recordOrderCancelled();

    res.json({
      success: true,
      orderId: order.id,
      status: OrderStatus.Cancelled,
    });
  } catch (error) {
    logError('api', 'Failed to cancel order', error as Error, { orderId: req.params.orderId });
    res.status(500).json({
      success: false,
      error: 'Failed to cancel order',
    });
  }
});

/**
 * Get user's order history
 */
app.get('/orders/:userAddress', async (req, res) => {
  try {
    const userAddress = req.params.userAddress;
    if (!isValidEvmAddress(userAddress)) {
      return res.status(400).json({
        success: false,
        error: 'Invalid EVM address',
      });
    }

    const orders = await orderStore.getOrdersByOwner(userAddress);
    res.json({
      success: true,
      orders: orders.map((o) => ({
        id: o.id,
        inputMint: o.inputMint,
        outputMint: o.outputMint,
        status: o.status,
        orderType: o.orderType,
        createdAt: o.createdAt,
        matchedAt: o.matchedAt,
        settledAt: o.settledAt,
        matchId: o.matchId,
        txHash: o.txHash,
        decryptedAmount: o.decryptedAmount?.toString(),
        decryptedPrice: o.decryptedPrice?.toString(),
        encryptedFill: o.encryptedFill
          ? Buffer.from(o.encryptedFill).toString('base64')
          : undefined,
      })),
    });
  } catch (error) {
    console.error('[API] Failed to get orders:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to get orders',
    });
  }
});

/**
 * Get pool statistics
 */
app.get('/stats', async (req, res) => {
  try {
    const stats = {
      pendingOrders: orderStore.getPendingCount(),
      totalMatched: orderStore.getMatchedCount(),
      totalSettled: orderStore.getSettledCount(),
      mevCaptured: mevLedger.getPoolStats().totalCaptured.toString(),
      uptime: process.uptime(),
    };
    res.json({ success: true, stats });
  } catch (error) {
    console.error('[API] Failed to get stats:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to get stats',
    });
  }
});

/**
 * Get pool statistics (alias for frontend compatibility)
 */
app.get('/pool/stats', async (req, res) => {
  try {
    const pending = orderStore.getPendingCount();
    const matched = orderStore.getMatchedCount();
    const settled = orderStore.getSettledCount();
    res.json({
      pending,
      matched,
      settled,
      total: pending + matched + settled,
    });
  } catch (error) {
    console.error('[API] Failed to get pool stats:', error);
    res.status(500).json({
      error: 'Failed to get pool stats',
    });
  }
});

/**
 * Get batch status (for UI batch cycle indicator)
 */
app.get('/batch/status', (req, res) => {
  res.json({ success: true, ...fheCoordinator.getBatchStatus() });
});

// =============================================================================
// Perpetual Futures REST API (guarded by config.perpetualsEnabled)
// =============================================================================

if (config.perpetualsEnabled) {
  app.use('/perp', apiRateLimiter);

  /**
   * Open a perpetual position
   */
  app.post('/perp/open', async (req, res) => {
    try {
      const { owner, market, side, size, entryPrice, collateral, signature } = req.body;

      if (!owner || !market || side === undefined || !size || !entryPrice || !collateral) {
        return res.status(400).json({ success: false, error: 'Missing required fields: owner, market, side, size, entryPrice, collateral' });
      }
      if (!isValidEvmAddress(owner)) {
        return res.status(400).json({ success: false, error: 'Invalid owner address' });
      }
      if (side !== 0 && side !== 1) {
        return res.status(400).json({ success: false, error: 'side must be 0 (Long) or 1 (Short)' });
      }

      // Verify EIP-712 signature if provided
      if (signature) {
        const sigValid = await verifyOrderSignature(
          Buffer.from(`perp:open:${market}:${side}:${size}:${collateral}`),
          signature,
          owner,
          Date.now(),
          Date.now() + 60000,
        );
        if (!sigValid) {
          return res.status(401).json({ success: false, error: 'Invalid signature' });
        }
      }

      const positionId = uuidv4();
      const sizeBig = BigInt(size);
      const entryPriceBig = BigInt(entryPrice);
      const collateralBig = BigInt(collateral);

      // Open on coprocessor
      const coprocessorResult = await fheCoordinator.openPositionOnCoprocessor(
        positionId, owner, market, side, sizeBig, entryPriceBig, collateralBig,
      );
      if (!coprocessorResult.success) {
        return res.status(500).json({ success: false, error: coprocessorResult.error || 'Coprocessor rejected position' });
      }

      // Lock collateral on PerpVault
      const txHash = await evmClient.lockPerpCollateral(
        positionId as Hash, owner as Address, collateralBig,
      );

      // Persist
      const record: PerpPositionRecord = {
        positionId,
        owner: owner as Address,
        market,
        side: side === 0 ? 'long' : 'short',
        size: sizeBig,
        entryPrice: entryPriceBig,
        collateral: collateralBig,
        slotIndex: coprocessorResult.slotIndex,
        status: 'active',
        createdAt: Date.now(),
        txHash,
      };
      await perpStore.addPosition(record);

      broadcastToUser(owner, { type: 'perp_position_opened', positionId, market, side, txHash });

      res.json({ success: true, positionId, slotIndex: coprocessorResult.slotIndex, txHash });
    } catch (error) {
      console.error('[Perp API] Failed to open position:', error);
      res.status(500).json({ success: false, error: error instanceof Error ? error.message : 'Failed to open position' });
    }
  });

  /**
   * Close a perpetual position
   */
  app.post('/perp/close', async (req, res) => {
    try {
      const { positionId, market, signature, owner } = req.body;
      if (!positionId || !market) {
        return res.status(400).json({ success: false, error: 'Missing required fields: positionId, market' });
      }

      const position = await perpStore.getPosition(positionId);
      if (!position) {
        return res.status(404).json({ success: false, error: 'Position not found' });
      }
      if (position.status !== 'active') {
        return res.status(400).json({ success: false, error: 'Position is not active' });
      }

      // Verify caller is owner
      if (owner && owner.toLowerCase() !== position.owner.toLowerCase()) {
        return res.status(403).json({ success: false, error: 'Not position owner' });
      }

      // Close on coprocessor
      const closeResult = await fheCoordinator.closePositionOnCoprocessor(positionId, market);
      if (!closeResult.success) {
        return res.status(500).json({ success: false, error: closeResult.error || 'Failed to close on coprocessor' });
      }

      // Settle on PerpVault
      const txHash = await evmClient.settlePerpPosition(
        positionId as Hash, closeResult.pnlAmount, closeResult.isProfit,
      );

      // Get current mark price for close_price
      const markPrice = markPriceOracle?.getPriceTicks(market) ?? 0n;

      // Update store
      await perpStore.closePosition(
        positionId, markPrice, closeResult.pnlAmount,
        closeResult.isProfit, closeResult.returnedCollateral, txHash,
      );

      broadcastToUser(position.owner, {
        type: 'perp_position_closed',
        positionId,
        reason: 'user_close',
        pnlAmount: closeResult.pnlAmount.toString(),
        isProfit: closeResult.isProfit,
        txHash,
      });

      res.json({
        success: true,
        positionId,
        pnlAmount: closeResult.pnlAmount.toString(),
        isProfit: closeResult.isProfit,
        returnedCollateral: closeResult.returnedCollateral.toString(),
        txHash,
      });
    } catch (error) {
      console.error('[Perp API] Failed to close position:', error);
      res.status(500).json({ success: false, error: error instanceof Error ? error.message : 'Failed to close position' });
    }
  });

  /**
   * Add collateral to an existing position
   */
  app.post('/perp/add-collateral', async (req, res) => {
    try {
      const { positionId, amount, owner } = req.body;
      if (!positionId || !amount) {
        return res.status(400).json({ success: false, error: 'Missing required fields: positionId, amount' });
      }

      const position = await perpStore.getPosition(positionId);
      if (!position) {
        return res.status(404).json({ success: false, error: 'Position not found' });
      }
      if (position.status !== 'active') {
        return res.status(400).json({ success: false, error: 'Position is not active' });
      }

      const amountBig = BigInt(amount);
      const newCollateral = position.collateral + amountBig;

      // NOTE: addCollateral on PerpVault is a user-initiated tx (they call it directly).
      // This endpoint records the state update after the user has called the contract.
      await perpStore.updateCollateral(positionId, newCollateral);

      res.json({ success: true, positionId, newCollateral: newCollateral.toString() });
    } catch (error) {
      console.error('[Perp API] Failed to add collateral:', error);
      res.status(500).json({ success: false, error: error instanceof Error ? error.message : 'Failed to add collateral' });
    }
  });

  /**
   * Get a specific position
   */
  app.get('/perp/position/:positionId', async (req, res) => {
    try {
      const position = await perpStore.getPosition(req.params.positionId);
      if (!position) {
        return res.status(404).json({ success: false, error: 'Position not found' });
      }
      res.json({ success: true, position: serializePosition(position) });
    } catch (error) {
      res.status(500).json({ success: false, error: 'Failed to get position' });
    }
  });

  /**
   * Get all positions for an owner
   */
  app.get('/perp/positions/:owner', async (req, res) => {
    try {
      const owner = req.params.owner;
      if (!isValidEvmAddress(owner)) {
        return res.status(400).json({ success: false, error: 'Invalid EVM address' });
      }
      const positions = await perpStore.getPositionsByOwner(owner);
      res.json({ success: true, positions: positions.map(serializePosition) });
    } catch (error) {
      res.status(500).json({ success: false, error: 'Failed to get positions' });
    }
  });

  /**
   * Get market info (mark price, OI, funding)
   */
  app.get('/perp/market/:market', async (req, res) => {
    try {
      const market = req.params.market;
      const markPrice = markPriceOracle?.getPrice(market);
      const markPriceTicks = markPriceOracle?.getPriceTicks(market);
      const activeCount = await perpStore.getActiveCount(market);
      const fundingHistory = await perpStore.getFundingHistory(market, 1);
      const lastFunding = fundingHistory.length > 0 ? fundingHistory[0] : null;

      res.json({
        success: true,
        market,
        markPrice: markPrice ?? null,
        markPriceTicks: markPriceTicks?.toString() ?? null,
        openInterest: activeCount,
        lastFundingRate: lastFunding ? {
          rateBps: lastFunding.rateBps,
          longSize: lastFunding.longSize.toString(),
          shortSize: lastFunding.shortSize.toString(),
          appliedAt: lastFunding.appliedAt,
        } : null,
      });
    } catch (error) {
      res.status(500).json({ success: false, error: 'Failed to get market info' });
    }
  });

  /**
   * Set a stop-loss conditional order
   */
  app.post('/perp/stop-loss', async (req, res) => {
    try {
      const { positionId, triggerPrice, owner } = req.body;
      if (!positionId || !triggerPrice) {
        return res.status(400).json({ success: false, error: 'Missing required fields: positionId, triggerPrice' });
      }

      const position = await perpStore.getPosition(positionId);
      if (!position || position.status !== 'active') {
        return res.status(404).json({ success: false, error: 'Active position not found' });
      }

      const id = await perpStore.addConditionalOrder({
        positionId,
        owner: position.owner,
        market: position.market,
        triggerType: 'stop_loss',
        triggerPrice: BigInt(triggerPrice),
        status: 'active',
      });

      res.json({ success: true, id, triggerType: 'stop_loss', triggerPrice: triggerPrice.toString() });
    } catch (error) {
      res.status(500).json({ success: false, error: 'Failed to set stop-loss' });
    }
  });

  /**
   * Set a take-profit conditional order
   */
  app.post('/perp/take-profit', async (req, res) => {
    try {
      const { positionId, triggerPrice, owner } = req.body;
      if (!positionId || !triggerPrice) {
        return res.status(400).json({ success: false, error: 'Missing required fields: positionId, triggerPrice' });
      }

      const position = await perpStore.getPosition(positionId);
      if (!position || position.status !== 'active') {
        return res.status(404).json({ success: false, error: 'Active position not found' });
      }

      const id = await perpStore.addConditionalOrder({
        positionId,
        owner: position.owner,
        market: position.market,
        triggerType: 'take_profit',
        triggerPrice: BigInt(triggerPrice),
        status: 'active',
      });

      res.json({ success: true, id, triggerType: 'take_profit', triggerPrice: triggerPrice.toString() });
    } catch (error) {
      res.status(500).json({ success: false, error: 'Failed to set take-profit' });
    }
  });

  /**
   * Cancel a conditional order
   */
  app.delete('/perp/conditional/:id', async (req, res) => {
    try {
      await perpStore.updateConditionalOrderStatus(req.params.id, 'cancelled');
      res.json({ success: true, id: req.params.id, status: 'cancelled' });
    } catch (error) {
      res.status(500).json({ success: false, error: 'Failed to cancel conditional order' });
    }
  });

  /**
   * Get funding rate history for a market
   */
  app.get('/perp/funding/:market', async (req, res) => {
    try {
      const limit = parseInt(req.query.limit as string || '24');
      const history = await perpStore.getFundingHistory(req.params.market, limit);
      res.json({
        success: true,
        history: history.map(h => ({
          rateBps: h.rateBps,
          longSize: h.longSize.toString(),
          shortSize: h.shortSize.toString(),
          appliedAt: h.appliedAt,
        })),
      });
    } catch (error) {
      res.status(500).json({ success: false, error: 'Failed to get funding history' });
    }
  });
}

// Helper: serialize position for JSON response
function serializePosition(p: PerpPositionRecord) {
  return {
    positionId: p.positionId,
    owner: p.owner,
    market: p.market,
    side: p.side,
    size: p.size.toString(),
    entryPrice: p.entryPrice.toString(),
    collateral: p.collateral.toString(),
    slotIndex: p.slotIndex,
    status: p.status,
    createdAt: p.createdAt,
    closedAt: p.closedAt,
    closePrice: p.closePrice?.toString(),
    pnlAmount: p.pnlAmount?.toString(),
    isProfit: p.isProfit,
    returnedCollateral: p.returnedCollateral?.toString(),
    txHash: p.txHash,
  };
}

// Module-level reference for the mark price oracle (set in start())
let markPriceOracle: MarkPriceOracle | null = null;

// =============================================================================
// WebSocket Handling
// =============================================================================

const WS_RATE_LIMIT_WINDOW_MS = 1000;
const WS_RATE_LIMIT_MAX = 10;

wss.on('connection', (ws, req) => {
  let userAddress: string | null = null;
  let messageCount = 0;
  let windowStart = Date.now();

  ws.on('message', async (data) => {
    // Rate limit check
    const now = Date.now();
    if (now - windowStart > WS_RATE_LIMIT_WINDOW_MS) {
      messageCount = 0;
      windowStart = now;
    }
    messageCount++;
    if (messageCount > WS_RATE_LIMIT_MAX) {
      securityLogger.wsRateLimitHit(undefined, userAddress || undefined);
      ws.send(JSON.stringify({ type: 'error', error: 'Rate limit exceeded' }));
      return;
    }

    try {
      const message = JSON.parse(data.toString());

      switch (message.type) {
        case 'subscribe':
          if (message.userAddress && typeof message.userAddress === 'string') {
            if (!isValidEvmAddress(message.userAddress)) {
              ws.send(JSON.stringify({ type: 'error', error: 'Invalid EVM address' }));
              break;
            }
            const normalizedAddress = message.userAddress.toLowerCase();
            userAddress = normalizedAddress;
            if (!wsClients.has(normalizedAddress)) {
              wsClients.set(normalizedAddress, new Set());
            }
            wsClients.get(normalizedAddress)!.add(ws);
            console.log(`[WS] Client subscribed: ${userAddress}`);
          }
          break;

        case 'unsubscribe':
          if (userAddress) {
            wsClients.get(userAddress)?.delete(ws);
          }
          break;

        default:
          console.warn(`[WS] Unknown message type: ${message.type}`);
      }
    } catch (error) {
      console.error('[WS] Failed to parse message:', error);
    }
  });

  ws.on('close', () => {
    if (userAddress) {
      wsClients.get(userAddress)?.delete(ws);
      console.log(`[WS] Client disconnected: ${userAddress}`);
    }
  });

  ws.on('error', (error) => {
    console.error('[WS] Error:', error);
  });
});

/**
 * Broadcast a message to all WebSocket clients for a user
 */
function broadcastToUser(userAddress: string, message: object): void {
  const normalizedAddress = userAddress.toLowerCase();
  const clients = wsClients.get(normalizedAddress);
  if (clients) {
    const payload = JSON.stringify(message);
    clients.forEach((client) => {
      if (client.readyState === WebSocket.OPEN) {
        client.send(payload);
      }
    });
  }
}

// =============================================================================
// FHE Coordinator Event Handlers
// =============================================================================

fheCoordinator.on('matchFound', (match) => {
  console.log(`[FHE] Match found: ${match.bidOrderId} <-> ${match.askOrderId}`);

  broadcastToUser(match.bidOwner, {
    type: 'match_found',
    orderId: match.bidOrderId,
    counterparty: 'hidden',
  });

  broadcastToUser(match.askOwner, {
    type: 'match_found',
    orderId: match.askOrderId,
    counterparty: 'hidden',
  });
});

fheCoordinator.on('settlementComplete', (settlement) => {
  console.log(`[FHE] Settlement complete: ${settlement.txHash}`);

  broadcastToUser(settlement.bidOwner, {
    type: 'settlement_complete',
    orderId: settlement.bidOrderId,
    txHash: settlement.txHash,
    decryptedAmount: settlement.decryptedAmount,
    decryptedPrice: settlement.decryptedPrice,
    encryptedFill: settlement.bidEncryptedFill
      ? Buffer.from(settlement.bidEncryptedFill).toString('base64')
      : undefined,
  });

  broadcastToUser(settlement.askOwner, {
    type: 'settlement_complete',
    orderId: settlement.askOrderId,
    txHash: settlement.txHash,
    decryptedAmount: settlement.decryptedAmount,
    decryptedPrice: settlement.decryptedPrice,
    encryptedFill: settlement.askEncryptedFill
      ? Buffer.from(settlement.askEncryptedFill).toString('base64')
      : undefined,
  });
});

fheCoordinator.on('error', (error) => {
  console.error('[FHE] Coordinator error:', error);
});

// =============================================================================
// Start Server
// =============================================================================

async function start(): Promise<void> {
  console.log('='.repeat(60));
  console.log('Vanta Privacy Layer Server');
  console.log('='.repeat(60));
  console.log(`RPC: ${config.rpcUrl}`);
  console.log(`Chain ID: ${config.chainId}`);
  console.log(`Vault: ${config.vaultAddress}`);
  console.log(`Coprocessor: ${config.coprocessorUrl}`);
  console.log(`Batch interval: ${config.batchIntervalMs}ms`);
  if (config.perpetualsEnabled) {
    console.log(`Perpetuals: ENABLED (${config.perpMarkets.join(', ') || 'no markets configured'})`);
    console.log(`PerpVault: ${config.perpVaultAddress}`);
  }
  console.log('='.repeat(60));

  // Initialize PostgreSQL database (if configured)
  try {
    await initDatabase();
    await orderStore.initPersistence();
    await perpStore.initPersistence();
    console.log(`[Server] Database: PostgreSQL (persistent)`);
  } catch (error) {
    if (config.nodeEnv === 'production') {
      throw new Error(`Database initialization failed in production: ${error}`);
    }
    console.warn('[Server] Database: in-memory (data will be lost on restart)');
  }

  // Initialize FHE coordinator
  await fheCoordinator.initialize();

  // Start batch processing
  fheCoordinator.startBatchProcessor();

  // Start perpetual futures background loops
  if (config.perpetualsEnabled && config.perpMarkets.length > 0) {
    console.log(`[Server] Perpetuals enabled: ${config.perpMarkets.join(', ')}`);

    // 1. Mark price oracle — polls Hyperliquid for mid prices
    markPriceOracle = new MarkPriceOracle(
      config.perpMarkets,
      3000, // poll every 3s
      async (market, price) => {
        try {
          const ticks = BigInt(Math.round(price * 100));
          await fheCoordinator.updateMarkPriceOnCoprocessor(market, ticks);
        } catch (err) {
          // Non-fatal: coprocessor may not be connected yet
          console.warn(`[Oracle] Failed to push mark price for ${market}:`, (err as Error).message);
        }
      },
    );
    markPriceOracle.start();

    // 2. Margin health check + auto-liquidation loop
    fheCoordinator.startMarginCheckLoop(config.perpMarkets, config.marginCheckIntervalMs);

    // 3. Conditional order evaluation (stop-loss / take-profit)
    startConditionalOrderLoop(
      config.perpMarkets,
      markPriceOracle,
      perpStore,
      fheCoordinator,
      evmClient,
      1000, // evaluate every 1s
      broadcastToUser,
    );

    console.log(`[Server] Perp loops started: oracle(3s), margin(${config.marginCheckIntervalMs}ms), conditionals(1s)`);
  }

  // Start HTTP/HTTPS server
  const protocol = isTlsConfigured ? 'https' : 'http';
  const wsProtocol = isTlsConfigured ? 'wss' : 'ws';
  server.listen(config.port, () => {
    console.log(`[Server] Listening on port ${config.port} (${isTlsConfigured ? 'TLS' : 'plaintext'})`);
    console.log(`[Server] REST API: ${protocol}://localhost:${config.port}`);
    console.log(`[Server] WebSocket: ${wsProtocol}://localhost:${config.port}/ws`);

    // Show dev mode banner
    if (config.nodeEnv !== 'production') {
      console.log('');
      console.log('='.repeat(66));
      console.log('                      DEVELOPMENT MODE                           ');
      console.log('='.repeat(66));
      console.log('  - Mock FHE decryption (hardcoded amounts: 1 token / 100 USDC)');
      console.log('  - In-memory order storage (data lost on restart)');
      console.log('  - Coprocessor connection optional (mock fallback active)');
      console.log('='.repeat(66));
      console.log('');
    }
  });
}

// Handle graceful shutdown
process.on('SIGINT', async () => {
  console.log('\n[Server] Shutting down...');
  fheCoordinator.stopBatchProcessor();
  server.close();
  await closeDatabase();
  process.exit(0);
});

process.on('SIGTERM', async () => {
  console.log('\n[Server] Shutting down...');
  fheCoordinator.stopBatchProcessor();
  server.close();
  await closeDatabase();
  process.exit(0);
});

// Start the server
start().catch((error) => {
  console.error('[Server] Failed to start:', error);
  process.exit(1);
});

export { app, server, wss };

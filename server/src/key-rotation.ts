/**
 * FHE Key Rotation Module
 *
 * Manages the lifecycle of FHE network keys including:
 * - Key generation ceremonies
 * - Graceful key transitions
 * - Key expiration monitoring
 * - Multi-epoch support for in-flight orders
 */

import { EventEmitter } from 'events';
import * as grpc from '@grpc/grpc-js';
import * as protoLoader from '@grpc/proto-loader';
import path from 'path';
import crypto from 'crypto';
import fs from 'fs';
import { FheNetworkKey } from './types.js';

// Key rotation configuration
export interface KeyRotationConfig {
  /** Key validity period in milliseconds (default: 7 days) */
  keyValidityMs: number;
  /** Time before expiry to start rotation (default: 1 day) */
  rotationLeadTimeMs: number;
  /** Grace period for old key after rotation (default: 1 hour) */
  gracePeriodMs: number;
  /** Minimum threshold for key generation ceremony */
  generationThreshold: number;
  /** Total number of key holders */
  totalKeyHolders: number;
  /** Coprocessor endpoints for distributed key generation */
  coprocessorEndpoints: string[];
  /** TLS configuration for gRPC connections */
  grpcTls?: {
    rootCertPath?: string;
    certChainPath?: string;
    privateKeyPath?: string;
  };
}

export interface KeyRotationState {
  status: 'stable' | 'rotating' | 'pending_ceremony' | 'ceremony_in_progress';
  currentEpoch: number;
  currentKey: FheNetworkKey | null;
  nextKey: FheNetworkKey | null;
  previousKey: FheNetworkKey | null;
  rotationStartedAt: number | null;
  lastCeremonyAt: number | null;
  pendingOrders: Map<number, number>; // epoch -> count of pending orders
}

export interface CeremonyParticipant {
  nodeId: string;
  endpoint: string;
  publicKeyShare: Buffer | null;
  readyForCeremony: boolean;
  lastHeartbeat: number;
}

export interface CeremonyResult {
  success: boolean;
  epoch: number;
  publicKey?: Buffer;
  evaluationKeyHash?: Buffer;
  participants: string[];
  timestamp: number;
  error?: string;
}

/**
 * Events emitted by KeyRotationManager
 */
export interface KeyRotationEvents {
  'rotation:started': { fromEpoch: number; toEpoch: number };
  'rotation:completed': { epoch: number; key: FheNetworkKey };
  'rotation:failed': { epoch: number; error: string };
  'ceremony:started': { epoch: number; participants: string[] };
  'ceremony:completed': CeremonyResult;
  'ceremony:failed': { epoch: number; error: string };
  'key:expiring': { epoch: number; expiresAt: number };
  'key:expired': { epoch: number };
}

// gRPC client type (loaded dynamically from proto)
interface DkgGrpcClient {
  dkgRound1: (request: any, callback: (err: any, response: any) => void) => void;
  dkgProcessRound1: (request: any, callback: (err: any, response: any) => void) => void;
  dkgRound2: (request: any, callback: (err: any, response: any) => void) => void;
  dkgProcessRound2: (request: any, callback: (err: any, response: any) => void) => void;
  dkgFinalize: (request: any, callback: (err: any, response: any) => void) => void;
  dkgGetStatus: (request: any, callback: (err: any, response: any) => void) => void;
  getEvaluationKey: (request: any, callback: (err: any, response: any) => void) => void;
}

export class KeyRotationManager extends EventEmitter {
  private config: KeyRotationConfig;
  private state: KeyRotationState;
  private participants: Map<string, CeremonyParticipant> = new Map();
  private monitorInterval: NodeJS.Timeout | null = null;
  private grpcClients: Map<string, DkgGrpcClient> = new Map();
  private protoDescriptor: any = null;

  constructor(config: Partial<KeyRotationConfig> = {}) {
    super();

    this.config = {
      keyValidityMs: config.keyValidityMs ?? 7 * 24 * 60 * 60 * 1000, // 7 days
      rotationLeadTimeMs: config.rotationLeadTimeMs ?? 24 * 60 * 60 * 1000, // 1 day
      gracePeriodMs: config.gracePeriodMs ?? 60 * 60 * 1000, // 1 hour
      generationThreshold: config.generationThreshold ?? 3,
      totalKeyHolders: config.totalKeyHolders ?? 5,
      coprocessorEndpoints: config.coprocessorEndpoints ?? [],
      grpcTls: config.grpcTls,
    };

    this.state = {
      status: 'stable',
      currentEpoch: 0,
      currentKey: null,
      nextKey: null,
      previousKey: null,
      rotationStartedAt: null,
      lastCeremonyAt: null,
      pendingOrders: new Map(),
    };

    this.loadProto();

    console.log('[KeyRotation] Initialized with config:', {
      keyValidityMs: this.config.keyValidityMs,
      rotationLeadTimeMs: this.config.rotationLeadTimeMs,
      threshold: `${this.config.generationThreshold}/${this.config.totalKeyHolders}`,
    });
  }

  /**
   * Load the gRPC proto definition
   */
  private loadProto(): void {
    try {
      // Use process.cwd() for compatibility with CommonJS
      // Proto path is relative to server directory (where server runs from)
      const protoPath = path.resolve(process.cwd(), '../coprocessor/proto/fhe_coprocessor.proto');
      const packageDefinition = protoLoader.loadSync(protoPath, {
        keepCase: true,
        longs: String,
        enums: String,
        defaults: true,
        oneofs: true,
      });
      this.protoDescriptor = grpc.loadPackageDefinition(packageDefinition);
      console.log('[KeyRotation] Proto loaded successfully');
    } catch (error) {
      console.warn('[KeyRotation] Could not load proto file, DKG will not work:', error);
    }
  }

  /**
   * Create gRPC credentials with TLS support.
   * Requires TLS in production, allows insecure in development.
   */
  private createGrpcCredentials(): grpc.ChannelCredentials {
    const tlsConfig = this.config.grpcTls;

    if (tlsConfig?.rootCertPath) {
      const rootCert = fs.readFileSync(tlsConfig.rootCertPath);
      const privateKey = tlsConfig.privateKeyPath
        ? fs.readFileSync(tlsConfig.privateKeyPath)
        : null;
      const certChain = tlsConfig.certChainPath
        ? fs.readFileSync(tlsConfig.certChainPath)
        : null;
      console.log('[KeyRotation] Using TLS for gRPC connections');
      return grpc.credentials.createSsl(rootCert, privateKey, certChain);
    }

    if (process.env.NODE_ENV === 'production') {
      throw new Error(
        '[KeyRotation] gRPC TLS is required in production. ' +
        'Set grpcTls.rootCertPath in the key rotation config.'
      );
    }

    console.warn('[KeyRotation] WARNING: Using insecure gRPC credentials (development only)');
    return grpc.credentials.createInsecure();
  }

  /**
   * Get or create a gRPC client for a node
   */
  private getClient(endpoint: string): DkgGrpcClient | null {
    if (!this.protoDescriptor) {
      return null;
    }

    let client = this.grpcClients.get(endpoint);
    if (!client) {
      try {
        const FheCoprocessorService = (this.protoDescriptor as any).fhe_coprocessor.FheCoprocessor;
        const credentials = this.createGrpcCredentials();
        client = new FheCoprocessorService(
          endpoint,
          credentials
        ) as DkgGrpcClient;
        this.grpcClients.set(endpoint, client);
        console.log(`[KeyRotation] Created gRPC client for ${endpoint}`);
      } catch (error) {
        console.error(`[KeyRotation] Failed to create gRPC client for ${endpoint}:`, error);
        return null;
      }
    }
    return client;
  }

  /**
   * Fetch evaluation key from coprocessor and compute its hash
   * M8 fix: Replaces placeholder Buffer.alloc(32) with actual hash
   */
  private async getEvaluationKeyHash(): Promise<Buffer> {
    // Try to get evaluation key from first available coprocessor
    for (const endpoint of this.config.coprocessorEndpoints) {
      const client = this.getClient(endpoint);
      if (!client) {
        continue;
      }

      try {
        const response = await new Promise<{ evaluation_key: Buffer; epoch: string }>((resolve, reject) => {
          client.getEvaluationKey({}, (err, response) => {
            if (err) {
              reject(err);
            } else {
              resolve(response);
            }
          });
        });

        // Hash the evaluation key bytes with SHA256
        const hash = crypto.createHash('sha256')
          .update(response.evaluation_key)
          .digest();

        console.log(`[KeyRotation] Fetched and hashed evaluation key from ${endpoint}`);
        return hash;
      } catch (error) {
        console.warn(`[KeyRotation] Failed to get evaluation key from ${endpoint}:`, error);
        // Continue to next endpoint
      }
    }

    // Fallback if no coprocessor is available
    console.warn('[KeyRotation] Could not fetch evaluation key from any coprocessor, using placeholder');
    return Buffer.alloc(32);
  }

  /**
   * Start the key rotation monitor
   */
  startMonitor(): void {
    if (this.monitorInterval) {
      return;
    }

    // Check every minute for key expiration
    this.monitorInterval = setInterval(() => {
      this.checkKeyExpiration();
    }, 60 * 1000);

    console.log('[KeyRotation] Monitor started');
  }

  /**
   * Stop the key rotation monitor
   */
  stopMonitor(): void {
    if (this.monitorInterval) {
      clearInterval(this.monitorInterval);
      this.monitorInterval = null;
      console.log('[KeyRotation] Monitor stopped');
    }
  }

  /**
   * Get current rotation state
   */
  getState(): KeyRotationState {
    return { ...this.state };
  }

  /**
   * Get the current active key
   */
  getCurrentKey(): FheNetworkKey | null {
    return this.state.currentKey;
  }

  /**
   * Get key for a specific epoch (for decrypting old orders)
   */
  getKeyForEpoch(epoch: number): FheNetworkKey | null {
    if (this.state.currentKey?.epoch === epoch) {
      return this.state.currentKey;
    }
    if (this.state.previousKey?.epoch === epoch) {
      // Check if previous key is still in grace period
      const gracePeriodEnd = (this.state.previousKey.expiresAt || 0) + this.config.gracePeriodMs;
      if (Date.now() < gracePeriodEnd) {
        return this.state.previousKey;
      }
    }
    if (this.state.nextKey?.epoch === epoch) {
      return this.state.nextKey;
    }
    return null;
  }

  /**
   * Set the current key (called when loading from coprocessor)
   */
  setCurrentKey(key: FheNetworkKey): void {
    // If we have a current key, move it to previous
    if (this.state.currentKey && this.state.currentKey.epoch !== key.epoch) {
      this.state.previousKey = this.state.currentKey;
    }

    this.state.currentKey = key;
    this.state.currentEpoch = key.epoch;
    this.state.status = 'stable';

    console.log(`[KeyRotation] Current key set to epoch ${key.epoch}, expires at ${new Date(key.expiresAt).toISOString()}`);
  }

  /**
   * Record that an order is using a specific key epoch
   */
  recordOrderEpoch(epoch: number): void {
    const count = this.state.pendingOrders.get(epoch) || 0;
    this.state.pendingOrders.set(epoch, count + 1);
  }

  /**
   * Record that an order using a specific epoch has been settled
   */
  settleOrderEpoch(epoch: number): void {
    const count = this.state.pendingOrders.get(epoch) || 0;
    if (count > 0) {
      this.state.pendingOrders.set(epoch, count - 1);
    }
    if (count <= 1) {
      this.state.pendingOrders.delete(epoch);
    }
  }

  /**
   * Check if key rotation is needed and initiate if necessary
   */
  private checkKeyExpiration(): void {
    if (!this.state.currentKey) {
      return;
    }

    const now = Date.now();
    const expiresAt = this.state.currentKey.expiresAt;
    const timeToExpiry = expiresAt - now;

    // Emit warning when key is about to expire
    if (timeToExpiry < this.config.rotationLeadTimeMs && this.state.status === 'stable') {
      console.warn(`[KeyRotation] Key epoch ${this.state.currentEpoch} expiring in ${Math.floor(timeToExpiry / 1000 / 60)} minutes`);

      this.emit('key:expiring', {
        epoch: this.state.currentEpoch,
        expiresAt,
      });

      // Start rotation process
      this.initiateRotation();
    }

    // Key has expired
    if (timeToExpiry < 0) {
      console.error(`[KeyRotation] Key epoch ${this.state.currentEpoch} has EXPIRED!`);

      this.emit('key:expired', {
        epoch: this.state.currentEpoch,
      });
    }
  }

  /**
   * Initiate key rotation
   */
  async initiateRotation(): Promise<void> {
    if (this.state.status !== 'stable') {
      console.log(`[KeyRotation] Rotation already in progress (status: ${this.state.status})`);
      return;
    }

    const fromEpoch = this.state.currentEpoch;
    const toEpoch = fromEpoch + 1;

    console.log(`[KeyRotation] Initiating rotation from epoch ${fromEpoch} to ${toEpoch}`);

    this.state.status = 'rotating';
    this.state.rotationStartedAt = Date.now();

    this.emit('rotation:started', { fromEpoch, toEpoch });

    try {
      // Start key generation ceremony
      await this.startCeremony(toEpoch);
    } catch (error) {
      console.error('[KeyRotation] Rotation initiation failed:', error);
      this.state.status = 'stable';
      this.emit('rotation:failed', {
        epoch: toEpoch,
        error: error instanceof Error ? error.message : String(error),
      });
    }
  }

  /**
   * Start a distributed key generation ceremony
   */
  async startCeremony(epoch: number): Promise<CeremonyResult> {
    console.log(`[KeyRotation] Starting DKG ceremony for epoch ${epoch}`);

    this.state.status = 'ceremony_in_progress';

    // Collect participating nodes
    const availableParticipants = Array.from(this.participants.values())
      .filter(p => p.readyForCeremony && Date.now() - p.lastHeartbeat < 60000);

    if (availableParticipants.length < this.config.generationThreshold) {
      const error = `Not enough participants for ceremony: ${availableParticipants.length}/${this.config.generationThreshold}`;
      console.error(`[KeyRotation] ${error}`);

      this.state.status = 'pending_ceremony';
      this.emit('ceremony:failed', { epoch, error });

      return {
        success: false,
        epoch,
        participants: availableParticipants.map(p => p.nodeId),
        timestamp: Date.now(),
        error,
      };
    }

    const participantIds = availableParticipants.map(p => p.nodeId);
    this.emit('ceremony:started', { epoch, participants: participantIds });

    try {
      // ========================================
      // Phase 1: Collect Round 1 messages (commitments + proofs)
      // ========================================
      console.log(`[KeyRotation] Phase 1: Collecting commitments from ${participantIds.length} nodes`);

      const round1Messages = new Map<string, any>();

      // Request Round 1 from all participants
      const round1Promises = availableParticipants.map(async (participant) => {
        const client = this.getClient(participant.endpoint);
        if (!client) {
          throw new Error(`No client for ${participant.nodeId}`);
        }

        return new Promise<void>((resolve, reject) => {
          client.dkgRound1(
            {
              epoch,
              participants: participantIds,
              threshold: this.config.generationThreshold,
            },
            (err: any, response: any) => {
              if (err) {
                reject(new Error(`${participant.nodeId}: ${err.message}`));
              } else if (!response.success) {
                reject(new Error(`${participant.nodeId}: ${response.error}`));
              } else {
                round1Messages.set(participant.nodeId, response);
                console.log(`[KeyRotation] Received Round 1 from ${participant.nodeId}`);
                resolve();
              }
            }
          );
        });
      });

      await Promise.all(round1Promises);
      console.log(`[KeyRotation] Collected ${round1Messages.size} Round 1 messages`);

      // Distribute Round 1 messages to all participants for verification
      for (const [senderId, message] of round1Messages) {
        const distributePromises = availableParticipants
          .filter(p => p.nodeId !== senderId)
          .map(async (recipient) => {
            const client = this.getClient(recipient.endpoint);
            if (!client) return;

            return new Promise<void>((resolve, reject) => {
              client.dkgProcessRound1(
                {
                  sender_node_id: senderId,
                  polynomial_commitment: message.polynomial_commitment,
                  schnorr_proofs: message.schnorr_proofs,
                  ecies_public_key: message.ecies_public_key,
                },
                (err: any, response: any) => {
                  if (err) {
                    console.error(`[KeyRotation] ${recipient.nodeId} failed to process Round 1 from ${senderId}: ${err.message}`);
                    reject(err);
                  } else if (!response.success) {
                    console.error(`[KeyRotation] ${recipient.nodeId} rejected Round 1 from ${senderId}: ${response.error}`);
                    reject(new Error(response.error));
                  } else {
                    resolve();
                  }
                }
              );
            });
          });

        await Promise.all(distributePromises);
      }

      // ========================================
      // Phase 2: Share distribution
      // ========================================
      console.log('[KeyRotation] Phase 2: Distributing encrypted key shares');

      // Get Round 2 shares from each participant
      for (const participant of availableParticipants) {
        const client = this.getClient(participant.endpoint);
        if (!client) continue;

        const shares = await new Promise<any[]>((resolve, reject) => {
          client.dkgRound2({}, (err: any, response: any) => {
            if (err) {
              reject(err);
            } else if (!response.success) {
              reject(new Error(response.error));
            } else {
              resolve(response.shares || []);
            }
          });
        });

        // Deliver each share to its recipient
        for (const share of shares) {
          const recipientParticipant = availableParticipants.find(p => p.nodeId === share.recipient_node_id);
          if (!recipientParticipant) continue;

          const recipientClient = this.getClient(recipientParticipant.endpoint);
          if (!recipientClient) continue;

          await new Promise<void>((resolve, reject) => {
            recipientClient.dkgProcessRound2(
              {
                sender_node_id: participant.nodeId,
                encrypted_share: share.encrypted_share,
              },
              (err: any, response: any) => {
                if (err) {
                  console.error(`[KeyRotation] Failed to deliver share from ${participant.nodeId} to ${share.recipient_node_id}`);
                  reject(err);
                } else if (!response.success) {
                  reject(new Error(response.error));
                } else {
                  resolve();
                }
              }
            );
          });
        }
        console.log(`[KeyRotation] ${participant.nodeId} distributed shares to ${shares.length} recipients`);
      }

      // ========================================
      // Phase 3: Finalize and collect group public key
      // ========================================
      console.log('[KeyRotation] Phase 3: Finalizing DKG');

      let groupPublicKey: Buffer | null = null;

      const finalizePromises = availableParticipants.map(async (participant) => {
        const client = this.getClient(participant.endpoint);
        if (!client) return;

        return new Promise<void>((resolve, reject) => {
          client.dkgFinalize({}, (err: any, response: any) => {
            if (err) {
              reject(err);
            } else if (!response.success) {
              reject(new Error(response.error));
            } else {
              // All nodes should derive the same group public key
              if (!groupPublicKey) {
                groupPublicKey = Buffer.from(response.group_public_key);
              }
              console.log(`[KeyRotation] ${participant.nodeId} finalized with index ${response.node_index}`);
              resolve();
            }
          });
        });
      });

      await Promise.all(finalizePromises);

      if (!groupPublicKey) {
        throw new Error('Failed to derive group public key');
      }

      // Create the new network key
      // M8 fix: Fetch and hash actual evaluation key from coprocessor
      const evaluationKeyHash = await this.getEvaluationKeyHash();

      const newKey: FheNetworkKey = {
        epoch,
        publicKey: groupPublicKey,
        evaluationKeyHash,
        threshold: this.config.generationThreshold,
        totalHolders: this.config.totalKeyHolders,
        keyHolders: participantIds as `0x${string}`[],
        createdAt: Date.now(),
        expiresAt: Date.now() + this.config.keyValidityMs,
      };

      console.log(`[KeyRotation] DKG ceremony completed for epoch ${epoch}`);

      // Set as next key (will become current when rotation completes)
      this.state.nextKey = newKey;

      const result: CeremonyResult = {
        success: true,
        epoch,
        publicKey: newKey.publicKey,
        evaluationKeyHash: newKey.evaluationKeyHash,
        participants: participantIds,
        timestamp: Date.now(),
      };

      this.state.lastCeremonyAt = Date.now();
      this.emit('ceremony:completed', result);

      // Complete the rotation
      await this.completeRotation(newKey);

      return result;
    } catch (error) {
      const errorMsg = error instanceof Error ? error.message : String(error);
      console.error(`[KeyRotation] Ceremony failed: ${errorMsg}`);

      this.state.status = 'pending_ceremony';
      this.emit('ceremony:failed', { epoch, error: errorMsg });

      return {
        success: false,
        epoch,
        participants: participantIds,
        timestamp: Date.now(),
        error: errorMsg,
      };
    }
  }

  /**
   * Complete the key rotation
   */
  private async completeRotation(newKey: FheNetworkKey): Promise<void> {
    console.log(`[KeyRotation] Completing rotation to epoch ${newKey.epoch}`);

    // Move current key to previous
    this.state.previousKey = this.state.currentKey;

    // Set new key as current
    this.state.currentKey = newKey;
    this.state.currentEpoch = newKey.epoch;
    this.state.nextKey = null;
    this.state.status = 'stable';
    this.state.rotationStartedAt = null;

    console.log(`[KeyRotation] Rotation complete. New epoch: ${newKey.epoch}`);

    this.emit('rotation:completed', { epoch: newKey.epoch, key: newKey });

    // Log pending orders on old epoch
    if (this.state.previousKey) {
      const oldEpochOrders = this.state.pendingOrders.get(this.state.previousKey.epoch) || 0;
      if (oldEpochOrders > 0) {
        console.log(`[KeyRotation] ${oldEpochOrders} orders pending on previous epoch ${this.state.previousKey.epoch}`);
      }
    }
  }

  /**
   * Register a ceremony participant (coprocessor node)
   */
  registerParticipant(nodeId: string, endpoint: string): void {
    this.participants.set(nodeId, {
      nodeId,
      endpoint,
      publicKeyShare: null,
      readyForCeremony: true,
      lastHeartbeat: Date.now(),
    });

    console.log(`[KeyRotation] Registered participant ${nodeId} at ${endpoint}`);
  }

  /**
   * Update participant heartbeat
   */
  updateParticipantHeartbeat(nodeId: string): void {
    const participant = this.participants.get(nodeId);
    if (participant) {
      participant.lastHeartbeat = Date.now();
    }
  }

  /**
   * Get ceremony status
   */
  getCeremonyStatus(): {
    status: string;
    participants: number;
    threshold: number;
    readyNodes: number;
  } {
    const readyNodes = Array.from(this.participants.values())
      .filter(p => p.readyForCeremony && Date.now() - p.lastHeartbeat < 60000)
      .length;

    return {
      status: this.state.status,
      participants: this.participants.size,
      threshold: this.config.generationThreshold,
      readyNodes,
    };
  }

  /**
   * Force trigger a key rotation (for testing/emergency)
   */
  async forceRotation(): Promise<CeremonyResult> {
    console.warn('[KeyRotation] FORCE ROTATION triggered');
    this.state.status = 'stable'; // Reset status to allow rotation
    await this.initiateRotation();

    // Return ceremony result if available
    if (this.state.nextKey) {
      return {
        success: true,
        epoch: this.state.nextKey.epoch,
        publicKey: this.state.nextKey.publicKey,
        participants: this.state.nextKey.keyHolders,
        timestamp: Date.now(),
      };
    }

    return {
      success: false,
      epoch: this.state.currentEpoch + 1,
      participants: [],
      timestamp: Date.now(),
      error: 'Rotation did not complete',
    };
  }

  /**
   * Get metrics for monitoring
   */
  getMetrics(): {
    currentEpoch: number;
    status: string;
    keyExpiresIn: number;
    pendingOrdersByEpoch: Record<number, number>;
    participantCount: number;
    readyParticipants: number;
  } {
    const keyExpiresIn = this.state.currentKey
      ? Math.max(0, this.state.currentKey.expiresAt - Date.now())
      : 0;

    const pendingOrdersByEpoch: Record<number, number> = {};
    for (const [epoch, count] of this.state.pendingOrders) {
      pendingOrdersByEpoch[epoch] = count;
    }

    const readyParticipants = Array.from(this.participants.values())
      .filter(p => p.readyForCeremony && Date.now() - p.lastHeartbeat < 60000)
      .length;

    return {
      currentEpoch: this.state.currentEpoch,
      status: this.state.status,
      keyExpiresIn,
      pendingOrdersByEpoch,
      participantCount: this.participants.size,
      readyParticipants,
    };
  }
}

// Singleton instance
let keyRotationManager: KeyRotationManager | null = null;

export function getKeyRotationManager(): KeyRotationManager {
  if (!keyRotationManager) {
    keyRotationManager = new KeyRotationManager();
  }
  return keyRotationManager;
}

export function initKeyRotation(config: Partial<KeyRotationConfig>): KeyRotationManager {
  keyRotationManager = new KeyRotationManager(config);
  return keyRotationManager;
}

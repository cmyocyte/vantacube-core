/**
 * Coprocessor Connection Pool
 *
 * Manages multiple FHE coprocessor endpoints with health checking
 * and automatic failover. Replaces single-endpoint dependency.
 *
 * Architecture:
 * - Active-passive: one primary, N backups
 * - Health checks every 30s on all nodes
 * - Automatic failover when primary becomes unhealthy
 * - Failback to preferred primary when it recovers
 *
 * Usage:
 *   const pool = new CoprocessorPool([
 *     { url: 'primary:50051', priority: 0 },
 *     { url: 'backup1:50051', priority: 1 },
 *     { url: 'backup2:50051', priority: 2 },
 *   ], { healthCheckIntervalMs: 30_000 });
 *   await pool.initialize(createClientFn);
 *   const client = pool.getActiveClient();
 */

import { EventEmitter } from 'events';

/** Configuration for a single coprocessor node */
export interface CoprocessorNode {
  /** gRPC endpoint URL (host:port) */
  url: string;
  /** Priority (0 = highest, used for failback preference) */
  priority: number;
  /** Optional label for logging */
  label?: string;
}

/** Health status of a coprocessor node */
export interface NodeHealth {
  url: string;
  healthy: boolean;
  lastChecked: number;
  lastHealthy: number;
  consecutiveFailures: number;
  version: string;
  latencyMs: number;
}

/** Pool configuration */
export interface CoprocessorPoolConfig {
  /** Health check interval in milliseconds (default: 30000) */
  healthCheckIntervalMs?: number;
  /** Number of consecutive failures before marking unhealthy (default: 3) */
  failureThreshold?: number;
  /** Health check timeout in milliseconds (default: 5000) */
  healthCheckTimeoutMs?: number;
}

/** Function type for creating a gRPC client from a URL */
export type CreateClientFn<T> = (url: string) => T;

/** Function type for performing a health check on a client */
export type HealthCheckFn<T> = (client: T) => Promise<{ healthy: boolean; version: string }>;

/**
 * Manages multiple coprocessor connections with automatic failover.
 */
export class CoprocessorPool<T> extends EventEmitter {
  private nodes: CoprocessorNode[];
  private clients: Map<string, T> = new Map();
  private health: Map<string, NodeHealth> = new Map();
  private activeUrl: string | null = null;
  private healthCheckInterval: NodeJS.Timeout | null = null;
  private createClient: CreateClientFn<T> | null = null;
  private healthCheckFn: HealthCheckFn<T> | null = null;

  private readonly failureThreshold: number;
  private readonly healthCheckIntervalMs: number;
  private readonly healthCheckTimeoutMs: number;

  constructor(nodes: CoprocessorNode[], config: CoprocessorPoolConfig = {}) {
    super();

    if (nodes.length === 0) {
      throw new Error('CoprocessorPool requires at least one node');
    }

    // Sort by priority (lowest first = highest priority)
    this.nodes = [...nodes].sort((a, b) => a.priority - b.priority);

    this.failureThreshold = config.failureThreshold ?? 3;
    this.healthCheckIntervalMs = config.healthCheckIntervalMs ?? 30_000;
    this.healthCheckTimeoutMs = config.healthCheckTimeoutMs ?? 5_000;

    // Initialize health tracking
    for (const node of this.nodes) {
      this.health.set(node.url, {
        url: node.url,
        healthy: false,
        lastChecked: 0,
        lastHealthy: 0,
        consecutiveFailures: 0,
        version: '',
        latencyMs: 0,
      });
    }
  }

  /**
   * Initialize the pool: create clients and start health checking.
   */
  async initialize(
    createClient: CreateClientFn<T>,
    healthCheck: HealthCheckFn<T>
  ): Promise<void> {
    this.createClient = createClient;
    this.healthCheckFn = healthCheck;

    // Create gRPC clients for all nodes
    for (const node of this.nodes) {
      const client = createClient(node.url);
      this.clients.set(node.url, client);
      console.log(`[CoprocessorPool] Created client for ${node.label || node.url}`);
    }

    // Run initial health check on all nodes
    await this.checkAllHealth();

    // Select initial active node
    this.selectActiveNode();

    // Start periodic health checks
    this.healthCheckInterval = setInterval(() => {
      this.checkAllHealth().then(() => {
        this.selectActiveNode();
      });
    }, this.healthCheckIntervalMs);

    console.log(`[CoprocessorPool] Initialized with ${this.nodes.length} node(s), active: ${this.activeUrl}`);
  }

  /**
   * Get the currently active gRPC client.
   * Returns null if no healthy nodes are available.
   */
  getActiveClient(): T | null {
    if (!this.activeUrl) return null;
    return this.clients.get(this.activeUrl) || null;
  }

  /**
   * Get the active node URL.
   */
  getActiveUrl(): string | null {
    return this.activeUrl;
  }

  /**
   * Check if the pool has any healthy nodes.
   */
  isConnected(): boolean {
    return this.activeUrl !== null;
  }

  /**
   * Get health status for all nodes.
   */
  getHealthStatus(): NodeHealth[] {
    return Array.from(this.health.values());
  }

  /**
   * Get a summary for API responses.
   */
  getSummary(): {
    activeNode: string | null;
    totalNodes: number;
    healthyNodes: number;
    nodes: Array<{ url: string; healthy: boolean; latencyMs: number }>;
  } {
    const healthyCount = Array.from(this.health.values()).filter(h => h.healthy).length;
    return {
      activeNode: this.activeUrl,
      totalNodes: this.nodes.length,
      healthyNodes: healthyCount,
      nodes: Array.from(this.health.values()).map(h => ({
        url: h.url,
        healthy: h.healthy,
        latencyMs: h.latencyMs,
      })),
    };
  }

  /**
   * Force failover to the next healthy node.
   * Useful when the active node is returning errors but passing health checks.
   */
  forceFailover(): boolean {
    if (!this.activeUrl) return false;

    const currentHealth = this.health.get(this.activeUrl);
    if (currentHealth) {
      currentHealth.healthy = false;
      currentHealth.consecutiveFailures = this.failureThreshold;
    }

    const previousActive = this.activeUrl;
    this.selectActiveNode();

    if (this.activeUrl !== previousActive) {
      console.log(`[CoprocessorPool] Forced failover: ${previousActive} -> ${this.activeUrl}`);
      return true;
    }

    console.warn('[CoprocessorPool] No alternative nodes available for failover');
    return false;
  }

  /**
   * Stop health checking and clean up.
   */
  stop(): void {
    if (this.healthCheckInterval) {
      clearInterval(this.healthCheckInterval);
      this.healthCheckInterval = null;
    }
  }

  /**
   * Run health checks on all nodes concurrently.
   */
  private async checkAllHealth(): Promise<void> {
    if (!this.healthCheckFn) return;

    const checks = this.nodes.map(async (node) => {
      const client = this.clients.get(node.url);
      if (!client) return;

      const health = this.health.get(node.url)!;
      const start = Date.now();

      try {
        const result = await Promise.race([
          this.healthCheckFn!(client),
          new Promise<never>((_, reject) =>
            setTimeout(() => reject(new Error('Health check timeout')), this.healthCheckTimeoutMs)
          ),
        ]);

        health.latencyMs = Date.now() - start;
        health.lastChecked = Date.now();
        health.version = result.version;

        if (result.healthy) {
          health.healthy = true;
          health.lastHealthy = Date.now();
          health.consecutiveFailures = 0;
        } else {
          health.consecutiveFailures++;
          if (health.consecutiveFailures >= this.failureThreshold) {
            health.healthy = false;
          }
        }
      } catch {
        health.latencyMs = Date.now() - start;
        health.lastChecked = Date.now();
        health.consecutiveFailures++;
        if (health.consecutiveFailures >= this.failureThreshold) {
          if (health.healthy) {
            console.warn(
              `[CoprocessorPool] Node ${node.label || node.url} marked unhealthy after ${health.consecutiveFailures} failures`
            );
            health.healthy = false;
            this.emit('nodeDown', node.url);
          }
        }
      }
    });

    await Promise.allSettled(checks);
  }

  /**
   * Select the active node based on priority and health.
   * Prefers the highest-priority healthy node (failback).
   */
  private selectActiveNode(): void {
    const previousActive = this.activeUrl;

    // Find the highest-priority healthy node
    for (const node of this.nodes) {
      const health = this.health.get(node.url);
      if (health?.healthy) {
        this.activeUrl = node.url;
        if (previousActive !== this.activeUrl) {
          const label = node.label || node.url;
          if (previousActive) {
            console.log(`[CoprocessorPool] Failover: ${previousActive} -> ${label}`);
          } else {
            console.log(`[CoprocessorPool] Active node: ${label}`);
          }
          this.emit('activeNodeChanged', {
            previous: previousActive,
            current: this.activeUrl,
          });
        }
        return;
      }
    }

    // No healthy nodes
    if (this.activeUrl !== null) {
      console.error('[CoprocessorPool] All nodes unhealthy, no active coprocessor');
      this.activeUrl = null;
      this.emit('allNodesDown');
    }
  }
}

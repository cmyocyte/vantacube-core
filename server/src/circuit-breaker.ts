/**
 * Circuit Breaker for Coprocessor
 *
 * Implements the Circuit Breaker pattern to prevent cascading failures
 * when the coprocessor is unavailable or experiencing issues.
 *
 * States:
 * - CLOSED: Normal operation, requests pass through
 * - OPEN: Too many failures, all requests fail fast
 * - HALF_OPEN: Testing if service recovered, limited requests pass through
 */

export type CircuitState = 'CLOSED' | 'OPEN' | 'HALF_OPEN';

export interface CircuitBreakerConfig {
  /** Number of failures before opening circuit (default: 5) */
  threshold?: number;
  /** Time to wait before entering HALF_OPEN state in ms (default: 60000 = 1 min) */
  timeout?: number;
  /** Name for logging purposes */
  name?: string;
}

export class CircuitBreaker {
  private state: CircuitState = 'CLOSED';
  private failureCount = 0;
  private lastFailureTime = 0;
  private threshold: number;
  private timeout: number;
  private name: string;

  constructor(config: CircuitBreakerConfig = {}) {
    this.threshold = config.threshold ?? 5;
    this.timeout = config.timeout ?? 60000; // 1 minute
    this.name = config.name ?? 'CircuitBreaker';
  }

  /**
   * Execute a function with circuit breaker protection
   *
   * @param fn - The async function to execute
   * @returns The function's result
   * @throws Error if circuit is OPEN
   */
  async call<T>(fn: () => Promise<T>): Promise<T> {
    // Check if circuit should transition from OPEN to HALF_OPEN
    if (this.state === 'OPEN') {
      const elapsed = Date.now() - this.lastFailureTime;
      if (elapsed >= this.timeout) {
        console.log(`[${this.name}] Timeout expired, entering HALF_OPEN state`);
        this.state = 'HALF_OPEN';
        this.failureCount = Math.floor(this.threshold / 2);
      } else {
        throw new Error(
          `Circuit breaker is OPEN - ${this.name} unavailable (retry in ${Math.ceil((this.timeout - elapsed) / 1000)}s)`
        );
      }
    }

    try {
      const result = await fn();
      this.onSuccess();
      return result;
    } catch (error) {
      this.onFailure();
      throw error;
    }
  }

  /**
   * Handle successful execution
   */
  private onSuccess() {
    if (this.state === 'HALF_OPEN') {
      console.log(`[${this.name}] Service recovered, closing circuit`);
      this.state = 'CLOSED';
    }
    this.failureCount = 0;
  }

  /**
   * Handle failed execution
   */
  private onFailure() {
    this.failureCount++;
    this.lastFailureTime = Date.now();

    if (this.failureCount >= this.threshold) {
      console.warn(
        `[${this.name}] Failure threshold reached (${this.failureCount}/${this.threshold}), opening circuit`
      );
      this.state = 'OPEN';
    }
  }

  /**
   * Get current circuit state
   */
  getState(): CircuitState {
    return this.state;
  }

  /**
   * Get current failure count
   */
  getFailureCount(): number {
    return this.failureCount;
  }

  /**
   * Reset circuit breaker to CLOSED state
   * (for testing or manual recovery)
   */
  reset() {
    this.state = 'CLOSED';
    this.failureCount = 0;
    this.lastFailureTime = 0;
    console.log(`[${this.name}] Circuit manually reset`);
  }

  /**
   * Get circuit breaker status for health checks
   */
  getStatus() {
    return {
      state: this.state,
      failureCount: this.failureCount,
      threshold: this.threshold,
      lastFailureTime: this.lastFailureTime,
    };
  }
}

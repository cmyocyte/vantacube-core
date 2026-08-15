/**
 * Nexus WebSocket Client
 *
 * Provides real-time updates for orders, matches, and settlements.
 */

import type { Address, Hash } from 'viem';

/** Browser-compatible EventEmitter implementation */
type EventHandler = (...args: unknown[]) => void;

class EventEmitter {
  private events: Map<string, EventHandler[]> = new Map();

  on(event: string, handler: EventHandler): this {
    if (!this.events.has(event)) {
      this.events.set(event, []);
    }
    this.events.get(event)!.push(handler);
    return this;
  }

  off(event: string, handler: EventHandler): this {
    const handlers = this.events.get(event);
    if (handlers) {
      const index = handlers.indexOf(handler);
      if (index !== -1) {
        handlers.splice(index, 1);
      }
    }
    return this;
  }

  emit(event: string, ...args: unknown[]): boolean {
    const handlers = this.events.get(event);
    if (handlers && handlers.length > 0) {
      handlers.forEach((handler) => handler(...args));
      return true;
    }
    return false;
  }

  removeAllListeners(event?: string): this {
    if (event) {
      this.events.delete(event);
    } else {
      this.events.clear();
    }
    return this;
  }
}

/** WebSocket connection states */
export enum ConnectionState {
  Disconnected = 'disconnected',
  Connecting = 'connecting',
  Connected = 'connected',
  Reconnecting = 'reconnecting',
}

/** Settlement sign request from server */
export interface SettlementSignRequest {
  matchId: Hash;
  /** Amount being traded (in smallest units) */
  amountIn: string;
  /** Amount being received (in smallest units) */
  amountOut: string;
  /** Token address being traded */
  inputMint: Address;
  /** Token address being received */
  outputMint: Address;
  /** Counterparty address */
  counterparty: Address;
}

/** Settlement complete event */
export interface SettlementCompleteEvent {
  orderId: string;
  matchId: Hash;
  txHash: Hash;
  decryptedAmount: string;
  decryptedPrice: string;
}

/** Settlement refunded event */
export interface SettlementRefundedEvent {
  matchId: Hash;
  reason: string;
  txHash?: Hash;
}

/** Match found event */
export interface MatchFoundEvent {
  orderId: string;
  matchId: Hash;
  counterparty: Address;
}

/** Order submitted event */
export interface OrderSubmittedEvent {
  orderId: string;
  orderHash: Hash;
  status: string;
}

/** Order cancelled event */
export interface OrderCancelledEvent {
  orderId: string;
  orderHash: Hash;
}

/** WebSocket client configuration */
export interface NexusWebSocketConfig {
  /** Server WebSocket URL (e.g., wss://api.nexus.xyz/ws) */
  serverUrl: string;
  /** Auto-reconnect on disconnect */
  autoReconnect?: boolean;
  /** Reconnect delay in milliseconds */
  reconnectDelay?: number;
  /** Maximum reconnect attempts */
  maxReconnectAttempts?: number;
}

/**
 * Nexus WebSocket Client
 *
 * Events:
 * - 'connected' - Connection established
 * - 'disconnected' - Connection lost
 * - 'error' - Error occurred
 * - 'orderSubmitted' - Order was submitted
 * - 'orderCancelled' - Order was cancelled
 * - 'matchFound' - A match was found for your order
 * - 'settlementSignRequest' - Server requests you sign a settlement
 * - 'settlementComplete' - Settlement finished successfully
 * - 'settlementRefunded' - Settlement was refunded
 */
export class NexusWebSocket extends EventEmitter {
  private ws: WebSocket | null = null;
  private config: Required<NexusWebSocketConfig>;
  private userAddress: Address | null = null;
  private reconnectAttempts = 0;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private _state: ConnectionState = ConnectionState.Disconnected;

  constructor(config: NexusWebSocketConfig) {
    super();
    this.config = {
      serverUrl: config.serverUrl,
      autoReconnect: config.autoReconnect ?? true,
      reconnectDelay: config.reconnectDelay ?? 3000,
      maxReconnectAttempts: config.maxReconnectAttempts ?? 10,
    };
  }

  /** Get current connection state */
  get state(): ConnectionState {
    return this._state;
  }

  /** Check if connected */
  get isConnected(): boolean {
    return this._state === ConnectionState.Connected;
  }

  /**
   * Connect to the WebSocket server
   *
   * @param userAddress User's wallet address to subscribe to
   */
  connect(userAddress: Address): void {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      // Already connected, just re-subscribe
      this.subscribe(userAddress);
      return;
    }

    this.userAddress = userAddress;
    this._state = ConnectionState.Connecting;

    try {
      this.ws = new WebSocket(this.config.serverUrl);

      this.ws.onopen = () => {
        this._state = ConnectionState.Connected;
        this.reconnectAttempts = 0;
        console.log('[Nexus WS] Connected');
        this.emit('connected');

        // Subscribe to user events
        if (this.userAddress) {
          this.subscribe(this.userAddress);
        }
      };

      this.ws.onclose = (event) => {
        const wasConnected = this._state === ConnectionState.Connected;
        this._state = ConnectionState.Disconnected;
        console.log(`[Nexus WS] Disconnected: ${event.code} ${event.reason}`);
        this.emit('disconnected', { code: event.code, reason: event.reason });

        // Attempt reconnect if enabled and was previously connected
        if (this.config.autoReconnect && wasConnected) {
          this.scheduleReconnect();
        }
      };

      this.ws.onerror = (event) => {
        console.error('[Nexus WS] Error:', event);
        this.emit('error', event);
      };

      this.ws.onmessage = (event) => {
        this.handleMessage(event.data);
      };
    } catch (error) {
      this._state = ConnectionState.Disconnected;
      console.error('[Nexus WS] Failed to connect:', error);
      this.emit('error', error);

      if (this.config.autoReconnect) {
        this.scheduleReconnect();
      }
    }
  }

  /**
   * Disconnect from the server
   */
  disconnect(): void {
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }

    if (this.ws) {
      // Unsubscribe first
      if (this.userAddress && this.ws.readyState === WebSocket.OPEN) {
        this.send({ type: 'unsubscribe' });
      }

      this.ws.close();
      this.ws = null;
    }

    this._state = ConnectionState.Disconnected;
    this.userAddress = null;
    this.reconnectAttempts = 0;
  }

  /**
   * Acknowledge a settlement (indicate user has seen it)
   *
   * Settlements on HyperEVM are handled by the coprocessor
   * without requiring user signatures. This just acknowledges receipt.
   *
   * @param matchId Match ID from the settlement notification
   */
  acknowledgeSettlement(matchId: Hash): void {
    this.send({
      type: 'settlement_ack',
      matchId,
    });
  }

  /** Subscribe to events for a user */
  private subscribe(userAddress: Address): void {
    this.send({
      type: 'subscribe',
      userAddress,
    });
    console.log(`[Nexus WS] Subscribed to ${userAddress}`);
  }

  /** Schedule a reconnection attempt */
  private scheduleReconnect(): void {
    if (this.reconnectAttempts >= this.config.maxReconnectAttempts) {
      console.log('[Nexus WS] Max reconnect attempts reached');
      this.emit('error', new Error('Max reconnect attempts reached'));
      return;
    }

    this._state = ConnectionState.Reconnecting;
    this.reconnectAttempts++;

    const delay =
      this.config.reconnectDelay * Math.pow(1.5, this.reconnectAttempts - 1);
    console.log(
      `[Nexus WS] Reconnecting in ${delay}ms (attempt ${this.reconnectAttempts})`
    );

    this.reconnectTimer = setTimeout(() => {
      if (this.userAddress) {
        this.connect(this.userAddress);
      }
    }, delay);
  }

  /** Send a message to the server */
  private send(message: object): void {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify(message));
    } else {
      console.warn('[Nexus WS] Cannot send message - not connected');
    }
  }

  /** Handle incoming message from server */
  private handleMessage(data: string): void {
    try {
      const message = JSON.parse(data);

      switch (message.type) {
        case 'order_submitted':
          this.emit('orderSubmitted', {
            orderId: message.orderId,
            orderHash: message.orderHash as Hash,
            status: message.status,
          } as OrderSubmittedEvent);
          break;

        case 'order_cancelled':
          this.emit('orderCancelled', {
            orderId: message.orderId,
            orderHash: message.orderHash as Hash,
          } as OrderCancelledEvent);
          break;

        case 'match_found':
          this.emit('matchFound', {
            orderId: message.orderId,
            matchId: message.matchId as Hash,
            counterparty: message.counterparty as Address,
          } as MatchFoundEvent);
          break;

        case 'settlement_notification':
          // Coprocessor has initiated settlement - user is notified
          this.emit('settlementSignRequest', {
            matchId: message.matchId as Hash,
            amountIn: message.amountIn,
            amountOut: message.amountOut,
            inputMint: message.inputMint as Address,
            outputMint: message.outputMint as Address,
            counterparty: message.counterparty as Address,
          } as SettlementSignRequest);
          break;

        case 'settlement_complete':
          this.emit('settlementComplete', {
            orderId: message.orderId,
            matchId: message.matchId as Hash,
            txHash: message.txHash as Hash,
            decryptedAmount: message.decryptedAmount,
            decryptedPrice: message.decryptedPrice,
          } as SettlementCompleteEvent);
          break;

        case 'settlement_refunded':
          this.emit('settlementRefunded', {
            matchId: message.matchId as Hash,
            reason: message.reason,
            txHash: message.txHash as Hash | undefined,
          } as SettlementRefundedEvent);
          break;

        default:
          console.log(`[Nexus WS] Unknown message type: ${message.type}`);
      }
    } catch (error) {
      console.error('[Nexus WS] Failed to parse message:', error);
    }
  }
}

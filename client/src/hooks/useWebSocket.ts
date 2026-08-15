import { useState, useEffect, useCallback, useRef } from 'react';
import { useWallet } from '../contexts/WalletContext';
import {
  NexusWebSocket,
  ConnectionState,
  SettlementSignRequest,
  SettlementCompleteEvent,
  SettlementRefundedEvent,
  MatchFoundEvent,
  OrderSubmittedEvent,
} from '@nexus/sdk';

export interface UseWebSocketOptions {
  /** WebSocket server URL (e.g., ws://localhost:3003/ws) */
  serverUrl: string;
  /** Auto-connect when wallet is connected */
  autoConnect?: boolean;
  /** Callback when a settlement sign request is received */
  onSettlementSignRequest?: (request: SettlementSignRequest) => void;
  /** Callback when settlement is complete */
  onSettlementComplete?: (event: SettlementCompleteEvent) => void;
  /** Callback when settlement is refunded */
  onSettlementRefunded?: (event: SettlementRefundedEvent) => void;
  /** Callback when a match is found */
  onMatchFound?: (event: MatchFoundEvent) => void;
  /** Callback when an order is submitted */
  onOrderSubmitted?: (event: OrderSubmittedEvent) => void;
}

export interface UseWebSocketReturn {
  /** Current connection state */
  connectionState: ConnectionState;
  /** Whether connected to WebSocket */
  isConnected: boolean;
  /** Pending settlement sign request (if any) */
  pendingSettlement: SettlementSignRequest | null;
  /** Connect to WebSocket server */
  connect: () => void;
  /** Disconnect from WebSocket server */
  disconnect: () => void;
  /** Acknowledge a settlement */
  acknowledgeSettlement: (matchId: string) => void;
  /** Clear the pending settlement */
  clearPendingSettlement: () => void;
  /** Last error message */
  error: string | null;
}

/**
 * React hook for Vanta WebSocket connection
 *
 * Provides real-time updates for orders, matches, and settlements.
 */
export function useWebSocket(options: UseWebSocketOptions): UseWebSocketReturn {
  const { address, isConnected: walletConnected } = useWallet();
  const wsRef = useRef<NexusWebSocket | null>(null);

  const [connectionState, setConnectionState] = useState<ConnectionState>(
    ConnectionState.Disconnected
  );
  const [pendingSettlement, setPendingSettlement] = useState<SettlementSignRequest | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Create WebSocket instance
  useEffect(() => {
    wsRef.current = new NexusWebSocket({ serverUrl: options.serverUrl });

    const ws = wsRef.current;

    // Connection events
    ws.on('connected', () => {
      setConnectionState(ConnectionState.Connected);
      setError(null);
    });

    ws.on('disconnected', () => {
      setConnectionState(ConnectionState.Disconnected);
    });

    ws.on('error', (err) => {
      const error = err as Error;
      setError(error.message || 'WebSocket error');
    });

    // Order events
    ws.on('orderSubmitted', (event) => {
      options.onOrderSubmitted?.(event as OrderSubmittedEvent);
    });

    ws.on('matchFound', (event) => {
      options.onMatchFound?.(event as MatchFoundEvent);
    });

    // Settlement events
    ws.on('settlementSignRequest', (request) => {
      const req = request as SettlementSignRequest;
      setPendingSettlement(req);
      options.onSettlementSignRequest?.(req);
    });

    ws.on('settlementSignedAck', () => {
      setPendingSettlement(null);
    });

    ws.on('settlementSignedError', (event) => {
      const e = event as { matchId: string; error: string };
      setError(`Settlement signing failed: ${e.error}`);
    });

    ws.on('settlementComplete', (event) => {
      const e = event as SettlementCompleteEvent;
      setPendingSettlement(null);
      options.onSettlementComplete?.(e);
    });

    ws.on('settlementRefunded', (event) => {
      const e = event as SettlementRefundedEvent;
      setPendingSettlement(null);
      options.onSettlementRefunded?.(e);
    });

    return () => {
      ws.disconnect();
      ws.removeAllListeners();
    };
  }, [options.serverUrl]);

  // Auto-connect when wallet connects
  useEffect(() => {
    if (options.autoConnect !== false && address && wsRef.current) {
      wsRef.current.connect(address);
    }
  }, [address, options.autoConnect]);

  // Disconnect when wallet disconnects
  useEffect(() => {
    if (!walletConnected && wsRef.current) {
      wsRef.current.disconnect();
    }
  }, [walletConnected]);

  const connect = useCallback(() => {
    if (address && wsRef.current) {
      wsRef.current.connect(address);
    }
  }, [address]);

  const disconnect = useCallback(() => {
    if (wsRef.current) {
      wsRef.current.disconnect();
    }
  }, []);

  const acknowledgeSettlement = useCallback(
    (matchId: string) => {
      if (wsRef.current) {
        wsRef.current.acknowledgeSettlement(matchId as `0x${string}`);
      }
    },
    []
  );

  const clearPendingSettlement = useCallback(() => {
    setPendingSettlement(null);
  }, []);

  return {
    connectionState,
    isConnected: connectionState === ConnectionState.Connected,
    pendingSettlement,
    connect,
    disconnect,
    acknowledgeSettlement,
    clearPendingSettlement,
    error,
  };
}

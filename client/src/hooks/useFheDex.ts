import { useState, useCallback, useEffect } from 'react';
import { useWallet } from '../contexts/WalletContext';
import type { Address } from 'viem';
import {
  NexusClient,
  CreateOrderParams,
  OrderStatus,
  initializeBfvWasm,
  initializeBfvSimd,
  isBfvSimdAvailable,
  setEncryptionBackend,
  EncryptionBackend,
} from '@nexus/sdk';
import { VANTA_VAULT_ADDRESS } from '../config/wagmi';

/**
 * React hook for interacting with the Vanta FHE Privacy Layer
 *
 * Provides functions for order submission, cancellation, and status queries.
 * Automatically handles FHE encryption initialization.
 */
// Module-level flag to avoid re-initializing BFV WASM on every mount/navigation
let bfvInitialized = false;
let bfvInitPromise: Promise<void> | null = null;

export function useFheDex(serverUrl: string) {
  const { address, isConnected, signTypedDataAsync, bfvPublicKey, decryptFill } = useWallet();

  const [client] = useState(() => new NexusClient({ serverUrl, vaultAddress: VANTA_VAULT_ADDRESS }));
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [isEncryptionReady, setIsEncryptionReady] = useState(bfvInitialized);
  const [isMockMode, setIsMockMode] = useState(false);
  const [encryptionError, setEncryptionError] = useState<string | null>(null);
  const [submitStage, setSubmitStage] = useState<'encrypting' | 'signing' | 'submitting' | 'queued' | null>(null);
  const [lastCiphertextSize, setLastCiphertextSize] = useState<number | null>(null);
  const [lastCiphertextPreview, setLastCiphertextPreview] = useState<string | null>(null);

  /**
   * Initialize the FHE encryption module
   * Call this early to pre-load WASM for faster order submission
   */
  const initializeEncryption = useCallback(async () => {
    // Skip if already initialized (e.g. navigated back to this page)
    if (bfvInitialized) {
      setIsEncryptionReady(true);
      return;
    }

    // If another mount is already initializing, wait for it
    if (bfvInitPromise) {
      await bfvInitPromise;
      setIsEncryptionReady(true);
      return;
    }

    bfvInitPromise = (async () => {
      try {
        // Fetch server's FHE public key
        const response = await fetch(`${serverUrl}/fhe/public-key`);
        if (!response.ok) {
          throw new Error(`Failed to fetch public key: ${response.status}`);
        }
        const data = await response.json();

        // Check if server is in mock mode (no real FHE coprocessor)
        if (data.mock) {
          console.log('[useFheDex] Server in mock mode - using mock encryption');
          setEncryptionBackend(EncryptionBackend.MOCK);
          setIsMockMode(true);
          setIsEncryptionReady(true);
          bfvInitialized = true;
          return;
        }

        // Real FHE mode — decode public key and initialize BFV WASM
        const publicKeyBase64: string = data.publicKey;
        const binaryString = atob(publicKeyBase64);
        const publicKeyBytes = new Uint8Array(binaryString.length);
        for (let i = 0; i < binaryString.length; i++) {
          publicKeyBytes[i] = binaryString.charCodeAt(i);
        }
        console.log(`[useFheDex] Initializing BFV WASM with ${publicKeyBytes.length} byte public key...`);

        await initializeBfvWasm(publicKeyBytes);
        console.log('[useFheDex] BFV WASM initialized — real FHE encryption active');

        // Initialize SIMD for oblivious insertion if server supports it
        if (data.simdPublicKey && data.capabilities?.obliviousInsertion) {
          try {
            const simdBinaryString = atob(data.simdPublicKey);
            const simdPkBytes = new Uint8Array(simdBinaryString.length);
            for (let i = 0; i < simdBinaryString.length; i++) {
              simdPkBytes[i] = simdBinaryString.charCodeAt(i);
            }
            const numBuckets = data.numBuckets ?? 128;
            await initializeBfvSimd(simdPkBytes, numBuckets);
            console.log(`[useFheDex] BFV SIMD initialized — oblivious insertion available (${numBuckets} buckets)`);
          } catch (simdErr) {
            console.warn('[useFheDex] SIMD init failed (oblivious insertion unavailable):', simdErr);
          }
        }

        setIsEncryptionReady(true);
        setEncryptionError(null);
        bfvInitialized = true;
      } catch (err) {
        const errMsg = err instanceof Error ? err.message : 'Unknown encryption error';
        console.error('[useFheDex] Failed to initialize FHE encryption:', errMsg);
        setEncryptionError(errMsg);
        // Fall back to mock mode so users can still interact
        console.warn('[useFheDex] Falling back to mock encryption');
        setEncryptionBackend(EncryptionBackend.MOCK);
        setIsMockMode(true);
        setIsEncryptionReady(true);
        bfvInitialized = true;
      }
    })();

    await bfvInitPromise;
    bfvInitPromise = null;
  }, [serverUrl]);

  // Auto-initialize encryption on mount
  useEffect(() => {
    initializeEncryption();
  }, [initializeEncryption]);

  /**
   * Submit an encrypted order
   *
   * Flow: encrypt → sign commitment → POST to server
   * On-chain vault commitment is optional and handled separately.
   */
  const submitOrder = useCallback(
    async (params: CreateOrderParams) => {
      setLoading(true);
      setError(null);
      setSubmitStage('encrypting');

      try {
        if (!address) {
          throw new Error('Wallet not connected');
        }

        // Create and encrypt order
        const encryptedOrder = await client.createOrder(params);

        // Capture ciphertext metadata for demo UI
        setLastCiphertextSize(encryptedOrder.ciphertextSize || 0);
        if (encryptedOrder.ciphertextList) {
          const ctBytes = new Uint8Array(encryptedOrder.ciphertextList);
          const first = Array.from(ctBytes.slice(0, 32)).map(b => b.toString(16).padStart(2, '0')).join('');
          const last = Array.from(ctBytes.slice(-32)).map(b => b.toString(16).padStart(2, '0')).join('');
          setLastCiphertextPreview(`${first}...${last}`);
        }

        setSubmitStage('signing');

        // Sign the commitment to prove ownership
        const commitmentHex = Array.from(new Uint8Array(encryptedOrder.commitment))
          .map(b => b.toString(16).padStart(2, '0')).join('');
        const nonce = Date.now();
        const expiresAt = encryptedOrder.expiresAt;

        // EIP-712 typed data signing — user sees a readable structured approval.
        // Works with Phantom, MetaMask, and other modern EVM wallets.
        let signature: string | undefined;
        try {
          signature = await signTypedDataAsync({
            domain: {
              name: 'Vanta',
              version: '1',
              // chainId omitted: Phantom EVM bridge crashes on non-Ethereum chain IDs.
              // Re-enable when Phantom adds Hyperliquid EVM signing support.
            },
            types: {
              Order: [
                { name: 'commitment', type: 'string' },
                { name: 'nonce', type: 'uint256' },
                { name: 'expiresAt', type: 'uint256' },
              ],
            },
            primaryType: 'Order',
            message: {
              commitment: commitmentHex,
              nonce: BigInt(nonce),
              expiresAt: BigInt(expiresAt),
            },
          });
        } catch (signErr) {
          console.warn('[useFheDex] Signing failed:', signErr);
        }

        // Encode user's BFV public key for per-user encrypted fills (Gap Step 3)
        let userPublicKeyBase64: string | undefined;
        if (bfvPublicKey && bfvPublicKey.length > 0) {
          let binary = '';
          for (let i = 0; i < bfvPublicKey.length; i++) binary += String.fromCharCode(bfvPublicKey[i]);
          userPublicKeyBase64 = btoa(binary);
        }

        setSubmitStage('submitting');

        // Submit directly to server (bypasses on-chain commitment for now)
        const response = await fetch(`${serverUrl}/order`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            ciphertextList: (() => {
              const bytes = new Uint8Array(encryptedOrder.ciphertextList);
              let binary = '';
              for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
              return btoa(binary);
            })(),
            ciphertextSize: encryptedOrder.ciphertextSize,
            inputMint: encryptedOrder.inputMint,
            outputMint: encryptedOrder.outputMint,
            owner: address,
            orderHash: encryptedOrder.orderHash,
            commitment: commitmentHex,
            nonce,
            expiresAt,
            ...(signature ? { signature } : {}),
            // Signal mock encryption so server can parse plaintext values
            ...(isMockMode ? { mockEncrypted: true } : {}),
            // Per-user encrypted fill delivery (Gap Step 3)
            ...(userPublicKeyBase64 ? { userPublicKey: userPublicKeyBase64 } : {}),
          }),
        });

        if (!response.ok) {
          const errorData = await response.json().catch(() => ({}));
          throw new Error(errorData.error || `Server error: ${response.status}`);
        }

        const result = await response.json();

        setSubmitStage('queued');
        // Clear "queued" after 3s so the UI resets
        setTimeout(() => setSubmitStage(null), 3000);

        return {
          orderId: result.orderId,
          orderHash: encryptedOrder.orderHash,
          commitment: encryptedOrder.commitment,
        };
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Unknown error';
        setError(message);
        setSubmitStage(null);
        throw err;
      } finally {
        setLoading(false);
      }
    },
    [client, address, signTypedDataAsync, serverUrl, isMockMode, bfvPublicKey]
  );

  /**
   * Cancel an order
   */
  const cancelOrder = useCallback(
    async (orderId: string) => {
      setLoading(true);
      setError(null);

      try {
        if (!address) {
          throw new Error('Wallet not connected');
        }

        // Sign cancellation with EIP-712 for Phantom compatibility
        const timestamp = Date.now();
        let signature: string | undefined;
        try {
          signature = await signTypedDataAsync({
            domain: {
              name: 'Vanta',
              version: '1',
              // chainId omitted: Phantom EVM bridge crashes on non-Ethereum chain IDs.
              // Re-enable when Phantom adds Hyperliquid EVM signing support.
            },
            types: {
              CancelOrder: [
                { name: 'orderId', type: 'string' },
                { name: 'timestamp', type: 'uint256' },
              ],
            },
            primaryType: 'CancelOrder',
            message: {
              orderId,
              timestamp: BigInt(timestamp),
            },
          });
        } catch (signErr) {
          console.warn('[useFheDex] Cancel signing failed:', signErr);
        }

        const response = await fetch(`${serverUrl}/order/${orderId}`, {
          method: 'DELETE',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ signature, timestamp }),
        });

        if (!response.ok) {
          const errorData = await response.json().catch(() => ({}));
          throw new Error(errorData.error || `Cancel failed: ${response.status}`);
        }

        const result = await response.json();
        return result.orderId;
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Unknown error';
        setError(message);
        throw err;
      } finally {
        setLoading(false);
      }
    },
    [address, signTypedDataAsync, serverUrl]
  );

  /**
   * Get order status
   */
  const getOrderStatus = useCallback(
    async (orderId: string): Promise<OrderStatus> => {
      try {
        return await client.getOrderStatus(orderId);
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Unknown error';
        setError(message);
        throw err;
      }
    },
    [client]
  );

  /**
   * Wait for order to be matched
   */
  const waitForMatch = useCallback(
    async (orderId: string, timeout?: number) => {
      setLoading(true);
      setError(null);

      try {
        return await client.waitForMatch(orderId, timeout);
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Unknown error';
        setError(message);
        throw err;
      } finally {
        setLoading(false);
      }
    },
    [client]
  );

  /**
   * Get pool statistics
   */
  const getStats = useCallback(
    async () => {
      try {
        return await client.getStats();
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Unknown error';
        setError(message);
        throw err;
      }
    },
    [client]
  );

  /**
   * Get orders for a user
   */
  const getOrdersByOwner = useCallback(
    async (userAddress?: Address) => {
      try {
        const targetAddress = userAddress || address;
        if (!targetAddress) {
          throw new Error('No address provided');
        }
        return await client.getOrdersByOwner(targetAddress);
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Unknown error';
        setError(message);
        throw err;
      }
    },
    [client, address]
  );

  return {
    client,
    loading,
    error,
    isConnected,
    address,
    isEncryptionReady,
    isMockMode,
    encryptionError,
    /** Current stage of the submit pipeline: encrypting → signing → submitting → queued */
    submitStage,
    /** Size of last encrypted ciphertext in bytes */
    lastCiphertextSize,
    /** Hex preview of first+last 32 bytes of last ciphertext */
    lastCiphertextPreview,
    initializeEncryption,
    submitOrder,
    cancelOrder,
    getOrderStatus,
    waitForMatch,
    getStats,
    getOrdersByOwner,
    /** Decrypt a per-user encrypted fill (null if BFV key pair not available) */
    decryptFill,
    /** Whether per-user encrypted fills are available */
    hasEncryptedFills: bfvPublicKey !== null,
    /** Whether oblivious insertion (BFV2, no server-side decryption) is available */
    isObliviousAvailable: isBfvSimdAvailable(),
  };
}

import { createContext, useContext, useState, useCallback, useEffect, useRef, type ReactNode } from 'react';
import { getAddress, type Address } from 'viem';

interface WalletState {
  address: Address | undefined;
  isConnected: boolean;
  chainId: number | undefined;
}

interface SignTypedDataArgs {
  domain: Record<string, unknown>;
  types: Record<string, Array<{ name: string; type: string }>>;
  primaryType: string;
  message: Record<string, unknown>;
}

interface WalletContextValue extends WalletState {
  connect: () => Promise<void>;
  disconnect: () => void;
  signMessageAsync: (args: { message: string }) => Promise<string>;
  signTypedDataAsync: (args: SignTypedDataArgs) => Promise<string>;
  isPending: boolean;
  provider: any | null;
  /** User's BFV public key for per-user encrypted fill delivery (Gap Step 3) */
  bfvPublicKey: Uint8Array | null;
  /** Decrypt a per-user encrypted fill ciphertext */
  decryptFill: ((ciphertext: Uint8Array) => Promise<bigint>) | null;
}

const WalletContext = createContext<WalletContextValue | null>(null);

function getPhantomProvider(): any | null {
  if (typeof window === 'undefined') return null;
  return (window as any).phantom?.ethereum ?? (window as any).ethereum ?? null;
}

// =============================================================================
// IndexedDB helpers for BFV key pair persistence
// =============================================================================

const IDB_DB_NAME = 'vanta-bfv-keys';
const IDB_STORE_NAME = 'keypairs';
const IDB_VERSION = 1;

function openKeyDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(IDB_DB_NAME, IDB_VERSION);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(IDB_STORE_NAME)) {
        db.createObjectStore(IDB_STORE_NAME);
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

async function getStoredKeyPair(address: string): Promise<{ secretKey: Uint8Array; publicKey: Uint8Array } | null> {
  try {
    const db = await openKeyDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE_NAME, 'readonly');
      const store = tx.objectStore(IDB_STORE_NAME);
      const request = store.get(address.toLowerCase());
      request.onsuccess = () => resolve(request.result ?? null);
      request.onerror = () => reject(request.error);
    });
  } catch {
    return null;
  }
}

async function storeKeyPair(address: string, kp: { secretKey: Uint8Array; publicKey: Uint8Array }): Promise<void> {
  try {
    const db = await openKeyDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE_NAME, 'readwrite');
      const store = tx.objectStore(IDB_STORE_NAME);
      const request = store.put(kp, address.toLowerCase());
      request.onsuccess = () => resolve();
      request.onerror = () => reject(request.error);
    });
  } catch (err) {
    console.warn('[Wallet] Failed to store BFV key pair in IndexedDB:', err);
  }
}

export function WalletProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<WalletState>({
    address: undefined,
    isConnected: false,
    chainId: undefined,
  });
  const [isPending, setIsPending] = useState(false);
  const providerRef = useRef<any>(null);

  // BFV key pair state (Gap Step 3)
  const [bfvPublicKey, setBfvPublicKey] = useState<Uint8Array | null>(null);
  const bfvSecretKeyRef = useRef<Uint8Array | null>(null);

  // Load or generate BFV key pair when address changes
  useEffect(() => {
    if (!state.address) {
      setBfvPublicKey(null);
      bfvSecretKeyRef.current = null;
      return;
    }

    let cancelled = false;

    (async () => {
      try {
        // Check IndexedDB for existing key pair
        const existing = await getStoredKeyPair(state.address!);
        if (cancelled) return;

        if (existing) {
          console.log(`[Wallet] Loaded BFV key pair from IndexedDB (pk: ${existing.publicKey.length} bytes)`);
          setBfvPublicKey(existing.publicKey);
          bfvSecretKeyRef.current = existing.secretKey;
          return;
        }

        // Generate new key pair via bfv-wasm
        const { generateBfvKeyPair } = await import('@nexus/sdk');
        if (cancelled) return;

        const kp = await generateBfvKeyPair();
        if (cancelled) return;

        console.log(`[Wallet] Generated new BFV key pair (pk: ${kp.publicKey.length} bytes, sk: ${kp.secretKey.length} bytes)`);
        setBfvPublicKey(kp.publicKey);
        bfvSecretKeyRef.current = kp.secretKey;

        // Persist to IndexedDB
        await storeKeyPair(state.address!, kp);
      } catch (err) {
        console.warn('[Wallet] BFV key pair generation failed (fills will be plaintext):', err);
        // Non-fatal: server will fall back to plaintext fills if no user public key
      }
    })();

    return () => { cancelled = true; };
  }, [state.address]);

  // Decrypt fill function (exposed via context)
  const decryptFillFn = useCallback(async (ciphertext: Uint8Array): Promise<bigint> => {
    const sk = bfvSecretKeyRef.current;
    if (!sk) {
      throw new Error('No BFV secret key available — cannot decrypt fill');
    }

    const { decryptFill: sdkDecryptFill } = await import('@nexus/sdk');
    return sdkDecryptFill(sk, ciphertext);
  }, []);

  // Try to restore session on mount (check if already authorized)
  useEffect(() => {
    const provider = getPhantomProvider();
    if (!provider) return;
    providerRef.current = provider;

    (async () => {
      try {
        const accounts = (await provider.request({ method: 'eth_accounts' })) as string[];
        if (accounts.length > 0) {
          let chainId = 1;
          try {
            chainId = Number(await provider.request({ method: 'eth_chainId' }));
          } catch {
            // Phantom EVM doesn't support eth_chainId
          }
          setState({
            address: getAddress(accounts[0]) as Address,
            isConnected: true,
            chainId,
          });
        }
      } catch {
        // Not connected — that's fine
      }
    })();

    // Listen for account/chain changes
    const handleAccountsChanged = (accounts: string[]) => {
      if (accounts.length === 0) {
        setState({ address: undefined, isConnected: false, chainId: undefined });
      } else {
        setState(prev => ({
          ...prev,
          address: getAddress(accounts[0]) as Address,
          isConnected: true,
        }));
      }
    };

    const handleChainChanged = (chainId: string) => {
      setState(prev => ({ ...prev, chainId: Number(chainId) }));
    };

    const handleDisconnect = () => {
      setState({ address: undefined, isConnected: false, chainId: undefined });
    };

    provider.on?.('accountsChanged', handleAccountsChanged);
    provider.on?.('chainChanged', handleChainChanged);
    provider.on?.('disconnect', handleDisconnect);

    return () => {
      provider.removeListener?.('accountsChanged', handleAccountsChanged);
      provider.removeListener?.('chainChanged', handleChainChanged);
      provider.removeListener?.('disconnect', handleDisconnect);
    };
  }, []);

  const connect = useCallback(async () => {
    const provider = getPhantomProvider();
    if (!provider) {
      console.error('[Wallet] No EVM provider found');
      return;
    }
    providerRef.current = provider;

    // IMPORTANT: Do NOT call setIsPending or any React state update before
    // eth_requestAccounts — React 18 batching can break the user gesture
    // context that Phantom's EVM bridge requires.
    try {
      console.log('[Wallet] calling eth_requestAccounts...');
      const accounts = (await provider.request({ method: 'eth_requestAccounts' })) as string[];
      console.log('[Wallet] got accounts:', accounts);
      if (accounts.length === 0) throw new Error('No accounts returned');

      let chainId = 1; // default to mainnet
      try {
        chainId = Number(await provider.request({ method: 'eth_chainId' }));
        console.log('[Wallet] got chainId:', chainId);
      } catch {
        console.warn('[Wallet] eth_chainId not supported, defaulting to', chainId);
      }

      setState({
        address: getAddress(accounts[0]) as Address,
        isConnected: true,
        chainId,
      });

      console.log('[Wallet] Connected:', accounts[0], 'chainId:', chainId);
    } catch (err: any) {
      console.error('[Wallet] Connect failed:', err?.message || err);
    }
  }, []);

  const disconnect = useCallback(() => {
    setState({ address: undefined, isConnected: false, chainId: undefined });
    providerRef.current = null;
    console.log('[Wallet] Disconnected');
  }, []);

  const signMessageAsync = useCallback(async ({ message }: { message: string }): Promise<string> => {
    const provider = providerRef.current ?? getPhantomProvider();
    if (!provider || !state.address) throw new Error('Wallet not connected');

    // Phantom EVM requires hex-encoded message for personal_sign
    const encoder = new TextEncoder();
    const bytes = encoder.encode(message);
    const hexMessage = '0x' + Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');

    console.log('[Wallet] personal_sign for', state.address, '(', message.length, 'chars)');
    const signature = await provider.request({
      method: 'personal_sign',
      params: [hexMessage, state.address],
    });

    return signature as string;
  }, [state.address]);

  const signTypedDataAsync = useCallback(async (args: SignTypedDataArgs): Promise<string> => {
    const provider = providerRef.current ?? getPhantomProvider();
    if (!provider || !state.address) throw new Error('Wallet not connected');

    // BigInt values must be converted to strings for JSON serialization.
    // EIP-712 wallets expect uint256 as decimal string in the JSON payload.
    const typedData = JSON.stringify({
      types: {
        EIP712Domain: [
          { name: 'name', type: 'string' },
          { name: 'version', type: 'string' },
        ],
        ...args.types,
      },
      primaryType: args.primaryType,
      domain: args.domain,
      message: args.message,
    }, (_key, value) => typeof value === 'bigint' ? value.toString() : value);

    console.log('[Wallet] eth_signTypedData_v4 for', state.address);
    const signature = await provider.request({
      method: 'eth_signTypedData_v4',
      params: [state.address, typedData],
    });

    return signature as string;
  }, [state.address]);

  return (
    <WalletContext.Provider value={{
      ...state,
      connect,
      disconnect,
      signMessageAsync,
      signTypedDataAsync,
      isPending,
      provider: providerRef.current,
      bfvPublicKey,
      decryptFill: bfvSecretKeyRef.current ? decryptFillFn : null,
    }}>
      {children}
    </WalletContext.Provider>
  );
}

/** Drop-in replacement for wagmi's useAccount + useConnect + useDisconnect + useSignMessage */
export function useWallet(): WalletContextValue {
  const ctx = useContext(WalletContext);
  if (!ctx) throw new Error('useWallet must be used within WalletProvider');
  return ctx;
}

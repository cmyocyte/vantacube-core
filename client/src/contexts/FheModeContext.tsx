import { createContext, useContext, useState, useEffect, useCallback, ReactNode } from 'react';
import { setEncryptionBackend, EncryptionBackend } from '@nexus/sdk';

interface FheModeState {
  /** Whether server has coprocessor connected */
  serverHasCoprocessor: boolean;
  /** User's forced mode override (null = auto) */
  forcedMode: 'mock' | 'real' | null;
  /** Effective mode being used */
  effectiveMode: 'mock' | 'real';
  /** Toggle to force mock mode */
  setForcedMode: (mode: 'mock' | 'real' | null) => void;
  /** Loading state */
  isLoading: boolean;
}

const FheModeContext = createContext<FheModeState | null>(null);

const STORAGE_KEY = 'fhe-dex-forced-mode';
const IS_PRODUCTION = import.meta.env.PROD;

export function FheModeProvider({
  children,
  serverUrl
}: {
  children: ReactNode;
  serverUrl: string;
}) {
  const [serverHasCoprocessor, setServerHasCoprocessor] = useState(false);
  const [forcedMode, setForcedModeState] = useState<'mock' | 'real' | null>(() => {
    // Disable mode override in production builds
    if (IS_PRODUCTION) return null;
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved === 'mock' || saved === 'real') return saved;
    return null;
  });
  const [isLoading, setIsLoading] = useState(true);

  // Check server status
  useEffect(() => {
    const checkServer = async () => {
      try {
        const response = await fetch(`${serverUrl}/fhe/public-key`);
        if (response.ok) {
          const data = await response.json();
          setServerHasCoprocessor(!data.mock);
        }
      } catch {
        setServerHasCoprocessor(false);
      } finally {
        setIsLoading(false);
      }
    };
    checkServer();

    // Poll every 10 seconds
    const interval = setInterval(checkServer, 10000);
    return () => clearInterval(interval);
  }, [serverUrl]);

  // Compute effective mode
  const effectiveMode = forcedMode ?? (serverHasCoprocessor ? 'real' : 'mock');

  // Update encryption backend when mode changes
  useEffect(() => {
    if (effectiveMode === 'mock') {
      setEncryptionBackend(EncryptionBackend.MOCK);
    } else {
      setEncryptionBackend(EncryptionBackend.BFV);
    }
  }, [effectiveMode]);

  const setForcedMode = useCallback((mode: 'mock' | 'real' | null) => {
    // No-op in production — mode is determined by server status only
    if (IS_PRODUCTION) return;
    setForcedModeState(mode);
    if (mode) {
      localStorage.setItem(STORAGE_KEY, mode);
    } else {
      localStorage.removeItem(STORAGE_KEY);
    }
  }, []);

  return (
    <FheModeContext.Provider value={{
      serverHasCoprocessor,
      forcedMode,
      effectiveMode,
      setForcedMode,
      isLoading,
    }}>
      {children}
    </FheModeContext.Provider>
  );
}

export function useFheMode() {
  const context = useContext(FheModeContext);
  if (!context) {
    throw new Error('useFheMode must be used within FheModeProvider');
  }
  return context;
}

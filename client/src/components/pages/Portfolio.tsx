import { useState, useEffect } from 'react';
import { useWallet } from '../../contexts/WalletContext';
import { useVantaVault } from '../../hooks/useVantaVault';
import { TOKENS } from '../../config/wagmi';
import { MEVSavingsDashboard } from '../MEVSavingsDashboard';
import { PrivacyShield } from '../PrivacyShield';

interface PortfolioProps {
  wsConnected: boolean;
  encryptionReady: boolean;
  batchActive: boolean;
}

export function Portfolio({ wsConnected, encryptionReady, batchActive }: PortfolioProps) {
  const { address, isConnected } = useWallet();
  const { getBalance } = useVantaVault();
  const [vaultBalance, setVaultBalance] = useState<string | null>(null);

  useEffect(() => {
    if (!address || !isConnected) { setVaultBalance(null); return; }
    let cancelled = false;
    const fetchBalance = async () => {
      try {
        const bal = await getBalance(TOKENS.USDC.address, TOKENS.USDC.decimals);
        if (!cancelled && bal) setVaultBalance(bal.formatted.vault);
      } catch { /* silent */ }
    };
    fetchBalance();
    const interval = setInterval(fetchBalance, 15000);
    return () => { cancelled = true; clearInterval(interval); };
  }, [address, isConnected, getBalance]);

  return (
    <div className="flex-1 overflow-auto p-6">
      <div className="max-w-4xl mx-auto space-y-6">
        {/* Header */}
        <div>
          <h1 className="text-xl font-medium text-t-text">Portfolio</h1>
          <p className="text-sm text-t-text-muted mt-1">
            Account overview and protection statistics
          </p>
        </div>

        {!isConnected ? (
          <div className="p-8 text-center bg-t-panel rounded border border-t-border">
            <p className="text-t-text-muted">Connect your wallet to view portfolio</p>
          </div>
        ) : (
          <>
            {/* Account Summary */}
            <div className="bg-t-panel rounded border border-t-border p-4">
              <h2 className="text-sm font-medium text-t-text mb-4">Account</h2>
              <div className="grid grid-cols-3 gap-4">
                <div className="p-3 bg-t-surface rounded border border-t-border">
                  <div className="text-2xs text-t-text-muted mb-1">Wallet</div>
                  <div className="text-sm font-mono text-t-text truncate flex items-center gap-1.5">
                    <span>{address?.slice(0, 6)}...{address?.slice(-4)}</span>
                    <button
                      onClick={() => { navigator.clipboard.writeText(address || ''); }}
                      className="text-t-text-muted hover:text-t-accent transition-colors"
                      title="Copy address"
                    >
                      <svg className="w-3 h-3" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                        <path strokeLinecap="round" strokeLinejoin="round" d="M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z" />
                      </svg>
                    </button>
                  </div>
                </div>
                <div className="p-3 bg-t-surface rounded border border-t-border">
                  <div className="text-2xs text-t-text-muted mb-1">Available Balance</div>
                  <div className="text-sm font-mono text-t-text">
                    {vaultBalance !== null ? `$${parseFloat(vaultBalance).toFixed(2)}` : '--'}
                  </div>
                </div>
                <div className="p-3 bg-t-surface rounded border border-t-border">
                  <div className="text-2xs text-t-text-muted mb-1">In Open Orders</div>
                  <div className="text-sm font-mono text-t-text-muted">
                    <span className="text-2xs">Encrypted</span>
                  </div>
                </div>
              </div>
            </div>

            {/* Privacy Protection Status */}
            <div className="bg-t-panel rounded border border-t-border p-4">
              <h2 className="text-sm font-medium text-t-text mb-4">Privacy Protection</h2>
              <PrivacyShield
                wsConnected={wsConnected}
                encryptionReady={encryptionReady}
                batchActive={batchActive}
              />
            </div>

            {/* MEV Savings */}
            <div>
              <h2 className="text-sm font-medium text-t-text mb-4">MEV Protection Stats</h2>
              <MEVSavingsDashboard />
            </div>

            {/* Recent Activity */}
            <div className="bg-t-panel rounded border border-t-border">
              <div className="px-4 py-3 border-b border-t-border">
                <h2 className="text-sm font-medium text-t-text">Recent Protected Trades</h2>
              </div>
              <div className="p-4">
                <div className="flex flex-col items-center justify-center py-8 text-center">
                  <p className="text-2xs text-t-text-muted">No trades yet — place your first encrypted order</p>
                </div>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
}

import { useState, useCallback, useEffect } from 'react';
import { useWallet } from '../contexts/WalletContext';
import { useVantaVault } from '../hooks/useVantaVault';
import { TOKENS, type TokenSymbol } from '../config/wagmi';

interface DepositModalProps {
  isOpen: boolean;
  onClose: () => void;
  mode: 'deposit' | 'withdraw';
}

export function DepositModal({ isOpen, onClose, mode }: DepositModalProps) {
  const { isConnected, address } = useWallet();
  const { deposit, withdraw, getBalance, loading, error } = useVantaVault();

  const [selectedToken, setSelectedToken] = useState<TokenSymbol>('USDC');
  const [amount, setAmount] = useState('');
  const [walletBalance, setWalletBalance] = useState<string>('0');
  const [vaultBalance, setVaultBalance] = useState<string>('0');
  const [txHash, setTxHash] = useState<string | null>(null);

  const token = TOKENS[selectedToken];

  // Fetch balances
  useEffect(() => {
    const fetchBalances = async () => {
      if (!address || !isConnected) return;
      
      const balance = await getBalance(token.address, token.decimals);
      if (balance) {
        setWalletBalance(balance.formatted.wallet);
        setVaultBalance(balance.formatted.vault);
      }
    };

    fetchBalances();
    const interval = setInterval(fetchBalances, 10000);
    return () => clearInterval(interval);
  }, [address, isConnected, token, getBalance]);

  const handleSubmit = useCallback(async () => {
    if (!amount || !isConnected) return;

    try {
      let hash: string | null = null;
      
      if (mode === 'deposit') {
        hash = await deposit(token.address, amount, token.decimals);
      } else {
        hash = await withdraw(token.address, amount, token.decimals);
      }

      if (hash) {
        setTxHash(hash);
        setAmount('');
        
        // Refresh balances after a short delay
        setTimeout(async () => {
          const balance = await getBalance(token.address, token.decimals);
          if (balance) {
            setWalletBalance(balance.formatted.wallet);
            setVaultBalance(balance.formatted.vault);
          }
        }, 3000);
      }
    } catch (err) {
      console.error('Transaction failed:', err);
    }
  }, [amount, isConnected, mode, token, deposit, withdraw, getBalance]);

  const handleMaxClick = () => {
    if (mode === 'deposit') {
      setAmount(walletBalance);
    } else {
      setAmount(vaultBalance);
    }
  };

  if (!isOpen) return null;

  return (
    <div
      className="fixed inset-0 bg-black/90 flex items-center justify-center z-50"
      onClick={(e) => {
        if (e.target === e.currentTarget && !loading) {
          onClose();
        }
      }}
    >
      <div
        className="bg-t-panel border border-t-border w-full max-w-md rounded-lg overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="h-12 bg-t-bg border-b border-t-border px-4 flex items-center justify-between">
          <span className="text-sm font-medium text-t-text">
            {mode === 'deposit' ? 'Deposit to Privacy Pool' : 'Withdraw from Privacy Pool'}
          </span>
          <button
            onClick={onClose}
            disabled={loading}
            className="text-t-text-muted hover:text-t-text disabled:opacity-50 transition-colors"
          >
            <svg className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M6 18L18 6M6 6l12 12" />
            </svg>
          </button>
        </div>

        {/* Content */}
        <div className="p-4 space-y-4">
          {/* Token Selector */}
          <div>
            <label className="text-xs text-t-text-muted mb-2 block">Asset</label>
            <div className="flex gap-2">
              {(Object.keys(TOKENS) as TokenSymbol[]).filter(t => t !== 'HYPE').map((tokenKey) => (
                <button
                  key={tokenKey}
                  onClick={() => setSelectedToken(tokenKey)}
                  className={`flex-1 py-2 px-3 rounded border text-sm font-medium transition-all ${
                    selectedToken === tokenKey
                      ? 'bg-t-accent/10 border-t-accent/30 text-t-accent'
                      : 'bg-t-surface border-t-border text-t-text-secondary hover:text-t-text hover:border-t-border/80'
                  }`}
                >
                  {tokenKey}
                </button>
              ))}
            </div>
          </div>

          {/* Balance Display */}
          <div className="grid grid-cols-2 gap-3">
            <div className="p-3 bg-t-surface rounded border border-t-border">
              <div className="text-2xs text-t-text-muted mb-1">Wallet Balance</div>
              <div className="text-sm font-mono text-t-text">
                {parseFloat(walletBalance).toFixed(4)} {selectedToken}
              </div>
            </div>
            <div className="p-3 bg-t-surface rounded border border-t-border">
              <div className="text-2xs text-t-text-muted mb-1">Pool Balance</div>
              <div className="text-sm font-mono text-t-accent">
                {parseFloat(vaultBalance).toFixed(4)} {selectedToken}
              </div>
            </div>
          </div>

          {/* Amount Input */}
          <div>
            <label className="text-xs text-t-text-muted mb-2 block">Amount</label>
            <div className="relative">
              <input
                type="number"
                value={amount}
                onChange={(e) => setAmount(e.target.value)}
                placeholder="0.00"
                className="w-full px-4 py-3 text-lg font-mono bg-t-input border border-t-border rounded-lg text-right pr-24 focus:border-t-accent/50 focus:outline-none transition-colors"
              />
              <div className="absolute right-3 top-1/2 -translate-y-1/2 flex items-center gap-2">
                <button
                  onClick={handleMaxClick}
                  className="text-xs text-t-accent hover:text-t-accent/80 font-medium"
                >
                  MAX
                </button>
                <span className="text-sm text-t-text-muted">{selectedToken}</span>
              </div>
            </div>
          </div>

          {/* Info Box */}
          <div className="p-3 rounded border border-t-accent/20 bg-t-accent/5">
            <div className="flex items-start gap-2">
              <svg className="w-4 h-4 text-t-accent mt-0.5 flex-shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
              </svg>
              <div className="text-xs text-t-text-muted">
                {mode === 'deposit' ? (
                  <>
                    Depositing to the privacy pool allows you to trade with <span className="text-t-accent">FHE-encrypted orders</span>.
                    Your funds are protected by the VantaVault smart contract.
                  </>
                ) : (
                  <>
                    Withdrawing removes funds from the privacy pool. 
                    Open orders will be cancelled. Use <span className="text-t-accent">Sovereign Withdrawal</span> if the coprocessor is unavailable.
                  </>
                )}
              </div>
            </div>
          </div>

          {/* Transaction Hash */}
          {txHash && (
            <div className="p-3 rounded border border-t-green/20 bg-t-green/5">
              <div className="flex items-center gap-2 text-xs text-t-green">
                <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M5 13l4 4L19 7" />
                </svg>
                Transaction submitted
              </div>
              <a
                href={`https://explorer.hyperliquid.xyz/tx/${txHash}`}
                target="_blank"
                rel="noopener noreferrer"
                className="text-xs font-mono text-t-accent hover:underline mt-1 block"
              >
                {txHash.slice(0, 10)}...{txHash.slice(-8)}
              </a>
            </div>
          )}

          {/* Error */}
          {error && (
            <div className="p-3 rounded border border-t-red/20 bg-t-red/5 text-xs text-t-red">
              {error}
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="p-4 pt-0">
          <button
            onClick={handleSubmit}
            disabled={!amount || !isConnected || loading || parseFloat(amount) <= 0}
            className={`w-full py-3 text-sm font-semibold rounded-lg transition-all ${
              mode === 'deposit'
                ? 'bg-t-accent hover:bg-t-accent/90 disabled:bg-t-accent/40'
                : 'bg-t-yellow hover:bg-t-yellow/90 disabled:bg-t-yellow/40'
            } text-white disabled:cursor-not-allowed`}
          >
            {!isConnected
              ? 'Connect Wallet'
              : loading
              ? 'Processing...'
              : mode === 'deposit'
              ? `Deposit ${selectedToken}`
              : `Withdraw ${selectedToken}`
            }
          </button>
        </div>
      </div>
    </div>
  );
}

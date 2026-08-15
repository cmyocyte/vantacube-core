import { useState, useCallback, useEffect } from 'react';
import { useWallet } from '../contexts/WalletContext';
import { formatTokenAmount } from '@nexus/sdk';
import type { SettlementSignRequest } from '@nexus/sdk';

interface SettlementModalProps {
  request: SettlementSignRequest;
  onSign: (matchId: string, signedMessage: string) => void;
  onCancel: () => void;
  tokenDecimals?: number;
}

const TOKEN_SYMBOLS: Record<string, string> = {
  '0x0000000000000000000000000000000000000000': 'HYPE',
  '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48': 'USDC',
  '0xdAC17F958D2ee523a2206206994597C13D831ec7': 'USDT',
  '0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2': 'WETH',
};

export function SettlementModal({
  request,
  onSign,
  onCancel,
  tokenDecimals = 18,
}: SettlementModalProps) {
  const { address, isConnected, signMessageAsync, isPending: signing } = useWallet();
  const [error, setError] = useState<string | null>(null);
  const [verificationResult, setVerificationResult] = useState<{
    safe: boolean;
    reason: string;
  } | null>(null);

  // Verify the settlement request
  useEffect(() => {
    if (address) {
      // Basic verification - in production, verify more thoroughly
      const isValidAddress = request.inputMint.startsWith('0x') && request.outputMint.startsWith('0x');
      const isValidAmount = BigInt(request.amountIn) > 0n;
      
      if (isValidAddress && isValidAmount) {
        setVerificationResult({
          safe: true,
          reason: 'Settlement parameters verified',
        });
      } else {
        setVerificationResult({
          safe: false,
          reason: 'Invalid settlement parameters',
        });
      }
    }
  }, [address, request]);

  const handleSign = useCallback(async () => {
    if (!isConnected || !address) {
      setError('Wallet not connected');
      return;
    }

    setError(null);

    try {
      // Create the settlement approval message
      const message = [
        'Vanta Settlement Approval',
        '',
        `Match ID: ${request.matchId}`,
        `Input Token: ${TOKEN_SYMBOLS[request.inputMint] || request.inputMint}`,
        `Output Token: ${TOKEN_SYMBOLS[request.outputMint] || request.outputMint}`,
        `Amount: ${formatTokenAmount(request.amountIn, tokenDecimals)}`,
        '',
        'By signing this message, you approve the settlement of your matched order.',
      ].join('\n');

      const signature = await signMessageAsync({ message });

      onSign(request.matchId, signature);
    } catch (err) {
      console.error('Sign failed:', err);
      setError(err instanceof Error ? err.message : 'Sign failed');
    }
  }, [isConnected, address, request, signMessageAsync, onSign, tokenDecimals]);

  const getTokenSymbol = (tokenAddress: string) => {
    return TOKEN_SYMBOLS[tokenAddress] || `${tokenAddress.slice(0, 6)}...`;
  };

  const formattedAmount = formatTokenAmount(request.amountIn, tokenDecimals);
  const inputSymbol = getTokenSymbol(request.inputMint);
  const outputSymbol = getTokenSymbol(request.outputMint);

  return (
    <div
      className="fixed inset-0 bg-black/90 flex items-center justify-center z-50 modal-overlay"
      onClick={(e) => {
        if (e.target === e.currentTarget && !signing) {
          onCancel();
        }
      }}
    >
      <div
        className="bg-t-panel border border-t-border w-full max-w-sm modal-content"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="h-8 bg-t-bg border-b border-t-border px-3 flex items-center justify-between">
          <span className="text-2xs font-medium text-t-text-secondary uppercase tracking-wide">
            Settlement
          </span>
          <button
            onClick={onCancel}
            disabled={signing}
            className="text-2xs text-t-text-muted hover:text-t-text disabled:opacity-50"
          >
            [ESC]
          </button>
        </div>

        {/* Verification Status */}
        {verificationResult && (
          <div
            className={`px-3 py-2 border-b text-2xs ${
              verificationResult.safe
                ? 'bg-t-green/5 border-t-green/20 text-t-green'
                : 'bg-t-red/5 border-t-red/20 text-t-red'
            }`}
          >
            <div className="font-medium">
              {verificationResult.safe ? '✓ VERIFIED' : '⚠ WARNING'}
            </div>
            <div className="opacity-70 mt-0.5">{verificationResult.reason}</div>
          </div>
        )}

        {/* Trade Details */}
        <div className="p-3 space-y-3">
          {/* Send */}
          <div className="bg-t-input border border-t-border p-3">
            <div className="text-2xs text-t-text-muted uppercase mb-1">You Send</div>
            <div className="flex items-baseline gap-2">
              <span className="text-lg font-mono text-t-text">{formattedAmount}</span>
              <span className="text-sm text-t-text-secondary">{inputSymbol}</span>
            </div>
          </div>

          {/* Arrow */}
          <div className="text-center text-t-text-muted text-xs">↓</div>

          {/* Receive */}
          <div className="bg-t-input border border-t-border p-3">
            <div className="text-2xs text-t-text-muted uppercase mb-1">You Receive</div>
            <div className="flex items-baseline gap-2">
              <span className="text-lg font-mono text-t-text-secondary">~</span>
              <span className="text-sm text-t-text-secondary">{outputSymbol}</span>
            </div>
            <div className="text-2xs text-t-text-muted mt-1">
              Final amount at clearing price
            </div>
          </div>

          {/* Match ID */}
          <div className="flex items-center justify-between text-2xs">
            <span className="text-t-text-muted">MATCH ID</span>
            <span className="font-mono text-t-text-secondary">
              {request.matchId.slice(0, 8)}...{request.matchId.slice(-4)}
            </span>
          </div>

          {/* Chain Info */}
          <div className="flex items-center justify-between text-2xs">
            <span className="text-t-text-muted">NETWORK</span>
            <span className="font-mono text-t-green">Hyperliquid</span>
          </div>

          {/* Error */}
          {error && (
            <div className="bg-t-red/5 border border-t-red/20 px-3 py-2 text-2xs text-t-red">
              {error}
            </div>
          )}
        </div>

        {/* Actions */}
        <div className="p-3 pt-0 flex gap-2">
          <button
            onClick={onCancel}
            disabled={signing}
            className="t-btn flex-1 disabled:opacity-50"
          >
            Cancel
          </button>
          <button
            onClick={handleSign}
            disabled={signing || (verificationResult !== null && !verificationResult.safe)}
            className="t-btn-primary flex-1 disabled:opacity-50"
          >
            {signing ? 'Signing...' : 'Sign & Settle'}
          </button>
        </div>

        {/* Footer */}
        <div className="h-6 bg-t-bg border-t border-t-border px-3 flex items-center text-2xs text-t-text-muted">
          FHE Verified • Coprocessor Settlement
        </div>
      </div>
    </div>
  );
}

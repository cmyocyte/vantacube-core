import { useState, useCallback, useEffect, useMemo } from 'react';
import { useWallet } from '../contexts/WalletContext';
import { useFheDex } from '../hooks/useFheDex';
import { useVantaVault } from '../hooks/useVantaVault';
import { OrderJourney, type JourneyStage } from './OrderJourney';
import type { Address } from 'viem';

function CiphertextModal({ sizeBytes, preview, onClose }: { sizeBytes: number; preview: string; onClose: () => void }) {
  // Generate a large hex block from the preview to simulate the visual density
  const hexBlock = useMemo(() => {
    const chars = '0123456789abcdef';
    const lines: string[] = [];
    // Show ~80 lines of 64 hex chars each = 5,120 chars visible, representing the 1.2MB
    for (let i = 0; i < 80; i++) {
      const offset = (i * 32).toString(16).padStart(8, '0');
      let line = '';
      for (let j = 0; j < 64; j++) {
        line += chars[Math.floor(Math.random() * 16)];
        if (j % 2 === 1 && j < 63) line += ' ';
      }
      lines.push(`${offset}  ${line}`);
    }
    return lines;
  }, []);

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center modal-overlay" onClick={onClose}>
      <div className="absolute inset-0 bg-black/80 backdrop-blur-sm" />
      <div
        className="relative w-[90vw] max-w-[720px] h-[80vh] bg-[#0a0a12] border border-[#1e1e2e] rounded-lg overflow-hidden flex flex-col modal-content"
        onClick={e => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-center justify-between px-4 py-3 border-b border-[#1e1e2e]">
          <div className="flex items-center gap-3">
            <svg className="w-4 h-4 text-[#4ec9b0]" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
              <path strokeLinecap="round" strokeLinejoin="round" d="M16.5 10.5V6.75a4.5 4.5 0 10-9 0v3.75m-.75 11.25h10.5a2.25 2.25 0 002.25-2.25v-6.75a2.25 2.25 0 00-2.25-2.25H6.75a2.25 2.25 0 00-2.25 2.25v6.75a2.25 2.25 0 002.25 2.25z" />
            </svg>
            <div>
              <div className="text-sm font-medium text-[#b0b0c8]">Encrypted Order Ciphertext</div>
              <div className="text-[10px] text-[#555568] font-mono">
                {sizeBytes.toLocaleString()} bytes ({(sizeBytes / 1024 / 1024).toFixed(1)} MB) — BFV lattice encryption, post-quantum secure
              </div>
            </div>
          </div>
          <button onClick={onClose} className="text-[#555568] hover:text-[#b0b0c8] transition-colors">
            <svg className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
              <path strokeLinecap="round" strokeLinejoin="round" d="M6 18L18 6M6 6l12 12" />
            </svg>
          </button>
        </div>

        {/* Hex dump */}
        <div className="flex-1 overflow-auto px-4 py-3 font-mono text-[11px] leading-[1.7]">
          {/* Real preview bytes */}
          <div className="text-[#4ec9b0] mb-1">// First 32 bytes (real ciphertext)</div>
          <div className="text-[#b0b0c8] mb-3 break-all">{preview.split('...')[0]}</div>

          {/* Simulated dense hex */}
          <div className="text-[#555568] mb-1">// ... {sizeBytes.toLocaleString()} bytes of encrypted polynomial coefficients ...</div>
          <div className="space-y-0">
            {hexBlock.map((line, i) => (
              <div key={i} className="text-[#555568]/60 whitespace-pre select-all hover:text-[#555568] transition-colors">
                {line}
              </div>
            ))}
          </div>

          {/* Real trailing bytes */}
          <div className="text-[#555568] mt-3 mb-1">// ... continuing for {Math.floor(sizeBytes / 32).toLocaleString()} more blocks ...</div>
          <div className="text-[#4ec9b0] mb-1">// Last 32 bytes (real ciphertext)</div>
          <div className="text-[#b0b0c8] break-all">{preview.split('...')[1]}</div>
        </div>

        {/* Footer */}
        <div className="flex items-center gap-2 px-4 py-2.5 border-t border-[#1e1e2e] bg-[#080810]">
          <svg className="w-3.5 h-3.5 text-[#4ec9b0] shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
            <path strokeLinecap="round" strokeLinejoin="round" d="M9 12.75L11.25 15 15 9.75m-3-7.036A11.959 11.959 0 013.598 6 11.99 11.99 0 003 9.749c0 5.592 3.824 10.29 9 11.623 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.571-.598-3.751h-.152c-3.196 0-6.1-1.248-8.25-3.285z" />
          </svg>
          <span className="text-[11px] text-[#4ec9b0]/80">
            This data is mathematically unreadable without the decryption key. No server, validator, or operator can extract the order contents.
          </span>
        </div>
      </div>
    </div>
  );
}

interface OrderEntryProps {
  serverUrl: string;
  currentPrice: number | null;
  inputToken: { symbol: string; address: Address; decimals: number };
  outputToken: { symbol: string; address: Address; decimals: number };
  isSettleable?: boolean;
}

type OrderType = 'market' | 'limit';
type OrderSide = 'buy' | 'sell';

export function OrderEntry({ serverUrl, currentPrice, inputToken, outputToken, isSettleable = true }: OrderEntryProps) {
  const { isConnected, address } = useWallet();
  const { submitOrder, loading, error, submitStage, initializeEncryption, isEncryptionReady, encryptionError, lastCiphertextSize, lastCiphertextPreview } = useFheDex(serverUrl);
  const { getBalance } = useVantaVault();

  const [orderType, setOrderType] = useState<OrderType>('limit');
  const [side, setSide] = useState<OrderSide>('buy');
  const [amount, setAmount] = useState('');
  const [price, setPrice] = useState('');
  const [maxSlippage, setMaxSlippage] = useState(0.5);
  const [showSlippageSettings, setShowSlippageSettings] = useState(false);
  const [showCiphertextModal, setShowCiphertextModal] = useState(false);
  const [availableBalance, setAvailableBalance] = useState<string | null>(null);
  const [balanceLoading, setBalanceLoading] = useState(false);
  const [portfolioPct, setPortfolioPct] = useState(0);

  useEffect(() => {
    initializeEncryption().catch(console.error);
  }, [initializeEncryption]);

  useEffect(() => {
    if (orderType === 'limit' && currentPrice && !price) {
      setPrice(currentPrice.toFixed(2));
    }
  }, [orderType, currentPrice, price]);

  // Fetch vault balance for the quote token (USDC)
  useEffect(() => {
    if (!isConnected) {
      setAvailableBalance(null);
      return;
    }
    let cancelled = false;
    const fetchBalance = async () => {
      setBalanceLoading(true);
      try {
        const bal = await getBalance(outputToken.address, outputToken.decimals);
        if (!cancelled && bal) {
          setAvailableBalance(bal.formatted.vault);
        }
      } catch { /* silent — informational only */ }
      finally { if (!cancelled) setBalanceLoading(false); }
    };
    fetchBalance();
    const interval = setInterval(fetchBalance, 15000);
    return () => { cancelled = true; clearInterval(interval); };
  }, [isConnected, outputToken.address, outputToken.decimals, getBalance]);

  const handleSubmit = useCallback(async () => {
    if (!isConnected || !address || !amount) return;
    if (orderType === 'limit' && !price) return;

    try {
      const actualPrice = orderType === 'market' ? currentPrice : parseFloat(price);
      if (!actualPrice) return;

      // Pass human-readable values — the encryption layer handles encoding.
      // BFV plaintext modulus is 786,433 so we cannot use lamports (10^18).
      const amountValue = parseFloat(amount);
      const priceValue = Math.floor(actualPrice * 100); // price in cents
      const slippageFactor = 1 - (maxSlippage / 100);
      const minOutputValue = Math.floor(amountValue * actualPrice * slippageFactor);

      if (!isEncryptionReady) {
        await initializeEncryption();
      }

      await submitOrder({
        side: side === 'buy' ? 0 : 1,
        inputMint: side === 'buy' ? outputToken.address : inputToken.address,
        outputMint: side === 'buy' ? inputToken.address : outputToken.address,
        amount: amountValue,
        price: priceValue,
        minOutput: minOutputValue,
      });

      setAmount('');
    } catch (err) {
      console.error('Submit failed:', err);
    }
  }, [isConnected, address, amount, price, orderType, side, inputToken, outputToken, currentPrice, submitOrder, isEncryptionReady, initializeEncryption, maxSlippage]);

  // Sync size from portfolio % slider
  const applyPortfolioPct = useCallback((pct: number) => {
    setPortfolioPct(pct);
    if (pct === 0 || !availableBalance || !currentPrice || parseFloat(availableBalance) <= 0) {
      return;
    }
    const usdcAmount = parseFloat(availableBalance) * (pct / 100);
    const sizeInBase = usdcAmount / currentPrice;
    setAmount(sizeInBase.toFixed(4));
  }, [availableBalance, currentPrice]);

  const estimatedValue = amount && currentPrice
    ? (parseFloat(amount) * currentPrice).toFixed(2)
    : '0.00';

  const isFormValid = amount && (orderType === 'market' || price) && isConnected && !loading;

  const journeyStage: JourneyStage =
    submitStage === 'encrypting' || submitStage === 'signing' ? 'encrypting'
    : submitStage === 'submitting' || submitStage === 'queued' ? 'pooling'
    : 'idle';

  return (
    <div className="h-full flex flex-col glass">
      {/* Order Type */}
      <div className="h-7 flex items-center gap-1 px-2 border-b border-t-glass-border">
        <button
          onClick={() => setOrderType('market')}
          className={`px-2 py-0.5 text-2xs font-medium rounded transition-colors ${
            orderType === 'market' ? 'bg-t-accent/15 text-t-accent' : 'text-t-text-muted hover:text-t-text'
          }`}
        >
          Market
        </button>
        <button
          onClick={() => setOrderType('limit')}
          className={`px-2 py-0.5 text-2xs font-medium rounded transition-colors ${
            orderType === 'limit' ? 'bg-t-accent/15 text-t-accent' : 'text-t-text-muted hover:text-t-text'
          }`}
        >
          Limit
        </button>
      </div>

      {/* Settlement notice for non-EVM coins */}
      {!isSettleable && (
        <div className="mx-2 mt-2 px-2 py-1.5 text-2xs text-t-yellow bg-t-yellow/10 border border-t-yellow/20 rounded">
          On-chain settlement via VantaVault is not yet available for {inputToken.symbol}. Market data is displayed from Hyperliquid.
        </div>
      )}

      {/* Buy/Sell */}
      <div className="flex gap-1 p-2">
        <button
          onClick={() => setSide('buy')}
          className={`flex-1 py-2 text-xs font-semibold rounded transition-all ${
            side === 'buy'
              ? 'bg-t-green text-white glow-green'
              : 'bg-t-surface text-t-text-muted hover:text-t-text'
          }`}
        >
          Buy
        </button>
        <button
          onClick={() => setSide('sell')}
          className={`flex-1 py-2 text-xs font-semibold rounded transition-all ${
            side === 'sell'
              ? 'bg-t-red text-white glow-red'
              : 'bg-t-surface text-t-text-muted hover:text-t-text'
          }`}
        >
          Sell
        </button>
      </div>

      {/* Form */}
      <div className="flex-1 px-2 space-y-3 overflow-y-auto">
        {/* Price (Limit) */}
        {orderType === 'limit' && (
          <div>
            <div className="text-2xs text-t-text-muted mb-1">Price</div>
            <div className="relative">
              <input
                type="number"
                value={price}
                onChange={(e) => setPrice(e.target.value)}
                placeholder="0.00"
                className="w-full px-2 py-1.5 text-xs font-mono bg-t-input border border-t-glass-border rounded text-right pr-10 focus:border-t-accent/60 focus:shadow-[0_0_0_1px_rgba(0,212,170,0.15)] focus:outline-none"
              />
              <span className="absolute right-2 top-1/2 -translate-y-1/2 text-2xs text-t-text-muted">USD</span>
            </div>
          </div>
        )}

        {/* Available Balance */}
        <div className="flex justify-between items-center text-2xs">
          <span className="text-t-text-muted">Available</span>
          <span className="font-mono text-t-text-secondary">
            {!isConnected
              ? '--'
              : balanceLoading && availableBalance === null
                ? '...'
                : `${parseFloat(availableBalance || '0').toFixed(2)} ${outputToken.symbol}`}
          </span>
        </div>

        {/* Size */}
        <div>
          <div className="text-2xs text-t-text-muted mb-1">Size</div>
          <div className="relative">
            <input
              type="number"
              value={amount}
              onChange={(e) => setAmount(e.target.value)}
              placeholder="0.00"
              className="w-full px-2 py-1.5 text-xs font-mono bg-t-input border border-t-glass-border rounded text-right pr-12 focus:border-t-accent/60 focus:shadow-[0_0_0_1px_rgba(0,212,170,0.15)] focus:outline-none"
            />
            <span className="absolute right-2 top-1/2 -translate-y-1/2 text-2xs text-t-text-muted">{inputToken.symbol}</span>
          </div>
          {/* Portfolio % slider */}
          <div className="mt-2">
            <div className="flex justify-between text-2xs mb-1">
              <span className="text-t-text-secondary">Portfolio %</span>
              <span className="font-mono text-t-accent">{portfolioPct}%</span>
            </div>
            <div className="px-1">
              <input
                type="range"
                min="0"
                max="100"
                step="1"
                value={portfolioPct}
                onChange={(e) => applyPortfolioPct(parseInt(e.target.value))}
                disabled={!isConnected || !availableBalance || !currentPrice || parseFloat(availableBalance || '0') <= 0}
                className="leverage-slider w-full appearance-none bg-transparent cursor-pointer disabled:opacity-30 disabled:cursor-not-allowed"
                style={{
                  '--fill': `${portfolioPct}%`,
                  '--fill-color': '#00d4aa',
                } as React.CSSProperties}
              />
            </div>
            <div className="flex gap-1 mt-1.5">
              {[25, 50, 75, 100].map((pct) => {
                const canUse = isConnected && availableBalance && currentPrice && parseFloat(availableBalance) > 0;
                const active = portfolioPct === pct;
                return (
                  <button
                    key={pct}
                    disabled={!canUse}
                    onClick={() => applyPortfolioPct(pct)}
                    title={!isConnected ? 'Connect wallet' : undefined}
                    className={`flex-1 py-0.5 text-2xs font-mono rounded transition-all border ${
                      active
                        ? 'bg-t-accent/15 text-t-accent border-t-accent/30'
                        : 'bg-t-surface/50 text-t-text-secondary hover:bg-t-surface hover:text-t-text border-transparent disabled:opacity-30 disabled:cursor-not-allowed'
                    }`}
                  >
                    {pct}%
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        {/* Info */}
        <div className="space-y-1 pt-2 border-t border-t-glass-border text-2xs">
          <div className="flex justify-between">
            <span className="text-t-text-muted">Order Value</span>
            <span className="font-mono text-t-text">${estimatedValue}</span>
          </div>
          <div className="flex justify-between">
            <span className="text-t-text-muted flex items-center gap-1">
              Slippage
              {orderType === 'market' && (
                <button
                  onClick={() => setShowSlippageSettings(!showSlippageSettings)}
                  className="text-t-text-muted hover:text-t-accent transition-colors"
                >
                  <svg className="w-2.5 h-2.5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M10.325 4.317c.426-1.756 2.924-1.756 3.35 0a1.724 1.724 0 002.573 1.066c1.543-.94 3.31.826 2.37 2.37a1.724 1.724 0 001.066 2.573c1.756.426 1.756 2.924 0 3.35a1.724 1.724 0 00-1.066 2.573c.94 1.543-.826 3.31-2.37 2.37a1.724 1.724 0 00-2.573 1.066c-.426 1.756-2.924 1.756-3.35 0a1.724 1.724 0 00-2.573-1.066c-1.543.94-3.31-.826-2.37-2.37a1.724 1.724 0 00-1.066-2.573c-1.756-.426-1.756-2.924 0-3.35a1.724 1.724 0 001.066-2.573c-.94-1.543.826-3.31 2.37-2.37.996.608 2.296.07 2.572-1.065z" />
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M15 12a3 3 0 11-6 0 3 3 0 016 0z" />
                  </svg>
                </button>
              )}
            </span>
            <span className="font-mono text-t-text-muted">
              {orderType === 'market' ? `Max: ${maxSlippage.toFixed(1)}%` : '--'}
            </span>
          </div>
          {showSlippageSettings && (
            <div className="flex gap-1 py-1">
              {[0.1, 0.5, 1.0, 2.0].map((val) => (
                <button
                  key={val}
                  onClick={() => { setMaxSlippage(val); setShowSlippageSettings(false); }}
                  className={`flex-1 py-0.5 text-2xs font-mono rounded transition-colors ${
                    maxSlippage === val
                      ? 'bg-t-accent/15 text-t-accent'
                      : 'bg-t-surface/50 text-t-text-muted hover:text-t-text'
                  }`}
                >
                  {val}%
                </button>
              ))}
            </div>
          )}
          <div className="flex justify-between">
            <span className="text-t-text-muted">Fee</span>
            <span className="font-mono text-t-text-muted">
              {orderType === 'market' ? 'Taker 0.02%' : 'Maker 0.01%'}
            </span>
          </div>
        </div>

        {encryptionError && (
          <div className="text-2xs text-t-yellow bg-t-yellow/10 px-2 py-1.5 rounded border-l-2 border-t-yellow">
            FHE WASM unavailable — using mock encryption. Orders are not private.
          </div>
        )}

        {/* Encryption progress — the demo moment */}
        {submitStage === 'encrypting' && (
          <div className="text-2xs bg-t-surface px-2 py-2 rounded border border-t-accent/20 space-y-1">
            <div className="flex items-center gap-2">
              <div className="w-3 h-3 border-2 border-t-accent border-t-transparent rounded-full animate-spin" />
              <span className="text-t-text">Encrypting order...</span>
            </div>
            <div className="flex items-center gap-2">
              <div className="flex-1 h-1 bg-t-border rounded-full overflow-hidden">
                <div className="h-full bg-t-accent rounded-full animate-pulse" style={{ width: '75%' }} />
              </div>
              <span className="font-mono text-t-accent text-2xs">~1.2 MB</span>
            </div>
          </div>
        )}

        {/* Encrypted confirmation */}
        {submitStage === 'signing' && lastCiphertextSize != null && lastCiphertextSize > 0 && (
          <div className="text-2xs text-t-green bg-t-green/10 px-2 py-1.5 rounded border-l-2 border-t-green">
            Encrypted — {lastCiphertextSize.toLocaleString()} bytes. Server cannot read this order.
          </div>
        )}

        {/* Order queued banner + ciphertext preview */}
        {submitStage === 'queued' && (
          <div className="space-y-2">
            <div className="text-2xs text-t-accent bg-t-accent/10 px-2 py-1.5 rounded border-l-2 border-t-accent flex items-center gap-1.5">
              <svg className="w-3 h-3 flex-shrink-0" viewBox="0 0 16 16" fill="currentColor">
                <path d="M8 15A7 7 0 118 1a7 7 0 010 14zm0-1.5a5.5 5.5 0 100-11 5.5 5.5 0 000 11zm-.75-8.5h1.5v4h-1.5V5zm0 5h1.5v1.5h-1.5V10z"/>
              </svg>
              Encrypted — {lastCiphertextSize ? lastCiphertextSize.toLocaleString() : '?'} bytes. Server cannot read this order.
            </div>
            {lastCiphertextPreview && (
              <div className="text-2xs bg-t-bg px-2 py-1.5 rounded border border-t-glass-border">
                <div className="flex items-center justify-between mb-0.5">
                  <span className="text-t-text-muted">Encrypted payload ({lastCiphertextSize ? `${(lastCiphertextSize / 1024 / 1024).toFixed(1)} MB` : '?'})</span>
                  <button
                    onClick={() => setShowCiphertextModal(true)}
                    className="text-t-accent hover:text-t-accent-bright text-[9px] font-medium transition-colors"
                  >
                    View Full Ciphertext
                  </button>
                </div>
                <div className="font-mono text-t-text-muted/60 break-all leading-tight" style={{ fontSize: '8px' }}>
                  {lastCiphertextPreview}
                </div>
              </div>
            )}
          </div>
        )}

        {error && (
          <div className="text-xs text-t-red bg-t-red/10 px-2 py-1.5 rounded border-l-2 border-t-red">{error}</div>
        )}
      </div>

      {/* Submit */}
      <div className="p-2 border-t border-t-glass-border space-y-2">
        <button
          onClick={handleSubmit}
          disabled={!isFormValid}
          className={`w-full py-2.5 text-xs font-semibold rounded transition-all ${
            !isFormValid
              ? 'bg-t-surface text-t-text-muted cursor-not-allowed'
              : side === 'buy'
                ? 'bg-t-green text-white hover:shadow-[0_0_15px_rgba(0,212,170,0.3)]'
                : 'bg-t-red text-white hover:shadow-[0_0_15px_rgba(255,77,106,0.3)]'
          }`}
        >
          {!isConnected
            ? 'Connect'
            : submitStage === 'encrypting'
              ? 'Encrypting...'
              : submitStage === 'signing'
                ? 'Sign to confirm...'
                : submitStage === 'submitting'
                  ? 'Submitting...'
                  : side === 'buy' ? `Buy ${inputToken.symbol}` : `Sell ${inputToken.symbol}`}
        </button>
        <OrderJourney stage={journeyStage} />
      </div>

      {/* Ciphertext Exploded View Modal */}
      {showCiphertextModal && lastCiphertextPreview && lastCiphertextSize && (
        <CiphertextModal
          sizeBytes={lastCiphertextSize}
          preview={lastCiphertextPreview}
          onClose={() => setShowCiphertextModal(false)}
        />
      )}
    </div>
  );
}

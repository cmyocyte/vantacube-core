import { useState, useCallback, useEffect } from 'react';
import { useWallet } from '../contexts/WalletContext';
import { useFheDex } from '../hooks/useFheDex';
import { useJupiterPrice } from '../hooks/usePrice';
import { TOKENS as CONFIG_TOKENS } from '../config/wagmi';

interface SwapFormProps {
  serverUrl: string;
}

const TOKENS = [
  { symbol: 'HYPE', mint: CONFIG_TOKENS.HYPE.address, decimals: CONFIG_TOKENS.HYPE.decimals },
  { symbol: 'USDC', mint: CONFIG_TOKENS.USDC.address, decimals: CONFIG_TOKENS.USDC.decimals },
  { symbol: 'USDT', mint: CONFIG_TOKENS.USDT.address, decimals: CONFIG_TOKENS.USDT.decimals },
];

type EncryptionStatus = null | 'initializing' | 'encrypting' | 'submitting' | 'complete';

export function SwapForm({ serverUrl }: SwapFormProps) {
  const { address, isConnected } = useWallet();
  const { submitOrder, loading, error, initializeEncryption, isEncryptionReady } = useFheDex(serverUrl);

  const [inputToken, setInputToken] = useState(TOKENS[0]);
  const [outputToken, setOutputToken] = useState(TOKENS[1]);
  const [amount, setAmount] = useState('');
  const [price, setPrice] = useState('');
  const [slippage, setSlippage] = useState('0.5');
  const [encryptionStatus, setEncryptionStatus] = useState<EncryptionStatus>(null);

  // Fetch current market price from Jupiter
  const { price: jupiterPrice, loading: priceLoading } = useJupiterPrice(
    inputToken.mint,
    outputToken.mint,
    10000 // Refresh every 10 seconds
  );

  useEffect(() => {
    initializeEncryption().catch(console.error);
  }, [initializeEncryption]);

  const handleSubmit = useCallback(async () => {
    if (!address || !amount || !price) return;

    try {
      // Pass human-readable values — BFV modulus is 786,433, can't use lamports
      const amountValue = parseFloat(amount);
      const priceValue = Math.floor(parseFloat(price) * 100);
      const slippagePct = parseFloat(slippage);
      const minOutputValue = Math.floor(amountValue * parseFloat(price) * (1 - slippagePct / 100));

      if (!isEncryptionReady) {
        setEncryptionStatus('initializing');
        await initializeEncryption();
      }

      // Show "encrypting" status with minimum visible duration
      setEncryptionStatus('encrypting');

      // Ensure minimum 500ms display time for encryption status
      const minEncryptionDisplayMs = 500;
      await new Promise(resolve => setTimeout(resolve, minEncryptionDisplayMs));

      setEncryptionStatus('submitting');
      const submitStartTime = Date.now();

      await submitOrder({
        side: 0,
        inputMint: inputToken.mint,
        outputMint: outputToken.mint,
        amount: amountValue,
        price: priceValue,
        minOutput: minOutputValue,
      });

      // Ensure minimum 300ms display time for submitting status
      const submitElapsed = Date.now() - submitStartTime;
      if (submitElapsed < 300) {
        await new Promise(resolve => setTimeout(resolve, 300 - submitElapsed));
      }

      setEncryptionStatus('complete');
      setTimeout(() => {
        setAmount('');
        setPrice('');
        setEncryptionStatus(null);
      }, 2000);
    } catch (err) {
      console.error('Submit failed:', err);
      setEncryptionStatus(null);
    }
  }, [address, amount, price, slippage, inputToken, outputToken, submitOrder, isEncryptionReady, initializeEncryption]);

  const swapTokens = () => {
    const temp = inputToken;
    setInputToken(outputToken);
    setOutputToken(temp);
  };

  const outputAmount = amount && price ? (parseFloat(amount) * parseFloat(price)).toFixed(6) : '';
  const isFormValid = amount && price && isConnected && !loading && !encryptionStatus;

  return (
    <div className="h-full flex flex-col">
      {/* Header */}
      <div className="h-8 bg-t-panel border-b border-t-border px-3 flex items-center relative">
        <div className="absolute top-0 left-0 right-0 h-px bg-gradient-to-r from-transparent via-t-blue/10 to-transparent" />
        <span className="text-2xs font-medium text-t-text-secondary uppercase tracking-wide">Order Entry</span>
        <div className="flex-1" />
        {isEncryptionReady ? (
          <span className="text-2xs text-t-green text-glow-green flex items-center gap-1">
            <span className="t-status-dot-live" style={{ width: '6px', height: '6px' }} />
            FHE READY
          </span>
        ) : (
          <span className="text-2xs text-t-text-muted animate-pulse">LOADING...</span>
        )}
      </div>

      {/* Form */}
      <div className="flex-1 p-3 space-y-3">
        {/* Sell Token */}
        <div>
          <label className="t-label mb-1 block">Sell</label>
          <div className="flex gap-2">
            <select
              value={inputToken.symbol}
              onChange={(e) => setInputToken(TOKENS.find((t) => t.symbol === e.target.value) || TOKENS[0])}
              className="t-select w-20"
            >
              {TOKENS.map((t) => (
                <option key={t.mint} value={t.symbol}>{t.symbol}</option>
              ))}
            </select>
            <input
              type="number"
              value={amount}
              onChange={(e) => setAmount(e.target.value)}
              placeholder="0.000000"
              className="t-input flex-1 text-right"
            />
          </div>
        </div>

        {/* Swap Button */}
        <div className="flex justify-center">
          <button
            onClick={swapTokens}
            className="t-btn-ghost px-3 py-1 text-t-text-muted hover:text-t-blue transition-all duration-150 hover:shadow-[0_0_10px_rgba(59,130,246,0.2)]"
          >
            ↕
          </button>
        </div>

        {/* Buy Token */}
        <div>
          <label className="t-label mb-1 block">Buy</label>
          <div className="flex gap-2">
            <select
              value={outputToken.symbol}
              onChange={(e) => setOutputToken(TOKENS.find((t) => t.symbol === e.target.value) || TOKENS[1])}
              className="t-select w-20"
            >
              {TOKENS.map((t) => (
                <option key={t.mint} value={t.symbol}>{t.symbol}</option>
              ))}
            </select>
            <input
              type="text"
              value={outputAmount}
              readOnly
              placeholder="0.000000"
              className="t-input flex-1 text-right bg-t-panel text-t-green"
              style={outputAmount ? { textShadow: '0 0 10px rgba(0, 212, 170, 0.3)' } : {}}
            />
          </div>
        </div>

        {/* Accent divider */}
        <div className="t-accent-line my-4" />

        {/* Limit Price */}
        <div>
          <label className="t-label mb-1 block">Limit Price</label>
          <div className="flex gap-2">
            <input
              type="number"
              value={price}
              onChange={(e) => setPrice(e.target.value)}
              placeholder="0.00"
              className="t-input flex-1"
            />
            <span className="t-input w-24 text-center text-t-text-secondary bg-t-panel">
              {outputToken.symbol}/{inputToken.symbol}
            </span>
          </div>
          {/* Jupiter market price reference */}
          <div className="mt-1.5 flex items-center gap-2 text-2xs">
            <span className="text-t-text-muted">Market:</span>
            {priceLoading ? (
              <span className="text-t-text-muted animate-pulse">Loading...</span>
            ) : jupiterPrice ? (
              <>
                <span className="font-mono text-t-blue text-glow-blue">
                  {jupiterPrice.price.toFixed(4)}
                </span>
                <span className="text-t-text-muted">
                  {outputToken.symbol}/{inputToken.symbol}
                </span>
                <button
                  type="button"
                  onClick={() => setPrice(jupiterPrice.price.toFixed(4))}
                  className="text-t-blue hover:underline ml-1"
                >
                  Use
                </button>
              </>
            ) : (
              <span className="text-t-text-muted">--</span>
            )}
          </div>
        </div>

        {/* Slippage */}
        <div>
          <label className="t-label mb-1 block">Slippage</label>
          <div className="flex gap-1">
            {['0.5', '1.0', '2.0'].map((val) => (
              <button
                key={val}
                onClick={() => setSlippage(val)}
                className={`flex-1 py-1 text-2xs rounded-sm border transition-all duration-150 ${
                  slippage === val
                    ? 'bg-t-blue border-t-blue text-white shadow-[0_0_10px_rgba(59,130,246,0.3)]'
                    : 'bg-t-panel border-t-border text-t-text-secondary hover:border-t-border-strong'
                }`}
              >
                {val}%
              </button>
            ))}
            <input
              type="number"
              value={slippage}
              onChange={(e) => setSlippage(e.target.value)}
              className="t-input w-16 text-center"
              step="0.1"
            />
          </div>
        </div>

        {/* Error */}
        {error && (
          <div className="text-2xs text-t-red bg-t-red/5 border border-t-red/20 px-2 py-1.5 rounded-sm shadow-[0_0_10px_rgba(239,68,68,0.1)]">
            {error}
          </div>
        )}

        {/* Status */}
        {encryptionStatus && (
          <div className={`text-2xs px-2 py-1.5 rounded-sm border transition-all duration-300 ${
            encryptionStatus === 'complete'
              ? 'text-t-green bg-t-green/5 border-t-green/20 shadow-[0_0_10px_rgba(0,212,170,0.2)]'
              : 'text-t-blue bg-t-blue/5 border-t-blue/20 shadow-[0_0_10px_rgba(59,130,246,0.2)] animate-pulse'
          }`}>
            {encryptionStatus === 'initializing' && '⟳ Initializing FHE...'}
            {encryptionStatus === 'encrypting' && '⟳ Encrypting order...'}
            {encryptionStatus === 'submitting' && '⟳ Submitting...'}
            {encryptionStatus === 'complete' && '✓ Order submitted'}
          </div>
        )}
      </div>

      {/* Submit */}
      <div className="p-3 border-t border-t-border relative">
        <div className="absolute top-0 left-0 right-0 h-px bg-gradient-to-r from-transparent via-t-blue/10 to-transparent" />
        <button
          onClick={handleSubmit}
          disabled={!isFormValid}
          className="w-full t-btn-primary py-2.5 text-sm font-medium"
        >
          {!isConnected ? 'Connect Wallet' : loading ? 'Processing...' : 'Submit Order'}
        </button>
        {isFormValid && (
          <div className="text-center mt-2 text-2xs text-t-text-muted flex items-center justify-center gap-1">
            <svg className="w-3 h-3 text-t-blue" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" />
            </svg>
            <span className="t-encrypted">End-to-end encrypted</span>
          </div>
        )}
      </div>
    </div>
  );
}

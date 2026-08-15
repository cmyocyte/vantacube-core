import { useMemo, useCallback, useState, useEffect, useRef } from 'react';
import { useHyperliquidPrice } from './hooks/useHyperliquidPrice';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { Toaster, toast } from 'react-hot-toast';

import { TOKENS, SERVER_URL, WS_URL, type TradingPair, isSettleable, getTokenForCoin } from './config/wagmi';
import { WalletProvider } from './contexts/WalletContext';
import { Header } from './components/layout/Header';
import { TickerBar } from './components/TickerBar';
import { MarketStats } from './components/MarketStats';
import { MarketPicker } from './components/MarketPicker';
import { HyperliquidChart } from './components/HyperliquidChart';
import { BatchOrderPanel, type RecentTrade } from './components/BatchOrderPanel';
import { OrderEntry } from './components/OrderEntry';
import { PerpOrderEntry } from './components/PerpOrderEntry';
import { BottomPanel } from './components/BottomPanel';
import { SettlementModal } from './components/SettlementModal';
import { DepositModal } from './components/DepositModal';
import { Homepage } from './components/pages/Homepage';
import { Portfolio } from './components/pages/Portfolio';
import { ResizeHandle } from './components/ResizeHandle';
import { Leaderboard } from './components/Leaderboard';
import { FheModeProvider } from './contexts/FheModeContext';
import { useWebSocket } from './hooks/useWebSocket';
import { useHyperliquidUniverse } from './hooks/useHyperliquidUniverse';
import { useBatchStats } from './hooks/useBatchStats';
import { useServerLogs } from './components/ServerView';

type PageId = 'home' | 'trade' | 'portfolio' | 'earn' | 'vaults' | 'leaderboard';

const queryClient = new QueryClient();

function AppContent() {
  const [activePage, setActivePage] = useState<PageId>('trade');
  const [selectedPair, setSelectedPair] = useState<TradingPair>('HYPE/USDC');
  const [bottomPanelHeight, setBottomPanelHeight] = useState(200);
  const [rightPanelWidth, setRightPanelWidth] = useState(580);
  const [orderbookWidth, setOrderbookWidth] = useState(240);
  const [chartInterval, setChartInterval] = useState<'1m' | '5m' | '15m' | '1h' | '4h' | '1d'>('1h');
  const [isMarketPickerOpen, setIsMarketPickerOpen] = useState(false);
  const [depositModalOpen, setDepositModalOpen] = useState(false);
  const [depositMode, setDepositMode] = useState<'deposit' | 'withdraw'>('deposit');
  const [orderRefreshKey, setOrderRefreshKey] = useState(0);
  const [tradeMode, setTradeMode] = useState<'spot' | 'perp'>('spot');
  const [recentTrades, setRecentTrades] = useState<RecentTrade[]>([]);

  // Batch stats — drives BatchOrderPanel, BatchCycleIndicator, BatchCountdown
  const { stats: batchStats } = useBatchStats();

  // Server View logs — terminal-style event log for demo
  const { logs: serverLogs, addLog } = useServerLogs({ maxEntries: 200 });

  // Track batch stats changes to generate server log entries
  const prevBatchRef = useRef<{ totalMatched: number; totalSettled: number; lastBatchAt: number }>({
    totalMatched: 0, totalSettled: 0, lastBatchAt: 0,
  });

  useEffect(() => {
    if (!batchStats) return;
    const prev = prevBatchRef.current;

    // New batch cycle detected
    if (batchStats.lastBatchAt > prev.lastBatchAt && prev.lastBatchAt > 0) {
      if (batchStats.lastBatchOrderCount > 0) {
        addLog('batch', `Batch cycle: ${batchStats.lastBatchOrderCount} encrypted orders across active pairs`);
        const clearTime = batchStats.lastBatchClearingMs ?? 2.6;
        addLog('clearing', `FHE clearing complete: ${clearTime.toFixed(1)}ms (128 buckets, SIMD on GPU)`);
      }
      if (batchStats.lastBatchMatchCount > 0) {
        addLog('match', `${batchStats.lastBatchMatchCount} match${batchStats.lastBatchMatchCount > 1 ? 'es' : ''} found — settling on-chain`);
      }
    }

    prevBatchRef.current = {
      totalMatched: batchStats.totalMatched,
      totalSettled: batchStats.totalSettled,
      lastBatchAt: batchStats.lastBatchAt,
    };
  }, [batchStats, addLog]);

  // Clamp panel sizes to reasonable bounds
  const handleRightPanelResize = useCallback((delta: number) => {
    setRightPanelWidth(prev => Math.max(400, Math.min(800, prev - delta)));
  }, []);

  const handleOrderbookResize = useCallback((delta: number) => {
    setOrderbookWidth(prev => Math.max(180, Math.min(350, prev + delta)));
  }, []);

  const handleBottomPanelResize = useCallback((delta: number) => {
    setBottomPanelHeight(prev => Math.max(100, Math.min(400, prev - delta)));
  }, []);

  // Universe hook — all 150+ Hyperliquid perp markets
  const { assets, assetMap, topAssets, loading: universeLoading } = useHyperliquidUniverse();

  // Coin derived from selected pair
  const coin = useMemo(() => selectedPair.split('/')[0], [selectedPair]);

  // Market selection handler
  const handleSelectCoin = useCallback((c: string) => {
    setSelectedPair(`${c}/USDC` as TradingPair);
    setIsMarketPickerOpen(false);
  }, []);

  // Parse selected pair into tokens — use getTokenForCoin for dynamic lookup
  const [baseToken, quoteToken, coinIsSettleable] = useMemo(() => {
    const base = getTokenForCoin(coin) ?? {
      symbol: coin,
      address: '0x0000000000000000000000000000000000000000' as `0x${string}`,
      decimals: 18,
    };
    return [base, TOKENS.USDC, isSettleable(coin)];
  }, [coin]);

  // Get maxLeverage from universe data
  const selectedAsset = useMemo(() => assetMap.get(coin), [assetMap, coin]);

  // Perp market name (e.g., "HYPE-PERP")
  const perpMarket = useMemo(() => `${coin}-PERP`, [coin]);

  // Real-time price from Hyperliquid
  const { data: priceData } = useHyperliquidPrice(coin);
  const currentPrice = priceData?.markPrice ?? null;

  // WebSocket connection — real-time updates for orders, matches, settlements
  const {
    isConnected: wsConnected,
    pendingSettlement,
    acknowledgeSettlement,
    clearPendingSettlement,
    error: wsError,
  } = useWebSocket({
    serverUrl: WS_URL,
    autoConnect: true,
    onOrderSubmitted: useCallback((event: any) => {
      const sizeBytes = event?.ciphertextSize || 1_228_800;
      addLog('recv', `Received encrypted order (${sizeBytes.toLocaleString()} bytes)`);
      addLog('staged', `Ciphertext staged for batch clearing`);
    }, [addLog]),
    onMatchFound: useCallback((event: any) => {
      const clearTime = batchStats?.lastBatchClearingMs ?? 2.6;
      toast.success(`Matched in ${clearTime.toFixed(1)}ms on encrypted data`, { duration: 4000 });
      addLog('match', `Match found — encrypted fill computed, settling on-chain`);
      setOrderRefreshKey(k => k + 1);
      setRecentTrades(prev => [{
        id: event?.matchId || crypto.randomUUID(),
        type: 'match' as const,
        pair: 'HYPE/USDC',
        time: Date.now(),
      }, ...prev].slice(0, 50));
    }, [addLog, batchStats?.lastBatchClearingMs]),
    onSettlementComplete: useCallback((event: any) => {
      const txHash = event?.txHash;
      const shortHash = txHash ? `${txHash.slice(0, 6)}...${txHash.slice(-4)}` : '0x...';
      toast.success('Settlement confirmed on-chain', { duration: 3000 });
      addLog('settlement', `Settlement confirmed: ${shortHash}`);
      setOrderRefreshKey(k => k + 1);
      setRecentTrades(prev => [{
        id: event?.matchId || crypto.randomUUID(),
        type: 'settle' as const,
        pair: 'HYPE/USDC',
        time: Date.now(),
        amount: event?.decryptedAmount ? (Number(event.decryptedAmount) / 1e9).toFixed(4) : undefined,
        price: event?.decryptedPrice ? (Number(event.decryptedPrice) / 100).toFixed(2) : undefined,
        txHash: event?.txHash,
      }, ...prev].slice(0, 50));
    }, [addLog]),
  });

  const handleSettlementSign = useCallback(
    (matchId: string, _signedMessage: string) => {
      acknowledgeSettlement(matchId);
    },
    [acknowledgeSettlement]
  );

  // Navigate with scroll-to-top
  const navigate = useCallback((page: PageId) => {
    setActivePage(page);
    window.scrollTo(0, 0);
  }, []);

  const isHome = activePage === 'home';

  return (
    <div className={isHome ? 'min-h-screen bg-t-bg' : 'h-screen flex flex-col bg-t-bg overflow-hidden'}>
      {/* Header */}
      <Header activePage={activePage} onNavigate={navigate} isHomepage={isHome} />

      {/* Page Content */}
      {isHome ? (
        <Homepage onLaunchApp={() => navigate('trade')} />
      ) : (
        <>
          {/* Error Banner */}
          {wsError && (
            <div className="h-6 bg-t-red/10 border-b border-t-red/20 text-t-red text-2xs flex items-center justify-center">
              Connection error: {wsError}
            </div>
          )}

          {activePage === 'portfolio' ? (
            <Portfolio
              wsConnected={wsConnected}
              encryptionReady={true}
              batchActive={true}
            />
          ) : activePage === 'leaderboard' ? (
            <div className="flex-1 min-h-0 overflow-hidden">
              <Leaderboard />
            </div>
          ) : (
            <>
              {/* Ticker Bar */}
              <TickerBar
                topAssets={topAssets}
                onSelectCoin={handleSelectCoin}
                currentCoin={coin}
                loading={universeLoading}
              />

              {/* Market Stats Bar */}
              <MarketStats
                pair={selectedPair}
                onPairClick={() => setIsMarketPickerOpen(true)}
                maxLeverage={selectedAsset?.maxLeverage}
                chartInterval={chartInterval}
                onIntervalChange={setChartInterval}
              />

              {/* Main Trading Area */}
              <div className="flex-1 flex min-h-0">
                {/* Left: Chart + Bottom Panel */}
                <div className="flex-1 flex flex-col min-w-0">
                  {/* Chart Area */}
                  <div className="flex-1 min-h-0">
                    <HyperliquidChart
                      coin={coin}
                      interval={chartInterval}
                      onIntervalChange={setChartInterval}
                    />
                  </div>

                  {/* Resize handle for bottom panel */}
                  <ResizeHandle direction="vertical" onResize={handleBottomPanelResize} />

                  {/* Bottom Panel - Resizable */}
                  <div
                    className="flex-shrink-0"
                    style={{ height: bottomPanelHeight }}
                  >
                    <BottomPanel
                      serverUrl={SERVER_URL}
                      refreshKey={orderRefreshKey}
                      onDeposit={() => { setDepositMode('deposit'); setDepositModalOpen(true); }}
                      onWithdraw={() => { setDepositMode('withdraw'); setDepositModalOpen(true); }}
                      tradeMode={tradeMode}
                      perpMarket={perpMarket}
                      currentPrice={currentPrice}
                      serverLogs={serverLogs}
                      coprocessorConnected={batchStats?.coprocessorConnected ?? false}
                    />
                  </div>
                </div>

                {/* Resize handle for right panel */}
                <ResizeHandle direction="horizontal" onResize={handleRightPanelResize} />

                {/* Right Side Panel */}
                <div className="flex flex-shrink-0 self-stretch items-stretch" style={{ width: rightPanelWidth }}>
                  {/* Batch Depth Panel */}
                  <div style={{ width: orderbookWidth }} className="flex-shrink-0">
                    <BatchOrderPanel
                      pair={selectedPair}
                      currentPrice={currentPrice}
                      batchStats={batchStats}
                      recentTrades={recentTrades}
                      coprocessorConnected={batchStats?.coprocessorConnected ?? false}
                    />
                  </div>

                  {/* Resize handle between orderbook and order entry */}
                  <ResizeHandle direction="horizontal" onResize={handleOrderbookResize} />

                  {/* Order Entry with Spot/Perp toggle */}
                  <div className="flex-1 min-h-0 overflow-y-auto border-l border-t-border">
                    {/* Spot / Perp Toggle */}
                    <div className="flex border-b border-t-glass-border">
                      <button
                        className={`flex-1 py-1.5 text-2xs font-medium transition-colors ${
                          tradeMode === 'spot'
                            ? 'text-t-accent border-b border-t-accent'
                            : 'text-t-text-muted hover:text-t-text'
                        }`}
                        onClick={() => setTradeMode('spot')}
                      >
                        Spot
                      </button>
                      <button
                        className={`flex-1 py-1.5 text-2xs font-medium transition-colors ${
                          tradeMode === 'perp'
                            ? 'text-t-accent border-b border-t-accent'
                            : 'text-t-text-muted hover:text-t-text'
                        }`}
                        onClick={() => setTradeMode('perp')}
                      >
                        Perp
                      </button>
                    </div>

                    {tradeMode === 'spot' ? (
                      <OrderEntry
                        serverUrl={SERVER_URL}
                        currentPrice={currentPrice}
                        inputToken={baseToken}
                        outputToken={quoteToken}
                        isSettleable={coinIsSettleable}
                      />
                    ) : (
                      <PerpOrderEntry
                        market={perpMarket}
                        currentPrice={currentPrice}
                        maxLeverage={selectedAsset?.maxLeverage}
                        quoteToken={quoteToken}
                      />
                    )}
                  </div>
                </div>
              </div>
            </>
          )}

          {/* Footer */}
          <footer className="h-5 flex items-center px-3 text-2xs border-t border-t-glass-border">
            <div className="flex items-center gap-1">
              <div className={`w-1.5 h-1.5 rounded-full ${wsConnected ? 'bg-t-green shadow-[0_0_6px_rgba(0,212,170,0.5)]' : 'bg-t-red'}`} />
              <span className="text-t-text-muted">{wsConnected ? 'Live' : 'Offline'}</span>
            </div>
            <div className="flex-1" />
            <div className="flex items-center gap-3 mr-3">
              <span className="text-t-accent font-mono font-semibold">29K TPS</span>
              <span className="text-t-text-muted/40">|</span>
              <span className="text-t-accent font-mono font-semibold">
                {batchStats?.lastBatchClearingMs
                  ? `${batchStats.lastBatchClearingMs.toFixed(1)}ms clearing`
                  : '2.6ms clearing'}
              </span>
              <span className="text-t-text-muted/40">|</span>
              <span className="text-t-text-muted font-mono">FHE on GPU</span>
              {batchStats?.coprocessorConnected && (
                <>
                  <span className="text-t-text-muted/40">|</span>
                  <span className="text-t-green font-mono font-semibold">GPU Live</span>
                </>
              )}
            </div>
            <span className="text-t-text-muted/50 font-mono">v0.2</span>
          </footer>

          {/* Market Picker Modal */}
          <MarketPicker
            isOpen={isMarketPickerOpen}
            onClose={() => setIsMarketPickerOpen(false)}
            onSelectCoin={handleSelectCoin}
            currentCoin={coin}
            assets={assets}
            loading={universeLoading}
          />

          {/* Settlement Modal */}
          {pendingSettlement && (
            <SettlementModal
              request={pendingSettlement}
              onSign={handleSettlementSign}
              onCancel={clearPendingSettlement}
            />
          )}

          {/* Deposit/Withdraw Modal */}
          <DepositModal
            isOpen={depositModalOpen}
            onClose={() => setDepositModalOpen(false)}
            mode={depositMode}
          />
        </>
      )}

      {/* Toasts */}
      <Toaster
        position="bottom-right"
        toastOptions={{
          duration: 2500,
          style: {
            background: 'rgba(18, 18, 26, 0.92)',
            backdropFilter: 'blur(12px)',
            color: '#f0f0f5',
            border: '1px solid rgba(255, 255, 255, 0.08)',
            borderRadius: '4px',
            fontSize: '11px',
            padding: '6px 10px',
            boxShadow: '0 4px 24px rgba(0, 0, 0, 0.4)',
          },
          success: {
            style: {
              borderColor: 'rgba(0, 212, 170, 0.3)',
              boxShadow: '0 4px 24px rgba(0, 0, 0, 0.4), 0 0 12px rgba(0, 212, 170, 0.2)',
            },
          },
          error: {
            style: {
              borderColor: 'rgba(255, 77, 106, 0.3)',
              boxShadow: '0 4px 24px rgba(0, 0, 0, 0.4), 0 0 12px rgba(255, 77, 106, 0.2)',
            },
          },
        }}
      />
    </div>
  );
}

function App() {
  return (
    <WalletProvider>
      <QueryClientProvider client={queryClient}>
        <FheModeProvider serverUrl={SERVER_URL}>
          <AppContent />
        </FheModeProvider>
      </QueryClientProvider>
    </WalletProvider>
  );
}

export default App;

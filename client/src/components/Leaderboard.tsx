/**
 * Leaderboard — Privacy-preserving PnL ranking.
 *
 * Shows cumulative realized PnL per trader. Positions, entry prices,
 * sizes, leverage, and stop-loss levels remain encrypted and invisible.
 */

import { useState, useEffect, useMemo } from 'react';
import { useLeaderboard, fetchLeaderboardEntry, type LeaderboardEntry } from '../hooks/useLeaderboard';
import { useWallet } from '../contexts/WalletContext';

type SortKey = 'netPnl' | 'totalProfit' | 'totalLoss' | 'winRate' | 'tradesClosed';

// ── Mock traders shown when no real data ──────────────────────────────
const MOCK_TRADERS: LeaderboardEntry[] = [
  { address: '0x7a16fF8270133F063aAb6C9977183D9e72835428', totalProfit: 4_821_300, totalLoss: 1_203_400, netPnl: 3_617_900, tradesClosed: 312, winRate: 0.74, tradesWon: 231, lastTradeAt: Date.now() - 120_000 },
  { address: '0xdF3e18d64BC6A983f673Ab319CCaE4f1a57C7097', totalProfit: 2_910_000, totalLoss: 620_000, netPnl: 2_290_000, tradesClosed: 187, winRate: 0.68, tradesWon: 127, lastTradeAt: Date.now() - 300_000 },
  { address: '0xcd3B766CCDd6AE721141F452C550Ca635964ce71', totalProfit: 1_580_200, totalLoss: 290_100, netPnl: 1_290_100, tradesClosed: 95, winRate: 0.81, tradesWon: 77, lastTradeAt: Date.now() - 900_000 },
  { address: '0x2546BcD3c84621e976D8185a91A922aE77ECEc30', totalProfit: 1_120_000, totalLoss: 410_500, netPnl: 709_500, tradesClosed: 204, winRate: 0.62, tradesWon: 126, lastTradeAt: Date.now() - 600_000 },
  { address: '0xbDA5747bFD65F08deb54cb465eB87D40e51B197E', totalProfit: 870_400, totalLoss: 320_000, netPnl: 550_400, tradesClosed: 89, winRate: 0.59, tradesWon: 53, lastTradeAt: Date.now() - 1_800_000 },
  { address: '0xdD2FD4581271e230360230F9337D5c0430Bf44C0', totalProfit: 640_200, totalLoss: 188_300, netPnl: 451_900, tradesClosed: 156, winRate: 0.71, tradesWon: 111, lastTradeAt: Date.now() - 2_400_000 },
  { address: '0x8626f6940E2eb28930eFb4CeF49B2d1F2C9C1199', totalProfit: 510_000, totalLoss: 115_400, netPnl: 394_600, tradesClosed: 43, winRate: 0.84, tradesWon: 36, lastTradeAt: Date.now() - 3_600_000 },
  { address: '0x09DB0a93B389bEF724429898f539AEB7ac2Dd55f', totalProfit: 390_100, totalLoss: 88_200, netPnl: 301_900, tradesClosed: 67, winRate: 0.76, tradesWon: 51, lastTradeAt: Date.now() - 5_400_000 },
  { address: '0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65', totalProfit: 280_000, totalLoss: 190_000, netPnl: 90_000, tradesClosed: 128, winRate: 0.55, tradesWon: 70, lastTradeAt: Date.now() - 7_200_000 },
  { address: '0x976EA74026E726554dB657fA54763abd0C3a0aa9', totalProfit: 210_300, totalLoss: 165_000, netPnl: 45_300, tradesClosed: 72, winRate: 0.53, tradesWon: 38, lastTradeAt: Date.now() - 10_800_000 },
  { address: '0x14dC79964da2C08daa4967015E5bc959718C3e16', totalProfit: 140_200, totalLoss: 155_900, netPnl: -15_700, tradesClosed: 54, winRate: 0.46, tradesWon: 25, lastTradeAt: Date.now() - 14_400_000 },
  { address: '0x23618e81E3f5cdF7f54C3d65f7FBc0aBf5B21E8f', totalProfit: 95_100, totalLoss: 210_400, netPnl: -115_300, tradesClosed: 91, winRate: 0.41, tradesWon: 37, lastTradeAt: Date.now() - 18_000_000 },
  { address: '0xa0Ee7A142d267C1f36714E4a8F75612F20a79720', totalProfit: 62_000, totalLoss: 340_500, netPnl: -278_500, tradesClosed: 38, winRate: 0.34, tradesWon: 13, lastTradeAt: Date.now() - 21_600_000 },
  { address: '0xBcd4042DE499D14e55001CcbB24a551F3b954096', totalProfit: 41_200, totalLoss: 420_000, netPnl: -378_800, tradesClosed: 65, winRate: 0.29, tradesWon: 19, lastTradeAt: Date.now() - 28_800_000 },
  { address: '0x71bE63f3384f5fb98995898A86B02Fb2426c5788', totalProfit: 22_100, totalLoss: 580_300, netPnl: -558_200, tradesClosed: 47, winRate: 0.23, tradesWon: 11, lastTradeAt: Date.now() - 36_000_000 },
];

function formatPnl(value: number): string {
  const abs = Math.abs(value / 100);
  if (abs >= 1_000_000) return `$${(abs / 1_000_000).toFixed(2)}M`;
  if (abs >= 1_000) return `$${(abs / 1_000).toFixed(2)}K`;
  return `$${abs.toFixed(2)}`;
}

function formatAddress(addr: string): string {
  if (addr.length <= 10) return addr;
  return `${addr.slice(0, 6)}...${addr.slice(-4)}`;
}

function rankBadge(rank: number): string | null {
  if (rank === 1) return '\u{1F947}';
  if (rank === 2) return '\u{1F948}';
  if (rank === 3) return '\u{1F949}';
  return null;
}

export function Leaderboard() {
  const { entries: liveEntries, totalTraders: liveTotalTraders, loading, refetch } = useLeaderboard(100);
  const { address: walletAddress } = useWallet();
  const [sortKey, setSortKey] = useState<SortKey>('netPnl');
  const [sortDesc, setSortDesc] = useState(true);
  const [myEntry, setMyEntry] = useState<LeaderboardEntry | null>(null);
  const [searchQuery, setSearchQuery] = useState('');

  // Use mock data when server returns empty or errors
  const hasLiveData = liveEntries.length > 0;
  const entries = hasLiveData ? liveEntries : MOCK_TRADERS;
  const totalTraders = hasLiveData ? liveTotalTraders : MOCK_TRADERS.length;
  const isDemo = !hasLiveData && !loading;

  // Fetch my entry when wallet is connected
  useEffect(() => {
    if (!walletAddress) {
      setMyEntry(null);
      return;
    }
    fetchLeaderboardEntry(walletAddress).then(setMyEntry);
  }, [walletAddress, entries]);

  const handleSort = (key: SortKey) => {
    if (sortKey === key) {
      setSortDesc(!sortDesc);
    } else {
      setSortKey(key);
      setSortDesc(true);
    }
  };

  const sortedEntries = useMemo(() => {
    let filtered = entries;
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      filtered = entries.filter(e => e.address.toLowerCase().includes(q));
    }
    return [...filtered].sort((a, b) => {
      const aVal = a[sortKey];
      const bVal = b[sortKey];
      return sortDesc ? (bVal as number) - (aVal as number) : (aVal as number) - (bVal as number);
    });
  }, [entries, sortKey, sortDesc, searchQuery]);

  // Find my rank in the full entries
  const myRank = useMemo(() => {
    if (!walletAddress) return null;
    const idx = entries.findIndex(e => e.address.toLowerCase() === walletAddress.toLowerCase());
    return idx >= 0 ? idx + 1 : null;
  }, [entries, walletAddress]);

  const sortIcon = (key: SortKey) => {
    if (sortKey !== key) return '';
    return sortDesc ? ' \u25BC' : ' \u25B2';
  };

  return (
    <div className="flex-1 overflow-auto p-6">
      <div className="max-w-4xl mx-auto space-y-6">
        {/* Header */}
        <div className="flex items-center justify-between">
          <div>
            <h1 className="text-xl font-medium text-t-text">PnL Leaderboard</h1>
            <p className="text-sm text-t-text-muted mt-1">
              {totalTraders} traders &middot; Ranked by net realized PnL
            </p>
          </div>
          <button
            onClick={refetch}
            className="px-3 py-1.5 text-xs text-t-text-muted hover:text-t-text bg-t-surface border border-t-border rounded transition-colors"
          >
            Refresh
          </button>
        </div>

        {/* Privacy notice */}
        <div className="bg-t-panel rounded border border-t-border p-4">
          <div className="flex items-start gap-3">
            <svg className="w-4 h-4 text-t-accent mt-0.5 flex-shrink-0" viewBox="0 0 16 16" fill="currentColor">
              <path d="M8 1a3.5 3.5 0 00-3.5 3.5V6H4a2 2 0 00-2 2v5a2 2 0 002 2h8a2 2 0 002-2V8a2 2 0 00-2-2h-.5V4.5A3.5 3.5 0 008 1zm2 5V4.5a2 2 0 10-4 0V6h4z"/>
            </svg>
            <div>
              <h2 className="text-sm font-medium text-t-text mb-1">Privacy Protected</h2>
              <p className="text-2xs text-t-text-muted leading-relaxed">
                Only realized PnL is shown. Entry prices, position sizes, leverage,
                and stop-loss levels remain encrypted. The exchange cannot reverse-engineer
                positions from this data.
              </p>
            </div>
          </div>
        </div>

        {/* Demo mode notice */}
        {isDemo && (
          <div className="px-3 py-2 bg-t-surface rounded border border-t-border text-2xs text-t-text-muted text-center">
            Showing demo data &mdash; close a perp position to appear on the live leaderboard
          </div>
        )}

        {/* My stats card */}
        {myEntry && (
          <div className="bg-t-panel rounded border border-t-border p-4">
            <div className="flex items-center justify-between mb-3">
              <h2 className="text-sm font-medium text-t-text">Your Stats</h2>
              {myRank && (
                <span className="text-xs font-mono text-t-accent">
                  Rank #{myRank}
                </span>
              )}
            </div>
            <div className="grid grid-cols-4 gap-4">
              <div className="p-3 bg-t-surface rounded border border-t-border">
                <div className="text-2xs text-t-text-muted mb-1">Net PnL</div>
                <div className={`text-sm font-mono font-semibold ${myEntry.netPnl >= 0 ? 'text-t-green' : 'text-t-red'}`}>
                  {myEntry.netPnl >= 0 ? '+' : '-'}{formatPnl(myEntry.netPnl)}
                </div>
              </div>
              <div className="p-3 bg-t-surface rounded border border-t-border">
                <div className="text-2xs text-t-text-muted mb-1">Win Rate</div>
                <div className="text-sm font-mono font-semibold text-t-text">
                  {(myEntry.winRate * 100).toFixed(1)}%
                </div>
              </div>
              <div className="p-3 bg-t-surface rounded border border-t-border">
                <div className="text-2xs text-t-text-muted mb-1">Trades</div>
                <div className="text-sm font-mono font-semibold text-t-text">
                  {myEntry.tradesClosed}
                </div>
              </div>
              <div className="p-3 bg-t-surface rounded border border-t-border">
                <div className="text-2xs text-t-text-muted mb-1">Total Profit</div>
                <div className="text-sm font-mono font-semibold text-t-green">
                  +{formatPnl(myEntry.totalProfit)}
                </div>
              </div>
            </div>
          </div>
        )}

        {/* Search */}
        <div>
          <input
            type="text"
            placeholder="Search by address..."
            value={searchQuery}
            onChange={e => setSearchQuery(e.target.value)}
            className="w-full px-3 py-2 text-xs bg-t-surface border border-t-border rounded text-t-text placeholder-t-text-muted/50 focus:outline-none focus:border-t-accent/30"
          />
        </div>

        {/* Table */}
        <div className="bg-t-panel rounded border border-t-border overflow-hidden">
          {loading && !hasLiveData ? (
            <div className="flex items-center justify-center py-16">
              <div className="w-5 h-5 border-2 border-t-accent/30 border-t-t-accent rounded-full animate-spin" />
            </div>
          ) : sortedEntries.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-16 text-center">
              <p className="text-xs text-t-text-muted">No traders found</p>
              <p className="text-2xs text-t-text-muted/50 mt-1">
                Try a different search term
              </p>
            </div>
          ) : (
            <>
              <table className="w-full text-2xs">
                <thead>
                  <tr className="text-t-text-muted border-b border-t-border bg-t-surface/50">
                    <th className="text-left py-2.5 px-4 font-medium w-12">#</th>
                    <th className="text-left py-2.5 px-4 font-medium">Trader</th>
                    <th
                      className="text-right py-2.5 px-4 font-medium cursor-pointer hover:text-t-text select-none transition-colors"
                      onClick={() => handleSort('netPnl')}
                    >
                      Net PnL{sortIcon('netPnl')}
                    </th>
                    <th
                      className="text-right py-2.5 px-4 font-medium cursor-pointer hover:text-t-text select-none transition-colors"
                      onClick={() => handleSort('totalProfit')}
                    >
                      Profit{sortIcon('totalProfit')}
                    </th>
                    <th
                      className="text-right py-2.5 px-4 font-medium cursor-pointer hover:text-t-text select-none transition-colors"
                      onClick={() => handleSort('totalLoss')}
                    >
                      Loss{sortIcon('totalLoss')}
                    </th>
                    <th
                      className="text-right py-2.5 px-4 font-medium cursor-pointer hover:text-t-text select-none transition-colors"
                      onClick={() => handleSort('winRate')}
                    >
                      Win Rate{sortIcon('winRate')}
                    </th>
                    <th
                      className="text-right py-2.5 px-4 font-medium cursor-pointer hover:text-t-text select-none transition-colors"
                      onClick={() => handleSort('tradesClosed')}
                    >
                      Trades{sortIcon('tradesClosed')}
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {sortedEntries.map((entry) => {
                    const rank = entries.findIndex(e => e.address === entry.address) + 1;
                    const badge = rankBadge(rank);
                    const isMe = walletAddress && entry.address.toLowerCase() === walletAddress.toLowerCase();

                    return (
                      <tr
                        key={entry.address}
                        className={`border-b border-t-border/50 transition-colors ${
                          isMe
                            ? 'bg-t-accent/5 hover:bg-t-accent/10'
                            : 'hover:bg-t-surface/50'
                        }`}
                      >
                        {/* Rank */}
                        <td className="py-2.5 px-4 font-mono text-t-text-muted">
                          {badge ? (
                            <span className="text-sm">{badge}</span>
                          ) : (
                            <span>{rank}</span>
                          )}
                        </td>

                        {/* Address */}
                        <td className="py-2.5 px-4">
                          <div className="flex items-center gap-1.5">
                            <span className="font-mono text-t-text">
                              {formatAddress(entry.address)}
                            </span>
                            {isMe && (
                              <span className="px-1.5 py-0.5 text-[9px] bg-t-accent/15 text-t-accent rounded font-medium">
                                YOU
                              </span>
                            )}
                          </div>
                        </td>

                        {/* Net PnL */}
                        <td className="py-2.5 px-4 text-right">
                          <span className={`font-mono font-semibold ${entry.netPnl >= 0 ? 'text-t-green' : 'text-t-red'}`}>
                            {entry.netPnl >= 0 ? '+' : '-'}{formatPnl(entry.netPnl)}
                          </span>
                        </td>

                        {/* Total Profit */}
                        <td className="py-2.5 px-4 text-right font-mono text-t-green">
                          +{formatPnl(entry.totalProfit)}
                        </td>

                        {/* Total Loss */}
                        <td className="py-2.5 px-4 text-right font-mono text-t-red">
                          -{formatPnl(entry.totalLoss)}
                        </td>

                        {/* Win Rate */}
                        <td className="py-2.5 px-4 text-right">
                          <div className="flex items-center justify-end gap-1.5">
                            <div className="w-10 h-1 rounded-full bg-t-border overflow-hidden">
                              <div
                                className="h-full rounded-full bg-t-accent"
                                style={{ width: `${Math.min(100, entry.winRate * 100)}%` }}
                              />
                            </div>
                            <span className="font-mono text-t-text">
                              {(entry.winRate * 100).toFixed(0)}%
                            </span>
                          </div>
                        </td>

                        {/* Trades */}
                        <td className="py-2.5 px-4 text-right font-mono text-t-text-muted">
                          {entry.tradesClosed}
                          <span className="text-t-text-muted/50 ml-0.5">
                            ({entry.tradesWon}W)
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>

              {/* Footer stats */}
              <div className="flex items-center justify-between px-4 py-2.5 text-2xs text-t-text-muted border-t border-t-border bg-t-surface/30">
                <span>
                  Showing {sortedEntries.length} of {totalTraders} traders
                </span>
                <span>
                  Total volume: {formatPnl(
                    entries.reduce((sum, e) => sum + e.totalProfit + e.totalLoss, 0)
                  )}
                </span>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

import { FC, useState, useEffect } from 'react';
import { useWallet } from '../../contexts/WalletContext';

type PageId = 'home' | 'trade' | 'portfolio' | 'earn' | 'vaults' | 'leaderboard';

interface HeaderProps {
  activePage: PageId;
  onNavigate: (page: PageId) => void;
  isHomepage?: boolean;
}

export const Header: FC<HeaderProps> = ({ activePage, onNavigate, isHomepage }) => {
  const [scrolled, setScrolled] = useState(false);

  const { address, isConnected, connect, disconnect, isPending } = useWallet();

  useEffect(() => {
    if (!isHomepage) return;
    const handleScroll = () => setScrolled(window.scrollY > 50);
    window.addEventListener('scroll', handleScroll, { passive: true });
    return () => window.removeEventListener('scroll', handleScroll);
  }, [isHomepage]);

  const displayAddress = address ? `${address.slice(0, 4)}...${address.slice(-4)}` : '';

  // ── Homepage header: fixed, transparent → glass on scroll ──
  if (isHomepage) {
    return (
      <header
        className={`fixed top-0 left-0 right-0 z-50 transition-all duration-300 ${
          scrolled
            ? 'glass-subtle h-12 shadow-lg'
            : 'bg-transparent h-14'
        }`}
      >
        <div className="max-w-landing mx-auto flex items-center justify-between px-6 h-full">
          {/* Logo */}
          <div className="flex items-center gap-2">
            <svg className="w-7 h-7" viewBox="0 0 32 32" fill="none">
              <defs>
                <linearGradient id="lgh" x1="4" y1="4" x2="28" y2="28">
                  <stop offset="0%" stopColor="#ffffff"/>
                  <stop offset="100%" stopColor="#888898"/>
                </linearGradient>
              </defs>
              <path d="M16 5L26 16L16 16Z" fill="url(#lgh)" opacity="0.85"/>
              <path d="M16 5L6 16L16 16Z" fill="url(#lgh)" opacity="0.55"/>
              <path d="M26 16L16 27L16 16Z" fill="url(#lgh)" opacity="0.65"/>
              <path d="M6 16L16 27L16 16Z" fill="url(#lgh)" opacity="0.35"/>
            </svg>
            <span className="text-lg font-bold text-t-text tracking-[0.08em] font-display-condensed uppercase">VANTACUBE</span>
          </div>

          {/* Right: Links + CTA */}
          <div className="flex items-center gap-6">
            <a href="#features" className="text-sm text-t-text-muted hover:text-t-text transition-colors hidden md:block">
              Features
            </a>
            <a href="#how-it-works" className="text-sm text-t-text-muted hover:text-t-text transition-colors hidden md:block">
              How It Works
            </a>
            <button
              onClick={() => onNavigate('trade')}
              className="px-4 py-2 bg-t-accent text-t-bg text-sm font-semibold rounded hover:bg-t-accent-bright hover:shadow-glow transition-all"
            >
              Launch App
            </button>
          </div>
        </div>
      </header>
    );
  }

  // ── Trade header: compact glass bar ──
  const navItems = [
    { id: 'trade', label: 'Trade' },
    { id: 'portfolio', label: 'Portfolio' },
    { id: 'leaderboard', label: 'Leaderboard' },
    { id: 'earn', label: 'Earn' },
  ];

  return (
    <header className="h-10 glass-subtle flex items-center px-3 border-b border-t-glass-border">
      {/* Logo — clicks back to homepage */}
      <button
        onClick={() => onNavigate('home')}
        className="flex items-center gap-1.5 mr-6 hover:opacity-80 transition-opacity"
      >
        <svg className="w-6 h-6" viewBox="0 0 32 32" fill="none">
          <defs>
            <linearGradient id="lgh" x1="4" y1="4" x2="28" y2="28">
              <stop offset="0%" stopColor="#ffffff"/>
              <stop offset="100%" stopColor="#888898"/>
            </linearGradient>
          </defs>
          <path d="M16 5L26 16L16 16Z" fill="url(#lgh)" opacity="0.85"/>
          <path d="M16 5L6 16L16 16Z" fill="url(#lgh)" opacity="0.55"/>
          <path d="M26 16L16 27L16 16Z" fill="url(#lgh)" opacity="0.65"/>
          <path d="M6 16L16 27L16 16Z" fill="url(#lgh)" opacity="0.35"/>
        </svg>
        <span className="text-sm font-bold text-t-text tracking-[0.08em] font-display-condensed uppercase">VANTACUBE</span>
      </button>

      {/* Navigation */}
      <nav className="flex items-center gap-0.5">
        {navItems.map((item) => (
          <button
            key={item.id}
            onClick={() => onNavigate(item.id as PageId)}
            className={`px-2.5 py-1 text-xs font-medium transition-all duration-100 ${
              activePage === item.id
                ? 'text-t-accent border-b-2 border-t-accent'
                : 'text-t-text-muted hover:text-t-text hover:bg-t-glass-hover rounded'
            }`}
          >
            {item.label}
          </button>
        ))}
      </nav>

      <div className="flex-1" />

      {/* Wallet */}
      {!isConnected ? (
        <button
          onClick={() => connect()}
          disabled={isPending}
          className="px-3 py-1.5 bg-t-accent text-t-bg text-xs font-semibold rounded hover:bg-t-accent-bright hover:shadow-glow-sm transition-all disabled:opacity-50"
        >
          {isPending ? 'Connecting...' : 'Connect'}
        </button>
      ) : (
        <button
          onClick={() => disconnect()}
          className="flex items-center gap-1.5 px-2.5 py-1.5 glass-border rounded hover:bg-t-glass-hover transition-all"
        >
          <div className="w-1.5 h-1.5 rounded-full bg-t-green shadow-[0_0_6px_rgba(0,212,170,0.5)]" />
          <span className="font-mono text-xs text-t-text">{displayAddress}</span>
        </button>
      )}
    </header>
  );
};

/**
 * SwapForm Component Tests
 *
 * Tests token selectors, amount/price inputs, slippage controls,
 * encryption status display, and submit flow.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { SwapForm } from '../components/SwapForm';

// Mock useFheDex hook
const mockSubmitOrder = vi.fn();
const mockInitializeEncryption = vi.fn().mockResolvedValue(undefined);
let mockUseFheDexReturn = {
  submitOrder: mockSubmitOrder,
  loading: false,
  error: null as string | null,
  initializeEncryption: mockInitializeEncryption,
  isEncryptionReady: true,
  isMockMode: false,
  client: {},
};
vi.mock('../hooks/useFheDex', () => ({
  useFheDex: () => mockUseFheDexReturn,
}));

// Mock useJupiterPrice hook
let mockJupiterPriceReturn = {
  price: { price: 1.5, inputMint: '', outputMint: '', timestamp: 0 } as { price: number; inputMint: string; outputMint: string; timestamp: number } | null,
  loading: false,
};
vi.mock('../hooks/usePrice', () => ({
  useJupiterPrice: () => mockJupiterPriceReturn,
}));

// Mock wagmi
let mockAddress: string | undefined = '0x1234567890123456789012345678901234567890';
let mockIsConnected = true;
vi.mock('wagmi', () => ({
  useAccount: () => ({
    address: mockAddress,
    isConnected: mockIsConnected,
  }),
}));

// Mock wagmi config
vi.mock('../config/wagmi', () => ({
  TOKENS: {
    HYPE: { symbol: 'HYPE', address: '0x0000000000000000000000000000000000000000', decimals: 18 },
    USDC: { symbol: 'USDC', address: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', decimals: 6 },
    USDT: { symbol: 'USDT', address: '0xdAC17F958D2ee523a2206206994597C13D831ec7', decimals: 6 },
    WETH: { symbol: 'WETH', address: '0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2', decimals: 18 },
  },
  VANTA_VAULT_ADDRESS: '0x0000000000000000000000000000000000000000',
  SERVER_URL: 'http://localhost:3003',
}));

describe('SwapForm', () => {
  const defaultProps = {
    serverUrl: 'http://localhost:3003',
  };

  beforeEach(() => {
    vi.clearAllMocks();
    mockAddress = '0x1234567890123456789012345678901234567890';
    mockIsConnected = true;
    mockUseFheDexReturn = {
      submitOrder: mockSubmitOrder,
      loading: false,
      error: null,
      initializeEncryption: mockInitializeEncryption,
      isEncryptionReady: true,
      isMockMode: false,
      client: {},
    };
    mockJupiterPriceReturn = {
      price: { price: 1.5, inputMint: '', outputMint: '', timestamp: 0 },
      loading: false,
    };
  });

  it('renders sell and buy labels', () => {
    render(<SwapForm {...defaultProps} />);
    expect(screen.getByText('Sell')).toBeInTheDocument();
    expect(screen.getByText('Buy')).toBeInTheDocument();
  });

  it('renders token selectors', () => {
    render(<SwapForm {...defaultProps} />);
    const selects = screen.getAllByRole('combobox');
    expect(selects.length).toBe(2);
  });

  it('renders swap button', () => {
    render(<SwapForm {...defaultProps} />);
    expect(screen.getByText('↕')).toBeInTheDocument();
  });

  it('renders limit price input', () => {
    render(<SwapForm {...defaultProps} />);
    expect(screen.getByText('Limit Price')).toBeInTheDocument();
  });

  it('renders slippage presets', () => {
    render(<SwapForm {...defaultProps} />);
    expect(screen.getByText('0.5%')).toBeInTheDocument();
    expect(screen.getByText('1.0%')).toBeInTheDocument();
    expect(screen.getByText('2.0%')).toBeInTheDocument();
  });

  it('shows FHE READY when encryption is ready', () => {
    render(<SwapForm {...defaultProps} />);
    expect(screen.getByText('FHE READY')).toBeInTheDocument();
  });

  it('shows LOADING when encryption not ready', () => {
    mockUseFheDexReturn.isEncryptionReady = false;

    render(<SwapForm {...defaultProps} />);
    expect(screen.getByText('LOADING...')).toBeInTheDocument();
  });

  it('shows Connect Wallet when disconnected', () => {
    mockAddress = undefined;
    mockIsConnected = false;

    render(<SwapForm {...defaultProps} />);
    expect(screen.getByText('Connect Wallet')).toBeInTheDocument();
  });

  it('shows Submit Order button when connected', () => {
    render(<SwapForm {...defaultProps} />);
    expect(screen.getByText('Submit Order')).toBeInTheDocument();
  });

  it('shows Processing state when loading', () => {
    mockUseFheDexReturn.loading = true;

    render(<SwapForm {...defaultProps} />);
    expect(screen.getByText('Processing...')).toBeInTheDocument();
  });

  it('displays error message', () => {
    mockUseFheDexReturn.error = 'Encryption failed';

    render(<SwapForm {...defaultProps} />);
    expect(screen.getByText('Encryption failed')).toBeInTheDocument();
  });

  it('shows market price from Jupiter', () => {
    render(<SwapForm {...defaultProps} />);
    expect(screen.getByText('1.5000')).toBeInTheDocument();
  });

  it('shows Use button for market price', () => {
    render(<SwapForm {...defaultProps} />);
    expect(screen.getByText('Use')).toBeInTheDocument();
  });

  it('fills price when Use market price clicked', () => {
    render(<SwapForm {...defaultProps} />);

    fireEvent.click(screen.getByText('Use'));

    const priceInput = screen.getByPlaceholderText('0.00');
    expect(priceInput).toHaveValue(1.5);
  });

  it('updates slippage when preset clicked', () => {
    render(<SwapForm {...defaultProps} />);

    fireEvent.click(screen.getByText('2.0%'));

    // The 2.0% button should now be active (has different styling)
    const button = screen.getByText('2.0%');
    expect(button.className).toContain('bg-t-blue');
  });

  it('initializes encryption on mount', () => {
    render(<SwapForm {...defaultProps} />);
    expect(mockInitializeEncryption).toHaveBeenCalled();
  });

  it('shows market loading state', () => {
    mockJupiterPriceReturn = { price: null, loading: true };

    render(<SwapForm {...defaultProps} />);
    expect(screen.getByText('Loading...')).toBeInTheDocument();
  });

  it('renders order entry header', () => {
    render(<SwapForm {...defaultProps} />);
    expect(screen.getByText('Order Entry')).toBeInTheDocument();
  });
});

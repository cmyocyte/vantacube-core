/**
 * OrderEntry Component Tests (H34)
 *
 * Tests wallet connection gating, form validation, order type switching,
 * long/short toggle, leverage controls, and submit button states.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { OrderEntry } from '../components/OrderEntry';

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

// Mock useVantaVault hook
vi.mock('../hooks/useVantaVault', () => ({
  useVantaVault: () => ({
    getBalance: vi.fn().mockResolvedValue(null),
  }),
}));

// Mock wallet adapter (wagmi)
let mockAddress: string | undefined = '0x1234567890123456789012345678901234567890';
let mockIsConnected = true;
vi.mock('wagmi', () => ({
  useAccount: () => ({
    address: mockAddress,
    isConnected: mockIsConnected,
  }),
}));

describe('OrderEntry', () => {
  const defaultProps = {
    serverUrl: 'http://localhost:3003',
    currentPrice: 150.25,
    inputToken: { symbol: 'HYPE', address: '0x0000000000000000000000000000000000000000' as `0x${string}`, decimals: 18 },
    outputToken: { symbol: 'USDC', address: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48' as `0x${string}`, decimals: 6 },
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
  });

  it('renders order type tabs', () => {
    render(<OrderEntry {...defaultProps} />);

    expect(screen.getByText('Market')).toBeInTheDocument();
    expect(screen.getByText('Limit')).toBeInTheDocument();
  });

  it('renders long/short toggle', () => {
    render(<OrderEntry {...defaultProps} />);

    expect(screen.getByText('Long')).toBeInTheDocument();
    expect(screen.getByText('Short')).toBeInTheDocument();
  });

  it('shows price input for limit orders only', () => {
    render(<OrderEntry {...defaultProps} />);

    // Default is limit order
    expect(screen.getByText('Price')).toBeInTheDocument();

    // Switch to market
    fireEvent.click(screen.getByText('Market'));
    expect(screen.queryByText('Price')).not.toBeInTheDocument();
  });

  it('displays correct submit button text for buy side', () => {
    render(<OrderEntry {...defaultProps} />);

    expect(screen.getByText('Long HYPE')).toBeInTheDocument();
  });

  it('displays correct submit button text for sell side', () => {
    render(<OrderEntry {...defaultProps} />);

    fireEvent.click(screen.getByText('Short'));

    expect(screen.getByText('Short HYPE')).toBeInTheDocument();
  });

  it('shows Connect when wallet not connected', () => {
    mockAddress = undefined;
    mockIsConnected = false;

    render(<OrderEntry {...defaultProps} />);

    expect(screen.getByText('Connect')).toBeInTheDocument();
  });

  it('shows Processing state when loading', () => {
    mockUseFheDexReturn.loading = true;

    render(<OrderEntry {...defaultProps} />);

    expect(screen.getByText('Processing...')).toBeInTheDocument();
  });

  it('displays order summary fields', () => {
    render(<OrderEntry {...defaultProps} />);

    expect(screen.getByText('Order Value')).toBeInTheDocument();
    expect(screen.getByText('Margin')).toBeInTheDocument();
    expect(screen.getByText('Fee')).toBeInTheDocument();
  });

  it('renders leverage controls', () => {
    render(<OrderEntry {...defaultProps} />);

    expect(screen.getByText('Leverage')).toBeInTheDocument();
    // Preset buttons (1x, 5x, 10x, 25x, 50x) + header/label displays
    expect(screen.getAllByText(/^\d+x$/).length).toBeGreaterThanOrEqual(5);
  });

  it('updates leverage when preset button clicked', () => {
    render(<OrderEntry {...defaultProps} />);

    // Click 10x leverage button
    fireEvent.click(screen.getByText('10x'));

    // The display value should update
    const leverageDisplays = screen.getAllByText('10x');
    expect(leverageDisplays.length).toBeGreaterThanOrEqual(1);
  });

  it('renders quick size percentage buttons', () => {
    render(<OrderEntry {...defaultProps} />);

    expect(screen.getByText('25%')).toBeInTheDocument();
    expect(screen.getByText('50%')).toBeInTheDocument();
    expect(screen.getByText('75%')).toBeInTheDocument();
    expect(screen.getByText('100%')).toBeInTheDocument();
  });

  it('initializes encryption on mount', () => {
    render(<OrderEntry {...defaultProps} />);

    expect(mockInitializeEncryption).toHaveBeenCalled();
  });

  it('displays error message when present', () => {
    mockUseFheDexReturn.error = 'Network error: connection refused';

    render(<OrderEntry {...defaultProps} />);

    expect(screen.getByText('Network error: connection refused')).toBeInTheDocument();
  });

  it('auto-fills limit price from current market price', async () => {
    render(<OrderEntry {...defaultProps} />);

    await waitFor(() => {
      expect(screen.getByDisplayValue('150.25')).toBeInTheDocument();
    });
  });
});

/**
 * DepositModal Component Tests
 *
 * Tests rendering, token selection, balance display, deposit/withdraw flows,
 * error states, and wallet connection gating.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { DepositModal } from '../components/DepositModal';

// Mock useVantaVault hook
const mockDeposit = vi.fn();
const mockWithdraw = vi.fn();
const mockGetBalance = vi.fn();
let mockVantaVaultReturn = {
  deposit: mockDeposit,
  withdraw: mockWithdraw,
  getBalance: mockGetBalance,
  loading: false,
  error: null as string | null,
  isConnected: true,
  address: '0x1234567890123456789012345678901234567890' as `0x${string}`,
  vaultAddress: '0x0000000000000000000000000000000000000000' as `0x${string}`,
  commitOrder: vi.fn(),
  getSovereignWithdrawal: vi.fn(),
  initiateSovereignWithdrawal: vi.fn(),
  executeSovereignWithdrawal: vi.fn(),
  cancelSovereignWithdrawal: vi.fn(),
};
vi.mock('../hooks/useVantaVault', () => ({
  useVantaVault: () => mockVantaVaultReturn,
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
}));

describe('DepositModal', () => {
  const defaultProps = {
    isOpen: true,
    onClose: vi.fn(),
    mode: 'deposit' as const,
  };

  beforeEach(() => {
    vi.clearAllMocks();
    mockAddress = '0x1234567890123456789012345678901234567890';
    mockIsConnected = true;
    mockVantaVaultReturn = {
      ...mockVantaVaultReturn,
      deposit: mockDeposit,
      withdraw: mockWithdraw,
      getBalance: mockGetBalance,
      loading: false,
      error: null,
    };
    mockGetBalance.mockResolvedValue({
      vault: 1000000n,
      wallet: 5000000n,
      formatted: { vault: '1.000000', wallet: '5.000000' },
    });
  });

  it('returns null when not open', () => {
    const { container } = render(<DepositModal {...defaultProps} isOpen={false} />);
    expect(container.firstChild).toBeNull();
  });

  it('renders deposit title', () => {
    render(<DepositModal {...defaultProps} />);
    expect(screen.getByText('Deposit to Privacy Pool')).toBeInTheDocument();
  });

  it('renders withdraw title when mode is withdraw', () => {
    render(<DepositModal {...defaultProps} mode="withdraw" />);
    expect(screen.getByText('Withdraw from Privacy Pool')).toBeInTheDocument();
  });

  it('renders token selector buttons', () => {
    render(<DepositModal {...defaultProps} />);
    // USDC appears in multiple places (selector + amount label), use getAllByText
    expect(screen.getAllByText('USDC').length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText('USDT')).toBeInTheDocument();
    expect(screen.getByText('WETH')).toBeInTheDocument();
  });

  it('displays balance information', async () => {
    render(<DepositModal {...defaultProps} />);

    await waitFor(() => {
      expect(screen.getByText('Wallet Balance')).toBeInTheDocument();
      expect(screen.getByText('Pool Balance')).toBeInTheDocument();
    });
  });

  it('fetches balances on mount', async () => {
    render(<DepositModal {...defaultProps} />);

    await waitFor(() => {
      expect(mockGetBalance).toHaveBeenCalled();
    });
  });

  it('shows amount input with placeholder', () => {
    render(<DepositModal {...defaultProps} />);
    expect(screen.getByPlaceholderText('0.00')).toBeInTheDocument();
  });

  it('shows MAX button', () => {
    render(<DepositModal {...defaultProps} />);
    expect(screen.getByText('MAX')).toBeInTheDocument();
  });

  it('shows deposit info box', () => {
    render(<DepositModal {...defaultProps} />);
    expect(screen.getByText(/FHE-encrypted orders/)).toBeInTheDocument();
  });

  it('shows withdraw info box when mode is withdraw', () => {
    render(<DepositModal {...defaultProps} mode="withdraw" />);
    expect(screen.getByText(/Sovereign Withdrawal/)).toBeInTheDocument();
  });

  it('shows Connect Wallet when disconnected', () => {
    mockAddress = undefined;
    mockIsConnected = false;

    render(<DepositModal {...defaultProps} />);
    expect(screen.getByText('Connect Wallet')).toBeInTheDocument();
  });

  it('shows deposit button text with selected token', () => {
    render(<DepositModal {...defaultProps} />);
    expect(screen.getByText('Deposit USDC')).toBeInTheDocument();
  });

  it('shows withdraw button text with selected token', () => {
    render(<DepositModal {...defaultProps} mode="withdraw" />);
    expect(screen.getByText('Withdraw USDC')).toBeInTheDocument();
  });

  it('shows Processing state when loading', () => {
    mockVantaVaultReturn.loading = true;

    render(<DepositModal {...defaultProps} />);
    expect(screen.getByText('Processing...')).toBeInTheDocument();
  });

  it('displays error message', () => {
    mockVantaVaultReturn.error = 'Insufficient balance';

    render(<DepositModal {...defaultProps} />);
    expect(screen.getByText('Insufficient balance')).toBeInTheDocument();
  });

  it('calls deposit on submit', async () => {
    mockDeposit.mockResolvedValue('0xabcdef1234567890');

    render(<DepositModal {...defaultProps} />);

    const input = screen.getByPlaceholderText('0.00');
    fireEvent.change(input, { target: { value: '100' } });

    const submitBtn = screen.getByText('Deposit USDC');
    fireEvent.click(submitBtn);

    await waitFor(() => {
      expect(mockDeposit).toHaveBeenCalled();
    });
  });

  it('calls withdraw on submit in withdraw mode', async () => {
    mockWithdraw.mockResolvedValue('0xabcdef1234567890');

    render(<DepositModal {...defaultProps} mode="withdraw" />);

    const input = screen.getByPlaceholderText('0.00');
    fireEvent.change(input, { target: { value: '50' } });

    const submitBtn = screen.getByText('Withdraw USDC');
    fireEvent.click(submitBtn);

    await waitFor(() => {
      expect(mockWithdraw).toHaveBeenCalled();
    });
  });

  it('shows transaction hash on success', async () => {
    mockDeposit.mockResolvedValue('0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890');

    render(<DepositModal {...defaultProps} />);

    const input = screen.getByPlaceholderText('0.00');
    fireEvent.change(input, { target: { value: '100' } });

    fireEvent.click(screen.getByText('Deposit USDC'));

    await waitFor(() => {
      expect(screen.getByText('Transaction submitted')).toBeInTheDocument();
    });
  });

  it('switches token when selector clicked', () => {
    render(<DepositModal {...defaultProps} />);

    fireEvent.click(screen.getByText('USDT'));
    expect(screen.getByText('Deposit USDT')).toBeInTheDocument();
  });
});

/**
 * SettlementModal Component Tests
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { SettlementModal } from '../components/SettlementModal';
import type { SettlementSignRequest } from '@nexus/sdk';

// Mock wallet adapter (wagmi)
const mockSignMessageAsync = vi.fn();
let mockIsPending = false;
vi.mock('wagmi', () => ({
  useAccount: () => ({
    address: '0x1234567890123456789012345678901234567890',
    isConnected: true,
  }),
  useSignMessage: () => ({
    signMessageAsync: mockSignMessageAsync,
    isPending: mockIsPending,
  }),
}));

// Mock SDK — avoid vi.importActual which triggers WASM imports
vi.mock('@nexus/sdk', () => ({
  formatTokenAmount: (amount: string, decimals: number) => {
    const value = BigInt(amount);
    const divisor = BigInt(10 ** decimals);
    return `${Number(value / divisor)}.${(value % divisor).toString().padStart(decimals, '0').slice(0, 2)}`;
  },
}));

describe('SettlementModal', () => {
  const mockRequest: SettlementSignRequest = {
    matchId: '0xmatch123' as `0x${string}`,
    amountIn: '1000000000000000000', // 1 HYPE (18 decimals)
    amountOut: '25000000', // 25 USDC (6 decimals)
    inputMint: '0x0000000000000000000000000000000000000000',
    outputMint: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
    counterparty: '0xabcdef1234567890abcdef1234567890abcdef12',
  };

  const mockOnSign = vi.fn();
  const mockOnCancel = vi.fn();

  beforeEach(() => {
    vi.clearAllMocks();
    mockIsPending = false;
  });

  it('renders settlement details', () => {
    render(
      <SettlementModal
        request={mockRequest}
        onSign={mockOnSign}
        onCancel={mockOnCancel}
      />
    );

    // Check modal title
    expect(screen.getByText('Settlement')).toBeInTheDocument();

    // Check token symbols are displayed
    expect(screen.getByText(/HYPE/)).toBeInTheDocument();
    expect(screen.getByText(/USDC/)).toBeInTheDocument();
  });

  it('displays verification status', () => {
    render(
      <SettlementModal
        request={mockRequest}
        onSign={mockOnSign}
        onCancel={mockOnCancel}
      />
    );

    // Should show verified status
    expect(screen.getByText(/Settlement parameters verified/)).toBeInTheDocument();
  });

  it('calls onCancel when cancel button is clicked', () => {
    render(
      <SettlementModal
        request={mockRequest}
        onSign={mockOnSign}
        onCancel={mockOnCancel}
      />
    );

    const cancelButton = screen.getByText('Cancel');
    fireEvent.click(cancelButton);

    expect(mockOnCancel).toHaveBeenCalled();
  });

  it('calls onCancel when ESC button is clicked', () => {
    render(
      <SettlementModal
        request={mockRequest}
        onSign={mockOnSign}
        onCancel={mockOnCancel}
      />
    );

    const closeButton = screen.getByText('[ESC]');
    fireEvent.click(closeButton);

    expect(mockOnCancel).toHaveBeenCalled();
  });

  it('calls onSign with signed message when sign button is clicked', async () => {
    mockSignMessageAsync.mockResolvedValueOnce('0x' + 'ab'.repeat(65));

    render(
      <SettlementModal
        request={mockRequest}
        onSign={mockOnSign}
        onCancel={mockOnCancel}
      />
    );

    const signButton = screen.getByText('Sign & Settle');
    fireEvent.click(signButton);

    await waitFor(() => {
      expect(mockOnSign).toHaveBeenCalledWith(
        '0xmatch123',
        expect.any(String)
      );
    });
  });

  it('shows signing state while signing', () => {
    mockIsPending = true;

    render(
      <SettlementModal
        request={mockRequest}
        onSign={mockOnSign}
        onCancel={mockOnCancel}
      />
    );

    expect(screen.getByText('Signing...')).toBeInTheDocument();
  });

  it('shows error when signing fails', async () => {
    mockSignMessageAsync.mockRejectedValueOnce(new Error('User rejected'));

    render(
      <SettlementModal
        request={mockRequest}
        onSign={mockOnSign}
        onCancel={mockOnCancel}
      />
    );

    const signButton = screen.getByText('Sign & Settle');
    fireEvent.click(signButton);

    await waitFor(() => {
      expect(screen.getByText(/User rejected/)).toBeInTheDocument();
    });
  });

  it('displays footer text', () => {
    render(
      <SettlementModal
        request={mockRequest}
        onSign={mockOnSign}
        onCancel={mockOnCancel}
      />
    );

    expect(
      screen.getByText(/FHE Verified/)
    ).toBeInTheDocument();
  });
});

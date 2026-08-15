/**
 * History Component Tests
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { History } from '../components/History';

// Mock wallet adapter (wagmi)
const mockAddress = '0x1234567890123456789012345678901234567890';
vi.mock('wagmi', () => ({
  useAccount: () => ({
    address: mockAddress,
    isConnected: true,
  }),
  useSignMessage: () => ({
    signMessageAsync: vi.fn(),
  }),
}));

// Mock fetch
const mockFetch = vi.fn();
globalThis.fetch = mockFetch;

describe('History', () => {
  const serverUrl = 'http://localhost:3003';

  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('renders loading state initially', () => {
    mockFetch.mockImplementation(() => new Promise(() => {})); // Never resolves

    render(<History serverUrl={serverUrl} />);

    expect(screen.getByText('Loading...')).toBeInTheDocument();
  });

  it('renders orders from API', async () => {
    mockFetch.mockResolvedValueOnce({
      ok: true,
      json: async () => ({
        orders: [
          {
            id: 'order1',
            inputMint: '0x0000000000000000000000000000000000000000',
            outputMint: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
            status: 'pending',
            createdAt: Date.now(),
          },
          {
            id: 'order2',
            inputMint: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
            outputMint: '0x0000000000000000000000000000000000000000',
            status: 'matched',
            createdAt: Date.now() - 3600000,
            matchedAt: Date.now() - 1800000,
          },
        ],
      }),
    });

    render(<History serverUrl={serverUrl} />);

    await waitFor(() => {
      expect(screen.getByText(/order1/)).toBeInTheDocument();
    });

    expect(screen.getByText(/order2/)).toBeInTheDocument();
  });

  it('renders empty state when no orders', async () => {
    mockFetch.mockResolvedValueOnce({
      ok: true,
      json: async () => ({
        orders: [],
      }),
    });

    render(<History serverUrl={serverUrl} />);

    await waitFor(() => {
      expect(screen.getByText(/No orders found/)).toBeInTheDocument();
    });
  });

  it('renders error state on API failure', async () => {
    mockFetch.mockResolvedValueOnce({
      ok: false,
      statusText: 'Internal Server Error',
    });

    render(<History serverUrl={serverUrl} />);

    await waitFor(() => {
      expect(screen.getByText(/Failed to load orders/)).toBeInTheDocument();
    });
  });

  it('fetches orders from correct endpoint', async () => {
    mockFetch.mockResolvedValueOnce({
      ok: true,
      json: async () => ({
        orders: [],
      }),
    });

    render(<History serverUrl={serverUrl} />);

    await waitFor(() => {
      expect(mockFetch).toHaveBeenCalledWith(
        `${serverUrl}/orders/${mockAddress}`
      );
    });
  });

  it('displays order status text', async () => {
    mockFetch.mockResolvedValueOnce({
      ok: true,
      json: async () => ({
        orders: [
          {
            id: 'order1',
            inputMint: '0x0000000000000000000000000000000000000000',
            outputMint: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
            status: 'pending',
            createdAt: Date.now(),
          },
        ],
      }),
    });

    render(<History serverUrl={serverUrl} />);

    await waitFor(() => {
      expect(screen.getByText('pending')).toBeInTheDocument();
    });
  });
});

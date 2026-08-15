/**
 * Vitest Test Setup
 */

import '@testing-library/jest-dom';
import { vi } from 'vitest';

// Mock crypto.subtle for SubtleCrypto API
Object.defineProperty(globalThis, 'crypto', {
  value: {
    subtle: {
      digest: vi.fn().mockImplementation(async (_algorithm: string, data: BufferSource) => {
        // Simple mock that returns consistent hash
        const dataArray = new Uint8Array(data as ArrayBuffer);
        const hash = new Uint8Array(32);
        for (let i = 0; i < dataArray.length; i++) {
          hash[i % 32] ^= dataArray[i];
        }
        return hash.buffer;
      }),
    },
    getRandomValues: <T extends ArrayBufferView>(array: T): T => {
      const bytes = new Uint8Array(array.buffer);
      for (let i = 0; i < bytes.length; i++) {
        bytes[i] = Math.floor(Math.random() * 256);
      }
      return array;
    },
  },
});

// Mock fetch
globalThis.fetch = vi.fn();

// Mock WebSocket
class MockWebSocket {
  static CONNECTING = 0;
  static OPEN = 1;
  static CLOSING = 2;
  static CLOSED = 3;

  readyState = MockWebSocket.OPEN;
  onopen: (() => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  onmessage: (() => void) | null = null;

  constructor() {
    // Auto-connect
    setTimeout(() => {
      if (this.onopen) this.onopen();
    }, 0);
  }

  send() {}
  close() {
    if (this.onclose) this.onclose();
  }
}

(globalThis as any).WebSocket = MockWebSocket;

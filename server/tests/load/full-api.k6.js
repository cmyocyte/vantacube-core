/**
 * k6 Load Test: Full API Coverage
 *
 * Tests all API endpoints under load to identify bottlenecks.
 *
 * Run: k6 run full-api.k6.js
 */

import http from 'k6/http';
import ws from 'k6/ws';
import { check, sleep, group } from 'k6';
import { Counter, Rate, Trend } from 'k6/metrics';
import { randomString } from 'https://jslib.k6.io/k6-utils/1.2.0/index.js';

// Custom metrics
const apiCalls = new Counter('api_calls');
const wsMessages = new Counter('ws_messages');
const errorRate = new Rate('error_rate');
const apiLatency = new Trend('api_latency', true);

// Configuration
const BASE_URL = __ENV.BASE_URL || 'http://localhost:3003';
const WS_URL = __ENV.WS_URL || 'ws://localhost:3003/ws';

export const options = {
  scenarios: {
    // Mixed workload simulating real traffic patterns
    mixed_workload: {
      executor: 'ramping-vus',
      startVUs: 0,
      stages: [
        { duration: '30s', target: 5 },   // Warm up
        { duration: '2m', target: 20 },   // Normal load
        { duration: '2m', target: 20 },   // Sustain
        { duration: '1m', target: 50 },   // Peak load
        { duration: '2m', target: 50 },   // Sustain peak
        { duration: '1m', target: 10 },   // Cool down
        { duration: '30s', target: 0 },   // Ramp down
      ],
    },
  },
  thresholds: {
    'http_req_duration': ['p(95)<1000'],
    'api_latency': ['p(95)<500'],
    'error_rate': ['rate<0.1'],
    'ws_messages': ['count>100'],
  },
};

// Token mints
const TOKEN_MINTS = [
  'So11111111111111111111111111111111111111112',
  'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
  'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB',
];

function generateMockPubkey() {
  return randomString(44, '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz');
}

function generateMockOrder() {
  const shuffled = [...TOKEN_MINTS].sort(() => Math.random() - 0.5);
  const ciphertextSize = 4096;
  const ciphertextBytes = new Uint8Array(ciphertextSize);
  for (let i = 0; i < ciphertextSize; i++) {
    ciphertextBytes[i] = Math.floor(Math.random() * 256);
  }

  return {
    ciphertextList: bytesToBase64(ciphertextBytes),
    ciphertextSize,
    inputMint: shuffled[0],
    outputMint: shuffled[1],
    owner: generateMockPubkey(),
    commitment: randomString(64, '0123456789abcdef'),
    signature: randomString(88, '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'),
    nonce: Date.now() + Math.floor(Math.random() * 1000000),
    expiresAt: Date.now() + 3600000,
  };
}

function bytesToBase64(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function makeRequest(method, path, body = null) {
  const start = Date.now();
  let res;

  const options = {
    headers: { 'Content-Type': 'application/json' },
    timeout: '10s',
  };

  if (method === 'GET') {
    res = http.get(`${BASE_URL}${path}`, options);
  } else if (method === 'POST') {
    res = http.post(`${BASE_URL}${path}`, body ? JSON.stringify(body) : null, options);
  } else if (method === 'DELETE') {
    res = http.del(`${BASE_URL}${path}`, null, options);
  }

  apiCalls.add(1);
  apiLatency.add(Date.now() - start);

  const success = res.status >= 200 && res.status < 400;
  errorRate.add(success ? 0 : 1);

  return res;
}

export function setup() {
  const healthRes = http.get(`${BASE_URL}/health/live`);
  check(healthRes, { 'Server is healthy': (r) => r.status === 200 });
  return { startTime: Date.now() };
}

export default function () {
  // Weighted random selection of operations
  const operation = Math.random();

  if (operation < 0.1) {
    // 10% - Health checks
    group('Health Check', () => {
      const res = makeRequest('GET', '/health');
      check(res, {
        'health check success': (r) => r.status === 200,
        'health response valid': (r) => {
          try {
            const body = JSON.parse(r.body);
            return body.status !== undefined;
          } catch {
            return false;
          }
        },
      });
    });
  } else if (operation < 0.2) {
    // 10% - FHE Public Key
    group('Get FHE Public Key', () => {
      const res = makeRequest('GET', '/fhe/public-key');
      check(res, {
        'public key success': (r) => r.status === 200,
        'has public key': (r) => {
          try {
            const body = JSON.parse(r.body);
            return body.publicKey !== undefined;
          } catch {
            return false;
          }
        },
      });
    });
  } else if (operation < 0.3) {
    // 10% - Pool Stats
    group('Get Pool Stats', () => {
      const res = makeRequest('GET', '/pool/stats');
      check(res, {
        'stats success': (r) => r.status === 200,
      });
    });
  } else if (operation < 0.4) {
    // 10% - Get Orders
    group('Get Orders', () => {
      const owner = generateMockPubkey();
      const res = makeRequest('GET', `/orders/${owner}`);
      check(res, {
        'orders success': (r) => r.status === 200,
      });
    });
  } else if (operation < 0.5) {
    // 10% - Metrics endpoint
    group('Metrics', () => {
      const res = makeRequest('GET', '/metrics');
      check(res, {
        'metrics success': (r) => r.status === 200,
        'metrics has content': (r) => r.body && r.body.length > 0,
      });
    });
  } else if (operation < 0.85) {
    // 35% - Order Submission (main operation)
    group('Submit Order', () => {
      const order = generateMockOrder();
      const res = makeRequest('POST', '/order', order);
      check(res, {
        'order submission responded': (r) => r.status !== 0,
        // Note: Will likely return 401 due to invalid signature in test
        'order not rate limited': (r) => r.status !== 429,
      });
    });
  } else {
    // 15% - WebSocket connection test
    group('WebSocket', () => {
      const url = WS_URL;
      const res = ws.connect(url, {}, function (socket) {
        socket.on('open', function () {
          // Subscribe message
          const subscribeMsg = JSON.stringify({
            type: 'subscribe',
            userPubkey: generateMockPubkey(),
          });
          socket.send(subscribeMsg);
          wsMessages.add(1);
        });

        socket.on('message', function (msg) {
          wsMessages.add(1);
          check(msg, {
            'ws message is JSON': (m) => {
              try {
                JSON.parse(m);
                return true;
              } catch {
                return false;
              }
            },
          });
        });

        socket.on('error', function (e) {
          console.log('WebSocket error:', e);
          errorRate.add(1);
        });

        // Keep connection open briefly
        socket.setTimeout(function () {
          socket.close();
        }, 2000);
      });

      check(res, {
        'ws connection successful': (r) => r && r.status === 101,
      });
    });
  }

  // Think time between operations
  sleep(Math.random() * 1 + 0.2);
}

export function teardown(data) {
  const duration = (Date.now() - data.startTime) / 1000;
  console.log(`Full API load test completed in ${duration.toFixed(1)}s`);
}

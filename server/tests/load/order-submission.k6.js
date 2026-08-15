/**
 * k6 Load Test: Order Submission
 *
 * Tests the order submission endpoint under various load conditions.
 *
 * Run: k6 run order-submission.k6.js
 * With options: k6 run --vus 50 --duration 5m order-submission.k6.js
 */

import http from 'k6/http';
import { check, sleep } from 'k6';
import { Counter, Rate, Trend } from 'k6/metrics';
import { randomString } from 'https://jslib.k6.io/k6-utils/1.2.0/index.js';

// Custom metrics
const orderSubmissions = new Counter('order_submissions');
const orderSuccesses = new Counter('order_successes');
const orderFailures = new Counter('order_failures');
const orderSuccessRate = new Rate('order_success_rate');
const orderLatency = new Trend('order_latency', true);

// Configuration
const BASE_URL = __ENV.BASE_URL || 'http://localhost:3003';

// Test scenarios
export const options = {
  scenarios: {
    // Smoke test - verify system works
    smoke: {
      executor: 'constant-vus',
      vus: 1,
      duration: '30s',
      startTime: '0s',
      gracefulStop: '10s',
    },
    // Load test - normal expected load
    load: {
      executor: 'ramping-vus',
      startVUs: 0,
      stages: [
        { duration: '1m', target: 10 },   // Ramp up
        { duration: '3m', target: 10 },   // Stay at 10 VUs
        { duration: '1m', target: 0 },    // Ramp down
      ],
      startTime: '30s',
      gracefulStop: '30s',
    },
    // Stress test - beyond normal load
    stress: {
      executor: 'ramping-vus',
      startVUs: 0,
      stages: [
        { duration: '2m', target: 50 },   // Ramp up to 50 VUs
        { duration: '5m', target: 50 },   // Stay at 50 VUs
        { duration: '2m', target: 100 },  // Spike to 100 VUs
        { duration: '2m', target: 100 },  // Hold at 100 VUs
        { duration: '2m', target: 0 },    // Ramp down
      ],
      startTime: '6m',
      gracefulStop: '30s',
    },
    // Spike test - sudden traffic spike
    spike: {
      executor: 'ramping-vus',
      startVUs: 0,
      stages: [
        { duration: '10s', target: 100 }, // Fast ramp
        { duration: '1m', target: 100 },  // Hold
        { duration: '10s', target: 0 },   // Fast ramp down
      ],
      startTime: '20m',
      gracefulStop: '30s',
    },
  },
  thresholds: {
    // Response time thresholds
    'http_req_duration': ['p(95)<500', 'p(99)<1000'],
    'order_latency': ['p(95)<500', 'p(99)<1000'],
    // Success rate thresholds
    'order_success_rate': ['rate>0.95'],
    // Error rate thresholds
    'http_req_failed': ['rate<0.05'],
  },
};

// Token mints for testing
const TOKEN_MINTS = [
  'So11111111111111111111111111111111111111112',  // SOL
  'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', // USDC
  'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB', // USDT
];

// Generate a mock encrypted order
function generateMockOrder() {
  const [inputMint, outputMint] = getRandomPair();
  const owner = generateMockPubkey();

  // Generate mock ciphertext (random bytes base64 encoded)
  const ciphertextSize = 4096;
  const ciphertextBytes = new Uint8Array(ciphertextSize);
  for (let i = 0; i < ciphertextSize; i++) {
    ciphertextBytes[i] = Math.floor(Math.random() * 256);
  }
  const ciphertextList = bytesToBase64(ciphertextBytes);

  // Generate mock commitment (32 bytes hex)
  const commitment = randomString(64, '0123456789abcdef');

  // Generate mock signature (88 chars base58)
  const signature = randomString(88, '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz');

  return {
    ciphertextList,
    ciphertextSize,
    inputMint,
    outputMint,
    owner,
    commitment,
    signature,
    nonce: Date.now() + Math.floor(Math.random() * 1000000),
    expiresAt: Date.now() + 3600000, // 1 hour
  };
}

function getRandomPair() {
  const shuffled = [...TOKEN_MINTS].sort(() => Math.random() - 0.5);
  return [shuffled[0], shuffled[1]];
}

function generateMockPubkey() {
  return randomString(44, '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz');
}

function bytesToBase64(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

// Setup - runs once at the start
export function setup() {
  // Verify server is reachable
  const healthRes = http.get(`${BASE_URL}/health/live`);
  if (healthRes.status !== 200) {
    throw new Error(`Server not healthy: ${healthRes.status}`);
  }
  console.log('Server is healthy, starting load test');

  return {
    startTime: Date.now(),
  };
}

// Main test function
export default function (data) {
  const order = generateMockOrder();

  const startTime = Date.now();
  const res = http.post(
    `${BASE_URL}/order`,
    JSON.stringify(order),
    {
      headers: {
        'Content-Type': 'application/json',
      },
      timeout: '10s',
    }
  );
  const endTime = Date.now();

  // Record metrics
  orderSubmissions.add(1);
  orderLatency.add(endTime - startTime);

  // Check response
  const success = check(res, {
    'status is 200 or 201': (r) => r.status === 200 || r.status === 201,
    'response is JSON': (r) => {
      try {
        JSON.parse(r.body);
        return true;
      } catch {
        return false;
      }
    },
    'response has orderId': (r) => {
      try {
        const body = JSON.parse(r.body);
        return body.orderId !== undefined || body.success === true;
      } catch {
        return false;
      }
    },
  });

  if (success) {
    orderSuccesses.add(1);
    orderSuccessRate.add(1);
  } else {
    orderFailures.add(1);
    orderSuccessRate.add(0);

    // Log failures for debugging
    if (res.status >= 400) {
      console.log(`Order submission failed: ${res.status} - ${res.body}`);
    }
  }

  // Simulate realistic user think time
  sleep(Math.random() * 2 + 0.5); // 0.5-2.5 seconds
}

// Teardown - runs once at the end
export function teardown(data) {
  const duration = (Date.now() - data.startTime) / 1000;
  console.log(`Load test completed in ${duration.toFixed(1)} seconds`);
}

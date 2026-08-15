/**
 * Stub for optional WASM modules (@fhe-dex/tfhe-wasm, @fhe-dex/bfv-wasm)
 *
 * These modules are dynamically imported and optional.
 * When not available, the SDK falls back to a mock encryption backend.
 */

export default async function init() {
  console.warn('WASM module not available, using mock encryption');
}

export const encrypt_order = () => {
  throw new Error('WASM encryption not available');
};

export const generate_keys = () => {
  throw new Error('WASM key generation not available');
};

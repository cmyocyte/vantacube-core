/**
 * Type declarations for @fhe-dex/tfhe-wasm
 *
 * This module provides client-side FHE encryption using tfhe-rs compiled to WebAssembly.
 * The actual implementation is in the tfhe-wasm Rust crate, compiled via wasm-pack.
 */

declare module '@fhe-dex/tfhe-wasm' {
  /** Initialize the WASM module */
  export default function init(): Promise<void>;

  /** Encrypted order result from WASM */
  export interface WasmEncryptedOrder {
    /** Serialized CompactCiphertextList bytes */
    ciphertext_list: Uint8Array;
    /** Total size of the ciphertext in bytes */
    total_size: number;
    /** Free the WASM memory for this object */
    free(): void;
  }

  /**
   * Encrypt an order using the network's FHE public key
   *
   * @param is_buy - True for buy orders, false for sell orders
   * @param price - Price in fixed-point format (scaled by 1_000_000)
   * @param amount - Amount in fixed-point format
   * @param min_output - Minimum output amount (slippage protection)
   * @param public_key_bytes - Network FHE public key bytes
   * @returns Encrypted order containing the CompactCiphertextList
   */
  export function encrypt_order(
    is_buy: boolean,
    price: bigint,
    amount: bigint,
    min_output: bigint,
    public_key_bytes: Uint8Array
  ): WasmEncryptedOrder;

  /**
   * Validate that a public key is properly formatted
   *
   * @param public_key_bytes - Public key bytes to validate
   * @returns True if the key is valid
   */
  export function validate_public_key(public_key_bytes: Uint8Array): boolean;

  /**
   * Get the WASM module version
   *
   * @returns Version string
   */
  export function version(): string;
}

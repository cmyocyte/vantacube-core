/**
 * Type declarations for @fhe-dex/bfv-wasm module
 *
 * This module provides BFV client-side encryption compatible with HEonGPU.
 * It is an optional dependency - if not available, the SDK falls back to TFHE.
 */

declare module '@fhe-dex/bfv-wasm' {
  /** Initialize the WASM module */
  function init(): Promise<void>;
  export { init as default };

  /** Initialize BFV with a public key */
  export function initBfv(publicKeyBytes: Uint8Array): boolean;

  /** Check if BFV is initialized */
  export function isBfvInitialized(): boolean;

  /** Encrypt an order using BFV */
  export function encryptOrder(
    isBuy: boolean,
    price: bigint,
    amount: bigint,
    minOutput: bigint,
    bucketIndex: number,
    inputMint: string,
    outputMint: string,
    owner: string,
    expiresAt: bigint
  ): Uint8Array;

  /** Compute bucket index for a price */
  export function computeBucketIndex(
    price: bigint,
    minPrice: bigint,
    maxPrice: bigint
  ): number;

  /** Compute order commitment hash */
  export function computeCommitment(
    side: number,
    price: bigint,
    amount: bigint,
    minOutput: bigint,
    inputMint: string,
    outputMint: string,
    owner: string,
    expiresAt: bigint
  ): Uint8Array;

  /** Get BFV parameters as JSON string */
  export function getBfvParams(): string;

  /** Validate that a value is within BFV safe range */
  export function validateValue(value: bigint): boolean;
}

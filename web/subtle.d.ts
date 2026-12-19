export { default, initSync } from './forgesworn_sframe.js'

/**
 * Single-owner RFC 9605 (or Fleetwing Signed Frames) sender backed by the
 * Wasm protocol state machine and hardware-accelerated Web Crypto AES-GCM
 * and SHA-256. Operations on a context are serialised automatically.
 */
export class SubtleSender {
  private constructor()

  /**
   * Create a standard RFC 9605 sender using a non-extractable Web Crypto
   * AES-GCM key derived from `key` (16–64 bytes).
   */
  static create(
    suite: 4 | 5 | number,
    kid: bigint,
    key: Uint8Array,
  ): Promise<SubtleSender>

  /**
   * Create a signed-v1 sender using a fresh 32-byte Ed25519 seed. Requires
   * the Wasm module built with the `signed` feature.
   */
  static signed(
    suite: 4 | 5 | number,
    kid: bigint,
    key: Uint8Array,
    call: Uint8Array,
    epoch: bigint,
    track: Uint8Array,
    seed: Uint8Array,
  ): Promise<SubtleSender>

  /**
   * Create a signed-v1 sender backed by a caller-supplied Web Crypto Ed25519
   * private `CryptoKey` (including non-extractable keys) and its 32-byte raw
   * `publicKey`. Requires the Wasm module built with the `signed` feature.
   */
  static signedWithKey(
    suite: 4 | 5 | number,
    kid: bigint,
    key: Uint8Array,
    call: Uint8Array,
    epoch: bigint,
    track: Uint8Array,
    publicKey: Uint8Array,
    privateKey: CryptoKey,
  ): Promise<SubtleSender>

  /** Return the 32-byte Ed25519 verification key for a signed sender. */
  public_key(): Uint8Array

  /** Remaining GHASH block budget before mandatory rekeying. */
  blocks_left(): bigint

  /** Encrypt (and sign in signed mode) `data`, returning a new wire buffer. */
  seal(data: Uint8Array, metadata: Uint8Array): Promise<Uint8Array>

  /**
   * Encrypt (and sign in signed mode) `data` into caller-supplied `out`,
   * returning the exact number of wire bytes written.
   */
  seal_into(
    data: Uint8Array,
    metadata: Uint8Array,
    out: Uint8Array,
  ): Promise<number>

  /** Zeroise scratch state and release Wasm resources. */
  free(): void
}

/**
 * Single-owner RFC 9605 (or Fleetwing Signed Frames) receiver backed by the
 * Wasm protocol state machine (canonical header parsing, 128-counter replay
 * window and strict Ed25519 verification) and Web Crypto AES-GCM / SHA-256.
 * Operations on a context are serialised automatically.
 */
export class SubtleReceiver {
  private constructor()

  /**
   * Create a standard RFC 9605 receiver using a non-extractable Web Crypto
   * AES-GCM key derived from `key` (16–64 bytes).
   */
  static create(
    suite: 4 | 5 | number,
    kid: bigint,
    key: Uint8Array,
  ): Promise<SubtleReceiver>

  /**
   * Create a signed-v1 receiver pinning a 32-byte Ed25519 verification key.
   * Weak and malformed public keys are rejected immediately. Requires the
   * Wasm module built with the `signed` feature.
   */
  static signed(
    suite: 4 | 5 | number,
    kid: bigint,
    key: Uint8Array,
    call: Uint8Array,
    epoch: bigint,
    track: Uint8Array,
    publicKey: Uint8Array,
  ): Promise<SubtleReceiver>

  /**
   * Authenticate, decrypt and advance the replay window for a complete frame.
   * On any error the replay window stays unchanged.
   */
  open(wire: Uint8Array, metadata: Uint8Array): Promise<Uint8Array>

  /**
   * Authenticate and decrypt a complete frame into caller-supplied `out`,
   * returning the exact plaintext byte length written. On any error the
   * entire `out` slice is zero-filled and replay state stays unchanged.
   */
  open_into(
    wire: Uint8Array,
    metadata: Uint8Array,
    out: Uint8Array,
  ): Promise<number>

  /** Zeroise scratch state and release Wasm resources. */
  free(): void
}

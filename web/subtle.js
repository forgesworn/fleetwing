// Production Web Crypto + Wasm hybrid binding for Fleetwing.
//
// All RFC 9605 and Fleetwing Signed Frames protocol rules (canonical headers,
// 64-bit KID and counters, 2^32 GHASH block budget, 128-counter replay window,
// HKDF info, nonces, signed binding and strict Ed25519 verification) stay in
// Rust/Wasm. Hardware-accelerated HKDF, AES-GCM and SHA-256 run via
// crypto.subtle without copying frame payloads into Wasm linear memory.
import {
  SubtleReceiverState,
  SubtleSenderState,
} from './forgesworn_sframe.js'

export { default, initSync } from './forgesworn_sframe.js'

const INTERNAL = Symbol('fleetwing.subtle')
const EMPTY = new Uint8Array(0)
const TAG_LEN = 16
const SIGNATURE_LEN = 64
const MAX_HEADER = 17

function getSubtle() {
  const subtle = globalThis.crypto?.subtle
  if (!subtle) {
    throw new Error('Web Crypto API (crypto.subtle) is unavailable')
  }
  return subtle
}

function requireBytes(value, name) {
  if (!(value instanceof Uint8Array)) {
    throw new TypeError(`Expected Uint8Array for ${name}`)
  }
  return value
}

function requireEd25519PrivateKey(key) {
  if (
    !key ||
    typeof key !== 'object' ||
    key.type !== 'private' ||
    key.algorithm?.name !== 'Ed25519' ||
    !Array.isArray(key.usages) ||
    !key.usages.includes('sign')
  ) {
    throw new TypeError('Expected Ed25519 private CryptoKey with sign usage')
  }
  return key
}

async function deriveContext(state, key, usage) {
  const subtle = getSubtle()
  let salt = null
  try {
    const info = state.hkdf_info()
    const hash = info[0] === 0 ? 'SHA-256' : 'SHA-512'
    const keyBits = (info[1] << 8) | info[2]
    const keyInfoLen = info[3]
    const keyInfo = info.subarray(4, 4 + keyInfoLen)
    const saltInfo = info.subarray(4 + keyInfoLen)

    const ikm = await subtle.importKey('raw', key, 'HKDF', false, [
      'deriveKey',
      'deriveBits',
    ])
    const aesKey = await subtle.deriveKey(
      { name: 'HKDF', hash, salt: EMPTY, info: keyInfo },
      ikm,
      { name: 'AES-GCM', length: keyBits },
      false,
      [usage],
    )
    salt = new Uint8Array(
      await subtle.deriveBits(
        { name: 'HKDF', hash, salt: EMPTY, info: saltInfo },
        ikm,
        96,
      ),
    )
    state.set_salt(salt)
    return aesKey
  } catch (err) {
    state.free()
    throw err
  } finally {
    if (salt !== null) salt.fill(0)
  }
}

export class SubtleSender {
  #state
  #key
  #signed
  #signingKey
  #scratch = EMPTY
  #active = false
  #waiters = null
  #freed = false

  constructor(token, state, key, signingKey) {
    if (token !== INTERNAL) {
      throw new TypeError(
        'Use SubtleSender.create(), SubtleSender.signed() or SubtleSender.signedWithKey()',
      )
    }
    this.#state = state
    this.#key = key
    this.#signed = state.is_signed()
    this.#signingKey = signingKey
  }

  static async create(suite, kid, key) {
    requireBytes(key, 'key')
    const state = new SubtleSenderState(suite, kid, key.length)
    const aesKey = await deriveContext(state, key, 'encrypt')
    return new SubtleSender(INTERNAL, state, aesKey, null)
  }

  static async signed(suite, kid, key, call, epoch, track, seed) {
    if (typeof SubtleSenderState.signed !== 'function') {
      throw new Error('SFrame signed feature is not enabled in this Wasm build')
    }
    requireBytes(key, 'key')
    requireBytes(call, 'call')
    requireBytes(track, 'track')
    requireBytes(seed, 'seed')
    const state = SubtleSenderState.signed(
      suite,
      kid,
      key.length,
      call,
      epoch,
      track,
      seed,
    )
    const aesKey = await deriveContext(state, key, 'encrypt')
    return new SubtleSender(INTERNAL, state, aesKey, null)
  }

  static async signedWithKey(
    suite,
    kid,
    key,
    call,
    epoch,
    track,
    publicKey,
    privateKey,
  ) {
    if (typeof SubtleSenderState.signed_external !== 'function') {
      throw new Error('SFrame signed feature is not enabled in this Wasm build')
    }
    requireBytes(key, 'key')
    requireBytes(call, 'call')
    requireBytes(track, 'track')
    requireBytes(publicKey, 'publicKey')
    requireEd25519PrivateKey(privateKey)
    const state = SubtleSenderState.signed_external(
      suite,
      kid,
      key.length,
      call,
      epoch,
      track,
      publicKey,
    )
    const aesKey = await deriveContext(state, key, 'encrypt')
    return new SubtleSender(INTERNAL, state, aesKey, privateKey)
  }

  #requireOpen() {
    if (this.#freed || this.#state === null) {
      throw new Error('SFrame context closed')
    }
  }

  #ensureScratch(needed) {
    if (this.#scratch.length < needed) {
      this.#scratch.fill(0)
      this.#scratch = new Uint8Array(needed)
    }
    return this.#scratch
  }

  async #run(fn) {
    if (this.#active) {
      await new Promise(resolve => {
        if (this.#waiters === null) this.#waiters = []
        this.#waiters.push(resolve)
      })
    } else {
      this.#active = true
    }
    try {
      return await fn()
    } finally {
      if (this.#waiters !== null && this.#waiters.length > 0) {
        this.#waiters.shift()()
      } else {
        this.#active = false
      }
    }
  }

  public_key() {
    this.#requireOpen()
    if (typeof this.#state.public_key !== 'function') {
      throw new Error('Unsigned sender')
    }
    return this.#state.public_key()
  }

  blocks_left() {
    this.#requireOpen()
    return this.#state.blocks_left()
  }

  seal(data, metadata) {
    return this.#run(() => this.#sealCore(data, metadata, null))
  }

  seal_into(data, metadata, out) {
    return this.#run(() => this.#sealCore(data, metadata, out))
  }

  async #sealCore(data, metadata, out) {
    this.#requireOpen()
    requireBytes(data, 'data')
    requireBytes(metadata, 'metadata')
    if (out !== null) {
      requireBytes(out, 'out')
      const expectedLen = this.#state.next_wire_len(
        data.length,
        metadata.length,
      )
      if (out.length < expectedLen) {
        throw new Error('SFrame BufferTooSmall')
      }
    }

    const subtle = getSubtle()
    const packed = this.#state.prepare_seal(data.length, metadata)
    try {
      const headerLen = packed[0]
      const nonce = packed.subarray(1, 13)
      const aad = packed.subarray(13)
      const header = packed.subarray(13, 13 + headerLen)

      const ctBuf = await subtle.encrypt(
        { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
        this.#key,
        data,
      )
      this.#requireOpen()

      const ct = new Uint8Array(ctBuf)
      const frameLen = headerLen + ct.length

      if (!this.#signed) {
        if (out !== null) {
          if (out.buffer.detached || out.length < frameLen) {
            throw new Error('SFrame BufferTooSmall')
          }
          out.set(header, 0)
          out.set(ct, headerLen)
          return frameLen
        }
        const wire = new Uint8Array(frameLen)
        wire.set(header, 0)
        wire.set(ct, headerLen)
        return wire
      }

      const binding = packed.subarray(13 + headerLen)
      const bindingLen = binding.length
      const hashLen = bindingLen + frameLen
      const scratch = this.#ensureScratch(hashLen)
      scratch.set(binding, 0)
      scratch.set(header, bindingLen)
      scratch.set(ct, bindingLen + headerLen)

      const digest = new Uint8Array(
        await subtle.digest('SHA-256', scratch.subarray(0, hashLen)),
      )
      this.#requireOpen()

      let sig
      if (this.#signingKey !== null) {
        const msg = this.#state.sign_message(digest)
        sig = new Uint8Array(
          await subtle.sign('Ed25519', this.#signingKey, msg),
        )
        this.#requireOpen()
      } else {
        sig = this.#state.sign_digest(digest)
      }

      const totalLen = frameLen + SIGNATURE_LEN
      if (out !== null) {
        if (out.buffer.detached || out.length < totalLen) {
          throw new Error('SFrame BufferTooSmall')
        }
        out.set(scratch.subarray(bindingLen, hashLen), 0)
        out.set(sig, frameLen)
        return totalLen
      }
      const wire = new Uint8Array(totalLen)
      wire.set(scratch.subarray(bindingLen, hashLen), 0)
      wire.set(sig, frameLen)
      return wire
    } catch (err) {
      if (out !== null) {
        try {
          if (!out.buffer.detached) out.fill(0)
        } catch {}
      }
      throw err
    } finally {
      packed.fill(0, 1, 13)
    }
  }

  free() {
    if (this.#freed) return
    this.#freed = true
    this.#scratch.fill(0)
    this.#scratch = EMPTY
    this.#key = null
    this.#signingKey = null
    if (this.#state !== null) {
      this.#state.free()
      this.#state = null
    }
  }
}

export class SubtleReceiver {
  #state
  #key
  #signed
  #scratch = EMPTY
  #active = false
  #waiters = null
  #freed = false

  constructor(token, state, key) {
    if (token !== INTERNAL) {
      throw new TypeError(
        'Use SubtleReceiver.create() or SubtleReceiver.signed()',
      )
    }
    this.#state = state
    this.#key = key
    this.#signed = state.is_signed()
  }

  static async create(suite, kid, key) {
    requireBytes(key, 'key')
    const state = new SubtleReceiverState(suite, kid, key.length)
    const aesKey = await deriveContext(state, key, 'decrypt')
    return new SubtleReceiver(INTERNAL, state, aesKey)
  }

  static async signed(suite, kid, key, call, epoch, track, publicKey) {
    if (typeof SubtleReceiverState.signed !== 'function') {
      throw new Error('SFrame signed feature is not enabled in this Wasm build')
    }
    requireBytes(key, 'key')
    requireBytes(call, 'call')
    requireBytes(track, 'track')
    requireBytes(publicKey, 'publicKey')
    const state = SubtleReceiverState.signed(
      suite,
      kid,
      key.length,
      call,
      epoch,
      track,
      publicKey,
    )
    const aesKey = await deriveContext(state, key, 'decrypt')
    return new SubtleReceiver(INTERNAL, state, aesKey)
  }

  #requireOpen() {
    if (this.#freed || this.#state === null) {
      throw new Error('SFrame context closed')
    }
  }

  #ensureScratch(needed) {
    if (this.#scratch.length < needed) {
      this.#scratch.fill(0)
      this.#scratch = new Uint8Array(needed)
    }
    return this.#scratch
  }

  async #run(fn) {
    if (this.#active) {
      await new Promise(resolve => {
        if (this.#waiters === null) this.#waiters = []
        this.#waiters.push(resolve)
      })
    } else {
      this.#active = true
    }
    try {
      return await fn()
    } finally {
      if (this.#waiters !== null && this.#waiters.length > 0) {
        this.#waiters.shift()()
      } else {
        this.#active = false
      }
    }
  }

  open(wire, metadata) {
    return this.#run(() => this.#openCore(wire, metadata, null))
  }

  open_into(wire, metadata, out) {
    return this.#run(() => this.#openCore(wire, metadata, out))
  }

  async #openCore(wire, metadata, out) {
    try {
      this.#requireOpen()
      requireBytes(wire, 'wire')
      requireBytes(metadata, 'metadata')
      if (out !== null) requireBytes(out, 'out')

      const frameLen = this.#signed
        ? Math.max(0, wire.length - SIGNATURE_LEN)
        : wire.length
      const wirePrefix = wire.subarray(0, Math.min(frameLen, MAX_HEADER))
      const packed = this.#state.prepare_open(wirePrefix, wire.length, metadata)
      try {
        const headerLen = packed[0]
        const hi =
          ((packed[1] << 24) |
            (packed[2] << 16) |
            (packed[3] << 8) |
            packed[4]) >>>
          0
        const lo =
          ((packed[5] << 24) |
            (packed[6] << 16) |
            (packed[7] << 8) |
            packed[8]) >>>
          0
        const nonce = packed.subarray(9, 21)
        const aad = packed.subarray(21)
        const plainLen = frameLen - headerLen - TAG_LEN

        if (out !== null && out.length < plainLen) {
          throw new Error('SFrame BufferTooSmall')
        }

        const subtle = getSubtle()
        let ciphertext
        if (this.#signed) {
          const sig = wire.slice(frameLen)
          const binding = packed.subarray(21 + headerLen)
          const bindingLen = binding.length
          const hashLen = bindingLen + frameLen
          const scratch = this.#ensureScratch(hashLen)
          scratch.set(binding, 0)
          scratch.set(wire.subarray(0, frameLen), bindingLen)

          const digest = new Uint8Array(
            await subtle.digest('SHA-256', scratch.subarray(0, hashLen)),
          )
          this.#requireOpen()
          this.#state.verify_digest(digest, sig)
          // Decrypt from the exact snapshotted bytes covered by the signature.
          ciphertext = scratch.subarray(bindingLen + headerLen, hashLen)
        } else {
          ciphertext = wire.subarray(headerLen)
        }

        let plainBuf
        try {
          plainBuf = await subtle.decrypt(
            { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
            this.#key,
            ciphertext,
          )
        } catch {
          throw new Error('SFrame Authentication')
        }

        const plain = new Uint8Array(plainBuf)
        if (this.#freed || this.#state === null || plain.length !== plainLen) {
          plain.fill(0)
          throw new Error(
            this.#freed || this.#state === null
              ? 'SFrame context closed'
              : 'SFrame Authentication',
          )
        }
        if (out !== null) {
          if (out.buffer.detached || out.length < plainLen) {
            plain.fill(0)
            throw new Error('SFrame BufferTooSmall')
          }
          try {
            out.set(plain, 0)
          } catch (err) {
            plain.fill(0)
            throw err
          }
        }
        try {
          this.#state.commit_open(hi, lo)
        } catch (err) {
          plain.fill(0)
          throw err
        }

        if (out !== null) {
          plain.fill(0)
          return plainLen
        }
        return plain
      } finally {
        packed.fill(0, 9, 21)
      }
    } catch (err) {
      if (out instanceof Uint8Array) {
        try {
          if (!out.buffer.detached) out.fill(0)
        } catch {}
      }
      throw err
    }
  }

  free() {
    if (this.#freed) return
    this.#freed = true
    this.#scratch.fill(0)
    this.#scratch = EMPTY
    this.#key = null
    if (this.#state !== null) {
      this.#state.free()
      this.#state = null
    }
  }
}

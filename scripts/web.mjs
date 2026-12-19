import { readFileSync } from 'node:fs'
import assert from 'node:assert/strict'
import { initSync, FrameSender, FrameReceiver } from '../target/web/forgesworn_sframe.js'
import { SubtleSender, SubtleReceiver } from '../target/web/subtle.js'

const read = path => readFileSync(new URL('../' + path, import.meta.url))
const fromHex = s => Uint8Array.from(Buffer.from(s, 'hex'))
initSync({ module: read('target/web/forgesworn_sframe_bg.wasm') })
for (const v of JSON.parse(read('vectors/gcm.json'))) {
  const tx = new FrameSender(v.cipher_suite, BigInt(v.kid), fromHex(v.base_key))
  const rx = new FrameReceiver(v.cipher_suite, BigInt(v.kid), fromHex(v.base_key))
  const meta = fromHex(v.metadata)
  const pt = fromHex(v.pt)
  const wire = fromHex(v.ct)
  assert.deepEqual(rx.open(wire, meta), pt)
  assert.throws(() => rx.open(wire, meta))
  for (let i = 0; i < v.ctr; ++i) tx.seal(pt, meta)
  assert.deepEqual(tx.seal(pt, meta), wire)
  tx.free()
  rx.free()
}
const v = JSON.parse(read('vectors/signed-v1.json'))
const args = [v.suite, BigInt(v.kid), fromHex(v.base_key), fromHex(v.call), BigInt(v.epoch), fromHex(v.track)]
const tx = FrameSender.signed(...args, fromHex(v.seed))
const rx = FrameReceiver.signed(...args, fromHex(v.public_key))
const metadata = fromHex(v.metadata)
assert.deepEqual(tx.public_key(), fromHex(v.public_key))
assert.throws(() => rx.open(fromHex(v.signed_bad_tag), metadata))
assert.deepEqual(tx.seal(fromHex(v.plaintext), metadata), fromHex(v.wire))
assert.deepEqual(rx.open(fromHex(v.wire), metadata), fromHex(v.plaintext))
tx.free()
rx.free()
const wide = JSON.parse(read('vectors/signed-v1-256.json'))
const wideArgs = [5, BigInt(wide.kid), fromHex(wide.base_key), fromHex(wide.call),
  BigInt(wide.epoch), fromHex(wide.track)]
const wideSender = FrameSender.signed(...wideArgs, fromHex(wide.seed))
const wideReceiver = FrameReceiver.signed(...wideArgs, fromHex(wide.public_key))
const app = fromHex(wide.metadata)
for (let i = 0; i < Number(wide.counter); ++i) wideSender.seal(new Uint8Array(), app)
assert.deepEqual(wideSender.seal(fromHex(wide.plaintext), app), fromHex(wide.wire))
assert.throws(() => wideReceiver.open(fromHex(wide.signed_bad_tag), app))
assert.deepEqual(wideReceiver.open(fromHex(wide.wire), app), fromHex(wide.plaintext))
assert.throws(() => wideReceiver.open(fromHex(wide.wire), app))
wideSender.free()
wideReceiver.free()
const secret = new Uint8Array(32).fill(6)
for (const invalid of [0, -1n, 1n << 64n, '7', undefined]) {
  assert.throws(() => new FrameSender(4, invalid, secret))
}
for (const invalid of [0, 4.1, 65540, NaN]) {
  assert.throws(() => new FrameReceiver(invalid, 0n, secret))
}
const max = (1n << 64n) - 1n
const sender = new FrameSender(4, max, secret)
const receiver = new FrameReceiver(4, max, secret)
const wire = sender.seal(secret, metadata)
assert.equal(wire[0], 0xf0)
assert(wire.slice(1, 9).every(x => x === 255))
assert.deepEqual(receiver.open(wire, metadata), secret)
const outWire = new Uint8Array(secret.length + 33)
const outPlain = new Uint8Array(secret.length + 16)
assert.throws(() => sender.seal_into(secret, metadata, new Uint8Array(10)))
const wireLen = sender.seal_into(secret, metadata, outWire)
const tooShort = new Uint8Array(secret.length - 1).fill(0xee)
assert.throws(() => receiver.open_into(outWire.subarray(0, wireLen), metadata, tooShort))
assert(tooShort.every(x => x === 0))
const plainLen = receiver.open_into(outWire.subarray(0, wireLen), metadata, outPlain)
assert.equal(plainLen, secret.length)
assert.deepEqual(outPlain.subarray(0, plainLen), secret)
assert.throws(() => receiver.open_into(outWire.subarray(0, wireLen), metadata, outPlain))
assert(outPlain.every(x => x === 0))
// Monotonic buffer reuse across keyframe -> normal -> keyframe size changes.
const big = new Uint8Array(131072).fill(0x5a)
const small = new Uint8Array(16384).fill(0x3c)
assert.deepEqual(receiver.open(sender.seal(big, metadata), metadata), big)
assert.deepEqual(receiver.open(sender.seal(small, metadata), metadata), small)
assert.deepEqual(receiver.open(sender.seal(big, metadata), metadata), big)
sender.free()
receiver.free()
console.log('Wasm passed both RFC GCM vectors, signed draft, replay and unsigned 64-bit checks')

const {makeFixture} = await import('./webcrypto.mjs')
for (const vector of JSON.parse(read('vectors/gcm.json'))) {
  const a = [vector.cipher_suite, BigInt(vector.kid), fromHex(vector.base_key)]
  const meta = fromHex(vector.metadata)
  const seal = await makeFixture(a,meta,'encrypt',null,vector.ctr)
  const open = await makeFixture(a,meta,'decrypt',null,vector.ctr)
  assert.deepEqual(await seal(fromHex(vector.pt)), fromHex(vector.ct))
  assert.deepEqual(await open(fromHex(vector.ct)), fromHex(vector.pt))
}
const signedArgs = [...args, fromHex(v.public_key)]
const privateKey = await crypto.subtle.importKey('pkcs8',fromHex('302e020100300506032b657004220420'+v.seed),'Ed25519',false,['sign'])
const seal = await makeFixture(signedArgs,metadata,'encrypt',privateKey)
const open = await makeFixture(signedArgs,metadata,'decrypt')
assert.deepEqual(await seal(fromHex(v.plaintext)),fromHex(v.wire))
await assert.rejects(open(fromHex(v.signed_bad_tag)))
assert.deepEqual(await open(fromHex(v.wire)),fromHex(v.plaintext))
console.log('Web Crypto benchmark fixture matched both RFC vectors and the signed vector')

// Production Web Crypto + Wasm hybrid (subtle.js) conformance, replay,
// strictness, concurrency, zeroisation and cross-interop checks.
for (const vec of JSON.parse(read('vectors/gcm.json'))) {
  const stx = await SubtleSender.create(vec.cipher_suite, BigInt(vec.kid), fromHex(vec.base_key))
  const srx = await SubtleReceiver.create(vec.cipher_suite, BigInt(vec.kid), fromHex(vec.base_key))
  const meta = fromHex(vec.metadata)
  const pt = fromHex(vec.pt)
  const wireVec = fromHex(vec.ct)
  assert.deepEqual(await srx.open(wireVec, meta), pt)
  await assert.rejects(srx.open(wireVec, meta), /Replay/)
  for (let i = 0; i < vec.ctr; ++i) await stx.seal(pt, meta)
  assert.deepEqual(await stx.seal(pt, meta), wireVec)
  stx.free()
  srx.free()
}

// Signed-v1 AES-128 (seed + non-extractable CryptoKey) and AES-256 vectors.
const hTx = await SubtleSender.signed(...args, fromHex(v.seed))
const hRx = await SubtleReceiver.signed(...args, fromHex(v.public_key))
assert.deepEqual(hTx.public_key(), fromHex(v.public_key))
await assert.rejects(hRx.open(fromHex(v.signed_bad_tag), metadata), /Authentication/)
assert.deepEqual(await hTx.seal(fromHex(v.plaintext), metadata), fromHex(v.wire))
assert.deepEqual(await hRx.open(fromHex(v.wire), metadata), fromHex(v.plaintext))
await assert.rejects(hRx.open(fromHex(v.wire), metadata), /Replay/)
hTx.free()
hRx.free()

const hKeyTx = await SubtleSender.signedWithKey(...args, fromHex(v.public_key), privateKey)
assert.deepEqual(hKeyTx.public_key(), fromHex(v.public_key))
assert.deepEqual(await hKeyTx.seal(fromHex(v.plaintext), metadata), fromHex(v.wire))
hKeyTx.free()

const hWideTx = await SubtleSender.signed(...wideArgs, fromHex(wide.seed))
const hWideRx = await SubtleReceiver.signed(...wideArgs, fromHex(wide.public_key))
for (let i = 0; i < Number(wide.counter); ++i) await hWideTx.seal(new Uint8Array(), app)
const wideWire = await hWideTx.seal(fromHex(wide.plaintext), app)
assert.deepEqual(wideWire, fromHex(wide.wire))
await assert.rejects(hWideRx.open(fromHex(wide.signed_bad_tag), app), /Authentication/)
for (let n = 0; n < wideWire.length; ++n) {
  await assert.rejects(hWideRx.open(wideWire.subarray(0, n), app))
}
assert.deepEqual(await hWideRx.open(wideWire, app), fromHex(wide.plaintext))
await assert.rejects(hWideRx.open(wideWire, app), /Replay/)
hWideTx.free()
hWideRx.free()

// Invalid suites, KIDs, key lengths, weak/malformed public keys, malleable S.
await assert.rejects(SubtleSender.create(3, 0n, secret), /UnsupportedSuite/)
await assert.rejects(SubtleReceiver.create(4, -1n, secret))
await assert.rejects(SubtleSender.create(4, 0n, new Uint8Array(15)), /KeyLength/)
await assert.rejects(SubtleSender.create(4, 0n, new Uint8Array(65)), /KeyLength/)
for (const len of [16, 17, 64]) {
  const k = new Uint8Array(len).fill(len)
  const t = await SubtleSender.create(4, 7n, k)
  const r = await SubtleReceiver.create(4, 7n, k)
  const w = await t.seal(new Uint8Array(0), new Uint8Array(0))
  assert.deepEqual(await r.open(w, new Uint8Array(0)), new Uint8Array(0))
  t.free()
  r.free()
}
for (const weakHex of [
  '0000000000000000000000000000000000000000000000000000000000000000',
  '0100000000000000000000000000000000000000000000000000000000000000',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
]) {
  await assert.rejects(SubtleReceiver.signed(...args, fromHex(weakHex)), /InvalidSigningKey/)
  await assert.rejects(SubtleSender.signedWithKey(...args, fromHex(weakHex), privateKey), /InvalidSigningKey/)
}

// Non-canonical Ed25519 scalar S + L must be rejected by verify_strict.
{
  const sigRx = await SubtleReceiver.signed(...args, fromHex(v.public_key))
  const malleable = fromHex(v.wire).slice()
  const L = (1n << 252n) + 27742317777372353535851937790883648493n
  let sVal = 0n
  const sOff = malleable.length - 32
  for (let i = 31; i >= 0; --i) sVal = (sVal << 8n) | BigInt(malleable[sOff + i])
  const sPlusL = sVal + L
  for (let i = 0; i < 32; ++i) malleable[sOff + i] = Number((sPlusL >> BigInt(8 * i)) & 0xffn)
  await assert.rejects(sigRx.open(malleable, metadata), /Authentication/)
  assert.deepEqual(await sigRx.open(fromHex(v.wire), metadata), fromHex(v.plaintext))
  sigRx.free()
}

// Cross-interop: Pure Wasm <-> Hybrid (standard & signed, including max 64-bit KID).
{
  const wTx = new FrameSender(5, max, secret)
  const sRx = await SubtleReceiver.create(5, max, secret)
  const sTx = await SubtleSender.create(5, max, secret)
  const wRx = new FrameReceiver(5, max, secret)
  const maxMeta = new Uint8Array(512).fill(0x21)
  const f1 = wTx.seal(secret, maxMeta)
  assert.deepEqual(await sRx.open(f1, maxMeta), secret)
  const f2 = await sTx.seal(secret, maxMeta)
  assert.deepEqual(wRx.open(f2, maxMeta), secret)
  // Non-canonical header, wrong KID, oversized metadata.
  await assert.rejects(sRx.open(Uint8Array.from([0x80, 0x00, ...new Uint8Array(16)]), maxMeta), /NonCanonical/)
  await assert.rejects(sRx.open(Uint8Array.from([0x00, ...new Uint8Array(16)]), maxMeta), /WrongKeyId/)
  await assert.rejects(sTx.seal(secret, new Uint8Array(513)), /SizeLimit/)
  wTx.free(); sRx.free(); sTx.free(); wRx.free()

  const genPair = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify'])
  const genPub = new Uint8Array(await crypto.subtle.exportKey('raw', genPair.publicKey))
  const hsTx = await SubtleSender.signedWithKey(4, 291n, secret, fromHex(v.call), 9n, fromHex(v.track), genPub, genPair.privateKey)
  const wsRx = FrameReceiver.signed(4, 291n, secret, fromHex(v.call), 9n, fromHex(v.track), genPub)
  const signedWire = await hsTx.seal(secret, metadata)
  assert.deepEqual(wsRx.open(signedWire, metadata), secret)
  hsTx.free(); wsRx.free()
}

// 128-counter replay window, out-of-order acceptance, concurrent duplicates,
// seal_into / open_into zeroisation and keyframe reuse.
{
  const sTx = await SubtleSender.create(4, 291n, secret)
  const sRx = await SubtleReceiver.create(4, 291n, secret)
  const frames = []
  for (let i = 0; i < 136; ++i) {
    frames.push(await sTx.seal(Uint8Array.of(i), metadata))
  }
  assert.deepEqual(await sRx.open(frames[130], metadata), Uint8Array.of(130))
  assert.deepEqual(await sRx.open(frames[5], metadata), Uint8Array.of(5))
  assert.deepEqual(await sRx.open(frames[3], metadata), Uint8Array.of(3))
  await assert.rejects(sRx.open(frames[2], metadata), /Replay/) // age 128
  await assert.rejects(sRx.open(frames[3], metadata), /Replay/) // duplicate
  assert.deepEqual(await sRx.open(frames[4], metadata), Uint8Array.of(4))
  assert.deepEqual(await sRx.open(frames[135], metadata), Uint8Array.of(135))
  await assert.rejects(sRx.open(frames[7], metadata), /Replay/) // age 128
  // Concurrent duplicate opens on the same valid counter: exactly one succeeds.
  const race = await Promise.allSettled([
    sRx.open(frames[8], metadata),
    sRx.open(frames[8], metadata),
    sRx.open(frames[8], metadata),
  ])
  assert.equal(race.filter(r => r.status === 'fulfilled').length, 1)
  assert.equal(race.filter(r => r.status === 'rejected').length, 2)

  // Concurrent sends get distinct sequential counters.
  const concurrent = await Promise.all([
    sTx.seal(Uint8Array.of(200), metadata),
    sTx.seal(Uint8Array.of(201), metadata),
    sTx.seal(Uint8Array.of(202), metadata),
  ])
  for (let i = 0; i < 3; ++i) {
    assert.deepEqual(await sRx.open(concurrent[i], metadata), Uint8Array.of(200 + i))
  }

  // seal_into / open_into zeroisation and counter preservation.
  const blocksBefore = sTx.blocks_left()
  await assert.rejects(sTx.seal_into(secret, metadata, new Uint8Array(10)), /BufferTooSmall/)
  assert.equal(sTx.blocks_left(), blocksBefore)
  const wOut = new Uint8Array(secret.length + 33)
  const pOut = new Uint8Array(secret.length + 16).fill(0xee)
  const wLen = await sTx.seal_into(secret, metadata, wOut)
  const shortOut = new Uint8Array(secret.length - 1).fill(0xee)
  await assert.rejects(sRx.open_into(wOut.subarray(0, wLen), metadata, shortOut), /BufferTooSmall/)
  assert(shortOut.every(x => x === 0))
  const pLen = await sRx.open_into(wOut.subarray(0, wLen), metadata, pOut)
  assert.equal(pLen, secret.length)
  assert.deepEqual(pOut.subarray(0, pLen), secret)
  await assert.rejects(sRx.open_into(wOut.subarray(0, wLen), metadata, pOut), /Replay/)
  assert(pOut.every(x => x === 0))

  // Keyframe -> normal -> keyframe reuse + free lifecycle.
  const hsTx = await SubtleSender.signed(...args, fromHex(v.seed))
  const hsRx = await SubtleReceiver.signed(...args, fromHex(v.public_key))
  const sBadOut = new Uint8Array(64).fill(0xee)
  await assert.rejects(hsRx.open_into(fromHex(v.signed_bad_tag), metadata, sBadOut), /Authentication/)
  assert(sBadOut.every(x => x === 0))
  assert.deepEqual(await hsRx.open(await hsTx.seal(big, metadata), metadata), big)
  assert.deepEqual(await hsRx.open(await hsTx.seal(small, metadata), metadata), small)
  assert.deepEqual(await hsRx.open(await hsTx.seal(big, metadata), metadata), big)
  hsTx.free(); hsTx.free()
  hsRx.free(); hsRx.free()
  await assert.rejects(hsTx.seal(small, metadata), /closed/)
  await assert.rejects(hsRx.open(wOut.subarray(0, wLen), metadata), /closed/)

  // Mid-flight free() while crypto.subtle is awaiting must fail closed without panicking.
  const mfTx = await SubtleSender.create(4, 291n, secret)
  const mfRx = await SubtleReceiver.create(4, 291n, secret)
  const mfWire = await mfTx.seal(small, metadata)
  const pendingSeal = mfTx.seal(small, metadata)
  mfTx.free()
  await assert.rejects(pendingSeal, /closed/)
  const pendingOpen = mfRx.open(mfWire, metadata)
  mfRx.free()
  await assert.rejects(pendingOpen, /closed/)

  // Resizable ArrayBuffer shrinking mid-flight must not consume replay state.
  const rsTx = await SubtleSender.create(4, 291n, secret)
  const rsRx = await SubtleReceiver.create(4, 291n, secret)
  const rsWire = await rsTx.seal(secret, metadata)
  const rab = new ArrayBuffer(secret.length, { maxByteLength: secret.length })
  const rOut = new Uint8Array(rab).fill(0xee)
  const shrunk = rsRx.open_into(rsWire, metadata, rOut)
  rab.resize(4)
  await assert.rejects(shrunk, /BufferTooSmall/)
  assert(new Uint8Array(rab).every(x => x === 0))
  assert.deepEqual(await rsRx.open(rsWire, metadata), secret)
  rsTx.free(); rsRx.free()

  sTx.free(); sRx.free()
}
console.log('Hybrid Web Crypto + Wasm passed RFC vectors, signed-v1, replay, concurrency, zeroisation and interop checks')

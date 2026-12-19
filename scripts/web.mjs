import { readFileSync } from 'node:fs'
import assert from 'node:assert/strict'
import { initSync, FrameSender, FrameReceiver } from '../target/web/forgesworn_sframe.js'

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

// Independent draft-1 reference fixture, using Node's crypto provider.
// Fixed public test material only. Never use these keys for a real stream.
import {
  createCipheriv, createHash, createPrivateKey, createPublicKey,
  hkdfSync, sign, verify,
} from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import assert from 'node:assert/strict'

const hex = b => b.toString('hex')
const concat = (...parts) => Buffer.concat(parts)
const u64 = n => { const b = Buffer.alloc(8); b.writeBigUInt64BE(n); return b }
const u16 = n => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b }
const suite = 4
const kid = 291n
const epoch = 9007199254740993n
const call = Buffer.alloc(32, 1)
const track = Buffer.alloc(16, 2)
const secret = Buffer.alloc(32, 3)
const seed = Buffer.alloc(32, 4)
const key = createPrivateKey({
  key: concat(Buffer.from('302e020100300506032b657004220420', 'hex'), seed),
  format: 'der', type: 'pkcs8'
})
const publicKey = createPublicKey(key)
const pk = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32)
const metadata = Buffer.from('audio')
const plaintext = Buffer.from('a signed frame')
const header = Buffer.from('900123', 'hex') // KID 291, CTR zero
const binding = concat(Buffer.from('ForgeSworn SFrame signed v1\0'), u16(suite),
  call, u64(epoch), track, pk, u16(metadata.length), metadata)
const expand = (label, length) => Buffer.from(hkdfSync('sha256', secret, Buffer.alloc(0),
  concat(Buffer.from('SFrame 1.0 Secret ' + label + ' '), u64(kid), u16(suite)), length))
const aes = createCipheriv('aes-128-gcm', expand('key', 16), expand('salt', 12))
aes.setAAD(concat(header, binding))
const wire = concat(header, aes.update(plaintext), aes.final(), aes.getAuthTag())
const signFrame = frame => {
  const hash = createHash('sha256').update(binding).update(frame).digest()
  const message = concat(Buffer.from('ForgeSworn signature v1\0'), hash)
  const sig = sign(null, message, key)
  assert(verify(null, message, publicKey, sig))
  return concat(frame, sig)
}
const badTag = Buffer.from(wire)
badTag[badTag.length - 1] ^= 1
const vector = {
  suite, kid: String(kid), counter: '0', epoch: String(epoch),
  call: hex(call), track: hex(track), base_key: hex(secret), seed: hex(seed), public_key: hex(pk),
  metadata: hex(metadata), plaintext: hex(plaintext), binding: hex(binding),
  wire: hex(signFrame(wire)), signed_bad_tag: hex(signFrame(badTag))
}
const path = new URL('../vectors/signed-v1.json', import.meta.url)
if (process.argv[2] === '--write') writeFileSync(path, JSON.stringify(vector, null, 2) + '\n')
assert.deepEqual(JSON.parse(readFileSync(path)), vector)
console.log('Independent signed draft vector verified')

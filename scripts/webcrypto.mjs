// Benchmark oracle only. Fixed KID 291, ordered inputs, 16-bit counter ceiling.
// Verifies the exact same bytes as the Rust binding. No general-purpose API.
const {subtle} = crypto
const text = s => new TextEncoder().encode(s)
const bytes = (...parts) => {
  const out = new Uint8Array(parts.reduce((n,b) => n+b.byteLength, 0))
  let pos = 0
  for (const part of parts) {
    out.set(part instanceof Uint8Array ? part : new Uint8Array(part),pos)
    pos += part.byteLength
  }
  return out
}
const short = n => Uint8Array.of(n>>8,n)
const wide = n => {
  const value = new Uint8Array(8)
  new DataView(value.buffer).setBigUint64(0,n)
  return value
}
const header = n => {
  if (n < 0 || n > 65535) throw Error('Test counter exhausted')
  if (n < 8) return Uint8Array.of(0x90+n,1,35)
  if (n < 256) return Uint8Array.of(0x98,1,35,n)
  return Uint8Array.of(0x99,1,35,n>>8,n)
}
export async function makeFixture(args, meta, usage, signingKey, first=0) {
  const [suite,kid,secret,call,epoch,track,publicKey] = args
  if (kid !== 291n || ![4,5].includes(suite)) throw Error('Unsupported test fixture')
  const ikm = await subtle.importKey('raw',secret,'HKDF',false,['deriveBits'])
  const expand = async (label, bits) => new Uint8Array(await subtle.deriveBits({
    name:'HKDF', hash:suite===4 ? 'SHA-256' : 'SHA-512', salt:new Uint8Array(),
    info:bytes(text('SFrame 1.0 Secret '+label+' '),wide(kid),short(suite))
  },ikm,bits))
  const key = await subtle.importKey('raw',await expand('key',suite===4 ? 128 : 256),'AES-GCM',false,[usage])
  const salt = await expand('salt',96)
  const binding = publicKey ? bytes(text('ForgeSworn SFrame signed v1\0'),short(suite),call,wide(epoch),track,publicKey,short(meta.length),meta) : meta
  const verifier = publicKey ? await subtle.importKey('raw',publicKey,'Ed25519',false,['verify']) : null
  const message = async frame => bytes(text('ForgeSworn signature v1\0'),await subtle.digest('SHA-256',bytes(binding,frame)))
  let counter = first
  return async data => {
    const prefix = header(counter)
    const iv = salt.slice()
    iv[10] ^= counter>>8
    iv[11] ^= counter
    const params = {name:'AES-GCM',iv,additionalData:bytes(prefix,binding),tagLength:128}
    if (usage==='encrypt') {
      ++counter
      const frame = bytes(prefix,await subtle.encrypt(params,key,data))
      return verifier ? bytes(frame,await subtle.sign('Ed25519',signingKey,await message(frame))) : frame
    }
    if (prefix.some((b,i) => b!==data[i])) throw Error('Unexpected sequence')
    const frame = verifier ? data.subarray(0,-64) : data
    if (verifier && !await subtle.verify('Ed25519',verifier,data.subarray(-64),await message(frame))) throw Error('Signature')
    const plain = await subtle.decrypt(params,key,frame.subarray(prefix.length))
    ++counter
    return new Uint8Array(plain)
  }
}

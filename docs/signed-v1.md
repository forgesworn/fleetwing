# Fleetwing Signed Frames, draft 1

**Author TheCryptoDonkey · ForgeSworn · 18 December 2026 · MIT**

This is an experimental open protocol proposal. It has no IETF allocation
or independent security review. It uses standard SFrame as its inner format.
Applications must opt in on both ends and authenticate that decision.

## Why add a signature?

[RFC 9605 §7.2](https://www.rfc-editor.org/rfc/rfc9605.html#section-7.2)
explains why a group member who can decrypt a sender's stream can also
generate media that passes its symmetric tag check. The goal here is to
reject media attributed to a different, uncompromised publishing device,
including when a listener works with the forwarder.

Earlier [SFrame drafts](https://datatracker.ietf.org/doc/draft-omara-sframe/01/)
also explored signatures. This draft uses an independent signature on
each encrypted frame. No receiver waits for a later signature or an
earlier video layer. Loss of one frame need not invalidate another.

## Establish the grant

Before media flows, an authenticated control channel must bind the following
tuple to one authorised device. The relay cannot choose or amend it.

| Field | Encoding and rule |
|---|---|
| Profile | `fleetwing-signed-v1`, mandatory for the lifetime of the grant |
| Suite | Two-byte unsigned integer, 4 or 5 |
| Call | 32 fresh random bytes for this occurrence |
| Epoch | Eight-byte unsigned membership generation |
| Track | 16 fresh random bytes identifying one grant, device and track or layer |
| KID | Unsigned 64-bit identifier unique within the active key map |
| Public key | 32-byte Ed25519 verification key generated for this grant |
| Permissions | The authorised device, media purpose, scope, expiry and revocation policy |

The device generates an independent random 32-byte Ed25519 signing seed.
The seed stays on that device. Authenticate ownership of its public key
through the roster. Install a separate fresh SFrame base key for this track,
shared only with authorised receivers. Use independent keys for every
profile. Never reuse a base key or seed across sessions or tracks.
Provisioning and roster authentication are outside the wire format.

## Encoding

All integers use network byte order. The two quoted strings below are
ASCII. Each ends in exactly one zero byte, shown as `\0`. The operator
`||` joins bytes without adding separators. App metadata is an opaque byte
string of length 0–392. Both endpoints must agree on its exact encoding.
Keep mutable routing information outside this binding.

```text
binding = "ForgeSworn SFrame signed v1\0"
       || u16(suite) || call || u64(epoch) || track || public_key
       || u16(length(metadata)) || metadata

frame   = RFC9605_Encrypt(base_key, suite, KID, CTR, binding, plaintext)
message = "ForgeSworn signature v1\0" || SHA256(binding || frame)
sig     = Ed25519_Sign(signing_seed, message)
wire    = frame || sig
```

Here RFC9605_Encrypt denotes the complete operation in
[RFC 9605 §4.4](https://www.rfc-editor.org/rfc/rfc9605.html#section-4.4).
Its AEAD additional data is the exact header followed by binding. The
SFrame portion includes that header, encrypted payload and full tag.
The hash covers the complete frame to bind all its bytes even against
a party that knows the symmetric key. Sign the indicated message using
pure [Ed25519](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1).
The wire signature is the raw 64 bytes. The profile sends no public key,
binding or suite field in-band.

Start CTR at zero and increment for each encryption. Reserve before calling
the cipher. A failed signature or cancelled send must never cause a counter
to be reissued. Charge the local SFrame block budget, including the binding.
Fragment the finished envelope as necessary for transport. Allow room for
81–97 bytes of total overhead. There is no clear codec prefix in this format.

## Receiver

1. Locate the currently authorised grant for the expected device and track.
   Require this profile. Rate-limit inputs and bound reassembly.
2. Split off exactly 64 trailing bytes. Parse a minimal SFrame header,
   check the pinned KID, tag and payload lengths, and preview the replay
   window without changing it. Reject an already accepted counter or a
   counter at least 128 behind the high-water mark.
3. Rebuild the binding locally. Check the signature over the exact bytes
   specified above with the pinned key. Reject malformed and weak keys.
   The Rust reference uses strict Ed25519 verification.
4. Authenticate and decrypt the inner SFrame with that binding. Commit
   replay state only after both checks succeed. Release media only if
   the grant is still current. Discard any failure silently.
5. Refuse unsigned input in a signed session. Never try alternative
   algorithms, profiles or plaintext after failure. Stop forwarding and
   discard stale queues on revocation. A re-grant needs fresh keys and track.

## Costs and limits

- Signing once before forwarding adds 64 bytes per frame for each delivered
  stream. That is 25.6 kbit/s at 50 audio frames/s or 30.72 kbit/s at 60
  video frames/s. Signing every packet can be substantially more expensive.
- Signatures are transferable evidence about ciphertext. Anyone with the
  binding and public key can verify them later. Use short-lived keys and
  consider this privacy cost before enabling signatures for private calls.
- A valid signature proves possession of the provisioned signing key. It
  cannot identify the person physically speaking or prevent synthetic
  speech, recording, withholding or a compromised publishing device. Live
  authorisation and time limits remain the application's job. Replay
  protection alone does not bound how long a first delivery was delayed.
- Signature verification consumes CPU before GCM authentication. Gate
  traffic at transport and relay level. Review key substitution, stale
  rosters, denial of service, cross-protocol use, side channels, device
  compromise and revocation races independently before deployment.

[AES-128 fixture](../vectors/signed-v1.json) · [AES-256 fixture](../vectors/signed-v1-256.json) ·
[Independent Node implementation](../scripts/signed-vector.mjs) ·
[Negative tests](../tests/signed.rs) · [Measurements](performance.md)

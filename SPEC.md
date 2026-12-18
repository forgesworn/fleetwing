# Fleetwing media protocol

**Draft 1 · TheCryptoDonkey · ForgeSworn · MIT**

Fleetwing implements two distinct modes. This document defines how to
interoperate with this implementation. [RFC 9605](https://www.rfc-editor.org/rfc/rfc9605.html)
defines the standard wire format. The [signed draft](docs/signed-v1.md)
defines a separate, experimental envelope. Its extra bytes break
interoperability with a standard receiver. Neither mode defines signalling.

## Session contract

Before accepting media, endpoints MUST authenticate the mode, version, suite,
call, membership epoch, publisher device, track or layer, key identifier
(KID), intended recipients and exact metadata format. A signed grant also
pins the device's ephemeral verification key. Use the application labels
`sframe-rfc9605` and `fleetwing-signed-v1` when negotiating these profiles.
They are local conventions, with no assigned IETF code points. They add
zero bytes to each frame. A receiver MUST reject an unexpected mode and
MUST NOT probe by retrying with weaker settings.

A fresh grant MUST have an independent secret. Use 32 random bytes or
equivalent key material from an authenticated key schedule. Each KID
selects exactly one active grant in its session. Never reuse a sending
key across profiles, streams, layers, devices, epochs or restarts. A relay
may route by visible KID but MUST NOT be trusted to select permissions.
Reassemble a whole frame before processing. Reject oversize input before
buffering. Both profiles cover all encoded bytes. An application that needs
a clear codec prefix must define how it supplies those bytes as metadata.

## Standard frame

All integers are unsigned and big-endian. Concatenation is written `||`.
The metadata M is an external byte string. Both endpoints supply it exactly,
including the empty string when absent. No suite, length, grant, nonce or
metadata bytes are sent inside a standard frame.

```text
header = config || extended_KID? || extended_CTR?
config = (code(KID) << 4) | code(CTR)
wire   = header || ciphertext || tag[16]
```

For either integer 0–7, the code equals its value and no extension follows.
Otherwise let n be its minimum unsigned length in bytes, 1–8. The code is
7+n, followed by the n bytes in the indicated order. Reject truncation,
leading zeroes and non-minimal encodings. For KID 291 and counter 8, the
header is `98 01 23 08`. Headers are 1–17 bytes and remain untrusted until
authentication. The plaintext can be empty.

| Suite | AEAD | HKDF hash | Key length |
|---|---|---|---:|
| 0x0004 | AES-128-GCM | SHA-256 | 16 |
| 0x0005 | AES-256-GCM | SHA-512 | 32 |

Reject other suites. The following uses HKDF with the chosen hash, empty
extract salt and two distinct ASCII labels. The final space in each label
is significant. No zero byte follows either label.

```text
prk    = HKDF-Extract(empty, base_key)
ctx    = u64(KID) || u16(suite)
key    = HKDF-Expand(prk, "SFrame 1.0 Secret key "  || ctx, key_length)
salt   = HKDF-Expand(prk, "SFrame 1.0 Secret salt " || ctx, 12)
nonce  = salt XOR (u32(0) || u64(CTR))
aad    = header || M
ciphertext, tag = AES-GCM-Seal(key, nonce, plaintext, aad)
```

Signed mode replaces M with its binding and appends a 64-byte signature
as specified in [Fleetwing Signed Frames](docs/signed-v1.md). A new version
requires new negotiation, independent key material and distinct domains.

## State and failures

- **Install.** A sender owns a single counter starting at zero. Each receiver
  starts with an empty replay window for that grant. Serialise operations
  per context. A restarted process MUST obtain a fresh grant if it lost state.
- **Send.** Enforce sizes first. Charge
  `ceil(plaintext_len/16) + ceil(aad_len/16) + 1` blocks against a local
  budget of 2^32. Reserve the counter and charge before calling the provider.
  Never return reservations, even if sending fails. Rekey before exhaustion
  or wrap. Retransmit identical bytes without encrypting again.
- **Receive.** Check lengths, canonical header and KID. With highest accepted
  counter H, reject a duplicate or a counter C where H ≥ C and H−C ≥ 128.
  Verify the signature first if required, then authenticate and decrypt with
  the received header. On success only, advance H if needed, evict counters
  older than H−127 and mark C accepted. Release only authenticated media
  under a still-valid grant. A gap never blocks newer media.
- **Reject.** Discard failed buffers and leave receiver state unchanged.
  Never reflect detailed errors. Bound unsuccessful opens and traffic
  independently of the sender budget.
- **Retire.** Stop sending, discard pending media and retire all contexts
  on revocation, expiry or membership change. Resume only under newly
  authenticated grants. A link, reconnect or relay credential cannot restore
  an old media key.

Local limits are 16–64 bytes of base material, 16 MiB plaintext and 512
bytes of external metadata including the signed binding where present.
Signed application metadata is limited to 392 bytes. The block budget
and replay policy are local limits. Applications may impose lower ones.
See [test vectors](vectors/README.md), [conformance checks](docs/testing.md)
and [security assumptions](SECURITY.md).

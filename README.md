# Fleetwing by ForgeSworn

**TheCryptoDonkey · MIT · experimental**

[Protocol](SPEC.md) · [Signed Frames](docs/signed-v1.md) ·
[Benchmarks](docs/performance.md) · [Tests](docs/testing.md) ·
[Security](SECURITY.md) · [AI index](llms.txt)

Forge is the source of truth. [GitHub](https://github.com/forgesworn/fleetwing)
mirrors the main branch. Propose changes against a specific revision.
Maintainers land changes on Forge.

Protect encoded audio, camera or screen frames before an untrusted media
relay sees them. One encrypted frame can be forwarded to every authorised
receiver of that stream. Each receiver checks it locally.

This is a standalone Rust implementation of [RFC 9605](https://www.rfc-editor.org/rfc/rfc9605.html)
with a WebAssembly binding. The optional [signed profile](docs/signed-v1.md)
adds per-frame origin checks for groups where receivers must be unable to
impersonate a publisher. It needs independent review. No service, telemetry,
signalling, key exchange or network client is included.

On an Apple M4 Max, in-place AES-128-GCM took **1.46 and 1.42 µs** to encrypt
and decrypt a 16 KiB frame at the median (matched out of place with
`seal_into` and `open_into`). With a per-frame signature the same operations
took 13.8 and 24.2 µs. In Chromium at 60 fps across ten workers, the
`subtle.js` Web Crypto + Wasm hybrid sealed a 16 KiB frame in **0.110 ms**
(0.300 ms signed) at p95 with **0 / 600 late frames**. See the
[full comparison](docs/performance.md) for large frames, out-of-place buffers,
tail latency and browser results. These are local project measurements awaiting
independent replication.

## Wire support

| ID | Suite | Tag |
|---|---|---|
| 0x0004 | AES_128_GCM_SHA256_128 | 16 bytes |
| 0x0005 | AES_256_GCM_SHA512_128 | 16 bytes |

These are the GCM rows of the [updated registry](https://www.rfc-editor.org/rfc/rfc10079.html#section-4.1).
Other IDs fail closed. The 1–17 byte header carries two full unsigned
64-bit values. The library requires the shortest valid encoding. External
metadata is authenticated and must be identical at each end. The default
build only produces standard SFrame bytes.

## Rust

Use Rust 1.89 or later, CMake and a C toolchain. The crate retains the
name `forgesworn-sframe`. From a consumer project, pin a reviewed checkout
to an exact revision and use its local path. Turn on the `signed` feature
only for applications that negotiate [the signed draft](docs/signed-v1.md).

```sh
git clone --branch v0.1.0 --depth 1 https://github.com/forgesworn/fleetwing.git
cargo add --path ./fleetwing forgesworn-sframe
```

The library manages
nonces and counters. Supply a unique fresh random base key from your
authenticated key manager. For example, the function below models two
endpoints in one process.

```rust
use forgesworn_sframe::{Error, MAX_HEADER, OVERHEAD, Receiver, Sender, Suite};

fn round_trip(fresh_base_key: &[u8; 32]) -> Result<(), Error> {
    let suite = Suite::Aes128GcmSha256;
    let mut tx = Sender::new(suite, 17, fresh_base_key)?;
    let mut rx = Receiver::new(suite, 17, fresh_base_key)?;
    let data = b"encoded audio";
    let mut buffer = [0u8; 1200 + OVERHEAD];
    buffer[MAX_HEADER..MAX_HEADER + data.len()].copy_from_slice(data);
    let wire = tx.seal_in_place(&mut buffer, data.len(), b"track 1")?;
    // Transmit exactly wire. Here it passes straight to the receiver.
    let plain = rx.open_in_place(wire, b"track 1")?;
    assert_eq!(plain, data);
    Ok(())
}
fn main() {
    round_trip(&[0x42; 32]).unwrap(); // public test fixture only
}
```

Place the payload 17 bytes into the buffer and leave 16 bytes after it
(80 in signed mode). The returned wire slice starts just before the
payload. Both directions reuse that payload in place. Callers that cannot
reserve leading headroom or must leave input slices unmodified can use
`seal_into` and `open_into` instead, which perform single-pass out-of-place
AES-GCM on native targets. A failed operation returns no media. Discard the
whole buffer on error. Never send its unused prefix, tail or previous contents.

## Browser workers

Use `scripts/web.sh` with the wasm32-unknown-unknown Rust target, a
Wasm-capable Clang, wasm-bindgen CLI 0.2.129 and Node 24 (plus optional
Binaryen `wasm-opt` for smaller bundles). Set `CC_wasm32_unknown_unknown`
and `AR_wasm32_unknown_unknown` if required. Serve the generated JS and
Wasm together from the application's own origin.

For 60 fps media workers in secure contexts, use the `subtle.js` Web Crypto +
Wasm hybrid: it keeps canonical RFC 9605 framing, 64-bit KID/counters, the
2^32 block budget, the 128-counter replay window, signed-v1 binding and strict
Ed25519 verification in Rust/Wasm while delegating non-extractable HKDF/AES-GCM
and hardware SHA-256 to `crypto.subtle` without copying payloads into Wasm
memory.

```js
import init, { SubtleSender, SubtleReceiver } from './subtle.js'
await init()
const sender = await SubtleSender.create(4, 17n, freshBaseKey)
const encrypted = await sender.seal(encodedBytes, metadataBytes)
// Retain this object for the entire sending context. Free it on retirement.
sender.free()
```

Use `SubtleReceiver.create(4, 17n, baseKey)` and
`await receiver.open(wire, metadataBytes)` on the receiving side, or
`SubtleSender.signed` / `SubtleSender.signedWithKey` (accepting a
non-extractable Web Crypto Ed25519 `CryptoKey`) and `SubtleReceiver.signed`
when the `signed` feature is enabled. Operations on each context are
serialised automatically.

For synchronous call sites or runtimes without `crypto.subtle`, the pure Wasm
binding exports `FrameSender` and `FrameReceiver` from
`./forgesworn_sframe.js`:

```js
import init, { FrameSender } from './forgesworn_sframe.js'
await init()
const sender = new FrameSender(4, 17n, freshBaseKey)
const encrypted = sender.seal(encodedBytes, metadataBytes)
sender.free()
```

Both bindings require `Uint8Array` and `BigInt`, throw on error, and provide
`seal_into` and `open_into` to write into caller-supplied `Uint8Array` buffers
(zero-filling `out` on any `open_into` error). Neither installs a WebRTC
transform. Both bindings and their signed modes are exercised in
[the worker checks](scripts/web.mjs). The `scripts/webcrypto.mjs` benchmark
helper remains restricted to ordered test data.

## Before using real media

- Bind the suite, profile, KID, device, track, epoch and permissions to an
  authenticated roster. Each grant needs fresh keys. Use a secure random
  generator or a reviewed KDF. This implementation accepts 16–64 bytes of
  base material. Use at least 32 random bytes for AES-256.
- Keep exactly one sender per key, including across layers, tabs and
  restarts. Never reconstruct a sender from a previous key. Losing state
  requires a fresh key. Preserve each receiver across network changes.
- This profile permits up to 16 MiB of plaintext and 512 bytes of metadata
  per frame. Rotate ahead of the local 2^32-block sending budget. The
  charge is the sum of separately rounded 16-byte payload and AAD blocks,
  plus one length block. Monitor `blocks_left()`. This cap is a local
  safeguard. Applications still need their own rotation and failed-open limits.
- Accept a counter once within a 128-counter window per receiver. Only
  authenticated frames change that state. Hold no unbounded waiting queue.
  Reassemble before decryption. Limit packet rates, invalid traffic and
  memory before dispatch. Keep errors local. Never retry as plaintext.
- On removal, stop delivery, retire keys and queued frames, and update the
  remaining recipients before resuming. SFrame alone supplies neither
  membership control nor forward secrecy. Recipients can record media.
  Standard SFrame recipients also possess symmetric encryption material.
- The Rust implementation clears temporary raw key bytes and the stored
  salt. Provider internals, caller buffers and JavaScript copies have no
  comprehensive erasure guarantee. No codec, browser capture, Android app,
  network path or independent security review is certified by these tests.

## Verification

```sh
cargo test --locked
cargo test --locked --all-features --release
cargo clippy --locked --all-targets --all-features -- -D warnings
node scripts/signed-vector.mjs
scripts/web.sh
python3 scripts/check-vectors.py
python3 scripts/cisco.py
```

Cargo tests run offline after dependencies are fetched. They exercise
[known answers](vectors/README.md), sframe-rs, rtci-sframe, replays,
mutation, truncated and reordered frames, wrong keys, limits, the optional
profile and heap traffic. The two Python checks fetch pinned material.
Cisco's check builds a temporary C++17 peer with CMake and OpenSSL 3.
See [performance results and reproduction steps](docs/performance.md).

The native core uses aws-lc-rs and zeroize, with ed25519-dalek behind the
`signed` feature. Rust compiles the protocol to native instructions.
AWS-LC supplies optimised native kernels where supported. No local
assembly or unsafe Rust is required. Web builds use ring, wasm-bindgen and js-sys. Reference implementations are test dependencies only.

Original source and draft specification are under [MIT](LICENSE).
See [vector provenance](vectors/README.md) for the separate IETF notice.
Dependencies retain their own licences.

## Experimental release 0.1.0

[Download the Rust source package, browser module and SHA-256 checksums](https://github.com/forgesworn/fleetwing/releases/tag/v0.1.0).
The browser archive includes generated bindings, TypeScript declarations,
Wasm, third-party notices and the optional signed draft. Keep the JS and
Wasm together. Serve the Wasm file as `application/wasm`. Use the full
checkout for benchmarks. No package registry is required.

To rebuild the browser archive from this checkout, install the tools
listed under Browser workers and run `python3 scripts/package-web.py`.
This release is for integration testing. No independent audit or
production call qualification has been completed.

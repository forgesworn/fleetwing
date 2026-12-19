# Verifying Fleetwing

Use a clean checkout. Record the full Git revision, toolchain versions and
platform with any report. All keys and media in these fixtures are synthetic.

| Check | Command | What a pass establishes |
|---|---|---|
| Offline evidence | `ci/evidence` | Recompute the committed native summary, validate measurement inputs, check generated docs and reject altered examples of the evidence |
| Rust and Node | `scripts/verify.sh` | Formatting, Clippy, release and default tests, Rustdoc, README example, signed frames from a separate implementation |
| Corpus provenance | `python3 scripts/check-vectors.py` | Compare exact bytes to the pinned working group JSON |
| C++ interop | `python3 scripts/cisco.py` | Build the pinned Cisco archive and compare 2,064 frames in both directions |
| Wasm | `scripts/web.sh` | Generate bindings, run both RFC GCM cases and both signed fixtures, check invalid inputs and replay handling |
| Browser | `node scripts/browser.mjs` | Exercise a synthetic sender and ten workers with the generated binding |
| Native timing | `python3 scripts/compare.py` then `python3 scripts/evidence.py --fresh` | Run all six orders and verify the 56 cases without modifying the tracked data |

Use Python 3.11+, Rust with rustfmt and Clippy, a C toolchain, CMake and
Node 24. Fetch locked dependencies first for offline Rust tests. The corpus
check and Cisco comparison fetch hash-pinned archives. Cisco also needs
C++17 and OpenSSL 3. The browser test requires Playwright 1.62.1 and
its Chromium headless shell. See the [build instructions](../README.md)
and [performance methodology](performance.md).

The [public workflow](../.github/workflows/verify.yml) runs native and Wasm
checks on Linux, plus a separate timing job. Download the timing artefact
from the run for the commit you tested. It contains no media or key data.
The Forge evidence command runs offline wherever a builder is available.

## Conformance matrix

- [Headers](../tests/headers.rs) cover all 289 Appendix C.1 examples,
  minimal lengths, truncation, every configuration byte and 64-bit boundaries.
- [Derivation](../src/crypto.rs) and [cipher cases](../src/tests.rs) cover
  the two Appendix C.3 GCM suites, exact key, salt, nonce and ciphertext.
- [State](../tests/state.rs) covers error paths, metadata, replay and
  reordering. [Allocation](../tests/allocation.rs) isolates the steady-state
  Rust allocator. Provider internals are outside this measurement.
- [Reference peers](../tests/interop.rs) compare sframe-rs using RustCrypto
  on 3,612 frames and six extra large counters. With rtci-sframe using
  AWS-LC, 3,096 frames are compared and 3,084 opened in each direction.
  One skipped frame per stream simulates loss.
- [Signed frames](../tests/signed.rs) check independent Node-generated
  bytes, wrong grants, altered metadata, truncated frames, signature and
  GCM failure, valid retries and independent receivers. One fixture has
  a valid signature over an invalid GCM tag. Verification must fail
  without consuming replay state.
- [Wasm checks](../scripts/web.mjs) exercise both the pure Wasm binding
  (`forgesworn_sframe.js`) and the Web Crypto + Wasm hybrid (`subtle.js`),
  covering RFC GCM vectors, signed-v1 AES-128 and AES-256 vectors, BigInt
  64-bit boundaries, weak and malleable Ed25519 inputs, 128-counter replay
  and concurrent async serialisation, `seal_into`/`open_into` zeroisation,
  resizable-buffer error handling and cross-interop between both bindings.
  The separate `scripts/webcrypto.mjs` helper is a restricted benchmark
  fixture; avoid using it for live media.

## Independent reproduction

Fork or clone the public mirror at a specific commit. Run the commands above
on a separate machine. Keep all results, including losses, and share tool
versions, CPU, load, power mode, deviations, the full commit and the three
files from `target/` named `environment.json`, `trials.csv` and `native.csv`.
Check the file digests against that revision and recompute the tables.
For browser reports include `target/browser.json` and Chromium version.
A fresh run by another team should identify who ran it and how they built
each peer. CI and local reproduction alone cannot establish independent
review, global speed leadership or production security.

# Fleetwing performance

**Apple M4 Max · macOS arm64 · 19 December 2026 · Rust 1.99.0**

Both the in-place path (`rfc`) and the single-pass out-of-place path (`copy`,
using `seal_into` and `open_into`) had the lowest median, p95 and p99 in all
16 comparisons on this M4 Max run. On the secondary Apple M1 run, both paths
led all 16 comparisons at p50 and p95, while `rfc` trailed `rtci-sframe` at
p99 on two 128 KiB AES-256 cases. Tiny differences can fall within a clock
tick. These are project measurements on specific hardware. Independent
replication is outstanding.

## Native results

Each count compares Fleetwing against the lowest value among the four
peer configurations. There are two suites, four sizes and two directions.
The signed profile adds a different security check and is excluded from
the rankings. The tables preserve the arithmetic precision of the medians.
Measurement resolution is coarser.

<!-- results -->
| Fleetwing path | Percentile | Faster | Tied | Slower |
|---|---|---:|---:|---:|
| rfc | p50 | 16 | 0 | 0 |
| rfc | p95 | 16 | 0 | 0 |
| rfc | p99 | 16 | 0 | 0 |
| copy | p50 | 16 | 0 | 0 |
| copy | p95 | 16 | 0 | 0 |
| copy | p99 | 16 | 0 | 0 |

### AES-128-GCM

| Median µs, seal / open | 80 B | 1,200 B | 16 KiB | 128 KiB |
|---|---:|---:|---:|---:|
| rfc | 0.0830 / 0.0835 | 0.1670 / 0.1670 | 1.4585 / 1.4580 | 11.3120 / 11.0625 |
| copy | 0.0830 / 0.0830 | 0.1670 / 0.1670 | 1.5000 / 1.4580 | 11.3125 / 11.0420 |
| cisco | 0.5000 / 0.5000 | 0.5420 / 0.5625 | 1.8750 / 1.8750 | 12.1665 / 12.0000 |
| rtci | 0.1660 / 0.1670 | 0.2500 / 0.2500 | 1.7080 / 1.7080 | 13.6245 / 12.7495 |
| sframe-rs-ring | 0.2080 / 0.2500 | 0.3340 / 0.3750 | 2.2500 / 2.5000 | 17.7915 / 18.8540 |
| sframe-rs-rustcrypto | 0.1670 / 0.2295 | 0.3750 / 0.4160 | 2.6250 / 2.7915 | 20.7500 / 21.3125 |
| signed | 8.8750 / 20.4375 | 9.2915 / 20.8335 | 15.5000 / 26.9790 | 60.2295 / 71.4790 |

### AES-256-GCM

| Median µs, seal / open | 80 B | 1,200 B | 16 KiB | 128 KiB |
|---|---:|---:|---:|---:|
| rfc | 0.0830 / 0.0840 | 0.2080 / 0.2080 | 1.7500 / 1.7085 | 13.4585 / 13.0625 |
| copy | 0.0830 / 0.0830 | 0.2080 / 0.2080 | 1.7500 / 1.7080 | 13.4170 / 13.0625 |
| cisco | 0.4580 / 0.4580 | 0.5830 / 0.5830 | 2.1455 / 2.1250 | 14.2085 / 14.0210 |
| rtci | 0.1660 / 0.1670 | 0.2705 / 0.2915 | 2.0000 / 1.9585 | 15.7295 / 14.8335 |
| sframe-rs-ring | 0.2080 / 0.2500 | 0.3750 / 0.3750 | 2.3545 / 2.5205 | 18.6040 / 19.3335 |
| sframe-rs-rustcrypto | 0.2500 / 0.2920 | 0.4580 / 0.5000 | 3.0830 / 3.2500 | 23.8330 / 24.4170 |
| signed | 8.8545 / 20.4375 | 9.3335 / 20.8545 | 15.7500 / 27.2500 | 63.3955 / 75.1460 |
<!-- /results -->

On this M4 Max run (recorded at ~5.0–6.5 system load average), both `rfc` and
`copy` led all 16 comparisons at p95 and p99. Tail percentiles remain sensitive
to macOS scheduling and background load: on the secondary M1 run, `rtci-sframe`
still led `rfc` at p99 on 128 KiB AES-256. A meaningful comparison for a game
should include the slower frames and the actual buffer layout.

## What was timed

- **rfc** uses `seal_in_place` and `open_in_place` on one reusable buffer with
  17 bytes of headroom. **copy** uses `seal_into` and `open_into` with separate
  input and output buffers, leaving inputs unmodified without headroom via
  single-pass out-of-place AWS-LC AEAD. Both include replay protection.
  Fleetwing uses AWS-LC through aws-lc-rs 1.20.0. The Rust allocator test
  counts no steady-state Rust allocations for either in-place or out-of-place
  calls. Native provider internals and caller buffers are outside that test.
- **cisco** uses the [C++ Context API](https://github.com/cisco/sframe/tree/6a37f061f4eda0c6594c91ecf99b5ff498c8c124)
  built with CMake Release, Apple Clang 21 and OpenSSL 3.6.4.
  **rtci** uses [rtci-sframe 1.1.0](https://docs.rs/rtci-sframe/1.1.0/)
  with AWS-LC and reusable vectors. **sframe-rs** uses
  [version 2.1.1](https://docs.rs/sframe/2.1.1/) with its view API
  and two different providers in separate executables. All peers use
  ordinary public APIs, without adding any external replay checks.
  The implementations differ in policy, buffer layout and key lookup.
- **signed** adds the binding, SHA-256 and Ed25519 to the in-place path.
  Each signature adds 64 bytes, equivalent to 25.6 kbit/s at 50 frames/s.
  This cost matters especially for audio.

The harness uses KID 291, a 32-byte fixture key per case, counter zero
onwards and 16 bytes of application metadata. Six trials cover every order
of the three executables. Within each executable the case order is fixed.
Each case has 500 warm-ups and 5,000 timed seal/open pairs. We report the
median of six nearest-rank quantiles in each direction. Each operation
includes clock overhead. Timing steps are about 42 ns. CPU load, power state
and scheduling were uncontrolled. Key setup, codec, transport and JS are
excluded. A faster provider or avoiding copies can change the ranking.

[All M4 quantiles](results/native.csv) · [336 trial rows](results/trials.csv) ·
[Build environment and source hashes](results/environment.json) ·
[Secondary M1 run under load](results/m1/native.csv) ·
[M1 trials](results/m1/trials.csv) · [M1 environment](results/m1/environment.json)

## Linux reproduction

[GitHub Actions run 50414511612](https://github.com/forgesworn/fleetwing/actions/runs/50414511612)
ran the harness at earlier revision `7b53c0662f61` on a hosted AMD EPYC 9V74
runner with Rust 1.100.1 and OpenSSL 3.0.13 (prior to the out-of-place
`seal_into`/`open_into` and hot-path optimisations). It had different
scheduling, compiler and CPU characteristics. This CI reproduction uses our
harness and carries no third-party endorsement. Later runs can differ. The
recorded files below remain pinned to that earlier run until a fresh Linux CI
artefact is captured.

<!-- linux -->
| Fleetwing path | Percentile | Faster | Tied | Slower |
|---|---|---:|---:|---:|
| rfc | p50 | 16 | 0 | 0 |
| rfc | p95 | 16 | 0 | 0 |
| rfc | p99 | 16 | 0 | 0 |
| copy | p50 | 12 | 0 | 4 |
| copy | p95 | 12 | 0 | 4 |
| copy | p99 | 12 | 0 | 4 |
<!-- /linux -->

[Linux quantiles](results/linux/native.csv) · [Linux trials](results/linux/trials.csv) ·
[Linux environment](results/linux/environment.json)

## Synthetic 60 fps browser trial

One sender encrypted 600 frames for ten dedicated workers on the same
M4 Max, in each of four modes. Every 120th frame was 128 KiB, the rest
16 KiB. This is approximately 8.32 Mbit/s of encoded payload. Each worker
checked every decrypted byte before acknowledgement. The table shows
milliseconds. All ten runs from the start of sealing to the last local
acknowledgement, including copies, scheduling and checks. A frame is late
if that acknowledgement misses its scheduled 16.67 ms deadline, including
any late start.

<!-- browser -->
Chromium 160.0.8195.19

| Mode | Seal p95 | One open p95 | All ten p95 | All ten p99 | Maximum | Late / 600 |
|---|---:|---:|---:|---:|---:|---:|
| Wasm standard | 1.020 | 1.035 | 4.175 | 4.920 | 12.640 | 0 |
| Wasm signed | 1.450 | 1.680 | 5.510 | 6.320 | 13.450 | 2 |
| Web Crypto standard | 0.120 | 0.160 | 1.260 | 2.645 | 3.310 | 0 |
| Web Crypto signed | 0.335 | 0.465 | 2.250 | 4.140 | 7.195 | 0 |
<!-- /browser -->

The M4 used the same Wasm build checked under Node on both machines
(176 KiB with `wasm-opt -O3`, SHA-256
`d741a0558e131dee7aa2c52dc9af247de547c50dff816280ebf42e96281f2a27`), recorded
under ~2.1 system load average.
The [M4 report](results/browser.json) and [earlier M1 report](results/m1/browser.json)
include one run per mode. Web Crypto is an ordered test fixture with fixed
KID 291 and limited counters. It lacks the production replay window and
general header parser. It is unsuitable for real calls. The Wasm binding
copies across the JS boundary (callers may also use `seal_into` and `open_into`
to write into reused `Uint8Array` buffers). These synthetic runs exclude
capture, encode, packet loss, WAN, relay, decode and display. A game needs an
end-to-end input-to-display trial on the intended devices and network.

## Reproduce

Use a quiet machine. See [prerequisites and conformance](testing.md).
The pinned Cisco archive is downloaded during the comparison. Benchmark
output stays in `target/` until deliberately recorded.

```sh
python3 scripts/compare.py
python3 scripts/evidence.py --fresh
scripts/web.sh
node scripts/browser.mjs
```

Run `ci/evidence` to check the saved inputs, rows, medians, rankings and
documentation offline. Hashes tie the recorded run to its sources. They
do not attest to the tester or establish that a measurement was honest.

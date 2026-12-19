# Fleetwing performance

**Apple M4 Max · macOS arm64 · 18 December 2026 · Rust 1.99.0**

The in-place implementation had the lowest median in all 16 comparisons
on this machine. With an extra copy on each operation it led in 12.
Cisco was faster than the copying path for both operations on 128 KiB
frames in both suites. The in-place path also lost some tail comparisons.
Tiny differences can fall within a clock tick. These are project measurements
on specific hardware. Independent replication is outstanding.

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
| rfc | p95 | 15 | 0 | 1 |
| rfc | p99 | 12 | 0 | 4 |
| copy | p50 | 12 | 0 | 4 |
| copy | p95 | 13 | 0 | 3 |
| copy | p99 | 13 | 0 | 3 |

### AES-128-GCM

| Median µs, seal / open | 80 B | 1,200 B | 16 KiB | 128 KiB |
|---|---:|---:|---:|---:|
| rfc | 0.1045 / 0.1250 | 0.2080 / 0.2080 | 1.5000 / 1.5000 | 11.3745 / 11.1665 |
| copy | 0.1250 / 0.1250 | 0.2080 / 0.2080 | 1.6665 / 1.6670 | 13.6245 / 12.5000 |
| cisco | 0.5000 / 0.5000 | 0.5830 / 0.5830 | 1.9375 / 1.9170 | 12.2910 / 12.1455 |
| rtci | 0.1670 / 0.1670 | 0.2500 / 0.2705 | 1.7085 / 1.7085 | 13.6460 / 12.8545 |
| sframe-rs-ring | 0.2080 / 0.2500 | 0.3750 / 0.4165 | 2.3540 / 2.5830 | 18.4170 / 19.2710 |
| sframe-rs-rustcrypto | 0.2080 / 0.2500 | 0.3750 / 0.4170 | 2.6665 / 2.8340 | 20.9585 / 21.5005 |
| signed | 9.0415 / 20.7710 | 9.5000 / 21.1665 | 15.7710 / 27.4580 | 63.6665 / 75.3745 |

### AES-256-GCM

| Median µs, seal / open | 80 B | 1,200 B | 16 KiB | 128 KiB |
|---|---:|---:|---:|---:|
| rfc | 0.0840 / 0.1250 | 0.2080 / 0.2085 | 1.7915 / 1.7500 | 13.6250 / 13.2915 |
| copy | 0.1250 / 0.1250 | 0.2295 / 0.2295 | 1.9375 / 1.9375 | 15.8125 / 14.6040 |
| cisco | 0.4580 / 0.4585 | 0.5830 / 0.5830 | 2.2080 / 2.1670 | 14.4380 / 14.2500 |
| rtci | 0.1665 / 0.1670 | 0.2705 / 0.2920 | 1.9795 / 1.9795 | 15.8750 / 14.9790 |
| sframe-rs-ring | 0.2080 / 0.2500 | 0.3750 / 0.3955 | 2.4165 / 2.5835 | 19.1250 / 19.8750 |
| sframe-rs-rustcrypto | 0.2705 / 0.3125 | 0.4590 / 0.5000 | 3.1045 / 3.3125 | 24.0835 / 24.6670 |
| signed | 9.0620 / 20.7915 | 9.5415 / 21.2500 | 16.0420 / 27.7290 | 65.8335 / 77.4790 |
<!-- /results -->

On the M4, rtci-sframe had lower p99 times on all four 16 KiB operations.
For AES-256 opening, the difference was 2.979 versus 4.4795 µs. Cisco led
at p95 on AES-256 sealing at 128 KiB. A meaningful comparison for a game
should include the slower frames and the actual buffer layout.

## What was timed

- **rfc** uses one reusable buffer with 17 bytes of headroom. **copy** adds
  a payload copy before sealing and a wire copy before opening. Both include
  replay protection. Fleetwing uses AWS-LC through aws-lc-rs 1.20.0.
  The Rust allocator test counts no steady-state Rust allocations. Native
  provider internals and caller buffers are outside that test.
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
ran the same harness from revision `7b53c0662f61` on a hosted AMD EPYC 9V74
runner with Rust 1.100.1 and OpenSSL 3.0.13. It had different scheduling,
compiler and CPU characteristics. This CI reproduction uses our harness
and carries no third-party endorsement. Later runs can differ. The recorded
files below remain pinned to this first run.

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
Chromium 151.0.7922.34

| Mode | Seal p95 | One open p95 | All ten p95 | All ten p99 | Maximum | Late / 600 |
|---|---:|---:|---:|---:|---:|---:|
| Wasm standard | 1.000 | 0.990 | 4.075 | 4.665 | 10.150 | 0 |
| Wasm signed | 1.445 | 1.455 | 4.905 | 5.790 | 13.510 | 1 |
| Web Crypto standard | 0.140 | 0.100 | 1.230 | 1.595 | 3.375 | 0 |
| Web Crypto signed | 0.380 | 0.490 | 2.465 | 3.070 | 4.970 | 0 |
<!-- /browser -->

The M4 used the same Wasm build checked under Node on both machines
(SHA-256 `8e900cea9a61384bfb0e40dac042b82ef6a5408a6db230dbf91113c0dd6db6ba`).
The [M4 report](results/browser.json) and [earlier M1 report](results/m1/browser.json)
include one run per mode. Web Crypto is an ordered test fixture with fixed
KID 291 and limited counters. It lacks the production replay window and
general header parser. It is unsuitable for real calls. The Wasm binding
copies across the JS boundary. These synthetic runs exclude capture,
encode, packet loss, WAN, relay, decode and display. A game needs an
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

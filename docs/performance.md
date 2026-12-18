# ForgeSworn SFrame performance

**18 December 2026 · Apple M1 · macOS arm64 · Rust 1.94.1**

The fastest native implementation depended on the size of the frame.
For small audio frames ForgeSworn spent about 0.125 µs per operation.
At 128 KiB Cisco's OpenSSL implementation had the lowest median. The
optional signature changes both the cost and the security property.

## Native measurements

Each cell gives median seal / open time in **microseconds**, AES-128-GCM.
Lower is faster. All implementations used the same 16 bytes of application
metadata, KID 291, key size, counter sequence and payload sizes.

| Implementation | 80 B | 1,200 B | 16 KiB | 128 KiB |
|---|---:|---:|---:|---:|
| ForgeSworn in place | 0.125 / 0.125 | 0.292 / 0.292 | 2.583 / 2.708 | 19.875 / 20.792 |
| ForgeSworn with copies | 0.125 / 0.125 | 0.292 / 0.333 | 2.833 / 2.958 | 22.000 / 21.709 |
| sframe-rs with ring | 0.291 / 0.333 | 0.458 / 0.542 | 2.916 / 3.333 | 23.125 / 25.125 |
| sframe-rs with RustCrypto | 0.292 / 0.375 | 0.584 / 0.708 | 4.625 / 4.958 | 34.417 / 35.500 |
| Cisco with OpenSSL | 0.791 / 0.750 | 0.916 / 0.916 | 2.791 / 2.750 | 17.166 / 16.917 |
| ForgeSworn signed draft | 13.708 / 37.583 | 14.958 / 39.750 | 23.000 / 47.167 | 87.958 / 112.791 |

The signed row adds Ed25519 signing, SHA-256 over the binding and full
ciphertext, and signature verification. Its extra bandwidth cost is
particularly relevant to small audio frames. At 50 frames/s the extra
64 bytes per frame add 25.6 kbit/s per stream.

**Tail latency** in microseconds for a 16 KiB frame, seal / open.

| Implementation | p95 | p99 |
|---|---:|---:|
| ForgeSworn in place | 2.667 / 2.792 | 2.750 / 2.916 |
| ForgeSworn with copies | 3.083 / 3.166 | 5.292 / 5.708 |
| sframe-rs with ring | 3.042 / 3.500 | 4.417 / 5.250 |
| sframe-rs with RustCrypto | 5.000 / 5.333 | 7.000 / 6.250 |
| Cisco with OpenSSL | 2.875 / 2.834 | 3.250 / 3.041 |
| ForgeSworn signed draft | 24.667 / 50.125 | 29.833 / 71.916 |

[Complete results](results/native.csv) include both GCM suites and all
three quantiles. [Individual trials](results/trials.csv) retain variability.

### Method

Three serial trials rotate executable order. Each case uses 500 warm-ups
and 5,000 timed frame pairs per trial. Report the median of three
nearest-rank percentiles. Each operation includes a monotonic clock
measurement. The clock advances in roughly 42 ns steps here. Small differences
of a tick are inconclusive. CPU scheduling, frequency and competing work
were uncontrolled. No key derivation, transport or codec time is included.

The native build used ring 0.17.14. The executable contained ARM AES and
GCM assembly kernels. No custom cryptographic assembly was added.
sframe-rs 2.1.1 used its public view API with reusable vectors and two
different providers. Cisco SFrame at
[6a37f06](https://github.com/cisco/sframe/tree/6a37f061f4eda0c6594c91ecf99b5ff498c8c124)
used the public Context API, CMake Release and OpenSSL 3.6.4.
The ForgeSworn copy row includes a full payload copy before seal and a
wire copy before open. The in-place path reserves headroom. ForgeSworn
checks its replay window in all rows. The peers were timed using their
ordinary decrypt paths without an extra replay validator.
An isolated allocation test observed no Rust heap activity in steady-state
native seal and open. That test excludes caller allocation and JS copies.

## Synthetic 60 fps browser trial

One headless Chromium 151.0.7922.34 instance ran a sender and ten dedicated
receiver workers on the same M1. Each trial sent 600 frames at scheduled
16.67 ms intervals, with a 128 KiB frame every 120 frames and 16 KiB
otherwise. That models about 8.32 Mbit/s of encoded payload. The sender
sealed once per frame and posted the same ciphertext to each worker.
Every worker verified every plaintext byte before acknowledging receipt.

Times below are **milliseconds**. All ten measures the interval from the
start of sealing to the final local acknowledgement, including copies,
worker scheduling and content checks. The late count uses the scheduled
deadline for each frame, including any late start.

| Mode | Seal p95 | One open p95 | All ten p95 | All ten p99 | Maximum | Late / 600 |
|---|---:|---:|---:|---:|---:|---:|
| Wasm standard | 0.295 | 0.715 | 2.895 | 5.725 | 19.275 | 1 |
| Wasm signed | 0.425 | 1.170 | 3.590 | 11.815 | 38.285 | 4 |
| Web Crypto standard | 0.105 | 0.115 | 0.855 | 1.845 | 32.640 | 2 |
| Web Crypto signed | 0.320 | 0.485 | 3.010 | 8.145 | 23.290 | 1 |

[Raw browser measurements](results/browser.json). All four trials completed
6,000 deliveries each. An [earlier Wasm trial](results/wasm-first.json)
with a different byte-check loop and worker dispatch had one standard
and five signed late frames. Each run includes startup effects. The
worker trial includes only five large frames per mode. Treat it as a short
feasibility check. The Web Crypto fixture has a fixed KID, ordered input
and a 16-bit test counter ceiling. The Wasm binding runs the full core.
The Web Crypto timings justify evaluating an accelerated browser backend
that preserves the full state machine and strict validation.

For a game broadcast, encrypt each complete encoded frame once per
quality layer. A relay can replicate the result. Any transcoding or
mixing must occur at an authorised endpoint. The 60 fps interval is a
cadence reference. A missed local deadline does not establish a dropped
display frame. These measurements include no game, capture, encoding,
network, decoding, audio synchronisation or presentation. A physical
end-to-end trial must measure those stages and their effect on gameplay.

## Reproduce

Run from the repository root. Use a quiet machine and record the toolchain,
CPU and operating system. The comparison fetches a pinned Cisco archive and
requires CMake, a C++17 compiler, OpenSSL 3, Python 3 and Cargo. It reuses
the worktree target directory. For the browser test make Playwright 1.62.1
and its Chromium binary available to Node, then use the Wasm prerequisites
in the [README](../README.md).

```sh
python3 scripts/compare.py
scripts/web.sh
node scripts/browser.mjs
```

New results land under `target/`. The recorded results remain unchanged.

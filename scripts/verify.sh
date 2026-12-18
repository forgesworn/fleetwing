#!/usr/bin/env bash
# Local checks after fetching the locked dependencies. No network fixtures.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo fmt --check
cargo clippy --locked --all-features --all-targets -- -D warnings
cargo test --locked
cargo test --locked --all-features --release
RUSTDOCFLAGS='-D warnings' cargo doc --locked --all-features --no-deps
node scripts/signed-vector.mjs
ci/evidence

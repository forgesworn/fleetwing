#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ -z "${CC_wasm32_unknown_unknown:-}" && -x /opt/homebrew/opt/llvm@21/bin/clang ]]; then
    export CC_wasm32_unknown_unknown=/opt/homebrew/opt/llvm@21/bin/clang
    export AR_wasm32_unknown_unknown=/opt/homebrew/opt/llvm@21/bin/llvm-ar
fi
cargo build --target wasm32-unknown-unknown --release --locked --features signed
wasm-bindgen --target web --out-dir target/web target/wasm32-unknown-unknown/release/forgesworn_sframe.wasm
node scripts/web.mjs

#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ -z "${CC_wasm32_unknown_unknown:-}" && -x /opt/homebrew/opt/llvm@21/bin/clang ]]; then
    export CC_wasm32_unknown_unknown=/opt/homebrew/opt/llvm@21/bin/clang
    export AR_wasm32_unknown_unknown=/opt/homebrew/opt/llvm@21/bin/llvm-ar
fi
cargo build --target wasm32-unknown-unknown --release --locked --features signed
wasm-bindgen --target web --out-dir target/web target/wasm32-unknown-unknown/release/forgesworn_sframe.wasm
if command -v wasm-opt >/dev/null 2>&1; then
    wasm-opt -O3 --enable-bulk-memory --enable-nontrapping-float-to-int \
        --enable-sign-ext --enable-mutable-globals \
        target/web/forgesworn_sframe_bg.wasm -o target/web/forgesworn_sframe_bg.wasm
fi
cp web/subtle.js web/subtle.d.ts target/web/
node scripts/web.mjs

#!/usr/bin/env bash
set -euo pipefail

# Builds the zero-dependency WebAssembly module for static site hosting.
# Requires: rustup target add wasm32-unknown-unknown

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

cargo build --offline --release --target wasm32-unknown-unknown -p vkp-wasm
cp target/wasm32-unknown-unknown/release/vkp_wasm.wasm web/vkp.wasm

echo "Built web/vkp.wasm ($(wc -c < web/vkp.wasm) bytes)"

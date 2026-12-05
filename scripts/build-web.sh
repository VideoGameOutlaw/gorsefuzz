#!/bin/sh
# Builds the WebAssembly module and assembles the static page in web/dist.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
target_dir=${CARGO_TARGET_DIR:-$root/target}
cargo build --manifest-path "$root/Cargo.toml" --lib --release --target wasm32-unknown-unknown
rm -rf "$root/web/dist"
mkdir -p "$root/web/dist"
cp "$root/web/index.html" "$root/web/style.css" "$root/web/app.js" "$root/web/dist/"
cp "$target_dir/wasm32-unknown-unknown/release/gorsefuzz.wasm" "$root/web/dist/gorsefuzz.wasm"
ls -l "$root/web/dist"

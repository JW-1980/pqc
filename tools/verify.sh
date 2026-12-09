#!/usr/bin/env bash
# Runs every local check of the Rust core. Usage: tools/verify.sh (from any directory).
set -euo pipefail
cd "$(dirname "$0")/.."

run() { echo "+ $*"; "$@"; }

run cargo fmt --all --check
run cargo clippy --workspace --all-targets --all-features -- -D warnings
run cargo test --workspace --all-features
run cargo build -p pqc --target wasm32-unknown-unknown --release
echo "verify.sh: all checks passed"

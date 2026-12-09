#!/usr/bin/env bash
# Runs every local check of the repository: the Rust core and WebAssembly binding, the
# TypeScript package and the PHP package. Usage: tools/verify.sh (from any directory).
#
# A failing check stops the script with a non-zero exit code. A part whose toolchain is
# missing is SKIPPED with a loud message; the script then ends with exit code 2 and
# "INCOMPLETE", never with "all checks passed".
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$(pwd)

SKIPPED=()
run() { echo "+ $*"; "$@"; }
section() { printf '\n=== %s ===\n' "$*"; }
skip() {
    printf '\n!!! SKIPPED: %s\n!!! (%s)\n' "$1" "$2" >&2
    SKIPPED+=("$1: $2")
}
have() { command -v "$1" >/dev/null 2>&1; }

# ---------------------------------------------------------------------------------------
section "Rust: format, lints, tests (workspace .cargo/config.toml flags, all features)"
run cargo fmt --all --check
run cargo clippy --workspace --all-targets --all-features -- -D warnings
if rustup target list --installed 2>/dev/null | grep -qx wasm32-unknown-unknown; then
    run cargo clippy -p pqc -p pqc-wasm --target wasm32-unknown-unknown -- -D warnings
else
    skip "clippy for wasm32-unknown-unknown" "rustup target wasm32-unknown-unknown not installed"
fi
run cargo test --workspace --all-features

section "Rust: default features only (no --all-features)"
run cargo build -p pqc
run cargo test --workspace

section "Rust: without the workspace --cfg flags (what a dependent gets by default)"
# A RUSTFLAGS variable replaces build.rustflags of .cargo/config.toml entirely (an empty
# value included). Separate target directory, so the main build cache is not invalidated.
# The vectors test also checks that pqc-v2.json regenerates byte for byte here.
# Touch the crate so cargo recompiles it and -vv prints its rustc command line even when the
# rest of the run is cached; rustflags apply to every crate alike, so that line proves whether
# the workspace --cfg flags were applied.
touch "$ROOT/crates/pqc/src/lib.rs"
noflags_out=$(RUSTFLAGS="" CARGO_TARGET_DIR="$ROOT/target/noflags" \
    cargo test -p pqc --all-features -vv 2>&1) || { echo "$noflags_out" | tail -40; exit 1; }
echo "$noflags_out" | grep -E '^test result:' || true
# The names of the workspace --cfg flags, read from .cargo/config.toml (e.g. aes_backend=).
ws_flags=$(grep -o '[a-z0-9_]*_backend=' "$ROOT/.cargo/config.toml" | sort -u)
pqc_lines=$(echo "$noflags_out" | grep -E 'Running `.*rustc .*--crate-name pqc ' || true)
fail=""
[ -n "$ws_flags" ] || fail="no --cfg flags found in .cargo/config.toml"
[ -n "$pqc_lines" ] || fail="${fail:+$fail; }no rustc command line for crate pqc in the no-flags run"
for f in $ws_flags; do
    if echo "$pqc_lines" | grep -qF -- "$f"; then fail="${fail:+$fail; }workspace flag $f was applied"; fi
done
if [ -n "$fail" ]; then
    echo "verify.sh: cannot confirm that the no-flags run ran without the workspace --cfg flags: $fail" >&2
    echo "workspace flags: $ws_flags" >&2
    echo "pqc rustc lines:" >&2; echo "${pqc_lines:-<none>}" >&2
    exit 1
fi
echo "no-flags run: rustc command line for pqc carries none of: $(echo $ws_flags)"

section "Rust: test builds use the shipped feature set of the crypto crates (review F2)"
# x-wing, curve25519-dalek, x25519-dalek, p256 and p521 are compiled but unused: hpke's "mlkem"
# feature pulls x-wing and its "nistp" feature all three NIST curves (docs/security.md).
CRYPTO='^(ml-kem|ml-dsa|module-lattice|hpke|kem|hkdf|hmac|aead|aes|aes-gcm|ghash|polyval|universal-hash|ctr|cipher|sha2|sha3|shake|turboshake|keccak|digest|p384|p256|p521|ecdsa|elliptic-curve|primeorder|primefield|crypto-bigint|rfc6979|sec1|der|signature|x-wing|curve25519-dalek|x25519-dalek|getrandom|rand_core|zeroize|hybrid-array|ctutils|cmov|subtle) v'
features() {
    cargo tree -p pqc -e "$1" --prefix none --format '{p}|{f}' |
        grep -v ' feature "' | grep -E "$CRYPTO" | sed 's/ (.*)//' | sort -u
}
normal=$(features normal,features)
withdev=$(features normal,dev,features)
if [ "$normal" != "$withdev" ]; then
    echo "verify.sh: feature sets differ between the shipped build and the test build:" >&2
    diff <(echo "$normal") <(echo "$withdev") >&2 || true
    exit 1
fi
echo "$normal" | grep -E '^ml-kem '
echo "feature sets identical for $(echo "$normal" | wc -l) crypto crates"

section "Rust: WebAssembly build and interop helper"
if rustup target list --installed 2>/dev/null | grep -qx wasm32-unknown-unknown; then
    run cargo build -p pqc --target wasm32-unknown-unknown --release
else
    skip "wasm32 build of pqc" "rustup target wasm32-unknown-unknown not installed"
fi
run cargo build -p pqc --example interop

section "Rust: minimum supported Rust version (rust-version in Cargo.toml)"
msrv=$(sed -n 's/^rust-version = "\(.*\)"/\1/p' Cargo.toml)
if rustup toolchain list 2>/dev/null | grep -q "^$msrv-"; then
    run env CARGO_TARGET_DIR="$ROOT/target/msrv" cargo "+$msrv" check -p pqc -p pqc-cli
else
    skip "MSRV check with Rust $msrv" "toolchain $msrv not installed (rustup toolchain install $msrv --profile minimal)"
fi

section "Rust: RustSec advisories"
if cargo audit --version >/dev/null 2>&1; then
    run cargo audit
else
    skip "cargo audit" "cargo-audit not installed (cargo install cargo-audit --locked)"
fi

# ---------------------------------------------------------------------------------------
section "TypeScript package (packages/js)"
pin=$(sed -n 's/^wasm-bindgen *= *{ *version *= *"=\([0-9.]*\)".*/\1/p' crates/pqc-wasm/Cargo.toml)
if ! have node || ! have npm; then
    skip "TypeScript package" "node/npm not found"
elif ! have wasm-bindgen || [ "$(wasm-bindgen --version)" != "wasm-bindgen $pin" ]; then
    skip "TypeScript package" "wasm-bindgen CLI $pin not found (cargo install wasm-bindgen-cli --version =$pin --locked)"
elif ! rustup target list --installed 2>/dev/null | grep -qx wasm32-unknown-unknown; then
    skip "TypeScript package" "rustup target wasm32-unknown-unknown not installed"
else
    run npm --prefix packages/js ci
    run npm --prefix packages/js run build
    run npm --prefix packages/js run typecheck
    run npm --prefix packages/js test
fi

# ---------------------------------------------------------------------------------------
section "PHP package (packages/php)"
if ! have php || ! have composer; then
    skip "PHP package" "php/composer not found"
elif ! php -r 'exit(extension_loaded("openssl") ? 0 : 1);'; then
    skip "PHP package" "ext-openssl not loaded"
else
    run composer --working-dir=packages/php install --prefer-source --no-interaction
    # --fail-on-skipped: the interop tests need the helper built above and must not be skipped.
    (cd packages/php && run vendor/bin/pint --test && run vendor/bin/phpunit --fail-on-skipped)
    php -r 'echo "PHP ", PHP_VERSION, ", ", OPENSSL_VERSION_TEXT, ", ext-sodium ", extension_loaded("sodium") ? "loaded" : "NOT loaded", PHP_EOL;'
    echo "note: the PHP package's ML-KEM-1024 and ML-DSA-87 are paragonie/pqcrypto_compat (pure PHP, unaudited; docs/security.md)"
    # Review L5-1/L5-2: the package must also work without ext-sodium and on other PHP and
    # OpenSSL versions. RuntimeTest covers the no-sodium wipe path by simulation in every run;
    # a real run without the extension needs another PHP. With PQC_PHP_DOCKER_IMAGES set (for
    # example "php:8.3-cli php:8.4-cli php:8.5-cli") the suite also runs in each official image,
    # with and without ext-sodium (the CI job "php" does the same).
    if [ -n "${PQC_PHP_DOCKER_IMAGES:-}" ]; then
        for image in $PQC_PHP_DOCKER_IMAGES; do
            for sodium in with without; do
                section "PHP package in $image, $sodium ext-sodium"
                run docker run --rm -v "$ROOT":/repo -w /repo/packages/php -e SODIUM="$sodium" "$image" \
                    sh -ec "$(cat "$ROOT/tools/php-in-docker.sh")"
            done
        done
    else
        echo "note: PQC_PHP_DOCKER_IMAGES not set: no run on another PHP or without ext-sodium here (CI job \"php\" runs PHP 8.3/8.4/8.5 x with/without ext-sodium)"
    fi
fi
echo "note: phpstan is not run by this script (it could not be installed in the development environment; see docs/status.md)"

# ---------------------------------------------------------------------------------------
echo
if [ ${#SKIPPED[@]} -gt 0 ]; then
    echo "verify.sh: INCOMPLETE: every check that ran passed, but ${#SKIPPED[@]} part(s) were skipped:" >&2
    printf '  - %s\n' "${SKIPPED[@]}" >&2
    exit 2
fi
echo "verify.sh: all checks passed"

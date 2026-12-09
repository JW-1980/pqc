#!/usr/bin/env node
// Reproducible build of @jw-1980/pqc:
//   1. cargo build -p pqc-wasm --target wasm32-unknown-unknown --release, with exactly the
//      portable-backend --cfg flags of the workspace's .cargo/config.toml;
//   2. wasm-bindgen --target web into packages/js/wasm/ (the CLI version must equal the
//      `wasm-bindgen` crate pinned in crates/pqc-wasm/Cargo.toml);
//   3. tsc into packages/js/dist/.
// Prerequisites: rustup target wasm32-unknown-unknown, the matching wasm-bindgen CLI
// (`cargo install wasm-bindgen-cli --version =<pin> --locked`), and `npm ci`.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const pkgDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const repoDir = resolve(pkgDir, '..', '..');
const wasmOut = join(pkgDir, 'wasm');

function fail(message) {
  console.error(`build: ${message}`);
  process.exit(1);
}

function run(command, args, options = {}) {
  console.log(`+ ${command} ${args.join(' ')}`);
  execFileSync(command, args, { stdio: 'inherit', ...options });
}

// --- the portable-backend flags, read from the workspace config (single source) -------
const config = readFileSync(join(repoDir, '.cargo', 'config.toml'), 'utf8');
const cfgs = [...config.matchAll(/"--cfg",\s*'([a-z0-9_]+="[a-z]+")'/g)].map((m) => m[1]);
const expected = [
  'curve25519_dalek_backend="serial"',
  'chacha20_backend="soft"',
  'poly1305_backend="soft"',
  'sha2_backend="soft"',
  'keccak_backend="soft"',
];
if (cfgs.length !== expected.length || !expected.every((c) => cfgs.includes(c))) {
  fail(`.cargo/config.toml does not hold exactly the five portable --cfg flags; found ${JSON.stringify(cfgs)}`);
}
// CARGO_ENCODED_RUSTFLAGS takes precedence over RUSTFLAGS and build.rustflags, so the
// build uses exactly these flags whatever the caller's environment holds.
const rustflags = cfgs.flatMap((c) => ['--cfg', c]).join('\x1f');
const env = { ...process.env, CARGO_ENCODED_RUSTFLAGS: rustflags };
delete env.RUSTFLAGS;

// --- wasm-bindgen CLI must match the pinned crate ---------------------------------------
const manifest = readFileSync(join(repoDir, 'crates', 'pqc-wasm', 'Cargo.toml'), 'utf8');
const pin = manifest.match(/^wasm-bindgen\s*=\s*\{\s*version\s*=\s*"=([0-9.]+)"/m)?.[1];
if (!pin) fail('cannot find the exact wasm-bindgen pin in crates/pqc-wasm/Cargo.toml');
let cli;
try {
  cli = execFileSync('wasm-bindgen', ['--version'], { encoding: 'utf8' }).trim();
} catch {
  fail(`wasm-bindgen CLI not found; install it with: cargo install wasm-bindgen-cli --version =${pin} --locked`);
}
if (cli !== `wasm-bindgen ${pin}`) {
  fail(`"${cli}" does not match the pinned crate ${pin}; install: cargo install wasm-bindgen-cli --version =${pin} --locked`);
}

// --- 1. cargo -------------------------------------------------------------------------
run('cargo', ['build', '--locked', '-p', 'pqc-wasm', '--target', 'wasm32-unknown-unknown', '--release'], {
  cwd: repoDir,
  env,
});
const targetDir = process.env.CARGO_TARGET_DIR ? resolve(repoDir, process.env.CARGO_TARGET_DIR) : join(repoDir, 'target');
const artefact = join(targetDir, 'wasm32-unknown-unknown', 'release', 'pqc_wasm.wasm');

// --- 2. wasm-bindgen ------------------------------------------------------------------
rmSync(wasmOut, { recursive: true, force: true });
mkdirSync(wasmOut, { recursive: true });
run('wasm-bindgen', ['--target', 'web', '--out-dir', wasmOut, '--out-name', 'pqc_wasm', artefact]);

// --- 3. TypeScript --------------------------------------------------------------------
rmSync(join(pkgDir, 'dist'), { recursive: true, force: true });
run(process.execPath, [join(pkgDir, 'node_modules', 'typescript', 'bin', 'tsc'), '-p', join(pkgDir, 'tsconfig.json')], {
  cwd: pkgDir,
});

const wasmFile = join(wasmOut, 'pqc_wasm_bg.wasm');
const sha256 = createHash('sha256').update(readFileSync(wasmFile)).digest('hex');
console.log(`build: ${wasmFile} ${statSync(wasmFile).size} bytes, sha256 ${sha256}`);

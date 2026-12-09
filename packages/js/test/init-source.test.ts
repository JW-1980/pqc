// Runs in its own process: init() with an explicit source instead of the default file URL
// (what a bundler or a custom loader passes), and a bad source.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import * as pqc from '../dist/index.js';

const wasmUrl = new URL('../wasm/pqc_wasm_bg.wasm', import.meta.url);

test('a bad source rejects, and init() can then be retried', async () => {
  await assert.rejects(pqc.init(new Uint8Array([0, 1, 2, 3])));
  assert.equal(pqc.isReady(), false);
});

test('init() with a compiled WebAssembly.Module', async () => {
  const module = await WebAssembly.compile(await readFile(wasmUrl));
  await pqc.init(module);
  assert.equal(pqc.isReady(), true);
  const { privateKey, publicKey } = pqc.kemGenerate();
  const sealed = pqc.seal(publicKey, 'a/b/v1', new Uint8Array(), new Uint8Array([7]));
  assert.deepEqual(pqc.open(privateKey, 'a/b/v1', new Uint8Array(), sealed), new Uint8Array([7]));
});

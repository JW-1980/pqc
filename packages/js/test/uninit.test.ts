// Runs in its own process (node --test isolates files): behaviour before init().
import assert from 'node:assert/strict';
import { test } from 'node:test';
import * as pqc from '../dist/index.js';

test('every operation before init() throws a plain Error, not a PqcError or a trap', async () => {
  assert.equal(pqc.isReady(), false);
  const calls: (() => unknown)[] = [
    () => pqc.kemGenerate(),
    () => pqc.kemPublicKey(new Uint8Array(32)),
    () => pqc.seal(new Uint8Array(1665), 'a/b/v1', new Uint8Array(), new Uint8Array()),
    () => pqc.open(new Uint8Array(32), 'a/b/v1', new Uint8Array(), new Uint8Array(1683)),
    () => pqc.sigGenerate(),
    () => pqc.sigPublicKey(new Uint8Array(114)),
    () => pqc.sign(new Uint8Array(114), 'a/b/v1', new Uint8Array()),
    () => pqc.verify(new Uint8Array(2725), 'a/b/v1', new Uint8Array(), new Uint8Array(4768)),
    () => pqc.keyId(new Uint8Array(1665)),
  ];
  for (const call of calls) {
    assert.throws(call, (e: unknown) => e instanceof Error && !(e instanceof pqc.PqcError) && /init\(\)/.test(e.message));
  }
  const p1 = pqc.init();
  const p2 = pqc.init();
  assert.equal(p1, p2, 'init() returns one shared promise');
  await p1;
  assert.equal(pqc.isReady(), true);
  assert.equal(pqc.kemGenerate().publicKey.length, 1665);
});


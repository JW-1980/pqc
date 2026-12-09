// Runs in its own process: a failing random generator must give RandomnessUnavailable,
// never a default or a trap (FD §7). Operations that need no randomness keep working.
import assert from 'node:assert/strict';
import { before, test } from 'node:test';
import * as pqc from '../dist/index.js';

const realCrypto = globalThis.crypto;
let calls = 0;

function failingCrypto(mode: 'throw' | 'missing'): void {
  const value =
    mode === 'throw'
      ? {
          getRandomValues(): never {
            calls++;
            throw new Error('generator failed');
          },
        }
      : {};
  Object.defineProperty(globalThis, 'crypto', { value, configurable: true, writable: true });
}

function restore(): void {
  Object.defineProperty(globalThis, 'crypto', { value: realCrypto, configurable: true, writable: true });
}

function expectUnavailable(fn: () => unknown, label: string): void {
  assert.throws(fn, (e: unknown) => e instanceof pqc.PqcError && e.code === 'RandomnessUnavailable', label);
}

before(() => pqc.init());

test('getRandomValues throws: every randomised operation fails with RandomnessUnavailable', () => {
  const kem = pqc.kemGenerate();
  const sig = pqc.sigGenerate();
  const sealed = pqc.seal(kem.publicKey, 'a/b/v1', new Uint8Array(), new Uint8Array([1]));
  const signature = pqc.sign(sig.privateKey, 'a/b/v1', new Uint8Array());
  failingCrypto('throw');
  try {
    expectUnavailable(() => pqc.kemGenerate(), 'kemGenerate');
    expectUnavailable(() => pqc.sigGenerate(), 'sigGenerate');
    expectUnavailable(() => pqc.seal(kem.publicKey, 'a/b/v1', new Uint8Array(), new Uint8Array([1])), 'seal');
    expectUnavailable(() => pqc.sign(sig.privateKey, 'a/b/v1', new Uint8Array()), 'sign');
    assert.ok(calls >= 4, 'the generator was really called');
    // Input checks still come first (vectors/README.md error order).
    assert.throws(() => pqc.seal(kem.publicKey, '', new Uint8Array(), new Uint8Array()), { name: 'InvalidPurpose' });
    // Deterministic operations need no randomness.
    assert.deepEqual(pqc.open(kem.privateKey, 'a/b/v1', new Uint8Array(), sealed), new Uint8Array([1]));
    pqc.verify(sig.publicKey, 'a/b/v1', new Uint8Array(), signature);
    assert.deepEqual(pqc.kemPublicKey(kem.privateKey), kem.publicKey);
  } finally {
    restore();
  }
});

test('crypto missing entirely: RandomnessUnavailable; works again once restored', () => {
  failingCrypto('missing');
  try {
    expectUnavailable(() => pqc.kemGenerate(), 'kemGenerate without crypto');
  } finally {
    restore();
  }
  assert.equal(pqc.kemGenerate().publicKey.length, 1216);
});

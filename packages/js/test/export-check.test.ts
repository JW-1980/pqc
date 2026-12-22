// Shared-secret export (suite 0x0004) and public-key checks through the package.
import assert from 'node:assert/strict';
import { before, test } from 'node:test';
import * as pqc from '../dist/index.js';

before(() => pqc.init());

const isErr = (name: string) => (e: unknown) => e instanceof pqc.PqcError && e.code === name;

test('export round trip and frame', () => {
  const { privateKey, publicKey } = pqc.kemGenerate();
  for (const len of [16, 32, 64]) {
    const { encapsulation, secret } = pqc.kemEncapsulateExport(publicKey, 'x/export/v1', len);
    assert.equal(encapsulation.length, pqc.EXPORT_ENCAPSULATION_LENGTH);
    assert.deepEqual([...encapsulation.subarray(0, 2)], [0x00, 0x04]);
    assert.deepEqual(pqc.kemDecapsulateExport(privateKey, 'x/export/v1', encapsulation, len), secret);
    assert.notDeepEqual(pqc.kemDecapsulateExport(privateKey, 'x/export/v2', encapsulation, len), secret);
  }
});

test('export length arguments that are not integers are InvalidLength', () => {
  const { publicKey, privateKey } = pqc.kemGenerate();
  for (const bad of [15, 65, 1.5, -1, Number.NaN, '32' as unknown as number]) {
    assert.throws(() => pqc.kemEncapsulateExport(publicKey, 'x/y/v1', bad), isErr('InvalidLength'));
    assert.throws(
      () => pqc.kemDecapsulateExport(privateKey, 'x/y/v1', new Uint8Array(1667), bad),
      isErr('InvalidLength'),
    );
  }
});

test('checks accept generated keys and refuse the other kind', () => {
  const kem = pqc.kemGenerate().publicKey;
  const sig = pqc.sigGenerate().publicKey;
  pqc.checkKemPublicKey(kem);
  pqc.checkSigPublicKey(sig);
  assert.throws(() => pqc.checkKemPublicKey(sig), isErr('InvalidKey'));
  assert.throws(() => pqc.checkSigPublicKey(kem), isErr('InvalidKey'));
  assert.throws(() => pqc.checkKemPublicKey('x' as unknown as Uint8Array), isErr('InvalidKey'));
  const swapped = new Uint8Array([...kem.subarray(1568), ...kem.subarray(0, 1568)]);
  assert.throws(() => pqc.checkKemPublicKey(swapped), isErr('InvalidKey'));
  // A P-384 part that is not a curve point (x = y = 0), and one with the compressed tag.
  const zero = kem.slice();
  zero.fill(0, 1569);
  assert.throws(() => pqc.checkKemPublicKey(zero), isErr('InvalidKey'));
  const compressedTag = kem.slice();
  compressedTag[1568] = 0x02;
  assert.throws(() => pqc.checkKemPublicKey(compressedTag), isErr('InvalidKey'));
  const sigZero = sig.slice();
  sigZero.fill(0, 2593);
  // (the P-521 point is 2592 + 133 bytes: tag at 2592, then x and y)
  assert.throws(() => pqc.checkSigPublicKey(sigZero), isErr('InvalidKey'));
});

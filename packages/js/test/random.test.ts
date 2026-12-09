// Group (b): round trips with fresh randomness. getrandom inside WebAssembly must really
// draw from crypto.getRandomValues at runtime, or these outputs would repeat.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { before, describe, test } from 'node:test';
import * as pqc from '../dist/index.js';
import { ascii, equal } from './helpers.ts';

const PURPOSE = 'pqc-js/test/v1';

describe('fresh randomness in WebAssembly', () => {
  before(() => pqc.init());

  test('kemGenerate: two key pairs differ; public key re-derives from the seed', () => {
    const a = pqc.kemGenerate();
    const b = pqc.kemGenerate();
    assert.ok(!equal(a.privateKey, b.privateKey));
    assert.ok(!equal(a.publicKey, b.publicKey));
    assert.ok(a.privateKey.some((x) => x !== 0), 'seed is not all zero');
    assert.deepEqual(pqc.kemPublicKey(a.privateKey), a.publicKey);
  });

  test('sigGenerate: two key pairs differ; public key re-derives from the private key', () => {
    const a = pqc.sigGenerate();
    const b = pqc.sigGenerate();
    assert.ok(!equal(a.privateKey, b.privateKey));
    assert.ok(!equal(a.publicKey, b.publicKey));
    assert.deepEqual(pqc.sigPublicKey(a.privateKey), a.publicKey);
  });

  test('seal: two seals of the same input differ, both open', () => {
    const { privateKey, publicKey } = pqc.kemGenerate();
    const aad = ascii('header');
    const plaintext = ascii('the same plaintext');
    const s1 = pqc.seal(publicKey, PURPOSE, aad, plaintext);
    const s2 = pqc.seal(publicKey, PURPOSE, aad, plaintext);
    assert.ok(!equal(s1, s2));
    assert.ok(!equal(s1.subarray(2, 1667), s2.subarray(2, 1667)), 'enc differs');
    assert.deepEqual(pqc.open(privateKey, PURPOSE, aad, s1), plaintext);
    assert.deepEqual(pqc.open(privateKey, PURPOSE, aad, s2), plaintext);
  });

  test('sign: two signatures of the same input differ (hedged ML-DSA and ECDSA), both verify', () => {
    const { privateKey, publicKey } = pqc.sigGenerate();
    const message = ascii('the same message');
    const g1 = pqc.sign(privateKey, PURPOSE, message);
    const g2 = pqc.sign(privateKey, PURPOSE, message);
    assert.ok(!equal(g1, g2));
    assert.ok(!equal(g1.subarray(2, 4629), g2.subarray(2, 4629)), 'ML-DSA half differs');
    assert.ok(!equal(g1.subarray(4629), g2.subarray(4629)), 'ECDSA half differs (RFC 6979 with random extra input)');
    pqc.verify(publicKey, PURPOSE, message, g1);
    pqc.verify(publicKey, PURPOSE, message, g2);
  });

  test('100 seals: all enc values distinct', () => {
    const { publicKey } = pqc.kemGenerate();
    const seen = new Set<string>();
    for (let n = 0; n < 100; n++) {
      seen.add(Buffer.from(pqc.seal(publicKey, PURPOSE, new Uint8Array(), new Uint8Array(1)).subarray(2, 1667)).toString('hex'));
    }
    assert.equal(seen.size, 100);
  });

  test('1 MiB round trip', () => {
    const { privateKey, publicKey } = pqc.kemGenerate();
    const big = new Uint8Array(1 << 20).map((_, i) => i & 0xff);
    const sealed = pqc.seal(publicKey, PURPOSE, new Uint8Array(), big);
    assert.equal(sealed.length, big.length + pqc.SEAL_OVERHEAD);
    assert.deepEqual(pqc.open(privateKey, PURPOSE, new Uint8Array(), sealed), big);
  });

  test('keyId equals SHA-256 of the public key (node:crypto)', () => {
    for (const key of [pqc.kemGenerate().publicKey, pqc.sigGenerate().publicKey]) {
      assert.deepEqual(pqc.keyId(key), new Uint8Array(createHash('sha256').update(key).digest()));
    }
  });
});

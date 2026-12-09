// Group (a): every case of vectors/pqc-v2.json through the package's public API.
import assert from 'node:assert/strict';
import { before, describe, test } from 'node:test';
import * as pqc from '../dist/index.js';
import { equal, hex, loadVectors, toHex, type VectorCase } from './helpers.ts';

const vectors = loadVectors();

function expectError(fn: () => unknown, name: string): void {
  assert.throws(fn, (error: unknown) => {
    assert.ok(error instanceof pqc.PqcError, `expected PqcError, got ${String(error)}`);
    assert.equal(error.name, name);
    assert.equal(error.code, name);
    return true;
  });
}

function seedFor(publicKeyHex: string): Uint8Array {
  const key = vectors.kem_keys.find((k) => k.public_key === publicKeyHex);
  assert.ok(key, 'seal success case uses a public key from kem_keys');
  return hex(key.seed);
}

function run(c: VectorCase): void {
  const i = c.inputs;
  const e = c.expected;
  const x = (name: string): Uint8Array => {
    const v = i[name];
    assert.notEqual(v, undefined, `input ${name}`);
    return hex(v!);
  };
  switch (c.op) {
    case 'kem_public_key':
      if (e.error) return expectError(() => pqc.kemPublicKey(x('seed')), e.error);
      return assert.equal(toHex(pqc.kemPublicKey(x('seed'))), e.output);
    case 'sig_public_key':
      if (e.error) return expectError(() => pqc.sigPublicKey(x('private_key')), e.error);
      return assert.equal(toHex(pqc.sigPublicKey(x('private_key'))), e.output);
    case 'key_id':
      if (e.error) return expectError(() => pqc.keyId(x('public_key')), e.error);
      return assert.equal(toHex(pqc.keyId(x('public_key'))), e.output);
    case 'open':
      if (e.error) return expectError(() => pqc.open(x('seed'), x('purpose'), x('aad'), x('sealed')), e.error);
      return assert.equal(toHex(pqc.open(x('seed'), x('purpose'), x('aad'), x('sealed'))), e.output);
    case 'verify':
      if (e.error) {
        return expectError(() => pqc.verify(x('public_key'), x('purpose'), x('message'), x('signature')), e.error);
      }
      assert.equal(e.valid, true);
      return pqc.verify(x('public_key'), x('purpose'), x('message'), x('signature'));
    case 'check_kem_public_key':
      if (e.error) return expectError(() => pqc.checkKemPublicKey(x('public_key')), e.error);
      assert.equal(e.valid, true);
      return pqc.checkKemPublicKey(x('public_key'));
    case 'check_sig_public_key':
      if (e.error) return expectError(() => pqc.checkSigPublicKey(x('public_key')), e.error);
      assert.equal(e.valid, true);
      return pqc.checkSigPublicKey(x('public_key'));
    case 'kem_decapsulate_export': {
      const len = Number(i.length);
      const call = () => pqc.kemDecapsulateExport(x('seed'), x('purpose'), x('encapsulation'), len);
      if (e.error) return expectError(call, e.error);
      return assert.equal(toHex(call()), e.output);
    }
    case 'kem_encapsulate_export': {
      // No deterministic encapsulation is exported: encapsulate afresh and decapsulate
      // with the matching seed from kem_keys (as for seal).
      const len = Number(i.length);
      const call = () => pqc.kemEncapsulateExport(x('public_key'), x('purpose'), len);
      if (e.error) return expectError(call, e.error);
      const out = e.output as unknown as { encapsulation: string; secret: string };
      const got = call();
      assert.equal(got.encapsulation.length, out.encapsulation.length / 2);
      assert.equal(got.secret.length, len);
      assert.notEqual(toHex(got.secret), out.secret, 'fresh randomness');
      const again = pqc.kemDecapsulateExport(seedFor(i.public_key!), x('purpose'), got.encapsulation, len);
      return assert.equal(toHex(again), toHex(got.secret));
    }
    case 'sign':
      assert.ok(e.error, 'sign has error cases only (hedged)');
      return expectError(() => pqc.sign(x('private_key'), x('purpose'), x('message')), e.error!);
    case 'seal': {
      // encap_seed is not usable here: no deterministic seal is exported (FD §3).
      if (e.error) return expectError(() => pqc.seal(x('public_key'), x('purpose'), x('aad'), x('plaintext')), e.error);
      const plaintext = x('plaintext');
      const expected = hex(e.output!);
      const sealed = pqc.seal(x('public_key'), x('purpose'), x('aad'), plaintext);
      assert.equal(sealed.length, expected.length, 'same length as the vector output');
      assert.deepEqual([...sealed.subarray(0, 2)], [0x00, 0x02]);
      assert.ok(!equal(sealed, expected), 'fresh randomness: differs from the vector output');
      const opened = pqc.open(seedFor(i.public_key!), x('purpose'), x('aad'), sealed);
      return assert.equal(toHex(opened), i.plaintext);
    }
    default:
      assert.fail(`unknown op ${c.op}`);
  }
}

describe('vectors/pqc-v2.json', () => {
  before(() => pqc.init());

  test('schema and size', () => {
    assert.equal(vectors.schema, 'pqc-vectors-v2');
    assert.equal(vectors.cases.length, 226);
  });

  for (const c of vectors.cases) {
    test(`${c.id} (${c.expected.error ?? 'ok'})`, () => run(c));
  }

  test('kem_keys: public key and key id from the seed', () => {
    for (const k of vectors.kem_keys) {
      assert.equal(toHex(pqc.kemPublicKey(hex(k.seed))), k.public_key);
      assert.equal(toHex(pqc.keyId(hex(k.public_key))), k.key_id);
    }
  });

  test('sig_keys: public key and key id from the private key', () => {
    for (const k of vectors.sig_keys) {
      assert.equal(toHex(pqc.sigPublicKey(hex(k.private_key))), k.public_key);
      assert.equal(toHex(pqc.keyId(hex(k.public_key))), k.key_id);
    }
  });

  test('signatures: every listed signature verifies; re-signing gives a new, valid signature', () => {
    for (const s of vectors.signatures) {
      pqc.verify(hex(s.public_key), hex(s.purpose), hex(s.message), hex(s.signature));
      const mine = pqc.sign(hex(s.private_key), hex(s.purpose), hex(s.message));
      pqc.verify(hex(s.public_key), hex(s.purpose), hex(s.message), mine);
      assert.notEqual(toHex(mine.subarray(2, 4629)), s.signature.slice(4, 2 * 4629), 'ML-DSA half is hedged');
      assert.notEqual(toHex(mine.subarray(4629)), s.signature.slice(2 * 4629), 'ECDSA half is hedged');
    }
  });
});

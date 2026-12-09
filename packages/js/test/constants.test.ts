import assert from 'node:assert/strict';
import { test } from 'node:test';
import * as pqc from '../dist/index.js';
import { loadRegistry, loadVectors } from './helpers.ts';

const registry = loadRegistry();
const suite = (id: string) => registry.suites.find((s: any) => s.id === id);
const num = (h: string) => Number.parseInt(h, 16);

test('registry schema and suite id length', () => {
  assert.equal(registry.schema, 'pqc-suites-v2');
  assert.equal(pqc.SUITE_ID_LENGTH, registry.suite_id_length);
});

test('built suites are exactly the exported suite ids', () => {
  const built = registry.suites.filter((s: any) => s.status === 'built');
  assert.deepEqual(
    built.map((s: any) => [s.operation, num(s.id)]).sort(),
    [
      ['export', pqc.EXPORT_SUITE_ID],
      ['seal', pqc.SEAL_SUITE_ID],
      ['sign', pqc.SIG_SUITE_ID],
    ].sort(),
  );
  const vectors = loadVectors();
  assert.equal(num(vectors.suites.seal), pqc.SEAL_SUITE_ID);
  assert.equal(num(vectors.suites.export), pqc.EXPORT_SUITE_ID);
  assert.equal(num(vectors.suites.sign), pqc.SIG_SUITE_ID);
});

test('retired suite ids', () => {
  const retired = registry.suites.filter((s: any) => s.status === 'retired');
  assert.deepEqual(retired.map((s: any) => num(s.id)).sort(), [...pqc.RETIRED_SUITE_IDS].sort());
  assert.deepEqual(
    loadVectors().retired_suites.map((h: string) => num(h)).sort(),
    [...pqc.RETIRED_SUITE_IDS].sort(),
  );
});

test('seal suite 0x0002 constants', () => {
  const s = suite('0x0002');
  assert.equal(num(s.components.hpke_kem.id), pqc.HPKE_KEM_ID);
  assert.equal(num(s.components.hpke_kdf.id), pqc.HPKE_KDF_ID);
  assert.equal(num(s.components.hpke_aead.id), pqc.HPKE_AEAD_ID);
  assert.equal(s.sizes.private_key, pqc.SEAL_PRIVATE_KEY_LENGTH);
  assert.equal(s.sizes.public_key, pqc.SEAL_PUBLIC_KEY_LENGTH);
  assert.equal(s.sizes.enc, pqc.SEAL_ENC_LENGTH);
  assert.equal(s.sizes.tag, pqc.SEAL_TAG_LENGTH);
  assert.equal(s.sizes.overhead, pqc.SEAL_OVERHEAD);
  assert.equal(pqc.SEAL_OVERHEAD, pqc.SUITE_ID_LENGTH + pqc.SEAL_ENC_LENGTH + pqc.SEAL_TAG_LENGTH);
});

test('export suite 0x0004 constants', () => {
  const s = suite('0x0004');
  assert.equal(num(s.components.hpke_aead.id), pqc.HPKE_EXPORT_ONLY_AEAD_ID);
  assert.equal(s.sizes.encapsulation, pqc.EXPORT_ENCAPSULATION_LENGTH);
  assert.equal(s.sizes.secret_min, pqc.EXPORT_MIN_LENGTH);
  assert.equal(s.sizes.secret_max, pqc.EXPORT_MAX_LENGTH);
});

test('signature suite 0x0103 constants', () => {
  const s = suite('0x0103');
  assert.equal(s.sizes.private_key, pqc.SIG_PRIVATE_KEY_LENGTH);
  assert.equal(s.sizes.public_key, pqc.SIG_PUBLIC_KEY_LENGTH);
  assert.equal(s.sizes.signature_min, pqc.SIG_SIGNATURE_MIN_LENGTH);
  assert.equal(s.sizes.signature_max, pqc.SIG_SIGNATURE_MAX_LENGTH);
  assert.equal(s.sizes.signature_mldsa87, pqc.MLDSA87_SIGNATURE_LENGTH);
  assert.equal(s.sizes.signature_ecdsa_min, pqc.ECDSA_SIGNATURE_MIN_LENGTH);
  assert.equal(s.sizes.signature_ecdsa_max, pqc.ECDSA_SIGNATURE_MAX_LENGTH);
  assert.equal(
    pqc.SIG_SIGNATURE_MAX_LENGTH,
    pqc.SUITE_ID_LENGTH + pqc.MLDSA87_SIGNATURE_LENGTH + pqc.ECDSA_SIGNATURE_MAX_LENGTH,
  );
  assert.equal(registry.key_id.length, pqc.KEY_ID_LENGTH);
  assert.equal(registry.key_id.hash, 'SHA-256');
});

test('constants match real output sizes', async () => {
  await pqc.init();
  const kem = pqc.kemGenerate();
  assert.equal(kem.privateKey.length, pqc.SEAL_PRIVATE_KEY_LENGTH);
  assert.equal(kem.publicKey.length, pqc.SEAL_PUBLIC_KEY_LENGTH);
  const sealed = pqc.seal(kem.publicKey, 'x/y/v1', new Uint8Array(), new Uint8Array(5));
  assert.equal(sealed.length, 5 + pqc.SEAL_OVERHEAD);
  assert.equal((sealed[0]! << 8) | sealed[1]!, pqc.SEAL_SUITE_ID);
  const sig = pqc.sigGenerate();
  assert.equal(sig.privateKey.length, pqc.SIG_PRIVATE_KEY_LENGTH);
  assert.equal(sig.publicKey.length, pqc.SIG_PUBLIC_KEY_LENGTH);
  const signature = pqc.sign(sig.privateKey, 'x/y/v1', new Uint8Array());
  assert.ok(signature.length >= pqc.SIG_SIGNATURE_MIN_LENGTH);
  assert.ok(signature.length <= pqc.SIG_SIGNATURE_MAX_LENGTH);
  assert.equal((signature[0]! << 8) | signature[1]!, pqc.SIG_SUITE_ID);
  assert.equal(pqc.keyId(kem.publicKey).length, pqc.KEY_ID_LENGTH);
});

test('error names are the core set of eight', () => {
  assert.deepEqual([...pqc.PQC_ERROR_NAMES].sort(), [
    'InvalidKey',
    'InvalidLength',
    'InvalidPurpose',
    'Malformed',
    'OpenFailed',
    'RandomnessUnavailable',
    'UnsupportedSuite',
    'VerifyFailed',
  ]);
});

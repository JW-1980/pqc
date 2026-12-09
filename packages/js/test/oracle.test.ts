// Group (c): cross-implementation checks against independent JavaScript code
// (@noble/post-quantum, @noble/curves, @noble/hashes, @noble/ciphers; test-only
// devDependencies). The oracle side never calls the package under test.
//
// * X-Wing: noble's `ml_kem768_x25519` is X-Wing (draft-connolly-cfrg-xwing-kem: SHAKE256
//   seed expansion, SHA3-256 combiner with the label `\.//^\`).
// * HPKE (RFC 9180 base mode, single shot): a key schedule written here from the RFC with
//   noble HKDF-SHA256 and ChaCha20-Poly1305; the X-Wing shared secret is the HPKE
//   shared secret (X-Wing is used as an HPKE KEM directly).
// * Composite signature (RFC 10073 MLDSA65-Ed25519-SHA512): M' built here from FD §4.2,
//   noble ML-DSA-65 with the label as FIPS 204 context, noble Ed25519 with zip215: false
//   (canonical encodings, small-order A rejected, but the COFACTORED equation and no
//   small-order-R check). Both halves must verify. Because noble's Ed25519 rule is not the
//   core's (ed25519-dalek verify_strict, cofactorless, small-order R rejected), the
//   `verify/ed-*` strictness vectors are compared with a pinned list of the cases where the
//   two rules differ (NOBLE_COFACTORED_ACCEPTS), not with the core's answer.
import assert from 'node:assert/strict';
import { before, describe, test } from 'node:test';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { expand, extract } from '@noble/hashes/hkdf.js';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { randomBytes } from 'node:crypto';
import * as pqc from '../dist/index.js';
import { ascii, concat, equal, flipBit, hex, loadVectors, toHex } from './helpers.ts';

const vectors = loadVectors();
const PURPOSE = ascii('pqc-js/oracle/v1');

// ---------------------------------------------------------------- HPKE oracle (RFC 9180)
const HPKE_SUITE = concat(ascii('HPKE'), new Uint8Array([0x64, 0x7a, 0x00, 0x01, 0x00, 0x03]));
const i2osp2 = (n: number) => new Uint8Array([n >> 8, n & 0xff]);
const labeledExtract = (salt: Uint8Array, label: string, ikm: Uint8Array) =>
  extract(sha256, concat(ascii('HPKE-v1'), HPKE_SUITE, ascii(label), ikm), salt);
const labeledExpand = (prk: Uint8Array, label: string, info: Uint8Array, length: number) =>
  expand(sha256, prk, concat(i2osp2(length), ascii('HPKE-v1'), HPKE_SUITE, ascii(label), info), length);

function keySchedule(sharedSecret: Uint8Array, info: Uint8Array): { key: Uint8Array; nonce: Uint8Array } {
  const empty = new Uint8Array();
  const pskIdHash = labeledExtract(empty, 'psk_id_hash', empty);
  const infoHash = labeledExtract(empty, 'info_hash', info);
  const context = concat(new Uint8Array([0x00]), pskIdHash, infoHash); // mode_base
  const secret = labeledExtract(sharedSecret, 'secret', empty);
  return { key: labeledExpand(secret, 'key', context, 32), nonce: labeledExpand(secret, 'base_nonce', context, 12) };
}

/** FD §4.1: HPKE aad = suite id || len(purpose) || purpose || aad. */
const hpkeAad = (purpose: Uint8Array, aad: Uint8Array) =>
  concat(new Uint8Array([0x00, 0x01, purpose.length]), purpose, aad);

function oracleSealWith(sharedSecret: Uint8Array, enc: Uint8Array, purpose: Uint8Array, aad: Uint8Array, pt: Uint8Array) {
  const { key, nonce } = keySchedule(sharedSecret, purpose);
  const ct = chacha20poly1305(key, nonce, hpkeAad(purpose, aad)).encrypt(pt);
  return concat(new Uint8Array([0x00, 0x01]), enc, ct);
}

function oracleOpen(seed: Uint8Array, purpose: Uint8Array, aad: Uint8Array, sealed: Uint8Array): Uint8Array {
  assert.deepEqual([...sealed.subarray(0, 2)], [0x00, 0x01]);
  const enc = sealed.subarray(2, 1122);
  const { secretKey } = xwing.keygen(seed);
  const sharedSecret = xwing.decapsulate(enc, secretKey);
  const { key, nonce } = keySchedule(sharedSecret, purpose);
  return chacha20poly1305(key, nonce, hpkeAad(purpose, aad)).decrypt(sealed.subarray(1122));
}

// ------------------------------------------------- composite signature oracle (RFC 10073)
const PREFIX = ascii('CompositeAlgorithmSignatures2025');
const LABEL = ascii('COMPSIG-MLDSA65-Ed25519-SHA512');
const messageRepresentative = (purpose: Uint8Array, message: Uint8Array) =>
  concat(PREFIX, LABEL, new Uint8Array([purpose.length]), purpose, sha512(message));

function oracleVerify(publicKey: Uint8Array, purpose: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  if (publicKey.length !== 1984 || signature.length !== 3375) return false;
  if (signature[0] !== 0x01 || signature[1] !== 0x01) return false;
  const mPrime = messageRepresentative(purpose, message);
  const mldsaOk = ml_dsa65.verify(signature.subarray(2, 3311), mPrime, publicKey.subarray(0, 1952), { context: LABEL });
  let edOk = false;
  try {
    edOk = ed25519.verify(signature.subarray(3311), mPrime, publicKey.subarray(1952), { zip215: false });
  } catch {
    edOk = false;
  }
  return mldsaOk && edOk;
}

function oracleKeys(privateKey: Uint8Array) {
  const ml = ml_dsa65.keygen(privateKey.subarray(0, 32));
  const edSeed = privateKey.subarray(32, 64);
  return { ml, edSeed, publicKey: concat(ml.publicKey, ed25519.getPublicKey(edSeed)) };
}

function oracleSign(privateKey: Uint8Array, purpose: Uint8Array, message: Uint8Array): Uint8Array {
  const { ml, edSeed } = oracleKeys(privateKey);
  const mPrime = messageRepresentative(purpose, message);
  return concat(
    new Uint8Array([0x01, 0x01]),
    ml_dsa65.sign(mPrime, ml.secretKey, { context: LABEL }),
    ed25519.sign(mPrime, edSeed),
  );
}

describe('cross-implementation: X-Wing and HPKE', () => {
  before(() => pqc.init());

  test('noble X-Wing derives the same public key from a seed (vector seeds and 20 fresh seeds)', () => {
    for (const k of vectors.kem_keys) {
      assert.equal(toHex(xwing.keygen(hex(k.seed)).publicKey), k.public_key);
      assert.equal(toHex(pqc.kemPublicKey(hex(k.seed))), k.public_key);
    }
    for (let n = 0; n < 20; n++) {
      const seed = new Uint8Array(randomBytes(32));
      assert.deepEqual(pqc.kemPublicKey(seed), xwing.keygen(seed).publicKey);
    }
    const generated = pqc.kemGenerate();
    assert.deepEqual(xwing.keygen(generated.privateKey).publicKey, generated.publicKey);
  });

  test('vector seal cases reproduced byte for byte by noble X-Wing (eseed) + the HPKE oracle', () => {
    const cases = vectors.cases.filter((c) => c.op === 'seal' && c.expected.output);
    assert.equal(cases.length, 5);
    for (const c of cases) {
      const i = c.inputs;
      const { cipherText, sharedSecret } = xwing.encapsulate(hex(i.public_key!), hex(i.encap_seed!));
      const expected = hex(c.expected.output!);
      assert.equal(toHex(cipherText), toHex(expected.subarray(2, 1122)), `${c.id}: enc`);
      const sealed = oracleSealWith(sharedSecret, cipherText, hex(i.purpose!), hex(i.aad!), hex(i.plaintext!));
      assert.equal(toHex(sealed), c.expected.output, `${c.id}: whole sealed message`);
    }
  });

  test('a message sealed by the WebAssembly core opens in the oracle; tampering is detected by the oracle', () => {
    const { privateKey, publicKey } = pqc.kemGenerate();
    for (const [aad, pt] of [
      [new Uint8Array(), new Uint8Array()],
      [ascii('header'), ascii('hello from wasm')],
      [new Uint8Array(randomBytes(100)), new Uint8Array(randomBytes(5000))],
    ] as const) {
      const sealed = pqc.seal(publicKey, PURPOSE, aad, pt);
      assert.deepEqual(oracleOpen(privateKey, PURPOSE, aad, sealed), pt);
      assert.throws(() => oracleOpen(privateKey, ascii('pqc-js/oracle/v2'), aad, sealed));
      assert.throws(() => oracleOpen(privateKey, PURPOSE, concat(aad, new Uint8Array([0])), sealed));
      assert.throws(() => oracleOpen(privateKey, PURPOSE, aad, flipBit(sealed, sealed.length - 1)));
    }
  });

  test('noble encapsulates to a core public key, the oracle seals, the WebAssembly core opens', () => {
    const { privateKey, publicKey } = pqc.kemGenerate();
    const aad = ascii('aad from the oracle');
    const pt = ascii('hello from noble');
    for (let n = 0; n < 3; n++) {
      const { cipherText, sharedSecret } = xwing.encapsulate(publicKey);
      const sealed = oracleSealWith(sharedSecret, cipherText, PURPOSE, aad, pt);
      assert.deepEqual(pqc.open(privateKey, PURPOSE, aad, sealed), pt);
      assert.throws(() => pqc.open(privateKey, PURPOSE, new Uint8Array(), sealed), pqc.PqcError);
    }
    // Shared-secret agreement: noble decapsulation of noble's own ciphertext with the
    // core's seed gives noble's shared secret (the seed format is the same).
    const { cipherText, sharedSecret } = xwing.encapsulate(publicKey);
    assert.deepEqual(xwing.decapsulate(cipherText, xwing.keygen(privateKey).secretKey), sharedSecret);
  });
});

/**
 * Strictness vectors that noble's Ed25519 (zip215: false: cofactored equation, small-order R
 * allowed) accepts although the core, the WebAssembly package and PHP/libsodium reject
 * them. This is the oracle's rule, not a defect of the package; it is pinned so that a
 * change on either side is noticed. (Expected answers: vectors/pqc-v1.json.)
 */
const NOBLE_COFACTORED_ACCEPTS = [
  'verify/ed-r-plus-torsion',
  'verify/ed-mixed-order-key',
  'verify/ed-identity-r',
  'verify/ed-small-order-r',
];

describe('cross-implementation: composite ML-DSA-65 + Ed25519', () => {
  before(() => pqc.init());

  test('noble derives the same composite public key from a private key', () => {
    for (const k of vectors.sig_keys) {
      assert.equal(toHex(oracleKeys(hex(k.private_key)).publicKey), k.public_key);
    }
    const generated = pqc.sigGenerate();
    assert.deepEqual(oracleKeys(generated.privateKey).publicKey, generated.publicKey);
  });

  test('the oracle accepts the signatures of the vector file and the verify success cases', () => {
    for (const s of vectors.signatures) {
      assert.ok(oracleVerify(hex(s.public_key), hex(s.purpose), hex(s.message), hex(s.signature)), s.id);
    }
    const noble = new Set<string>();
    for (const c of vectors.cases.filter((x) => x.op === 'verify')) {
      const i = c.inputs;
      const result = oracleVerify(hex(i.public_key!), hex(i.purpose!), hex(i.message!), hex(i.signature!));
      if (NOBLE_COFACTORED_ACCEPTS.includes(c.id)) {
        assert.equal(result, true, `${c.id}: noble's cofactored Ed25519 accepts`);
        noble.add(c.id);
        continue;
      }
      assert.equal(result, c.expected.valid === true, `${c.id}: oracle agrees with the expected outcome`);
    }
    assert.equal(noble.size, NOBLE_COFACTORED_ACCEPTS.length);
  });

  test('a signature made by the WebAssembly core verifies in the oracle; tampered ones do not', () => {
    const { privateKey, publicKey } = pqc.sigGenerate();
    for (const message of [new Uint8Array(), ascii('message'), new Uint8Array(randomBytes(4096))]) {
      const signature = pqc.sign(privateKey, PURPOSE, message);
      assert.ok(oracleVerify(publicKey, PURPOSE, message, signature), 'accepts');
      assert.ok(!oracleVerify(publicKey, PURPOSE, message, flipBit(signature, 100)), 'ML-DSA half tampered');
      assert.ok(!oracleVerify(publicKey, PURPOSE, message, flipBit(signature, 3340)), 'Ed25519 half tampered');
      assert.ok(!oracleVerify(publicKey, ascii('pqc-js/oracle/v2'), message, signature), 'other purpose');
      assert.ok(!oracleVerify(publicKey, PURPOSE, concat(message, new Uint8Array([1])), signature), 'other message');
      // One valid half plus a half from another signature, both orders.
      const other = pqc.sign(privateKey, PURPOSE, ascii('other'));
      assert.ok(!oracleVerify(publicKey, PURPOSE, message, concat(signature.subarray(0, 3311), other.subarray(3311))));
      assert.ok(!oracleVerify(publicKey, PURPOSE, message, concat(other.subarray(0, 3311), signature.subarray(3311))));
    }
  });

  test('a signature made by the oracle (noble) verifies in the WebAssembly core; its Ed25519 half equals the core\'s', () => {
    const { privateKey, publicKey } = pqc.sigGenerate();
    const message = ascii('signed by noble');
    const signature = oracleSign(privateKey, PURPOSE, message);
    assert.equal(signature.length, pqc.SIG_SIGNATURE_LENGTH);
    pqc.verify(publicKey, PURPOSE, message, signature);
    assert.throws(() => pqc.verify(publicKey, PURPOSE, message, flipBit(signature, 50)), pqc.PqcError);
    const core = pqc.sign(privateKey, PURPOSE, message);
    assert.ok(equal(core.subarray(3311), signature.subarray(3311)), 'deterministic Ed25519 halves agree');
  });
});

// Group (c): cross-implementation checks against independent JavaScript code
// (@noble/post-quantum, @noble/curves, @noble/hashes, @noble/ciphers; test-only
// devDependencies). The oracle side never calls the package under test.
//
// * MLKEM1024-P384: noble's `ml_kem1024_p384` (draft-irtf-cfrg-concrete-hybrid-kems:
//   SHAKE256 seed expansion to 64 + 48 bytes, SHA3-256 combiner
//   ss_PQ || ss_T || ct_T || ek_T || "MLKEM1024-P384").
// * HPKE (RFC 9180 base mode, single shot): a key schedule written here from the RFC with
//   noble HKDF-SHA384 and AES-256-GCM; the hybrid shared secret is the HPKE shared secret.
// * Composite signature (RFC 10073 MLDSA87-ECDSA-P521-SHA512): M' built here from FD §4.2,
//   noble ML-DSA-87 with the label as FIPS 204 context, noble ECDSA P-521 over SHA-512(M')
//   with DER signatures and high S allowed (lowS: false), as the core verifies. noble's DER
//   reader is not the core's strict parser: the `verify/ecdsa-*` strictness vectors where the
//   two differ are pinned in NOBLE_DER_DIFFERS, not compared with the core's answer.
import assert from 'node:assert/strict';
import { before, describe, test } from 'node:test';
import { ml_kem1024_p384 as hybrid } from '@noble/post-quantum/hybrid.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { p384, p521 } from '@noble/curves/nist.js';
import { sha384, sha512 } from '@noble/hashes/sha2.js';
import { expand, extract } from '@noble/hashes/hkdf.js';
import { gcm } from '@noble/ciphers/aes.js';
import { randomBytes } from 'node:crypto';
import * as pqc from '../dist/index.js';
import { readFileSync } from 'node:fs';
import { ascii, concat, flipBit, hex, loadVectors, repoRoot, toHex } from './helpers.ts';

const vectors = loadVectors();
const PURPOSE = ascii('pqc-js/oracle/v1');
const ENC_END = 2 + 1665;

// ---------------------------------------------------------------- HPKE oracle (RFC 9180)
const HPKE_SUITE = concat(ascii('HPKE'), new Uint8Array([0x00, 0x51, 0x00, 0x02, 0x00, 0x02]));
const i2osp2 = (n: number) => new Uint8Array([n >> 8, n & 0xff]);
const labeledExtract = (salt: Uint8Array, label: string, ikm: Uint8Array) =>
  extract(sha384, concat(ascii('HPKE-v1'), HPKE_SUITE, ascii(label), ikm), salt);
const labeledExpand = (prk: Uint8Array, label: string, info: Uint8Array, length: number) =>
  expand(sha384, prk, concat(i2osp2(length), ascii('HPKE-v1'), HPKE_SUITE, ascii(label), info), length);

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
  concat(new Uint8Array([0x00, 0x02, purpose.length]), purpose, aad);

function oracleSealWith(sharedSecret: Uint8Array, enc: Uint8Array, purpose: Uint8Array, aad: Uint8Array, pt: Uint8Array) {
  const { key, nonce } = keySchedule(sharedSecret, purpose);
  const ct = gcm(key, nonce, hpkeAad(purpose, aad)).encrypt(pt);
  return concat(new Uint8Array([0x00, 0x02]), enc, ct);
}

function oracleOpen(seed: Uint8Array, purpose: Uint8Array, aad: Uint8Array, sealed: Uint8Array): Uint8Array {
  assert.deepEqual([...sealed.subarray(0, 2)], [0x00, 0x02]);
  const enc = sealed.subarray(2, ENC_END);
  const { secretKey } = hybrid.keygen(seed);
  const sharedSecret = hybrid.decapsulate(enc, secretKey);
  const { key, nonce } = keySchedule(sharedSecret, purpose);
  return gcm(key, nonce, hpkeAad(purpose, aad)).decrypt(sealed.subarray(ENC_END));
}

// ------------------------------------------------- composite signature oracle (RFC 10073)
const PREFIX = ascii('CompositeAlgorithmSignatures2025');
const LABEL = ascii('COMPSIG-MLDSA87-ECDSA-P521-SHA512');
const ML_PK = 2592;
const ML_SIG_END = 2 + 4627;
const messageRepresentative = (purpose: Uint8Array, message: Uint8Array) =>
  concat(PREFIX, LABEL, new Uint8Array([purpose.length]), purpose, sha512(message));

function oracleVerify(publicKey: Uint8Array, purpose: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  if (publicKey.length !== 2725 || signature.length < 4637 || signature.length > 4768) return false;
  if (signature[0] !== 0x01 || signature[1] !== 0x04) return false;
  const mPrime = messageRepresentative(purpose, message);
  let mldsaOk = false;
  let ecOk = false;
  try {
    mldsaOk = ml_dsa87.verify(signature.subarray(2, ML_SIG_END), mPrime, publicKey.subarray(0, ML_PK), { context: LABEL });
  } catch {
    mldsaOk = false;
  }
  try {
    const ecKey = publicKey.subarray(ML_PK);
    // The core accepts only the uncompressed SEC1 form (noble also takes 0x02/0x03).
    ecOk =
      ecKey[0] === 0x04 &&
      p521.verify(signature.subarray(ML_SIG_END), mPrime, ecKey, { format: 'der', lowS: false, prehash: true });
  } catch {
    ecOk = false;
  }
  return mldsaOk && ecOk;
}

/** The P-521 scalar of a 114-byte private key: ML-DSA-87 seed (32) || ECPrivateKey DER (82). */
const ecScalar = (privateKey: Uint8Array) => privateKey.subarray(32 + 7, 32 + 7 + 66);

function oracleKeys(privateKey: Uint8Array) {
  const ml = ml_dsa87.keygen(privateKey.subarray(0, 32));
  const scalar = ecScalar(privateKey);
  return { ml, scalar, publicKey: concat(ml.publicKey, p521.getPublicKey(scalar, false)) };
}

function oracleSign(privateKey: Uint8Array, purpose: Uint8Array, message: Uint8Array): Uint8Array {
  const { ml, scalar } = oracleKeys(privateKey);
  const mPrime = messageRepresentative(purpose, message);
  return concat(
    new Uint8Array([0x01, 0x04]),
    ml_dsa87.sign(mPrime, ml.secretKey, { context: LABEL }),
    p521.sign(mPrime, scalar, { format: 'der', lowS: true, prehash: true }),
  );
}

describe('cross-implementation: MLKEM1024-P384 and HPKE', () => {
  before(() => pqc.init());

  test('draft-ietf-hpke-pq-05 Appendix A.6: package key derivation, noble KEM and the HPKE oracle', () => {
    const a6 = JSON.parse(readFileSync(`${repoRoot}vectors/third-party/hpke-pq/hpke-pq-05-a6.json`, 'utf8'));
    assert.equal(a6.kem_id, 0x51);
    assert.equal(toHex(pqc.kemPublicKey(hex(a6.skRm))), a6.pkRm, 'package: skRm -> pkRm');
    assert.equal(toHex(hybrid.keygen(hex(a6.skRm)).publicKey), a6.pkRm, 'noble: skRm -> pkRm');
    const { cipherText, sharedSecret } = hybrid.encapsulate(hex(a6.pkRm), hex(a6.ikmE));
    assert.equal(toHex(cipherText), a6.enc, 'noble: enc from ikmE (32 bytes ML-KEM m, then 48 bytes P-384)');
    assert.equal(toHex(sharedSecret), a6.shared_secret, 'noble: shared secret');
    assert.equal(toHex(hybrid.decapsulate(hex(a6.enc), hybrid.keygen(hex(a6.skRm)).secretKey)), a6.shared_secret);
    const { key, nonce } = keySchedule(hex(a6.shared_secret), hex(a6.info));
    assert.equal(toHex(key), a6.key);
    assert.equal(toHex(nonce), a6.base_nonce);
    assert.equal(a6.encryptions.length, 10);
    for (const e of a6.encryptions) {
      assert.equal(toHex(gcm(key, hex(e.nonce), hex(e.aad)).decrypt(hex(e.ct))), e.pt, `encryption ${e.sequence_number}`);
    }
  });

  test('noble MLKEM1024-P384 derives the same public key from a seed (vector seeds and 20 fresh seeds)', () => {
    for (const k of vectors.kem_keys) {
      assert.equal(toHex(hybrid.keygen(hex(k.seed)).publicKey), k.public_key);
      assert.equal(toHex(pqc.kemPublicKey(hex(k.seed))), k.public_key);
    }
    for (let n = 0; n < 20; n++) {
      const seed = new Uint8Array(randomBytes(32));
      assert.deepEqual(pqc.kemPublicKey(seed), hybrid.keygen(seed).publicKey);
    }
    const generated = pqc.kemGenerate();
    assert.deepEqual(hybrid.keygen(generated.privateKey).publicKey, generated.publicKey);
  });

  test('vector seal cases reproduced byte for byte by noble MLKEM1024-P384 (eseed) + the HPKE oracle', () => {
    const cases = vectors.cases.filter((c) => c.op === 'seal' && c.expected.output);
    assert.equal(cases.length, 5);
    for (const c of cases) {
      const i = c.inputs;
      const { cipherText, sharedSecret } = hybrid.encapsulate(hex(i.public_key!), hex(i.encap_seed!));
      const expected = hex(c.expected.output!);
      assert.equal(toHex(cipherText), toHex(expected.subarray(2, ENC_END)), `${c.id}: enc`);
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
      const { cipherText, sharedSecret } = hybrid.encapsulate(publicKey);
      const sealed = oracleSealWith(sharedSecret, cipherText, PURPOSE, aad, pt);
      assert.deepEqual(pqc.open(privateKey, PURPOSE, aad, sealed), pt);
      assert.throws(() => pqc.open(privateKey, PURPOSE, new Uint8Array(), sealed), pqc.PqcError);
    }
    // Shared-secret agreement: noble decapsulation of noble's own ciphertext with the
    // core's seed gives noble's shared secret (the seed format is the same).
    const { cipherText, sharedSecret } = hybrid.encapsulate(publicKey);
    assert.deepEqual(hybrid.decapsulate(cipherText, hybrid.keygen(privateKey).secretKey), sharedSecret);
  });
});

/**
 * Strictness vectors where noble's ECDSA DER reader answers differently from the core's
 * strict parser. Pinned so that a change on either side is noticed. Empty: on 2026-12-09
 * noble 2.5.0 agreed with the core on every `verify/ecdsa-*` case of vectors/pqc-v2.json.
 */
const NOBLE_DER_DIFFERS: string[] = [];

describe('cross-implementation: composite ML-DSA-87 + ECDSA P-521', () => {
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
      if (NOBLE_DER_DIFFERS.includes(c.id)) {
        assert.equal(result, c.expected.valid !== true, `${c.id}: noble's DER reader differs`);
        noble.add(c.id);
        continue;
      }
      assert.equal(result, c.expected.valid === true, `${c.id}: oracle agrees with the expected outcome`);
    }
    assert.equal(noble.size, NOBLE_DER_DIFFERS.length);
  });

  test('a signature made by the WebAssembly core verifies in the oracle; tampered ones do not', () => {
    const { privateKey, publicKey } = pqc.sigGenerate();
    for (const message of [new Uint8Array(), ascii('message'), new Uint8Array(randomBytes(4096))]) {
      const signature = pqc.sign(privateKey, PURPOSE, message);
      assert.ok(oracleVerify(publicKey, PURPOSE, message, signature), 'accepts');
      assert.ok(!oracleVerify(publicKey, PURPOSE, message, flipBit(signature, 100)), 'ML-DSA half tampered');
      assert.ok(!oracleVerify(publicKey, PURPOSE, message, flipBit(signature, signature.length - 1)), 'ECDSA half tampered');
      assert.ok(!oracleVerify(publicKey, ascii('pqc-js/oracle/v2'), message, signature), 'other purpose');
      assert.ok(!oracleVerify(publicKey, PURPOSE, concat(message, new Uint8Array([1])), signature), 'other message');
      // One valid half plus a half from another signature, both orders.
      const other = pqc.sign(privateKey, PURPOSE, ascii('other'));
      assert.ok(!oracleVerify(publicKey, PURPOSE, message, concat(signature.subarray(0, ML_SIG_END), other.subarray(ML_SIG_END))));
      assert.ok(!oracleVerify(publicKey, PURPOSE, message, concat(other.subarray(0, ML_SIG_END), signature.subarray(ML_SIG_END))));
    }
  });

  test('a signature made by the oracle (noble) verifies in the WebAssembly core', () => {
    const { privateKey, publicKey } = pqc.sigGenerate();
    const message = ascii('signed by noble');
    const signature = oracleSign(privateKey, PURPOSE, message);
    assert.ok(signature.length >= pqc.SIG_SIGNATURE_MIN_LENGTH && signature.length <= pqc.SIG_SIGNATURE_MAX_LENGTH);
    pqc.verify(publicKey, PURPOSE, message, signature);
    assert.throws(() => pqc.verify(publicKey, PURPOSE, message, flipBit(signature, 50)), pqc.PqcError);
    assert.throws(() => pqc.verify(publicKey, PURPOSE, message, flipBit(signature, signature.length - 1)), pqc.PqcError);
  });

  test('the core\'s ECDSA half is low S; noble verifies it with lowS: true as well', () => {
    const { privateKey, publicKey } = pqc.sigGenerate();
    for (let n = 0; n < 8; n++) {
      const message = new Uint8Array(randomBytes(32));
      const signature = pqc.sign(privateKey, PURPOSE, message);
      const mPrime = messageRepresentative(PURPOSE, message);
      assert.ok(p521.verify(signature.subarray(ML_SIG_END), mPrime, publicKey.subarray(ML_PK), { format: 'der', lowS: true, prehash: true }));
    }
  });
});

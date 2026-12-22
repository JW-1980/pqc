// Group (d): FD §9.4 negative tests at the JavaScript boundary. Every failure must be a
// PqcError with the expected name, never a WebAssembly trap (RuntimeError) or a panic, and
// the module must keep working afterwards.
import assert from 'node:assert/strict';
import { before, describe, test } from 'node:test';
import * as pqc from '../dist/index.js';
import { ascii, concat, flipBit } from './helpers.ts';

const P = 'pqc-js/boundary/v1';
const empty = new Uint8Array();
/** End of the ML-DSA-87 half of a signature: suite id (2) + 4627. */
const ML_END = 2 + 4627;

function expectError(fn: () => unknown, name: pqc.PqcErrorName, label = ''): void {
  try {
    fn();
  } catch (error) {
    assert.ok(error instanceof pqc.PqcError, `${label}: expected PqcError(${name}), got ${String(error)}`);
    assert.equal(error.name, name, label);
    assert.equal(error.code, name, label);
    assert.ok(error instanceof Error, label);
    return;
  }
  assert.fail(`${label}: expected PqcError(${name}), nothing was thrown`);
}

// Values that are not a Uint8Array. A string is a valid *purpose*, so it is tested
// separately there.
const notBytes: [string, unknown][] = [
  ['undefined', undefined],
  ['null', null],
  ['number', 42],
  ['bigint', 1n],
  ['boolean', true],
  ['plain array', [1, 2, 3]],
  ['ArrayBuffer', new ArrayBuffer(32)],
  ['Uint16Array', new Uint16Array(16)],
  ['Int8Array', new Int8Array(32)],
  ['DataView', new DataView(new ArrayBuffer(32))],
  ['object with length', { length: 32 }],
  ['symbol', Symbol('x')],
];
const notBytesOrString: [string, unknown][] = notBytes;
const notBytesWithString: [string, unknown][] = [...notBytes, ['string', 'aa'.repeat(16)]];

let kem: pqc.KeyPair;
let sig: pqc.KeyPair;
let sealed: Uint8Array;
let signature: Uint8Array;
const aad = ascii('aad');
const plaintext = ascii('secret message');
const message = ascii('signed message');

describe('JS boundary', () => {
  before(async () => {
    await pqc.init();
    kem = pqc.kemGenerate();
    sig = pqc.sigGenerate();
    sealed = pqc.seal(kem.publicKey, P, aad, plaintext);
    signature = pqc.sign(sig.privateKey, P, message);
  });

  test('wrong argument types: kemPublicKey, sigPublicKey, keyId', () => {
    for (const [label, v] of notBytesWithString) {
      expectError(() => pqc.kemPublicKey(v as Uint8Array), 'InvalidKey', `kemPublicKey(${label})`);
      expectError(() => pqc.sigPublicKey(v as Uint8Array), 'InvalidKey', `sigPublicKey(${label})`);
      expectError(() => pqc.keyId(v as Uint8Array), 'InvalidKey', `keyId(${label})`);
    }
  });

  test('wrong argument types: seal', () => {
    for (const [label, v] of notBytesOrString) {
      expectError(() => pqc.seal(kem.publicKey, v as string, aad, plaintext), 'InvalidPurpose', `purpose ${label}`);
    }
    for (const [label, v] of notBytesWithString) {
      expectError(() => pqc.seal(v as Uint8Array, P, aad, plaintext), 'InvalidKey', `publicKey ${label}`);
      expectError(() => pqc.seal(kem.publicKey, P, v as Uint8Array, plaintext), 'Malformed', `aad ${label}`);
      expectError(() => pqc.seal(kem.publicKey, P, aad, v as Uint8Array), 'Malformed', `plaintext ${label}`);
    }
  });

  test('wrong argument types: open', () => {
    for (const [label, v] of notBytesOrString) {
      expectError(() => pqc.open(kem.privateKey, v as string, aad, sealed), 'InvalidPurpose', `purpose ${label}`);
    }
    for (const [label, v] of notBytesWithString) {
      expectError(() => pqc.open(v as Uint8Array, P, aad, sealed), 'InvalidKey', `seed ${label}`);
      expectError(() => pqc.open(kem.privateKey, P, v as Uint8Array, sealed), 'Malformed', `aad ${label}`);
      expectError(() => pqc.open(kem.privateKey, P, aad, v as Uint8Array), 'Malformed', `sealed ${label}`);
    }
  });

  test('wrong argument types: sign and verify', () => {
    for (const [label, v] of notBytesOrString) {
      expectError(() => pqc.sign(sig.privateKey, v as string, message), 'InvalidPurpose', `sign purpose ${label}`);
      expectError(() => pqc.verify(sig.publicKey, v as string, message, signature), 'InvalidPurpose', `verify purpose ${label}`);
    }
    for (const [label, v] of notBytesWithString) {
      expectError(() => pqc.sign(v as Uint8Array, P, message), 'InvalidKey', `sign key ${label}`);
      expectError(() => pqc.sign(sig.privateKey, P, v as Uint8Array), 'Malformed', `sign message ${label}`);
      expectError(() => pqc.verify(v as Uint8Array, P, message, signature), 'InvalidKey', `verify key ${label}`);
      expectError(() => pqc.verify(sig.publicKey, P, v as Uint8Array, signature), 'Malformed', `verify message ${label}`);
      expectError(() => pqc.verify(sig.publicKey, P, message, v as Uint8Array), 'Malformed', `verify signature ${label}`);
    }
  });

  test('wrong lengths of keys and seeds', () => {
    for (const n of [0, 1, 31, 33, 64, 1000]) {
      expectError(() => pqc.kemPublicKey(new Uint8Array(n)), 'InvalidKey', `kem seed ${n}`);
      expectError(() => pqc.open(new Uint8Array(n), P, aad, sealed), 'InvalidKey', `open seed ${n}`);
    }
    for (const n of [0, 32, 64, 96, 113, 115, 128]) {
      expectError(() => pqc.sigPublicKey(new Uint8Array(n)), 'InvalidKey', `sig private ${n}`);
      expectError(() => pqc.sign(new Uint8Array(n), P, message), 'InvalidKey', `sign private ${n}`);
    }
    for (const n of [0, 32, 1216, 1664, 1666, 2689, 2725]) {
      expectError(() => pqc.seal(new Uint8Array(n), P, aad, plaintext), 'InvalidKey', `seal pk ${n}`);
    }
    for (const n of [0, 1665, 1984, 2689, 2724, 2726]) {
      expectError(() => pqc.verify(new Uint8Array(n), P, message, signature), 'InvalidKey', `verify pk ${n}`);
    }
    for (const n of [0, 31, 33, 1216, 1664, 1666, 1984, 2688, 2724, 2726]) {
      expectError(() => pqc.keyId(new Uint8Array(n)), 'InvalidKey', `keyId ${n}`);
    }
  });

  test('purpose: string and bytes forms, bounds and character set', () => {
    // A string purpose and its ASCII bytes are the same purpose.
    pqc.verify(sig.publicKey, ascii(P), message, signature);
    assert.deepEqual(pqc.open(kem.privateKey, ascii(P), aad, sealed), plaintext);
    const max = 'a'.repeat(255);
    pqc.verify(sig.publicKey, max, message, pqc.sign(sig.privateKey, max, message));
    const bad: [string, string | Uint8Array][] = [
      ['empty string', ''],
      ['empty bytes', empty],
      ['256 chars', 'a'.repeat(256)],
      ['non-ASCII é', 'pqc/é/v1'],
      ['emoji', 'pqc/\u{1f600}/v1'],
      ['lone surrogate', 'pqc/\ud800/v1'],
      ['newline', 'pqc/a\n/v1'],
      ['DEL 0x7f', 'pqc/\x7f/v1'],
      ['NUL', 'pqc/\x00/v1'],
      ['byte 0x80', new Uint8Array([0x61, 0x80])],
    ];
    for (const [label, p] of bad) {
      expectError(() => pqc.seal(kem.publicKey, p, aad, plaintext), 'InvalidPurpose', `seal ${label}`);
      expectError(() => pqc.open(kem.privateKey, p, aad, sealed), 'InvalidPurpose', `open ${label}`);
      expectError(() => pqc.sign(sig.privateKey, p, message), 'InvalidPurpose', `sign ${label}`);
      expectError(() => pqc.verify(sig.publicKey, p, message, signature), 'InvalidPurpose', `verify ${label}`);
    }
  });

  test('open: wrong purpose, wrong aad, missing aad, wrong seed', () => {
    expectError(() => pqc.open(kem.privateKey, 'pqc-js/boundary/v2', aad, sealed), 'OpenFailed', 'purpose');
    expectError(() => pqc.open(kem.privateKey, P, ascii('aae'), sealed), 'OpenFailed', 'aad');
    expectError(() => pqc.open(kem.privateKey, P, empty, sealed), 'OpenFailed', 'missing aad');
    expectError(() => pqc.open(pqc.kemGenerate().privateKey, P, aad, sealed), 'OpenFailed', 'other seed');
  });

  test('open: a flipped bit at every byte position gives OpenFailed or UnsupportedSuite', () => {
    // suite id (0..2), enc ML-KEM-1024 (2..1570), enc P-384 point (1570..1667), ciphertext, tag.
    for (let i = 0; i < sealed.length; i++) {
      const name = i < 2 ? 'UnsupportedSuite' : 'OpenFailed';
      expectError(() => pqc.open(kem.privateKey, P, aad, flipBit(sealed, i, i % 8)), name, `flip byte ${i}`);
    }
    assert.deepEqual(pqc.open(kem.privateKey, P, aad, sealed), plaintext, 'original still opens');
  });

  test('open: truncated and extended inputs, unknown suite ids', () => {
    for (let n = 0; n < sealed.length; n++) {
      const name = n < 2 || n < pqc.SEAL_OVERHEAD ? 'Malformed' : 'OpenFailed';
      expectError(() => pqc.open(kem.privateKey, P, aad, sealed.subarray(0, n)), name, `truncated to ${n}`);
    }
    expectError(() => pqc.open(kem.privateKey, P, aad, concat(sealed, new Uint8Array(1))), 'OpenFailed', 'appended');
    for (const id of [0x0000, 0x0001, 0x0003, 0x0004, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104, 0xffff]) {
      const changed = sealed.slice();
      changed[0] = id >> 8;
      changed[1] = id & 0xff;
      expectError(() => pqc.open(kem.privateKey, P, aad, changed), 'UnsupportedSuite', `suite ${id}`);
    }
  });

  test('seal: a public key failing the FIPS 203 encapsulation-key check', () => {
    // First ML-KEM coefficient set to 0xfff (>= q = 3329).
    const bad = kem.publicKey.slice();
    bad[0] = 0xff;
    bad[1] = (bad[1]! | 0x0f) & 0xff;
    expectError(() => pqc.seal(bad, P, aad, plaintext), 'InvalidKey', 'modulus check');
    // Last coefficient of t (t is bytes 0..1536, then rho): high nibble of byte 1534 and
    // byte 1535 hold coefficient 1023; set it to 0xfff.
    const bad2 = kem.publicKey.slice();
    bad2[1534] = (bad2[1534]! | 0xf0) & 0xff;
    bad2[1535] = 0xff;
    expectError(() => pqc.seal(bad2, P, aad, plaintext), 'InvalidKey', 'modulus check, last coefficient');
  });

  test('verify: wrong purpose, message and key; flipped bit at sampled positions of every field', () => {
    expectError(() => pqc.verify(sig.publicKey, 'pqc-js/boundary/v2', message, signature), 'VerifyFailed', 'purpose');
    expectError(() => pqc.verify(sig.publicKey, P, ascii('signed messagf'), signature), 'VerifyFailed', 'message');
    expectError(() => pqc.verify(pqc.sigGenerate().publicKey, P, message, signature), 'VerifyFailed', 'key');
    expectError(() => pqc.verify(sig.publicKey, P, message, flipBit(signature, 0)), 'UnsupportedSuite', 'suite hi');
    expectError(() => pqc.verify(sig.publicKey, P, message, flipBit(signature, 1)), 'UnsupportedSuite', 'suite lo');
    // ML-DSA half: bytes 2..4629; DER ECDSA half: 4629..end. Every ECDSA byte, every 7th ML-DSA byte.
    for (let i = 2; i < signature.length; i += i < ML_END ? 7 : 1) {
      expectError(() => pqc.verify(sig.publicKey, P, message, flipBit(signature, i, i % 8)), 'VerifyFailed', `flip ${i}`);
    }
    // Public key: ML-DSA part, the P-521 tag byte and the P-521 point.
    for (const i of [0, 1000, 2591, 2592, 2600, 2724]) {
      expectError(() => pqc.verify(flipBit(sig.publicKey, i), P, message, signature), 'VerifyFailed', `pk flip ${i}`);
    }
  });

  test('verify: one valid and one invalid half, in both orders', () => {
    const other = pqc.sign(sig.privateKey, P, ascii('another message'));
    const mldsaOk = concat(signature.subarray(0, ML_END), other.subarray(ML_END));
    const ecdsaOk = concat(other.subarray(0, ML_END), signature.subarray(ML_END));
    expectError(() => pqc.verify(sig.publicKey, P, message, mldsaOk), 'VerifyFailed', 'valid ML-DSA, invalid ECDSA');
    expectError(() => pqc.verify(sig.publicKey, P, message, ecdsaOk), 'VerifyFailed', 'invalid ML-DSA, valid ECDSA');
    pqc.verify(sig.publicKey, P, message, signature);
  });

  test('verify: truncated, extended and wrong-suite signatures', () => {
    for (const n of [0, 1, 2, 3, 4628, ML_END, pqc.SIG_SIGNATURE_MIN_LENGTH - 1]) {
      expectError(() => pqc.verify(sig.publicKey, P, message, signature.subarray(0, n)), 'Malformed', `truncated ${n}`);
    }
    // A shorter or longer DER ECDSA half within the length range breaks the DER: VerifyFailed.
    expectError(() => pqc.verify(sig.publicKey, P, message, signature.subarray(0, signature.length - 1)), 'VerifyFailed', 'truncated by 1');
    const appendedName = signature.length + 1 > pqc.SIG_SIGNATURE_MAX_LENGTH ? 'Malformed' : 'VerifyFailed';
    expectError(() => pqc.verify(sig.publicKey, P, message, concat(signature, new Uint8Array(1))), appendedName, 'appended');
    expectError(() => pqc.verify(sig.publicKey, P, message, concat(signature, new Uint8Array(pqc.SIG_SIGNATURE_MAX_LENGTH))), 'Malformed', 'far too long');
    expectError(() => pqc.verify(sig.publicKey, P, message, concat(new Uint8Array([0, 2]), signature.subarray(2))), 'UnsupportedSuite', 'seal suite');
    expectError(() => pqc.verify(sig.publicKey, P, message, concat(new Uint8Array([1, 1]), signature.subarray(2))), 'UnsupportedSuite', 'retired 0x0101');
    expectError(() => pqc.verify(sig.publicKey, P, message, concat(new Uint8Array([1, 3]), signature.subarray(2))), 'UnsupportedSuite', 'retired 0x0103');
  });

  test('a seal ciphertext is not a signature and vice versa', () => {
    expectError(() => pqc.verify(sig.publicKey, P, message, sealed), 'UnsupportedSuite', 'sealed as signature');
    expectError(() => pqc.open(kem.privateKey, P, aad, signature), 'UnsupportedSuite', 'signature as sealed');
    expectError(() => pqc.seal(sig.publicKey, P, aad, plaintext), 'InvalidKey', 'sig key used for seal');
    expectError(() => pqc.verify(kem.publicKey, P, message, signature), 'InvalidKey', 'kem key used for verify');
  });

  test('inputs are not modified; Node Buffer and subarray views are accepted', () => {
    const pt = ascii('do not touch');
    const copy = pt.slice();
    const seed = kem.privateKey.slice();
    const s = pqc.seal(kem.publicKey, P, aad, pt);
    assert.deepEqual(pt, copy, 'plaintext unchanged (only the WebAssembly copy is wiped)');
    pqc.open(seed, P, aad, s);
    assert.deepEqual(seed, kem.privateKey, 'seed unchanged');
    const buf = Buffer.concat([Buffer.from([9, 9]), Buffer.from(s), Buffer.from([9])]);
    const view = buf.subarray(2, 2 + s.length);
    assert.deepEqual(pqc.open(Buffer.from(kem.privateKey), Buffer.from(P), Buffer.from(aad), view), pt);
  });

  test('the module still works after all the failures above', () => {
    const k = pqc.kemGenerate();
    assert.deepEqual(pqc.open(k.privateKey, P, empty, pqc.seal(k.publicKey, P, empty, plaintext)), plaintext);
    const g = pqc.sigGenerate();
    pqc.verify(g.publicKey, P, message, pqc.sign(g.privateKey, P, message));
  });
});

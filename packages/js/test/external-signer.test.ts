// The external signer through the package, with the real WebCrypto of this Node.js: the
// P-521 half is a non-extractable CryptoKey, the ML-DSA-87 half is signed by the core.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { before, test } from 'node:test';
import * as pqc from '../dist/index.js';
import { concat, equal } from './helpers.ts';

before(() => pqc.init());

const subtle = globalThis.crypto.subtle;
const PURPOSE = 'pqc/external/v1';
const isErr = (name: string) => (e: unknown) => e instanceof pqc.PqcError && e.code === name;
const isExt = (code: string) => (e: unknown) => e instanceof pqc.ExternalSignerError && e.code === code;

// P-521 group order n (SP 800-186), as bytes: derived from the curve, checked below.
const N = BigInt('0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409');

function big(bytes: Uint8Array): bigint {
  return BigInt('0x' + (Buffer.from(bytes).toString('hex') || '0'));
}

function fixed(value: bigint, length: number): Uint8Array {
  return Uint8Array.from(Buffer.from(value.toString(16).padStart(length * 2, '0'), 'hex'));
}

/** A fresh composite key whose P-521 half is a WebCrypto key. */
async function newKey() {
  const { privateKey, point } = await pqc.generateWebCryptoSigningKey();
  const ml = pqc.sigMldsaGenerate();
  const publicKey = pqc.sigPublicKeyFromParts(ml.publicKey, point);
  return { key: privateKey, seed: ml.privateKey, publicKey, point };
}

/** The ECDSA s of the DER half of a composite signature. */
function derS(signature: Uint8Array): bigint {
  const der = signature.subarray(2 + 4627);
  let p = der[1]! < 0x80 ? 2 : 3;
  p += 2 + der[p + 1]!; // skip r
  return big(der.subarray(p + 2, p + 2 + der[p + 1]!));
}

test('the group order constant has the P-521 shape (2^521 > n > 2^520, from openssl ecparam)', () => {
  assert.equal(N.toString(2).length, 521);
  assert.equal(N.toString(16).length, 131);
  assert.ok(N > 2n ** 520n && N < 2n ** 521n);
});

test('round trip with a non-extractable WebCrypto key; a test signature under its own purpose', async () => {
  const { key, seed, publicKey } = await newKey();
  assert.equal(publicKey.length, pqc.SIG_PUBLIC_KEY_LENGTH);
  pqc.checkSigPublicKey(publicKey);
  assert.equal(key.extractable, false);
  const message = new TextEncoder().encode('hello');
  const prepared = pqc.signPrepare(publicKey, PURPOSE, message);
  assert.equal(prepared.messageRepresentative().length, 32 + 33 + 1 + PURPOSE.length + 64);
  const signature = await pqc.signWithWebCryptoKey(prepared, seed, key);
  pqc.verify(publicKey, PURPOSE, message, signature);
  assert.deepEqual([...signature.subarray(0, 2)], [0x01, 0x04]);
  assert.ok(signature.length >= 4637 && signature.length <= 4768);
  assert.throws(() => pqc.verify(publicKey, 'pqc/other/v1', message, signature), isErr('VerifyFailed'));
  assert.throws(() => pqc.verify(publicKey, PURPOSE, new Uint8Array(5), signature), isErr('VerifyFailed'));
  // The signer emits low S.
  assert.ok(derS(signature) <= N / 2n);
});

test('the message changed while the signer awaits does not change what is signed', async () => {
  const { key, seed, publicKey } = await newKey();
  const message = new TextEncoder().encode('original message');
  const original = message.slice();
  const prepared = pqc.signPrepare(publicKey, PURPOSE, message);
  const slow: SubtleCrypto = new Proxy(subtle, {
    get(target, prop) {
      if (prop === 'sign') {
        return async (...args: Parameters<SubtleCrypto['sign']>) => {
          message.fill(0x58); // the caller reuses its buffer during the await
          await new Promise((resolve) => setTimeout(resolve, 20));
          return target.sign(...args);
        };
      }
      const value = Reflect.get(target, prop, target) as unknown;
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
  const signature = await pqc.signWithWebCryptoKey(prepared, seed, key, slow);
  pqc.verify(publicKey, PURPOSE, original, signature);
  assert.throws(() => pqc.verify(publicKey, PURPOSE, message, signature), isErr('VerifyFailed'));
});

test('a prepared signature finishes once, also concurrently and after a failure', async () => {
  const { key, seed, publicKey } = await newKey();
  const prepared = pqc.signPrepare(publicKey, PURPOSE, new Uint8Array([1]));
  const first = pqc.signWithWebCryptoKey(prepared, seed, key);
  const second = pqc.signWithWebCryptoKey(prepared, seed, key);
  await assert.rejects(second, isExt('AlreadyUsed'));
  pqc.verify(publicKey, PURPOSE, new Uint8Array([1]), await first);
  await assert.rejects(pqc.signWithWebCryptoKey(prepared, seed, key), isExt('AlreadyUsed'));
  assert.throws(() => pqc.signFinish(prepared, seed, new Uint8Array(132)), isExt('AlreadyUsed'));
  // A failed finish spends it too.
  const other = pqc.signPrepare(publicKey, PURPOSE, new Uint8Array([2]));
  assert.throws(() => pqc.signFinish(other, seed, new Uint8Array(132)), isErr('Malformed'));
  assert.throws(() => pqc.signFinish(other, seed, new Uint8Array(132)), isExt('AlreadyUsed'));
});

async function rawFor(key: CryptoKey, prepared: pqc.PreparedSignature): Promise<Uint8Array> {
  return new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-512' }, key, prepared.messageRepresentative() as Uint8Array<ArrayBuffer>));
}

test('high S from the signer is accepted and emitted as low S', async () => {
  const { key, seed, publicKey } = await newKey();
  const message = new Uint8Array([9, 9]);
  let seenHigh = 0;
  for (let i = 0; i < 6; i += 1) {
    const prepared = pqc.signPrepare(publicKey, PURPOSE, message);
    const raw = await rawFor(key, prepared);
    const s = big(raw.subarray(66));
    const high = concat(raw.subarray(0, 66), fixed(s <= N / 2n ? N - s : s, 66));
    assert.ok(big(high.subarray(66)) > N / 2n);
    seenHigh += 1;
    const signature = pqc.signFinish(prepared, seed, high);
    pqc.verify(publicKey, PURPOSE, message, signature);
    assert.ok(derS(signature) <= N / 2n, 'the emitted s is the low one');
  }
  assert.equal(seenHigh, 6);
});

test('two leading zero bytes in r or s survive the raw format', async () => {
  // The first byte of a 66-byte value is zero half of the time (521 bits), so two zero bytes are 1 in 512.
  const { key, seed, publicKey } = await newKey();
  let rHits = 0;
  let sHits = 0;
  for (let i = 0; i < 20000 && (rHits < 2 || sHits < 2); i += 1) {
    const message = new Uint8Array([i & 0xff, i >> 8]);
    const prepared = pqc.signPrepare(publicKey, PURPOSE, message);
    const raw = await rawFor(key, prepared);
    const rZero = raw[0] === 0 && raw[1] === 0;
    const sZero = raw[66] === 0 && raw[67] === 0;
    if (!rZero && !sZero) {
      continue;
    }
    rHits += rZero ? 1 : 0;
    sHits += sZero ? 1 : 0;
    pqc.verify(publicKey, PURPOSE, message, pqc.signFinish(prepared, seed, raw));
  }
  assert.ok(rHits >= 2 && sHits >= 2, `r hits ${rHits}, s hits ${sHits}`);
});

test('a wrong argument type or length does not spend the prepared signature; a seed changed while awaiting does not matter', async () => {
  const { key, seed, publicKey } = await newKey();
  const prepared = pqc.signPrepare(publicKey, PURPOSE, new Uint8Array([4]));
  const raw = await rawFor(key, prepared);
  assert.throws(() => pqc.signFinish(prepared, seed, raw.subarray(0, 131)), isErr('Malformed'));
  assert.throws(() => pqc.signFinish(prepared, seed, 'x' as unknown as Uint8Array), isErr('Malformed'));
  assert.throws(() => pqc.signFinish(prepared, 'x' as unknown as Uint8Array, raw), isErr('InvalidKey'));
  await assert.rejects(pqc.signWithWebCryptoKey(prepared, 'x' as unknown as Uint8Array, key), isErr('InvalidKey'));
  // Still usable: the caller's seed is wiped while the signer awaits and the result is still right.
  const mine = seed.slice();
  const slow: SubtleCrypto = new Proxy(subtle, {
    get(target, prop) {
      if (prop === 'sign') {
        return async (...args: Parameters<SubtleCrypto['sign']>) => {
          mine.fill(0);
          await new Promise((resolve) => setTimeout(resolve, 10));
          return target.sign(...args);
        };
      }
      const value = Reflect.get(target, prop, target) as unknown;
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
  const signature = await pqc.signWithWebCryptoKey(prepared, mine, key, slow);
  pqc.verify(publicKey, PURPOSE, new Uint8Array([4]), signature);
  // The function did not change the caller's array itself (the test wiped it before).
  assert.ok(mine.every((b) => b === 0));
  const kept = seed.slice();
  const p2 = pqc.signPrepare(publicKey, PURPOSE, new Uint8Array([5]));
  await pqc.signWithWebCryptoKey(p2, seed, key);
  assert.deepEqual(seed, kept);
});

test('a key that is not ECDSA P-521, extractable, or has other usages is refused', async () => {
  const { seed, publicKey } = await newKey();
  const prepared = pqc.signPrepare(publicKey, PURPOSE, new Uint8Array([1]));
  const p384 = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, false, ['sign']);
  const p256 = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const extractable = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-521' }, true, ['sign']);
  const verifyOnly = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-521' }, false, ['sign', 'verify']);
  // Node.js never produces a P-521 private key with other usages, so the usages rule is checked on key-shaped
  // objects that are right in every other respect.
  const shaped = (usages: string[]) => ({ type: 'private', algorithm: { name: 'ECDSA', namedCurve: 'P-521' }, extractable: false, usages });
  const hmac = await subtle.generateKey({ name: 'HMAC', hash: 'SHA-512' }, false, ['sign']);
  const bad: unknown[] = [p384.privateKey, p256.privateKey, extractable.privateKey, verifyOnly.publicKey, shaped(['sign', 'verify']), shaped([]), shaped(['verify']), hmac, {}, null, undefined, 'key'];
  for (const k of bad) {
    await assert.rejects(pqc.signWithWebCryptoKey(prepared, seed, k as CryptoKey), isExt('KeyNotAllowed'));
  }
  // The refusals did not spend the prepared signature.
  const good = await newKey();
  const p2 = pqc.signPrepare(good.publicKey, PURPOSE, new Uint8Array([1]));
  for (const k of [p384.privateKey, extractable.privateKey]) {
    await assert.rejects(pqc.signWithWebCryptoKey(p2, good.seed, k), isExt('KeyNotAllowed'));
  }
  pqc.verify(good.publicKey, PURPOSE, new Uint8Array([1]), await pqc.signWithWebCryptoKey(p2, good.seed, good.key));
});

test('a wrong seed or the signature of another key is refused, before and after the ECDSA check', async () => {
  const a = await newKey();
  const b = await newKey();
  const prepared = pqc.signPrepare(a.publicKey, PURPOSE, new Uint8Array([1]));
  const raw = await rawFor(a.key, prepared);
  // The seed of another composite key: InvalidKey, whatever the ECDSA signature is.
  assert.throws(() => pqc.signFinish(pqc.signPrepare(a.publicKey, PURPOSE, new Uint8Array([1])), b.seed, raw), isErr('InvalidKey'));
  assert.throws(() => pqc.signFinish(pqc.signPrepare(a.publicKey, PURPOSE, new Uint8Array([1])), new Uint8Array(31), raw), isErr('InvalidKey'));
  // The ECDSA signature of another key under the right seed: VerifyFailed.
  const other = pqc.signPrepare(a.publicKey, PURPOSE, new Uint8Array([1]));
  const foreign = await rawFor(b.key, other);
  assert.throws(() => pqc.signFinish(other, a.seed, foreign), isErr('VerifyFailed'));
  // The same raw signature over another message: VerifyFailed.
  const otherMessage = pqc.signPrepare(a.publicKey, PURPOSE, new Uint8Array([2]));
  assert.throws(() => pqc.signFinish(otherMessage, a.seed, raw), isErr('VerifyFailed'));
  // Control.
  pqc.verify(a.publicKey, PURPOSE, new Uint8Array([1]), pqc.signFinish(prepared, a.seed, raw));
});

test('only 132 raw bytes are accepted; DER is not recognised', async () => {
  const { key, seed, publicKey } = await newKey();
  const message = new Uint8Array([1]);
  const raw = await rawFor(key, pqc.signPrepare(publicKey, PURPOSE, message));
  const der = (() => {
    const int = (v: Uint8Array) => {
      let i = 0;
      while (i < v.length - 1 && v[i] === 0) i += 1;
      const body = v[i]! >= 0x80 ? concat(new Uint8Array([0]), v.subarray(i)) : v.subarray(i);
      return concat(new Uint8Array([0x02, body.length]), body);
    };
    const body = concat(int(raw.subarray(0, 66)), int(raw.subarray(66)));
    return concat(new Uint8Array([0x30, 0x81, body.length]), body);
  })();
  for (const wrong of [new Uint8Array(0), raw.subarray(0, 131), concat(raw, new Uint8Array(1)), der]) {
    const prepared = pqc.signPrepare(publicKey, PURPOSE, message);
    assert.throws(() => pqc.signFinish(prepared, seed, wrong), isErr('Malformed'));
  }
  assert.throws(() => pqc.signFinish(pqc.signPrepare(publicKey, PURPOSE, message), seed, 'x' as unknown as Uint8Array), isErr('Malformed'));
  const zero = pqc.signPrepare(publicKey, PURPOSE, message);
  assert.throws(() => pqc.signFinish(zero, seed, new Uint8Array(132)), isErr('Malformed'));
});

test('the prepared object exposes M\' only; no ML-DSA signature and no digest anywhere', async () => {
  const { publicKey, seed, key } = await newKey();
  const prepared = pqc.signPrepare(publicKey, PURPOSE, new Uint8Array([1, 2, 3]));
  const members = new Set<string>();
  for (let o: object | null = prepared; o !== null && o !== Object.prototype; o = Object.getPrototypeOf(o) as object | null) {
    for (const name of Reflect.ownKeys(o)) members.add(String(name));
  }
  assert.deepEqual([...members].sort(), ['constructor', 'messageRepresentative', 'toJSON', 'toString']);
  assert.equal(JSON.stringify(prepared), '"PreparedSignature"');
  assert.equal(String(prepared), 'PreparedSignature');
  assert.equal(Object.keys(prepared).length, 0);
  // The package exports no function that returns an ML-DSA signature or a digest.
  const exported = Object.entries(pqc).filter(([, value]) => typeof value === 'function').map(([name]) => name).sort();
  for (const name of exported) {
    assert.ok(!/mldsa.*sign|prehash|digest/i.test(name.replace('sigMldsaGenerate', '').replace('sigMldsaPublicKey', '')), name);
  }
  // The generated WebAssembly class lists M' as its only method besides free.
  const dts = readFileSync(new URL('../wasm/pqc_wasm.d.ts', import.meta.url), 'utf8');
  const klass = /export class PreparedSignature \{([\s\S]*?)\n\}/.exec(dts)?.[1] ?? '';
  const methods = [...klass.matchAll(/^\s+(?:readonly\s+)?([A-Za-z_\[\]\.]+)\(/gm)].map((m) => m[1]).sort();
  assert.deepEqual(methods, ['[Symbol.dispose]', 'free', 'messageRepresentative']);
  // M' is 33 + 33 + 1 + ctx + 64 bytes and contains no 4627-byte signature.
  assert.ok(prepared.messageRepresentative().length < 200);
  const signature = await pqc.signWithWebCryptoKey(prepared, seed, key);
  assert.ok(signature.length >= 4637);
});

test('no ECDSA P-521 in the runtime: a clear error and no fallback', async () => {
  const unsupported = new Error('curve not supported');
  unsupported.name = 'NotSupportedError';
  let calls = 0;
  const noP521 = {
    generateKey: () => {
      calls += 1;
      return Promise.reject(unsupported);
    },
  } as unknown as SubtleCrypto;
  await assert.rejects(pqc.generateWebCryptoSigningKey(noP521), isExt('P521Unsupported'));
  assert.equal(calls, 1, 'no second attempt with another curve');
  // A runtime whose sign refuses the key.
  const { key, seed, publicKey } = await newKey();
  const prepared = pqc.signPrepare(publicKey, PURPOSE, new Uint8Array([1]));
  let signCalls = 0;
  const refusing = {
    sign: () => {
      signCalls += 1;
      return Promise.reject(unsupported);
    },
  } as unknown as SubtleCrypto;
  await assert.rejects(pqc.signWithWebCryptoKey(prepared, seed, key, refusing), isExt('P521Unsupported'));
  assert.equal(signCalls, 1);
  // No WebCrypto at all.
  const saved = Object.getOwnPropertyDescriptor(globalThis, 'crypto')!;
  Object.defineProperty(globalThis, 'crypto', { value: undefined, configurable: true });
  try {
    await assert.rejects(pqc.generateWebCryptoSigningKey(), isExt('NoWebCrypto'));
  } finally {
    Object.defineProperty(globalThis, 'crypto', saved);
  }
});

test('the signer returning the wrong number of bytes is refused', async () => {
  const { key, seed, publicKey } = await newKey();
  const prepared = pqc.signPrepare(publicKey, PURPOSE, new Uint8Array([1]));
  const short = { sign: () => Promise.resolve(new ArrayBuffer(131)) } as unknown as SubtleCrypto;
  await assert.rejects(pqc.signWithWebCryptoKey(prepared, seed, key, short), isErr('Malformed'));
});

test('parts of a key: seed length, ML-DSA key length and a bad point', async () => {
  const ml = pqc.sigMldsaGenerate();
  assert.equal(ml.privateKey.length, 32);
  assert.equal(ml.publicKey.length, 2592);
  assert.ok(equal(pqc.sigMldsaPublicKey(ml.privateKey), ml.publicKey));
  assert.throws(() => pqc.sigMldsaPublicKey(new Uint8Array(31)), isErr('InvalidKey'));
  const { point } = await pqc.generateWebCryptoSigningKey();
  assert.equal(point.length, 133);
  assert.throws(() => pqc.sigPublicKeyFromParts(ml.publicKey.subarray(1), point), isErr('InvalidKey'));
  assert.throws(() => pqc.sigPublicKeyFromParts(ml.publicKey, point.subarray(0, 132)), isErr('InvalidKey'));
  const off = point.slice();
  off[132] = (off[132] ?? 0) ^ 1;
  assert.throws(() => pqc.sigPublicKeyFromParts(ml.publicKey, off), isErr('InvalidKey'));
  const compressed = point.slice();
  compressed[0] = 0x02;
  assert.throws(() => pqc.sigPublicKeyFromParts(ml.publicKey, compressed), isErr('InvalidKey'));
  assert.throws(() => pqc.signPrepare(new Uint8Array(2725), PURPOSE, new Uint8Array(1)), isErr('InvalidKey'));
  assert.throws(() => pqc.signPrepare(pqc.sigPublicKeyFromParts(ml.publicKey, point), '', new Uint8Array(1)), isErr('InvalidPurpose'));
});

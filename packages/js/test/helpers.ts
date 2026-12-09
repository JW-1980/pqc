// Shared test helpers. Tests use only the package's public API (dist/index.js).
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

export const repoRoot = fileURLToPath(new URL('../../../', import.meta.url));

export function hex(value: string): Uint8Array {
  if (value.length % 2 !== 0 || !/^[0-9a-f]*$/.test(value)) {
    throw new Error(`bad hex: ${value.slice(0, 20)}`);
  }
  return Uint8Array.from(Buffer.from(value, 'hex'));
}

export function toHex(value: Uint8Array): string {
  return Buffer.from(value).toString('hex');
}

export function equal(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

export function flipBit(value: Uint8Array, index: number, bit = 0): Uint8Array {
  const out = value.slice();
  out[index] = (out[index] ?? 0) ^ (1 << bit);
  return out;
}

export const ascii = (s: string): Uint8Array => new TextEncoder().encode(s);

export interface VectorCase {
  id: string;
  op: string;
  comment: string;
  inputs: Record<string, string>;
  expected: { output?: string; valid?: boolean; error?: string };
}

export interface Vectors {
  schema: string;
  suites: { seal: string; export: string; sign: string };
  retired_suites: string[];
  kem_keys: { id: string; seed: string; public_key: string; key_id: string }[];
  sig_keys: { id: string; private_key: string; public_key: string; key_id: string }[];
  signatures: {
    id: string;
    purpose: string;
    message: string;
    private_key: string;
    public_key: string;
    signature: string;
  }[];
  cases: VectorCase[];
}

export function loadVectors(): Vectors {
  return JSON.parse(readFileSync(`${repoRoot}vectors/pqc-v2.json`, 'utf8')) as Vectors;
}

export function loadRegistry(): any {
  return JSON.parse(readFileSync(`${repoRoot}registry/suites.json`, 'utf8'));
}

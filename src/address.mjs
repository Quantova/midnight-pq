import { blake2b } from '@noble/hashes/blake2.js';
import { scheme } from './schemes.mjs';

const concat = (a, b) => {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
};

// Address commits to the scheme tag and the public key under Blake2b-256, so a key of one scheme never reads as another.
export const addressCommitment = (publicKey, schemeName = 'mldsa65') => {
  const s = scheme(schemeName);
  if (publicKey.length !== s.publicKey) {
    throw new Error(`public key must be ${s.publicKey} bytes for ${s.name}`);
  }
  const tag = new TextEncoder().encode(s.addressTag);
  return blake2b(concat(tag, publicKey), { dkLen: 32 });
};

const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');

export const addressHex = (publicKey, schemeName = 'mldsa65') =>
  `${scheme(schemeName).name}_${toHex(addressCommitment(publicKey, schemeName))}`;

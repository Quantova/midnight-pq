// Address binding for a Midnight post quantum spending key. An address commits
// to the scheme address tag and the public key under Blake2b-256, so the tag
// binds the key to its scheme and version and a key of one scheme can never be
// read as a key of another. The 32 byte commitment is what the ledger address
// codec renders on the wire. This reference exposes the commitment and a hex
// rendering, which is enough to reproduce and check the binding.
import { blake2b } from '@noble/hashes/blake2.js';
import { scheme } from './schemes.mjs';

const concat = (a, b) => {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
};

// The 32 byte address commitment for a public key under its scheme tag.
export const addressCommitment = (publicKey, schemeName = 'mldsa65') => {
  const s = scheme(schemeName);
  if (publicKey.length !== s.publicKey) {
    throw new Error(`public key must be ${s.publicKey} bytes for ${s.name}`);
  }
  const tag = new TextEncoder().encode(s.addressTag);
  return blake2b(concat(tag, publicKey), { dkLen: 32 });
};

const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');

// A hex rendering of the commitment with a scheme prefix, for display and tests.
export const addressHex = (publicKey, schemeName = 'mldsa65') =>
  `${scheme(schemeName).name}_${toHex(addressCommitment(publicKey, schemeName))}`;

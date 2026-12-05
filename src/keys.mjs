// Key derivation for the Midnight post quantum spending key. The seed for the
// signature key is derived from the wallet seed by HMAC, outside BIP-32, as the
// ML-DSA-65 MIP requires. BIP-32 is avoided on purpose, since an exposed
// extended public key together with a quantum capable adversary yields every
// child key, which defeats the point of a post quantum key.
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { scheme } from './schemes.mjs';

// Derive the 32 byte scheme seed for an account index from the wallet seed.
// The HMAC key is the scheme address tag, so the same wallet seed yields an
// independent key space per scheme and per version.
export const deriveSeed = (walletSeed, schemeName = 'mldsa65', account = 0) => {
  const s = scheme(schemeName);
  const idx = new Uint8Array(4);
  new DataView(idx.buffer).setUint32(0, account >>> 0, false);
  const msg = new Uint8Array(s.addressTag.length + 4);
  msg.set(new TextEncoder().encode(s.addressTag), 0);
  msg.set(idx, s.addressTag.length);
  return hmac(sha256, walletSeed, msg);
};

// Derive the ML-DSA-65 key pair for an account from the wallet seed.
export const deriveKeyPair = (walletSeed, schemeName = 'mldsa65', account = 0) => {
  const s = scheme(schemeName);
  const seed = deriveSeed(walletSeed, schemeName, account);
  const { publicKey, secretKey } = s.impl.keygen(seed);
  return { scheme: s.name, publicKey, secretKey };
};

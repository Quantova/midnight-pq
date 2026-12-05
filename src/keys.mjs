import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { scheme } from './schemes.mjs';

// Seed derived from the wallet seed by HMAC, outside BIP-32, so an exposed xpub plus a quantum adversary cannot recover child keys.
export const deriveSeed = (walletSeed, schemeName = 'mldsa65', account = 0) => {
  const s = scheme(schemeName);
  if (!(walletSeed instanceof Uint8Array) || walletSeed.length < 32) {
    throw new Error('walletSeed must be a Uint8Array of at least 32 bytes');
  }
  if (!Number.isInteger(account) || account < 0 || account > 0xffffffff) {
    throw new Error('account must be an integer in the uint32 range');
  }
  const tag = new TextEncoder().encode(s.addressTag);
  const idx = new Uint8Array(4);
  new DataView(idx.buffer).setUint32(0, account, false);
  const msg = new Uint8Array(tag.length + 4);
  msg.set(tag, 0);
  msg.set(idx, tag.length);
  return hmac(sha256, walletSeed, msg);
};

export const deriveKeyPair = (walletSeed, schemeName = 'mldsa65', account = 0) => {
  const s = scheme(schemeName);
  const seed = deriveSeed(walletSeed, schemeName, account);
  const { publicKey, secretKey } = s.impl.keygen(seed);
  return { scheme: s.name, publicKey, secretKey };
};

import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

// ML-DSA-65, FIPS 204 level 3. Versioned tags bind a key and a signature to the scheme and version.
export const MLDSA65 = {
  name: 'mldsa65',
  impl: ml_dsa65,
  publicKey: 1952,
  signature: 3309,
  securityLevel: 3,
  addressTag: 'midnight:mldsa65-addr[v1]',
  txContext: 'midnight:mldsa65-tx[v1]',
  msgContext: 'midnight:mldsa65-msg[v1]',
};

export const SCHEMES = { mldsa65: MLDSA65 };

export const scheme = (name) => {
  const s = SCHEMES[name];
  if (!s) throw new Error(`unknown scheme ${name}`);
  return s;
};

// The post quantum scheme Midnight adds for spending authorization on
// unshielded outputs, as set out in MPS-0051 and the ML-DSA-65 signature MIP.
// A scheme is named by a stable string and carries the fixed key and signature
// sizes of its NIST parameter set, so a reader dispatches on the name rather
// than on a length. ML-DSA-65 is the module lattice signature standard of
// FIPS 204 at NIST security level 3.
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

export const MLDSA65 = {
  name: 'mldsa65',
  impl: ml_dsa65,
  publicKey: 1952,
  signature: 3309,
  securityLevel: 3,
  // The domain tags Midnight binds into an address and into the two signing
  // paths, versioned so a later parameter set takes a new tag and never a
  // signature produced under the old one.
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

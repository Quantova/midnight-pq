// Signing and verification for the Midnight post quantum spending key. Two
// paths are domain separated by a versioned context, the ledger transaction
// path and the free message path, so a signature made for one path can never
// be read as a signature for the other. The context tag is bound by prefixing
// it to the message, and the whole message is signed. The message is never pre
// hashed, since hashing the message to a fixed digest would cap the security of
// the scheme at the strength of that hash rather than the strength of ML-DSA.
import { scheme } from './schemes.mjs';

const CONTEXTS = { tx: 'txContext', msg: 'msgContext' };

const bind = (schemeName, context, message) => {
  const s = scheme(schemeName);
  const key = CONTEXTS[context];
  if (!key) throw new Error(`context must be one of ${Object.keys(CONTEXTS).join(', ')}`);
  const tag = new TextEncoder().encode(s[key]);
  const out = new Uint8Array(tag.length + message.length);
  out.set(tag, 0);
  out.set(message, tag.length);
  return { s, bound: out };
};

// Sign a message under a context with an ML-DSA-65 secret key. context is
// 'tx' for a ledger transaction or 'msg' for a free message.
export const signData = (secretKey, message, { context = 'msg', scheme: schemeName = 'mldsa65' } = {}) => {
  const { s, bound } = bind(schemeName, context, message);
  return s.impl.sign(bound, secretKey);
};

// Verify a signature over a message under a context against a public key.
export const verifyData = (publicKey, message, signature, { context = 'msg', scheme: schemeName = 'mldsa65' } = {}) => {
  const { s, bound } = bind(schemeName, context, message);
  if (signature.length !== s.signature) return false;
  return s.impl.verify(signature, bound, publicKey);
};

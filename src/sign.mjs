import { scheme } from './schemes.mjs';

// Context separates the ledger and message paths. The whole message is signed, never a digest, so strength stays that of ML-DSA.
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

export const signData = (secretKey, message, { context = 'msg', scheme: schemeName = 'mldsa65' } = {}) => {
  const { s, bound } = bind(schemeName, context, message);
  return s.impl.sign(bound, secretKey);
};

export const verifyData = (publicKey, message, signature, { context = 'msg', scheme: schemeName = 'mldsa65' } = {}) => {
  const { s, bound } = bind(schemeName, context, message);
  if (signature.length !== s.signature) return false;
  return s.impl.verify(signature, bound, publicKey);
};

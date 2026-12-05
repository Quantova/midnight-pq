import { blake2b } from '@noble/hashes/blake2.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

// MIP-0034 certificate beacon. Epoch randomness comes from the hash of the finality certificate, which binds the committee attestations.
const BEACON_TAG = 'midnight:mip0034-attest[v1]';

const u64be = (n) => {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n), false);
  return b;
};

const cat = (...parts) => {
  const len = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(len);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};

const requireHash = (blockHash) => {
  if (!(blockHash instanceof Uint8Array) || blockHash.length !== 32) {
    throw new Error('blockHash must be a 32 byte Uint8Array');
  }
  return blockHash;
};

export const attestMessage = (epoch, blockHash) =>
  cat(new TextEncoder().encode(BEACON_TAG), u64be(epoch), requireHash(blockHash));

export const attest = (secretKey, epoch, blockHash) =>
  ml_dsa65.sign(attestMessage(epoch, blockHash), secretKey);

export const verifyCertificate = (cert, committee) => {
  const { epoch, blockHash, attestations } = cert;
  const msg = attestMessage(epoch, blockHash);
  const quorum = Math.floor((2 * committee.length) / 3) + 1;
  let valid = 0;
  const seen = new Set();
  for (const [index, sig] of Object.entries(attestations)) {
    const pk = committee[Number(index)];
    if (!pk || seen.has(index)) continue;
    if (sig.length === 3309 && ml_dsa65.verify(sig, msg, pk)) {
      seen.add(index);
      valid += 1;
    }
  }
  return valid >= quorum;
};

export const certificateDigest = (cert) => {
  const parts = [new TextEncoder().encode(BEACON_TAG), u64be(cert.epoch), requireHash(cert.blockHash)];
  const indices = Object.keys(cert.attestations).map(Number).sort((a, b) => a - b);
  for (const i of indices) parts.push(u64be(i), cert.attestations[i]);
  return blake2b(cat(...parts), { dkLen: 32 });
};

export const advance = (previousRandomness, cert) => {
  if (!(previousRandomness instanceof Uint8Array) || previousRandomness.length !== 32) {
    throw new Error('previousRandomness must be a 32 byte Uint8Array');
  }
  return blake2b(cat(previousRandomness, certificateDigest(cert)), { dkLen: 32 });
};

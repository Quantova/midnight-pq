// The certificate beacon of MIP-0034. Epoch randomness is derived from the hash
// of the finality certificate, and the certificate binds the committee's
// ML-DSA-65 attestations over the finalized block. The beacon adds no new key
// and no new round, its output is a fixed 32 bytes whatever the committee size,
// and it cannot be steered without the committee secret keys. Bias resistance
// reduces to a two thirds honest committee, and the residual is a bounded last
// actor influence of the same class as a commit and reveal beacon.
import { blake2b } from '@noble/hashes/blake2.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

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

// The message every committee member attests for a finalized block.
export const attestMessage = (epoch, blockHash) =>
  cat(new TextEncoder().encode(BEACON_TAG), u64be(epoch), blockHash);

// A committee member attests a finalized block with its ML-DSA-65 secret key.
export const attest = (secretKey, epoch, blockHash) =>
  ml_dsa65.sign(attestMessage(epoch, blockHash), secretKey);

// Verify a certificate. committee is the ordered list of member public keys,
// attestations is a map from member index to signature. The certificate is
// valid when at least a two thirds quorum of distinct members attest the block.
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

// The 32 byte digest of a certificate, over the block it finalizes and the
// sorted attestations it carries, so the digest binds the committee signatures.
export const certificateDigest = (cert) => {
  const parts = [new TextEncoder().encode(BEACON_TAG), u64be(cert.epoch), cert.blockHash];
  const indices = Object.keys(cert.attestations).map(Number).sort((a, b) => a - b);
  for (const i of indices) parts.push(u64be(i), cert.attestations[i]);
  return blake2b(cat(...parts), { dkLen: 32 });
};

// Advance the epoch randomness by folding the previous randomness with the
// certificate digest. The output is 32 bytes and quantum safe, since it rests
// on Blake2b and on the committee ML-DSA signatures the certificate binds.
export const advance = (previousRandomness, cert) =>
  blake2b(cat(previousRandomness, certificateDigest(cert)), { dkLen: 32 });

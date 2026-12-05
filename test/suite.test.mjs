import assert from 'node:assert/strict';
import {
  MLDSA65, scheme, deriveSeed, deriveKeyPair,
  addressCommitment, addressHex, signData, verifyData,
  attestMessage, attest, verifyCertificate, certificateDigest, advance,
} from '../src/index.mjs';

let passed = 0;
const test = (name, fn) => { fn(); passed += 1; };
const seed = new Uint8Array(32).fill(1);

test('scheme sizes match FIPS 204 ML-DSA-65', () => {
  assert.equal(MLDSA65.publicKey, 1952);
  assert.equal(MLDSA65.signature, 3309);
  assert.equal(scheme('mldsa65').securityLevel, 3);
});

test('unknown scheme throws', () => {
  assert.throws(() => scheme('nope'));
});

test('seed derivation is deterministic and 32 bytes', () => {
  const a = deriveSeed(seed, 'mldsa65', 0);
  const b = deriveSeed(seed, 'mldsa65', 0);
  assert.equal(a.length, 32);
  assert.deepEqual(a, b);
});

test('seed derivation rejects a short wallet seed', () => {
  assert.throws(() => deriveSeed(new Uint8Array(16), 'mldsa65', 0));
});

test('seed derivation rejects an out of range account', () => {
  assert.throws(() => deriveSeed(seed, 'mldsa65', -1));
  assert.throws(() => deriveSeed(seed, 'mldsa65', 2 ** 32));
});

test('distinct accounts give distinct keys', () => {
  const k0 = deriveKeyPair(seed, 'mldsa65', 0);
  const k1 = deriveKeyPair(seed, 'mldsa65', 1);
  assert.equal(k0.publicKey.length, 1952);
  assert.notDeepEqual(k0.publicKey, k1.publicKey);
});

test('address commits to tag and key, 32 bytes', () => {
  const { publicKey } = deriveKeyPair(seed);
  const c = addressCommitment(publicKey);
  assert.equal(c.length, 32);
  assert.ok(addressHex(publicKey).startsWith('mldsa65_'));
});

test('address rejects a wrong length key', () => {
  assert.throws(() => addressCommitment(new Uint8Array(10)));
});

test('sign and verify round trip on the tx path', () => {
  const { publicKey, secretKey } = deriveKeyPair(seed);
  const m = new TextEncoder().encode('spend 10 to alice');
  const sig = signData(secretKey, m, { context: 'tx' });
  assert.equal(sig.length, 3309);
  assert.equal(verifyData(publicKey, m, sig, { context: 'tx' }), true);
});

test('a signature does not verify across contexts', () => {
  const { publicKey, secretKey } = deriveKeyPair(seed);
  const m = new TextEncoder().encode('message');
  const sig = signData(secretKey, m, { context: 'tx' });
  assert.equal(verifyData(publicKey, m, sig, { context: 'msg' }), false);
});

test('a tampered message is rejected', () => {
  const { publicKey, secretKey } = deriveKeyPair(seed);
  const m = new TextEncoder().encode('pay 5');
  const sig = signData(secretKey, m, { context: 'msg' });
  assert.equal(verifyData(publicKey, new TextEncoder().encode('pay 6'), sig, { context: 'msg' }), false);
});

test('a signature from another key is rejected', () => {
  const a = deriveKeyPair(seed, 'mldsa65', 0);
  const b = deriveKeyPair(seed, 'mldsa65', 1);
  const m = new TextEncoder().encode('x');
  const sig = signData(a.secretKey, m, { context: 'tx' });
  assert.equal(verifyData(b.publicKey, m, sig, { context: 'tx' }), false);
});

test('a wrong length signature is rejected without throwing', () => {
  const { publicKey } = deriveKeyPair(seed);
  const m = new TextEncoder().encode('x');
  assert.equal(verifyData(publicKey, m, new Uint8Array(10), { context: 'msg' }), false);
});

test('an unknown context throws', () => {
  const { secretKey } = deriveKeyPair(seed);
  assert.throws(() => signData(secretKey, new Uint8Array(1), { context: 'other' }));
});

const committeeOf = (n) => Array.from({ length: n }, (_, i) =>
  deriveKeyPair(new Uint8Array(32).fill(i + 2)));
const certFrom = (members, epoch, blockHash, attesters) => {
  const attestations = {};
  for (const i of attesters) attestations[i] = attest(members[i].secretKey, epoch, blockHash);
  return { epoch, blockHash, attestations };
};

test('certificate verifies with a two thirds quorum', () => {
  const members = committeeOf(4);
  const pks = members.map((m) => m.publicKey);
  const cert = certFrom(members, 7n, new Uint8Array(32).fill(9), [0, 1, 2]);
  assert.equal(verifyCertificate(cert, pks), true);
});

test('certificate fails below quorum', () => {
  const members = committeeOf(4);
  const pks = members.map((m) => m.publicKey);
  const cert = certFrom(members, 7n, new Uint8Array(32).fill(9), [0, 1]);
  assert.equal(verifyCertificate(cert, pks), false);
});

test('a forged attestation is not counted', () => {
  const members = committeeOf(4);
  const pks = members.map((m) => m.publicKey);
  const cert = certFrom(members, 7n, new Uint8Array(32).fill(9), [0, 1]);
  cert.attestations[2] = new Uint8Array(3309);
  assert.equal(verifyCertificate(cert, pks), false);
});

test('an attestation under the wrong block is not counted', () => {
  const members = committeeOf(4);
  const pks = members.map((m) => m.publicKey);
  const cert = certFrom(members, 7n, new Uint8Array(32).fill(9), [0, 1]);
  cert.attestations[2] = attest(members[2].secretKey, 7n, new Uint8Array(32).fill(8));
  assert.equal(verifyCertificate(cert, pks), false);
});

test('attest and digest reject a wrong length block hash', () => {
  const members = committeeOf(4);
  assert.throws(() => attestMessage(1n, new Uint8Array(31)));
  assert.throws(() => certificateDigest({ epoch: 1n, blockHash: new Uint8Array(10), attestations: {} }));
});

test('beacon output is deterministic and 32 bytes flat in committee size', () => {
  const prev = new Uint8Array(32).fill(0);
  const small = committeeOf(4);
  const large = committeeOf(100);
  const cs = certFrom(small, 1n, new Uint8Array(32).fill(9), [0, 1, 2]);
  const cl = certFrom(large, 1n, new Uint8Array(32).fill(9), Array.from({ length: 67 }, (_, i) => i));
  const rs = advance(prev, cs);
  const rl = advance(prev, cl);
  assert.equal(rs.length, 32);
  assert.equal(rl.length, 32);
  assert.deepEqual(advance(prev, cs), rs);
});

test('advance rejects a wrong length previous randomness', () => {
  const members = committeeOf(4);
  const cert = certFrom(members, 1n, new Uint8Array(32).fill(9), [0, 1, 2]);
  assert.throws(() => advance(new Uint8Array(16), cert));
});

test('distinct certificates give distinct randomness', () => {
  const members = committeeOf(4);
  const prev = new Uint8Array(32).fill(0);
  const c1 = certFrom(members, 1n, new Uint8Array(32).fill(9), [0, 1, 2]);
  const c2 = certFrom(members, 2n, new Uint8Array(32).fill(8), [0, 1, 2]);
  assert.notDeepEqual(advance(prev, c1), advance(prev, c2));
  assert.equal(certificateDigest(c1).length, 32);
});

console.log(`\nmidnight-pq reference library: ${passed}/${passed} passed`);

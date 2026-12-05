# midnight-pq

Reference tooling for the post quantum standards Quantova authored for Midnight. It implements the spending authorization, the signing paths, the address binding and the consensus randomness beacon in plain JavaScript, so a wallet or a service can build against the standards today and check its own encoding against a known reference.

The library tracks these proposals.

- MPS-0051, post quantum spending authorization for unshielded outputs, merged
- The ML-DSA-65 signature MIP, which adds the scheme, the address separator and the two signing contexts
- MIP-0034, post quantum consensus randomness, the certificate beacon

## Install

```
npm install @quantovainc/midnight-pq
```

## What it does

Keys are ML-DSA-65 under FIPS 204, at NIST security level 3, with a 1952 byte public key and a 3309 byte signature. The signing seed is derived from the wallet seed by HMAC and outside BIP-32, since an exposed extended public key together with a quantum capable adversary would yield every child key.

```js
import {
  deriveKeyPair, addressCommitment, signData, verifyData,
  attest, verifyCertificate, advance,
} from '@quantovainc/midnight-pq';

const wallet = crypto.getRandomValues(new Uint8Array(32));
const { publicKey, secretKey } = deriveKeyPair(wallet, 'mldsa65', 0);

// An address commits to the scheme tag and the public key.
const address = addressCommitment(publicKey);

// Signing is domain separated by a versioned context. The whole message is
// signed and never pre hashed, so the strength is that of ML-DSA-65.
const message = new TextEncoder().encode('spend 10 to alice');
const sig = signData(secretKey, message, { context: 'tx' });
verifyData(publicKey, message, sig, { context: 'tx' }); // true
```

## Consensus randomness

The certificate beacon of MIP-0034 derives epoch randomness from the hash of the finality certificate, and the certificate binds the committee's ML-DSA-65 attestations. The beacon adds no new key and no new round, and its output is a fixed 32 bytes whatever the committee size.

```js
const randomness = advance(previousRandomness, certificate);
```

A certificate is valid when at least a two thirds quorum of distinct committee members attest the finalized block, which `verifyCertificate` checks.

## Test

```
npm test
```

The suite covers the scheme sizes, deterministic key derivation, the address binding, context separation on the two signing paths, quorum on the certificate, rejection of a forged attestation, and a beacon that is deterministic and flat in the committee size.

## Scope

This is a reference. It reproduces the encodings and the checks the standards define so an implementation can be held to them. It is not a wallet and it is not consensus code.

## License

Apache-2.0

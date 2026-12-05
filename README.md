# midnight-pq

Reference implementation of the post quantum standards Quantova authored for Midnight. It covers the spending key, the two signing paths, the address binding and the consensus randomness beacon, in plain JavaScript.

Standards tracked.

- MPS-0051, post quantum spending authorization for unshielded outputs
- The ML-DSA-65 signature MIP, scheme, address separator and signing contexts
- MIP-0034, post quantum consensus randomness, the certificate beacon

## Install

```
npm install @quantovainc/midnight-pq
```

## Keys and signing

Keys are ML-DSA-65 under FIPS 204, a 1952 byte public key and a 3309 byte signature. The seed is derived from the wallet seed by HMAC, outside BIP-32. Signing is domain separated by a versioned context and the whole message is signed.

```js
import { deriveKeyPair, addressCommitment, signData, verifyData } from '@quantovainc/midnight-pq';

const { publicKey, secretKey } = deriveKeyPair(walletSeed, 'mldsa65', 0);
const address = addressCommitment(publicKey);

const message = new TextEncoder().encode('spend 10 to alice');
const sig = signData(secretKey, message, { context: 'tx' });
verifyData(publicKey, message, sig, { context: 'tx' }); // true
```

## Certificate beacon

MIP-0034 derives epoch randomness from the hash of the finality certificate, which binds the committee ML-DSA-65 attestations. The output is 32 bytes whatever the committee size.

```js
const randomness = advance(previousRandomness, certificate);
```

`verifyCertificate` accepts a certificate when a two thirds quorum of distinct members attest the block.

## Test

```
npm test
```

## Scope

A reference for the encodings and checks the standards define. Not a wallet, not consensus code.

## License

Apache-2.0

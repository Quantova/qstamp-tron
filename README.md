# Qstamp for TRON

Qstamp for TRON is post quantum content timestamp anchoring on the TRON network.
It produces evidence that a record existed in an exact form no later than a
stated moment, and it lets any third party confirm that evidence without
trusting the party that created it. Only a salted commitment is written to the
chain. No record content, fingerprint or salt is ever published.

This is the TRON member of the Qstamp family. It keeps the Qstamp core
construction byte for byte and binds it to TRON, so a TRON receipt verifies
under the same rule as every other Qstamp.

## What is written and what stays private

The records, their fingerprints and their salts, and the receipts, stay on the
systems of the organisation that holds them. What reaches the chain is one 32
byte commitment per batch, the record kind, and the ordinary data of the
transaction, namely the signer, the contract, the block and the time. The
commitment is a SHA3 output over salted values, it cannot be reversed into any
record, and a fresh 256 bit salt per record stops anyone confirming a guess
about low entropy content.

## Cryptographic construction

1. Leaf. Each record is reduced to a 32 byte digest with SHA3-256 or SHA2-256.
   The leaf is `SHA3-256(0x00, QSTAMP/LEAF/V1, algorithm, digest, salt)`.
2. Tree. Leaves form a binary hash tree following RFC 9162 section 2.1. A node
   is `SHA3-256(0x01, left, right)`. One batch holds up to 1048576 records.
3. Commitment. The value written on chain is
   `SHA3-256(0x02, QSTAMP/ROOT/V1, genesis, contract, signer, kind, size, root)`.
   The contract and signer enter as the 21 byte TRON address, `0x41` then the 20
   byte account. Binding the genesis, the contract, the signer, the kind and the
   size means a batch cannot be replayed on another chain or contract and cannot
   be claimed by another signer who copies the commitment from a pending
   transaction.

## The contract

`contracts/QstampTron.sol` is the anchor. It holds no state, no funds, no owner
and no upgrade path, so there is nothing to drain, pause or replace. `stamp`
emits `Stamped(signer, commitment, kind)`. `stampUntil` takes a deadline in
seconds and records the commitment only while the block time is at or before
that deadline, emitting `StampedUntil(signer, commitment, kind, deadline)`, so a
record that must be anchored before an expiry can never be anchored after it.

## Live on Nile

Deployed and anchored on the TRON Nile testnet, verifiable by anyone.

- Contract `TWvqfe9MnbUCCvxJCgxWFZ1QNrQdjwNsNY`
- stamp transaction `362617f9e05e61058983c8ae2fe78cd77eb37d015bcabbef48c8a8bb3ec4ce28`
- stampUntil transaction `c3312d3e9aaaae4d6dea490d456c298fe088e5fd5108c67b02e21fee03192ed9`
- commitment `63bce58542f9f4321327482bc35594a7816195c5ef1360fc6d451445fe5fd58e`

The on chain commitment equals the recomputed commitment for both calls. The
anchor block is solidified, so the evidence is final.

## Verify

The commitment is computed the same way in three languages and all three agree.

```
node test/run.mjs test/vectors.json
python3 tools/commitment_check.py test/vectors.json
cd go && go run . ../test/vectors.json
```

A receipt verifies on its own, the record root rebuilds from its inclusion path
and the commitment recomputes.

```
node src/verify.mjs receipt.json
python3 tools/tron_verify.py receipt.json
```

Finality, a receipt is treated as settled only once its anchor block is
solidified.

```
node src/finality.mjs receipt.json
```

## Security

The verifiers carry no dependencies, the JavaScript one uses only `node:crypto`,
the Python one only the standard library and the Go one only the standard
library including `crypto/sha3`. Only the signer depends on TronWeb, pinned to an
exact version with a committed lockfile. All hex is parsed strictly and a
malformed value is rejected rather than coerced. The host is https only with no
silent downgrade. A flipped byte in any field is rejected by the verifiers. The
construction is proven identical across the three languages over a fixed vector
set and over a fuzz of hundreds of random batches.

## Standard and references

NIST FIPS 202 SHA3. RFC 9162 Merkle tree. TRON TIP-899 address binding, `0x41`
then `Keccak-256(public_key)[12..32]`, Base58Check.

## License

Apache License 2.0 or the MIT license, at your option. Author Paul O'Neil,
founder of Quantova.

// Copyright 2026 Quantova Inc
// SPDX-License-Identifier: Apache-2.0 OR MIT

// Strict verifier for a TRON Qstamp receipt. It parses every field with exact
// length and character rules, rebuilds the record root from its inclusion path,
// recomputes the TRON bound commitment, and checks it equals the value the
// receipt carries from the chain. Malformed input is rejected, never coerced.
import { readFileSync } from 'node:fs';
import { leafHash, rootFromPath, commitment } from './commitment.mjs';

function hex32(name, value) {
  if (typeof value !== 'string' || !/^[0-9a-f]{64}$/i.test(value)) {
    throw new Error(name + ' must be 32 bytes written as 64 hexadecimal characters');
  }
  return Buffer.from(value, 'hex');
}

function verifyReceipt(receipt) {
  if (!receipt || typeof receipt !== 'object') throw new Error('a receipt is an object');
  const rec = receipt.record;
  const proof = receipt.proof;
  if (!rec || !proof) throw new Error('a receipt needs a record and a proof');
  if (!Number.isSafeInteger(proof.index) || !Number.isSafeInteger(proof.size)) {
    throw new Error('the proof index and size are integers');
  }
  const leaf = leafHash(rec.alg, hex32('a digest', rec.digest), hex32('a salt', rec.salt));
  const root = hex32('a root', receipt.root);
  const path = (Array.isArray(proof.path) ? proof.path : []).map((p, i) => hex32('path node ' + i, p));
  const rebuilt = rootFromPath(leaf, proof.index, proof.size, path);
  const rootOk = rebuilt !== null && rebuilt.equals(root);
  const c = commitment(root, proof.size, {
    genesis: receipt.chain.genesis,
    contract: receipt.contract,
    sender: receipt.sender,
    kind: receipt.kind,
  }).toString('hex');
  const onchain = receipt.anchor.commitment;
  if (typeof onchain !== 'string' || !/^[0-9a-f]{64}$/i.test(onchain)) {
    throw new Error('the anchored commitment must be 64 hexadecimal characters');
  }
  return { rootOk, commitment: c, matches: rootOk && c === onchain.toLowerCase() };
}

export { verifyReceipt, hex32 };

if (import.meta.url === `file://${process.argv[1]}`) {
  const r = JSON.parse(readFileSync(process.argv[2]));
  const res = verifyReceipt(r);
  console.log('root rebuilt from path :', res.rootOk);
  console.log('recomputed commitment  :', res.commitment);
  console.log('commitment from chain  :', r.anchor.commitment);
  console.log('RESULT                 :', res.matches ? 'MATCH' : 'MISMATCH');
  process.exit(res.matches ? 0 : 1);
}

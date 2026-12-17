// Copyright 2026 Quantova Inc
// SPDX-License-Identifier: Apache-2.0 OR MIT

// JavaScript computation of the TRON bound Qstamp commitment over the vector
// set, printed in the same form as the Python mirror so the two can be diffed.
// It also rebuilds every record root from its own inclusion path, proving the
// receipt verification path agrees with the tree builder.
import { readFileSync } from 'node:fs';
import {
  leafHash, tree, rootFromPath, commitment, tronAddressString,
} from '../src/commitment.mjs';

const hex = (h) => Buffer.from(h, 'hex');
const path = process.argv[2] || new URL('./vectors.json', import.meta.url).pathname;
const suite = JSON.parse(readFileSync(path));

let failed = 0;
for (const v of suite.vectors) {
  const contract = tronAddressString(Buffer.concat([Buffer.from([0x41]), hex(v.contract)]));
  const sender = tronAddressString(Buffer.concat([Buffer.from([0x41]), hex(v.sender)]));
  const leaves = v.records.map((r) => leafHash(r.alg, hex(r.digest), hex(r.salt)));
  const { root, paths } = tree(leaves);
  for (let i = 0; i < leaves.length; i += 1) {
    const rebuilt = rootFromPath(leaves[i], i, leaves.length, paths[i]);
    if (rebuilt === null || !rebuilt.equals(root)) {
      failed += 1;
      console.error(`PROOF FAIL ${v.name} index ${i}`);
    }
  }
  const c = commitment(root, leaves.length, { genesis: v.genesis, contract, sender, kind: v.kind });
  console.log(`${v.name}  root=${root.toString('hex')}  commitment=${c.toString('hex')}`);
}
process.exit(failed === 0 ? 0 : 1);

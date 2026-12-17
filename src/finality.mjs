// Copyright 2026 Quantova Inc
// SPDX-License-Identifier: Apache-2.0 OR MIT

// Finality helper. A TRON block is settled once it is solidified by the super
// representative set, so a receipt must not be treated as final until its anchor
// block is at or below the solidified height. This refuses to confirm a receipt
// whose block is only included and not yet solidified.
import { readFileSync } from 'node:fs';

async function solidifiedHeight(host) {
  if (!/^https:\/\//i.test(host)) throw new Error('the TRON host must be https');
  const res = await fetch(host.replace(/\/$/, '') + '/walletsolidity/getnowblock', { method: 'POST' });
  const body = await res.json();
  const n = body && body.block_header && body.block_header.raw_data && body.block_header.raw_data.number;
  if (!Number.isSafeInteger(n)) throw new Error('the solidified height could not be read');
  return n;
}

async function isFinal(host, block) {
  const solidified = await solidifiedHeight(host);
  return { solidified, block, final: Number.isSafeInteger(block) && block <= solidified };
}

export { solidifiedHeight, isFinal };

if (import.meta.url === `file://${process.argv[1]}`) {
  const receipt = JSON.parse(readFileSync(process.argv[2]));
  const host = process.argv[3] || process.env.QSTAMP_TRON_HOST || 'https://nile.trongrid.io';
  const block = receipt.anchor.block;
  const r = await isFinal(host, block);
  console.log('anchor block     :', r.block);
  console.log('solidified height:', r.solidified);
  console.log('RESULT           :', r.final ? 'FINAL' : 'NOT YET FINAL');
  process.exit(r.final ? 0 : 1);
}

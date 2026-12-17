// Copyright 2026 Quantova Inc
// SPDX-License-Identifier: Apache-2.0 OR MIT

// Live deploy and anchor of QstampTron on a TRON network. It deploys the anchor
// contract, computes a TRON bound Qstamp commitment over a sample record, calls
// stamp and stampUntil, reads each commitment back from the transaction log, and
// writes a receipt. The on chain commitment must equal the recomputed one.
import { TronWeb } from 'tronweb';
import { readFileSync, writeFileSync } from 'node:fs';
import { createHash, randomBytes } from 'node:crypto';
import { leafHash, tree, commitment, rootFromPath } from './commitment.mjs';

const HERE = new URL('.', import.meta.url).pathname;
const ROOT = HERE + '..';
const acct = JSON.parse(readFileSync(ROOT + '/.account.json', 'utf8'));
const abi = JSON.parse(readFileSync(ROOT + '/build/contracts_QstampTron_sol_QstampTron.abi', 'utf8'));
const bytecode = readFileSync(ROOT + '/build/contracts_QstampTron_sol_QstampTron.bin', 'utf8').trim();
const GENESIS = '0000000000000000d698d4192c56cb6be724a558448e2684802de4d6cd8690dc';

const FULLHOST = process.env.QSTAMP_TRON_HOST || 'https://nile.trongrid.io';
if (!/^https:\/\//i.test(FULLHOST)) throw new Error('the TRON host must be https so the request is protected in transit');
const tw = new TronWeb({ fullHost: FULLHOST, privateKey: acct.privateKey });
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const sha3 = (b) => createHash('sha3-256').update(b).digest();

async function logFor(txid) {
  for (let i = 0; i < 30; i += 1) {
    const info = await tw.trx.getTransactionInfo(txid);
    if (info && info.id) return info;
    await wait(2000);
  }
  throw new Error('transaction ' + txid + ' not confirmed in time');
}

// Read the commitment from the exact event this contract emits, not by raw
// offset. The log must carry the event signature topic and be emitted by the
// contract itself, otherwise a log from another contract could be mistaken for
// the anchor.
function eventCommitment(info, contractHex, signature) {
  const topic = TronWeb.sha3(signature).replace(/^0x/, '').toLowerCase();
  const addr = contractHex.replace(/^0x/, '').replace(/^41/, '').toLowerCase();
  for (const l of info.log || []) {
    const a = (l.address || '').toLowerCase();
    const t = ((l.topics || [])[0] || '').toLowerCase();
    if (a === addr && t === topic) {
      if (typeof l.data !== 'string' || l.data.length < 64) throw new Error('the event data is too short');
      return l.data.slice(0, 64);
    }
  }
  throw new Error('no ' + signature + ' event from the contract in this transaction');
}

function stampOne(contractB58, kind, content) {
  const digest = sha3(Buffer.from(content, 'utf8'));
  const salt = randomBytes(32);
  const leaf = leafHash('sha3-256', digest, salt);
  const { root, paths } = tree([leaf]);
  const ctx = { genesis: GENESIS, contract: contractB58, sender: acct.address_base58, kind: String(kind) };
  const c = commitment(root, 1, ctx);
  const ok = rootFromPath(leaf, 0, 1, paths[0]);
  if (!ok || !ok.equals(root)) throw new Error('local proof failed');
  return {
    record: { alg: 'sha3-256', digest: digest.toString('hex'), salt: salt.toString('hex') },
    root: root.toString('hex'),
    commitment: c.toString('hex'),
  };
}

const main = async () => {
  console.log('deploying QstampTron to Nile as', acct.address_base58);
  const instance = await tw.contract().new({ abi, bytecode, feeLimit: 1000000000, callValue: 0, parameters: [] });
  const contractB58 = tw.address.fromHex(instance.address);
  console.log('contract:', contractB58, '(hex', instance.address + ')');
  const c = tw.contract(abi, contractB58);

  const a = stampOne(contractB58, 6, 'Quantova Qstamp on TRON Nile, stamp, ' + new Date().toISOString());
  const txStamp = await c.stamp('0x' + a.commitment, '6').send({ feeLimit: 200000000 });
  console.log('stamp tx:', txStamp);
  const infoStamp = await logFor(txStamp);
  const onchainStamp = eventCommitment(infoStamp, instance.address, "Stamped(address,bytes32,uint64)");

  const deadline = Math.floor(Date.now() / 1000) + 3600;
  const b = stampOne(contractB58, 6, 'Quantova Qstamp on TRON Nile, stampUntil, ' + new Date().toISOString());
  const txUntil = await c.stampUntil('0x' + b.commitment, '6', String(deadline)).send({ feeLimit: 200000000 });
  console.log('stampUntil tx:', txUntil, 'deadline', deadline);
  const infoUntil = await logFor(txUntil);
  const onchainUntil = eventCommitment(infoUntil, instance.address, "StampedUntil(address,bytes32,uint64,uint64)");

  const receipt = {
    chain: { id: 'nile', genesis: GENESIS },
    contract: contractB58,
    kind: '6',
    sender: acct.address_base58,
    record: a.record,
    proof: { index: 0, size: 1, path: [] },
    root: a.root,
    anchor: { sender: acct.address_base58, tx: txStamp, block: infoStamp.blockNumber, commitment: onchainStamp },
  };
  writeFileSync(ROOT + '/receipt.json', JSON.stringify(receipt, null, 2) + '\n');

  const okStamp = onchainStamp === a.commitment && infoStamp.receipt.result === 'SUCCESS';
  const okUntil = onchainUntil === b.commitment && infoUntil.receipt.result === 'SUCCESS';
  console.log('');
  console.log('stamp      on chain commitment == recomputed :', okStamp);
  console.log('stampUntil on chain commitment == recomputed :', okUntil);
  console.log('stamp block        :', infoStamp.blockNumber);
  console.log('stampUntil block   :', infoUntil.blockNumber);
  console.log('receipt written    : receipt.json');
  if (!okStamp || !okUntil) process.exit(1);
};

main().catch((e) => { console.error('ERROR', e.message || e); process.exit(1); });

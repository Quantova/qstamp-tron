// Copyright 2026 Quantova Inc
// SPDX-License-Identifier: Apache-2.0 OR MIT

// Qstamp commitment construction bound to TRON. The leaf, node and root hashes
// follow the Qstamp core construction byte for byte, SHA3-256 throughout with
// RFC 9162 domain separation. The only TRON specific part is the address, which
// enters the root as the 21 byte on chain form, 0x41 then the 20 byte account.
// A TRON receipt therefore verifies under the same rule as every other Qstamp.
import { createHash } from 'node:crypto';

const LEAF_TAG = Buffer.from('QSTAMP/LEAF/V1', 'ascii');
const ROOT_TAG = Buffer.from('QSTAMP/ROOT/V1', 'ascii');
const LEAF_PREFIX = Buffer.from([0x00]);
const NODE_PREFIX = Buffer.from([0x01]);
const ROOT_PREFIX = Buffer.from([0x02]);
const ALG_IDS = { 'sha3-256': 1, 'sha256': 2 };
const MAX_LEAVES = 1 << 20;
const MAX_PATH = 20;
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

function sha3(...parts) {
  const h = createHash('sha3-256');
  for (const p of parts) h.update(p);
  return h.digest();
}

function sha256(buf) {
  return createHash('sha256').update(buf).digest();
}

function bytes32(value, what) {
  if (!Buffer.isBuffer(value) || value.length !== 32) throw new Error(what + ' is 32 bytes');
  return value;
}

function algorithmId(alg) {
  if (!Object.prototype.hasOwnProperty.call(ALG_IDS, alg)) throw new Error('unsupported digest algorithm ' + alg);
  return ALG_IDS[alg];
}

function base58Encode(buf) {
  let n = 0n;
  for (const b of buf) n = n * 256n + BigInt(b);
  let out = '';
  while (n > 0n) {
    const r = Number(n % 58n);
    n /= 58n;
    out = B58[r] + out;
  }
  for (const b of buf) {
    if (b === 0) out = '1' + out;
    else break;
  }
  return out;
}

function base58Decode(str) {
  if (typeof str !== 'string' || str.length === 0) throw new Error('a TRON address is a base58 string');
  let n = 0n;
  for (const ch of str) {
    const v = B58.indexOf(ch);
    if (v < 0) throw new Error('a TRON address holds a character that is not base58');
    n = n * 58n + BigInt(v);
  }
  const bytes = [];
  while (n > 0n) {
    bytes.unshift(Number(n % 256n));
    n /= 256n;
  }
  for (const ch of str) {
    if (ch === '1') bytes.unshift(0);
    else break;
  }
  return Buffer.from(bytes);
}

// A TRON base58check address decodes to 25 bytes, 0x41 then the 20 byte account
// then a 4 byte double SHA-256 checksum. The 21 byte prefix is what binds here.
function tronAddressBytes(address) {
  const raw = base58Decode(address);
  if (raw.length !== 25) throw new Error('a TRON address decodes to 25 bytes');
  const body = raw.subarray(0, 21);
  const check = raw.subarray(21);
  if (body[0] !== 0x41) throw new Error('a TRON address begins with 0x41');
  const want = sha256(sha256(body)).subarray(0, 4);
  if (!check.equals(want)) throw new Error('a TRON address has a bad checksum');
  return Buffer.from(body);
}

function tronAddressString(body21) {
  if (!Buffer.isBuffer(body21) || body21.length !== 21 || body21[0] !== 0x41) {
    throw new Error('a TRON address body is 21 bytes beginning with 0x41');
  }
  const check = sha256(sha256(body21)).subarray(0, 4);
  return base58Encode(Buffer.concat([body21, check]));
}

function kindWord(kind) {
  const k = typeof kind === 'bigint' ? kind : BigInt(kind);
  if (k < 0n || k > (1n << 64n) - 1n) throw new Error('a record kind fits in 64 bits');
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(k);
  return b;
}

function leafHash(alg, digest, salt) {
  const id = algorithmId(alg);
  bytes32(digest, 'a digest');
  bytes32(salt, 'a salt');
  return sha3(LEAF_PREFIX, LEAF_TAG, Buffer.from([id]), digest, salt);
}

function nodeHash(left, right) {
  return sha3(NODE_PREFIX, bytes32(left, 'a tree node'), bytes32(right, 'a tree node'));
}

function splitPoint(n) {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

function build(hashes, lo, hi, paths) {
  const n = hi - lo;
  if (n === 1) return hashes[lo];
  const k = splitPoint(n);
  const left = build(hashes, lo, lo + k, paths);
  const right = build(hashes, lo + k, hi, paths);
  for (let i = lo; i < lo + k; i += 1) paths[i].push(right);
  for (let i = lo + k; i < hi; i += 1) paths[i].push(left);
  return nodeHash(left, right);
}

function tree(leafHashes) {
  if (!Array.isArray(leafHashes) || leafHashes.length === 0) throw new Error('a batch needs at least one record');
  if (leafHashes.length > MAX_LEAVES) throw new Error('a batch holds at most ' + MAX_LEAVES + ' records');
  for (const h of leafHashes) bytes32(h, 'a leaf hash');
  const paths = leafHashes.map(() => []);
  const root = build(leafHashes, 0, leafHashes.length, paths);
  return { root, paths };
}

function rootFromPath(leaf, index, size, path) {
  if (!Buffer.isBuffer(leaf) || leaf.length !== 32) return null;
  if (!Number.isSafeInteger(index) || !Number.isSafeInteger(size) || size < 1 || size > MAX_LEAVES) return null;
  if (index < 0 || index >= size) return null;
  if (!Array.isArray(path) || path.length > MAX_PATH) return null;
  let fn = index;
  let sn = size - 1;
  let r = leaf;
  for (const p of path) {
    if (!Buffer.isBuffer(p) || p.length !== 32) return null;
    if (sn === 0) return null;
    if ((fn & 1) === 1 || fn === sn) {
      r = nodeHash(p, r);
      while ((fn & 1) === 0 && fn !== 0) {
        fn = Math.floor(fn / 2);
        sn = Math.floor(sn / 2);
      }
    } else {
      r = nodeHash(r, p);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  if (sn !== 0) return null;
  return r;
}

// commitment = SHA3(0x02, QSTAMP/ROOT/V1, genesis, contract, sender, kind, size, root)
function commitment(root, size, context) {
  bytes32(root, 'a root');
  if (!Number.isSafeInteger(size) || size < 1 || size > MAX_LEAVES) throw new Error('a batch size is out of range');
  if (!context || typeof context !== 'object') throw new Error('a commitment needs its chain context');
  if (typeof context.genesis !== 'string' || !/^[0-9a-f]{64}$/.test(context.genesis)) throw new Error('the genesis hash is 64 lowercase hexadecimal characters');
  const s = Buffer.alloc(8);
  s.writeBigUInt64BE(BigInt(size));
  return sha3(
    ROOT_PREFIX,
    ROOT_TAG,
    Buffer.from(context.genesis, 'hex'),
    tronAddressBytes(context.contract),
    tronAddressBytes(context.sender),
    kindWord(context.kind),
    s,
    root,
  );
}

export {
  MAX_LEAVES,
  MAX_PATH,
  leafHash,
  nodeHash,
  tree,
  rootFromPath,
  commitment,
  tronAddressBytes,
  tronAddressString,
  base58Encode,
  base58Decode,
};

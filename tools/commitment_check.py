# Copyright 2026 Quantova Inc
# SPDX-License-Identifier: Apache-2.0 OR MIT

# Independent Python computation of the TRON bound Qstamp commitment, used to
# cross check the JavaScript SDK over one vector set. The construction is the
# Qstamp core leaf, node and root, SHA3-256 throughout, with the TRON 21 byte
# address, 0x41 then the 20 byte account, bound into the root.
import hashlib
import json
import sys
from pathlib import Path

LEAF_TAG = b"QSTAMP/LEAF/V1"
ROOT_TAG = b"QSTAMP/ROOT/V1"
ALG_IDS = {"sha3-256": 1, "sha256": 2}
MAX_LEAVES = 1 << 20
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def sha3(*parts):
    h = hashlib.sha3_256()
    for p in parts:
        h.update(p)
    return h.digest()


def sha256(buf):
    return hashlib.sha256(buf).digest()


def b58encode(buf):
    n = int.from_bytes(buf, "big")
    out = ""
    while n > 0:
        n, r = divmod(n, 58)
        out = B58[r] + out
    for b in buf:
        if b == 0:
            out = "1" + out
        else:
            break
    return out


def b58decode(s):
    n = 0
    for ch in s:
        v = B58.find(ch)
        if v < 0:
            raise ValueError("a TRON address holds a character that is not base58")
        n = n * 58 + v
    body = bytearray()
    while n > 0:
        body.insert(0, n & 0xFF)
        n >>= 8
    for ch in s:
        if ch == "1":
            body.insert(0, 0)
        else:
            break
    return bytes(body)


def tron_address_string(body21):
    if len(body21) != 21 or body21[0] != 0x41:
        raise ValueError("a TRON address body is 21 bytes beginning with 0x41")
    check = sha256(sha256(body21))[:4]
    return b58encode(body21 + check)


def tron_address_bytes(address):
    raw = b58decode(address)
    if len(raw) != 25:
        raise ValueError("a TRON address decodes to 25 bytes")
    body, check = raw[:21], raw[21:]
    if body[0] != 0x41:
        raise ValueError("a TRON address begins with 0x41")
    if sha256(sha256(body))[:4] != check:
        raise ValueError("a TRON address has a bad checksum")
    return body


def leaf_hash(alg, digest, salt):
    aid = ALG_IDS[alg]
    if len(digest) != 32 or len(salt) != 32:
        raise ValueError("a digest and a salt are 32 bytes")
    return sha3(b"\x00", LEAF_TAG, bytes([aid]), digest, salt)


def node_hash(left, right):
    return sha3(b"\x01", left, right)


def split_point(n):
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def build(hashes, lo, hi, paths):
    n = hi - lo
    if n == 1:
        return hashes[lo]
    k = split_point(n)
    left = build(hashes, lo, lo + k, paths)
    right = build(hashes, lo + k, hi, paths)
    for i in range(lo, lo + k):
        paths[i].append(right)
    for i in range(lo + k, hi):
        paths[i].append(left)
    return node_hash(left, right)


def tree(leaves):
    paths = [[] for _ in leaves]
    root = build(leaves, 0, len(leaves), paths)
    return root, paths


def commitment(root, size, ctx):
    if len(root) != 32 or size < 1 or size > MAX_LEAVES:
        raise ValueError("a root is 32 bytes and a size is in range")
    genesis = bytes.fromhex(ctx["genesis"])
    return sha3(
        b"\x02",
        ROOT_TAG,
        genesis,
        tron_address_bytes(ctx["contract"]),
        tron_address_bytes(ctx["sender"]),
        int(ctx["kind"]).to_bytes(8, "big"),
        size.to_bytes(8, "big"),
        root,
    )


def main():
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "test" / "vectors.json"
    suite = json.loads(path.read_text())
    for v in suite["vectors"]:
        contract = tron_address_string(b"\x41" + bytes.fromhex(v["contract"]))
        sender = tron_address_string(b"\x41" + bytes.fromhex(v["sender"]))
        leaves = [leaf_hash(r["alg"], bytes.fromhex(r["digest"]), bytes.fromhex(r["salt"])) for r in v["records"]]
        root, _ = tree(leaves)
        c = commitment(root, len(leaves), {"genesis": v["genesis"], "contract": contract, "sender": sender, "kind": v["kind"]})
        print(f"{v['name']}  root={root.hex()}  commitment={c.hex()}")


if __name__ == "__main__":
    main()

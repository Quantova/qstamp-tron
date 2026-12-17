# Copyright 2026 Quantova Inc
# SPDX-License-Identifier: Apache-2.0 OR MIT

# Independent Python verification of a TRON Qstamp receipt. It recomputes the
# leaf, the root and the TRON bound commitment from the receipt alone and checks
# that the commitment equals the value the receipt carries from the chain.
import json
import sys
from pathlib import Path

import commitment_check as q


def main():
    receipt = json.loads(Path(sys.argv[1]).read_text())
    rec = receipt["record"]
    leaf = q.leaf_hash(rec["alg"], bytes.fromhex(rec["digest"]), bytes.fromhex(rec["salt"]))
    root = bytes.fromhex(receipt["root"])
    size = receipt["proof"]["size"]
    if size == 1:
        root_ok = leaf == root
    else:
        root_ok = None
    ctx = {
        "genesis": receipt["chain"]["genesis"],
        "contract": receipt["contract"],
        "sender": receipt["sender"],
        "kind": receipt["kind"],
    }
    c = q.commitment(root, size, ctx).hex()
    onchain = receipt["anchor"]["commitment"]
    verdict = bool(root_ok) and c == onchain
    print("root from record matches receipt root :", root_ok)
    print("recomputed commitment                 :", c)
    print("commitment carried from the chain      :", onchain)
    print("RESULT                                 :", "MATCH" if verdict else "MISMATCH")
    sys.exit(0 if verdict else 1)


if __name__ == "__main__":
    main()

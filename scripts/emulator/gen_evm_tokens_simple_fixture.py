#!/usr/bin/env python3
"""Regenerate fixtures/evm_tokens_simple_certified.json.

  gen_evm_tokens_simple_fixture.py <keepkey-vault app dir> <certify.ts> <worker/shared dir>

The third argument is read-only: the already-signed production flat entries named
in PROD_PICKS are taken as bodies (same bytes the issuer signed) and re-wrapped
under the TEST root, so the replays show exactly what those signed entries show.

Writes every UNSIGNED definition of the group (flat 0x05 bodies and ERC-7730
programs), has certify.ts wrap them under the public TEST root of keepkey-vault's
unit tests, and stores the result next to this script. Never uses the issuer.
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PYK = os.path.join(HERE, "..", "..", "deps", "python-keepkey")
sys.path[:0] = [HERE, PYK]

import evm_tokens_simple_defs as flat  # noqa: E402
import evm_tokens_simple_programs as progs  # noqa: E402
from keepkeylib import erc7730  # noqa: E402


# (chain, contract, selector) -> fixture id; bodies of entries the issuer signed.
PROD_PICKS = {
    (8453, "833589fcd6edb6e08f4c7c32d4f71b54bda02913", "095ea7b3"): "prod-base-usdc-approve",
    (8453, "833589fcd6edb6e08f4c7c32d4f71b54bda02913", "a9059cbb"): "prod-base-usdc-transfer",
    (8453, "940181a94a35a4569e4529a3cdfb74e38fd98631", "a9059cbb"): "prod-base-aero-transfer",
    (1, "dc035d45d973e3ec169d2276ddab16f1e407384f", "095ea7b3"): "prod-usds-approve",
    (1, "a3931d71877c0e7a3148cb7eb4463524fec27fbd", "a9059cbb"): "prod-susds-transfer",
    (42161, "af88d065e77c8cc2239327c5edb3a432268e5831", "a9059cbb"): "prod-arb-usdc-transfer",
    (8453, "1111111111166b7fe7bd91427724b487980afc69", "095ea7b3"): "prod-base-zora-approve",
}


def production_bodies(shared):
    import glob
    found = {}
    for path in sorted(glob.glob(os.path.join(shared, "production-catalog-batch*.json"))):
        for e in json.load(open(path))["entries"]:
            if e["kind"] != 1:
                continue
            h = bytes.fromhex(e["entry_hex"])
            key = (int.from_bytes(h[1:5], "big"), h[5:25].hex(), h[25:29].hex())
            if key not in PROD_PICKS or h[0] not in (2, 5):
                continue
            # Several approve entries exist for a token; the generic one names
            # any spender (the others pin one).
            if key[2] == "095ea7b3" and h[0] == 5 and b"Allow {0} to spend" not in h:
                continue
            if True:
                found[PROD_PICKS[key]] = {"kind": "flat", "body_hex": e["entry_hex"]}
    missing = set(PROD_PICKS.values()) - set(found)
    assert not missing, missing
    return found


def main():
    vault, certify, shared = sys.argv[1:4]
    spec = flat.unsigned_bodies()
    spec.update(production_bodies(shared))
    for p in progs.programs() + progs.clanker_programs():
        # certify.ts takes the program out of this envelope and re-signs it.
        spec[p["id"]] = {"kind": "k773", "envelope_hex": erc7730.sign_envelope(
            p["program"], bytes(139), bytes([1]) * 32).hex()}
    out = os.path.join(HERE, "fixtures", "evm_tokens_simple_certified.json")
    with tempfile.TemporaryDirectory() as tmp:
        src = os.path.join(tmp, "in.json")
        json.dump(spec, open(src, "w"))
        subprocess.run(["bun", certify, vault, src, out], cwd=vault, check=True)


if __name__ == "__main__":
    main()

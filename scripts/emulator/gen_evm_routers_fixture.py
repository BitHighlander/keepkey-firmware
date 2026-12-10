#!/usr/bin/env python3
"""Regenerate fixtures/evm_routers_certified.json.

  gen_evm_routers_fixture.py <keepkey-vault app dir> <certify.ts>

Wraps every UNSIGNED evm-routers definition (flat 0x07 Universal Router
decoders and ERC-7730 programs) in a certified envelope signed by the public
TEST root and delegate of keepkey-vault's unit tests, never the issuer
(certify.ts is the evm-tokens-simple rig's). The emulator must run with
KK_CLEARSIGN_TEST_ROOT set to the root recorded in the fixture."""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PYK = os.path.join(HERE, "..", "..", "deps", "python-keepkey")
sys.path[:0] = [HERE, PYK]

import evm_routers_defs as flat  # noqa: E402
import evm_routers_programs as progs  # noqa: E402
from keepkeylib import erc7730  # noqa: E402

BASE_TOKENS = [("833589fcd6edb6e08f4c7c32d4f71b54bda02913", 6, "USDC"),
               ("4200000000000000000000000000000000000006", 18, "WETH"),
               ("940181a94a35a4569e4529a3cdfb74e38fd98631", 18, "AERO")]
NAMED = {"ur-aerodrome-8453": BASE_TOKENS, "ur-uniswap-v212-8453": BASE_TOKENS}


def main():
    vault, certify = sys.argv[1:3]
    spec = flat.unsigned_bodies(NAMED)
    for p in progs.compile_all():
        assert p["program"], (p["id"], p["error"])
        spec[p["id"]] = {"kind": "k773", "envelope_hex": erc7730.sign_envelope(
            p["program"], bytes(139), bytes([1]) * 32).hex()}
    out = os.path.join(HERE, "fixtures", "evm_routers_certified.json")
    with tempfile.TemporaryDirectory() as tmp:
        src = os.path.join(tmp, "in.json")
        json.dump(spec, open(src, "w"))
        subprocess.run(["bun", certify, vault, src, out], cwd=vault, check=True)


if __name__ == "__main__":
    main()

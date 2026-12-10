#!/usr/bin/env python3
"""Write the UNSIGNED evm-routers drafts: one JSON file per definition (the
ERC-7730 descriptor the compiler took, or the flat 0x07 body) into DIR.

  export_evm_routers_definitions.py DIR

Nothing here is signed; signing is the issuer's step."""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "..", "deps", "python-keepkey")]

import evm_routers_defs as flat  # noqa: E402
import evm_routers_programs as progs  # noqa: E402
from gen_evm_routers_fixture import NAMED  # noqa: E402


def main():
    out = sys.argv[1]
    os.makedirs(os.path.join(out, "erc7730"), exist_ok=True)
    os.makedirs(os.path.join(out, "flat-0x07"), exist_ok=True)
    index = []
    for p in progs.compile_all():
        doc = {"id": p["id"], "rows": p["rows"], "chain": p["chain"],
               "contract": "any address (header zero)" if p["any_address"] else p["contract"],
               "selector": "0x" + p["selector"], "signature": p["sig"],
               "program_bytes": len(p["program"]), "descriptor": p["desc"]}
        json.dump(doc, open(os.path.join(out, "erc7730", p["id"] + ".json"), "w"), indent=1)
        index.append((p["rows"], p["chain"], doc["contract"], doc["selector"], p["id"]))
    for id_, chain, router, title in flat.ROUTERS:
        named = NAMED.get(flat.deadline_id(id_), [])
        body = flat.decoder_body(chain, router, title, named, flat.selector(id_))
        doc = {"id": id_, "rows": [135, 136, 148] if "aerodrome" not in id_ else [148],
               "chain": chain, "contract": "0x" + router, "selector": "0x" + flat.selector(id_).hex(),
               "title": title, "named_tokens": named, "body_hex": body.hex()}
        json.dump(doc, open(os.path.join(out, "flat-0x07", id_ + ".json"), "w"), indent=1)
        index.append((doc["rows"], chain, doc["contract"], doc["selector"], id_))
    json.dump([dict(rows=r, chain=c, contract=a, selector=s, id=i) for r, c, a, s, i in index],
              open(os.path.join(out, "index.json"), "w"), indent=1)
    print(len(index), "drafts")


if __name__ == "__main__":
    main()

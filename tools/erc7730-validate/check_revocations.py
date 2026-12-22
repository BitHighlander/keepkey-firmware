"""Check the full withdrawal set, including leaves outside the registry."""
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "deps/python-keepkey"))
from keepkeylib.erc7730_compiler import EXTENDED_CAPABILITIES

# lib/firmware/erc7730_revoked.inc holds 18 withdrawn leaves today; fewer means
# one was dropped by mistake. Raise this when a withdrawal is added.
MIN_WITHDRAWALS = 18


def check(source):
    table = re.sub(r"/\*.*?\*/", "", source, flags=re.S)
    rows = [row for row in table.split(",") if row.strip()]
    leaves = set()
    for row in rows:
        literal = re.sub(r'[\s"]', "", row)
        if not re.fullmatch(r"(?:\\x[0-9a-fA-F]{2}){32}", literal):
            raise ValueError("Malformed ERC-7730 withdrawal")
        leaves.add(bytes.fromhex(literal.replace("\\x", "")))
    if len(leaves) < MIN_WITHDRAWALS or len(leaves) != len(rows):
        raise ValueError("Missing or duplicate ERC-7730 withdrawals")
    if leaves != EXTENDED_CAPABILITIES["revoked_leaves"]:
        raise ValueError("Firmware and Python withdrawal sets differ")
    print("Verified %d ERC-7730 withdrawals against the pinned compiler" % len(leaves))


if __name__ == "__main__":
    check((ROOT / "lib/firmware/erc7730_revoked.inc").read_text())

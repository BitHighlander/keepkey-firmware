#!/usr/bin/env python3
"""Ensure ARM artifacts advertise the feature set Vault will enforce.

Vault cannot query Features while a device is in bootloader mode, so it scans
the candidate payload for the same marker the running firmware later returns in
Features.firmware_variant. A bitcoin-only image without this marker looks like
full firmware both before and after flash, leaving unsupported chains visible.
"""

import argparse
import re
import shutil
import subprocess
from pathlib import Path


REQUIRED_BITCOIN_SYMBOLS = (
    b"fsm_msgGetAddress",
    b"fsm_msgGetPublicKey",
    b"fsm_msgSignTx",
)
FORBIDDEN_HANDLER_PREFIXES = (
    b"fsm_msgBinance",
    b"fsm_msgClearsignAttestor",
    b"fsm_msgCosmos",
    b"fsm_msgEos",
    b"fsm_msgEthereum",
    b"fsm_msgHive",
    b"fsm_msgLoadClearsignSigner",
    b"fsm_msgMayachain",
    b"fsm_msgMonero",
    b"fsm_msgNano",
    b"fsm_msgOsmosis",
    b"fsm_msgRipple",
    b"fsm_msgSolana",
    b"fsm_msgTendermint",
    b"fsm_msgThorchain",
    b"fsm_msgTon",
    b"fsm_msgTron",
    b"fsm_msgZcash",
)


def functions(path):
    reader = shutil.which("arm-none-eabi-readelf") or "readelf"
    rows = subprocess.check_output([reader, "-WSs", path]).splitlines()
    executable = set()
    names = set()
    for row in rows:
        section = re.match(rb"\s*\[\s*(\d+)\]\s+(?:\S+\s+){6}(\S+)", row)
        if section and b"X" in section[2]:
            executable.add(section[1])
        fields = row.split()
        if len(fields) == 8 and fields[3] == b"FUNC" and fields[6] in executable:
            names.add(re.sub(rb"(?:\.(?:isra|constprop|part|clone|lto_priv)\.\d+|\.cold)+$", b"", fields[7]))
    return names


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--artifact", required=True, type=Path)
    parser.add_argument("--elf", required=True, type=Path)
    parser.add_argument("--variant", required=True, choices=("full", "bitcoin-only"))
    args = parser.parse_args()

    data = args.artifact.read_bytes()
    if len(data) >= 256 and data.startswith(b"KPKY"):
        data = data[256:]
    count = data.count(b"KeepKeyBTC") + data.count(b"EmulatorBTC")

    if args.variant == "bitcoin-only" and count == 0:
        raise SystemExit(
            "bitcoin-only artifact does not embed a Bitcoin-only marker; Vault cannot "
            "identify or restrict this firmware"
        )
    if args.variant == "full" and count != 0:
        raise SystemExit(
            "full artifact embeds a Bitcoin-only marker; Vault would misclassify it as "
            "bitcoin-only"
        )

    if args.variant == "bitcoin-only":
        handlers = functions(args.elf)
        missing = [symbol.decode() for symbol in REQUIRED_BITCOIN_SYMBOLS if symbol not in handlers]
        if missing:
            raise SystemExit(
                "bitcoin-only ELF is missing core Bitcoin handlers: "
                + ", ".join(missing)
            )
        present = [prefix.decode() for prefix in FORBIDDEN_HANDLER_PREFIXES if any(name.startswith(prefix) for name in handlers)]
        if present:
            raise SystemExit(
                "bitcoin-only ELF contains non-Bitcoin message handlers: "
                + ", ".join(present)
            )

    print(
        f"Firmware identity verified: variant={args.variant}, "
        f"Bitcoin-only markers={count}"
        + (", Bitcoin handlers present and altcoin handlers absent"
           if args.variant == "bitcoin-only" else "")
    )


if __name__ == "__main__":
    main()

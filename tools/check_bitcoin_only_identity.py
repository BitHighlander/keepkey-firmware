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
import tempfile
from pathlib import Path


REQUIRED_BITCOIN_SYMBOLS = (
    b"fsm_msgGetAddress",
    b"fsm_msgGetPublicKey",
    b"fsm_msgSignTx",
)
REQUIRED_FULL_SYMBOLS = (b"fsm_msgEthereumSignTx", b"fsm_msgCosmosSignTx", b"fsm_msgSolanaSignTx")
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


def check_payload(data: bytes, variant: str) -> None:
    """Check the hardware product marker in the payload without its KPKY header."""
    if b"Emulator" in data:
        raise SystemExit("ARM artifact contains an emulator marker")
    if variant == "bitcoin-only":
        if b"KeepKeyBTC\0" not in data:
            raise SystemExit("bitcoin-only artifact lacks the KeepKeyBTC device marker")
    elif b"KeepKeyBTC" in data:
        raise SystemExit("full artifact embeds a Bitcoin-only marker")


def linked_image(elf: Path) -> bytes:
    """Recreate the bytes emitted by the firmware link, including the header."""
    tool = shutil.which("arm-none-eabi-objcopy") or "objcopy"
    with elf.open("rb") as stream:
        header = stream.read(20)
    if header[:7] != b"\x7fELF\x01\x01\x01" or header[16:] != b"\x02\x00\x28\x00":
        raise SystemExit("Expected a 32-bit little-endian ARM executable")
    # The release runner can use host binutils without the ARM cross tools.
    with tempfile.TemporaryDirectory() as folder:
        target = Path(folder) / "firmware.bin"
        subprocess.run([tool, "-I", "elf32-little", "-O", "binary",
                        elf.resolve(), target], check=True)
        return target.read_bytes()


def payload(image: bytes) -> bytes:
    """Only the signing header may change after the ELF is built."""
    if (len(image) <= 256 or not image.startswith(b"KPKY") or
            int.from_bytes(image[4:8], "little") != len(image) - 256):
        raise SystemExit("Malformed or incomplete KPKY artifact")
    return image[256:]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--artifact", required=True, type=Path)
    parser.add_argument("--elf", required=True, type=Path)
    parser.add_argument("--variant", required=True, choices=("full", "bitcoin-only"))
    args = parser.parse_args()

    data = payload(args.artifact.read_bytes())
    check_payload(data, args.variant)

    handlers = functions(args.elf)
    required = REQUIRED_BITCOIN_SYMBOLS
    if args.variant == "full":
        required += REQUIRED_FULL_SYMBOLS
    missing = [name.decode() for name in required if name not in handlers]
    if missing:
        raise SystemExit(f"{args.variant} ELF is missing required handlers: " + ", ".join(missing))

    if args.variant == "bitcoin-only":
        present = [prefix.decode() for prefix in FORBIDDEN_HANDLER_PREFIXES if any(name.startswith(prefix) for name in handlers)]
        if present:
            raise SystemExit(
                "bitcoin-only ELF contains non-Bitcoin message handlers: "
                + ", ".join(present)
            )

    if data != payload(linked_image(args.elf)):
        raise SystemExit("Firmware artifact payload differs from the linked ELF")

    print(f"Firmware identity verified: variant={args.variant}, required handlers present")


if __name__ == "__main__":
    main()

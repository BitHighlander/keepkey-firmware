#!/usr/bin/env python3
"""Require the production ClearSign root in both distributable libraries."""

from pathlib import Path
import sys


PRODUCTION_ROOT = bytes.fromhex(
    "027c1fde75db6c36393e095e0dc5ab9a5bcf1ae9eb92b5d36e212a2bf7f8a6e321")
ALPHA_ROOT = bytes.fromhex(
    "02de9231b2094433235532fb1932e324a2c7304195e12e610c675cccbbd606dae7")


def check(directory):
    for name in ("libkkemu-macos-arm64.dylib", "libkkemu-win-x64.dll"):
        path = directory / name
        if path.is_symlink() or not path.is_file():
            sys.exit("::error::Missing or invalid emulator library: " + name)
        data = path.read_bytes()
        if PRODUCTION_ROOT not in data or ALPHA_ROOT in data:
            sys.exit("::error::Invalid ClearSign roots in " + name)
        print("Production ClearSign root present, alpha root absent: " + name)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: check-emulator-roots.py DIRECTORY")
    check(Path(sys.argv[1]))

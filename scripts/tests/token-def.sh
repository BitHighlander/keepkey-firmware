#!/bin/sh
set -eu
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
row='X(1, "\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa", " A", 10)'
printf '%s\n' "${row%10)}6)" "$row" > "$d/a"
printf '%s\n' "$row" > "$d/b"
if python3 scripts/dedupe-token-def.py "$d/a" "$d/b"; then exit 1; fi
printf '%s\n' "${row%10)}010)" > "$d/a"
if python3 scripts/dedupe-token-def.py "$d/a" "$d/b"; then exit 1; fi

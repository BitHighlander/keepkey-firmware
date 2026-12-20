#!/bin/sh
# Shared local/CI static-analysis invocation. Run from the repository root.
set -eu
if [ "$#" -ne 1 ]; then
  echo 'usage: sh scripts/cppcheck.sh OUTPUT_FILE' >&2
  exit 2
fi
version=$(cat scripts/cppcheck-version)
jobs=$(getconf _NPROCESSORS_ONLN)
installed=$(dpkg-query -W -f='${Version}' cppcheck)
if [ "$installed" != "$version" ]; then
  echo "cppcheck package mismatch: expected $version, got $installed" >&2
  exit 1
fi
expected="Cppcheck ${version%%-*}"
actual=$(cppcheck --version)
if [ "$actual" != "$expected" ]; then
  echo "cppcheck executable mismatch: expected $expected, got $actual" >&2
  exit 1
fi
crypto=deps/crypto/trezor-firmware/crypto
for header in \
  "$crypto/ed25519-donna/modm-donna-32bit.h" \
  deps/device-protocol/messages.proto
do
  if [ ! -r "$header" ]; then
    echo "cppcheck input missing: $header; initialize pinned crypto and protocol submodules" >&2
    exit 1
  fi
done
mkdir -p .cppcheck-build
# Cppcheck matches literal paths, including the include/trezor/crypto symlink.
# Limit direct exclusions under deps/ so --force can discover the required
# USE_MONERO configuration from monero/monero.h. include/pb* is vendored
# nanopb; nothing here is built with MSVC.
exec cppcheck \
  -j "$jobs" \
  --cppcheck-build-dir=.cppcheck-build \
  --enable=warning,style,performance,portability \
  --std=c11 --platform=unspecified --inconclusive --force --inline-suppr \
  --config-exclude=include/trezor/crypto/ \
  --config-exclude="$crypto/bignum.h" \
  --config-exclude="$crypto/bip32.h" \
  --config-exclude="$crypto/bip39.h" \
  --config-exclude="$crypto/chacha20poly1305/" \
  --config-exclude="$crypto/ecdsa.h" \
  --config-exclude="$crypto/ed25519-donna/" \
  --config-exclude="$crypto/hasher.h" \
  --config-exclude=include/pb \
  -U_MSC_VER \
  --suppressions-list=.cppcheck-suppressions \
  -I include -I "$crypto" -I deps/device-protocol \
  -DSTM32F2=1 -DUSE_ETHEREUM=1 -DUSE_KECCAK=1 -DUSE_NANO=1 \
  -DPB_FIELD_16BIT=1 -DEMULATOR=1 \
  '--template=::warning file={file},line={line},col={column}::{severity}: {message} [{id}]' \
  --output-file="$1" --error-exitcode=1 \
  lib/ include/keepkey/ tools/

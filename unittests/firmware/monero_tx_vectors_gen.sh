#!/bin/sh
# Regenerates unittests/firmware/monero_tx_vectors.h: runs the MoneroTx unit
# tests so they record every transaction they assemble from the signer's
# replies, and checks each record with Monero Core v0.18.5.4.
#
#   monero_tx_vectors_gen.sh FIRMWARE_UNIT OUTDIR
#
# FIRMWARE_UNIT is a built bin/firmware-unit. Also needs:
#   MONERO_CORE_SRC    monero-project/monero checkout at tag v0.18.5.4
#   MONERO_CORE_BUILD  its CMake build tree (libringct.a and friends)
#   MONERO_DEPS        prefix holding boost, openssl@3, libsodium, unbound and
#                      hidapi (default: /opt/homebrew/opt, macOS Homebrew)
#   KEEPKEY_UDP_PORT   a free UDP port for the test binary (default 22050)
# The header is only replaced when Core agrees with every record: it accepts
# every transaction the signer produced and rejects every tampered copy.
set -eu
unset CDPATH
UNIT=$1
OUT=$2
HERE=$(cd "$(dirname "$0")" && pwd -P)
DEPS=${MONERO_DEPS:-/opt/homebrew/opt}
S=${MONERO_CORE_SRC:?set MONERO_CORE_SRC to a Monero Core checkout}
B=${MONERO_CORE_BUILD:?set MONERO_CORE_BUILD to its CMake build tree}
# The header names this Core release (monero_tx_core_verify.cpp), so refuse
# any other source or a build tree configured from elsewhere.
CORE_TAG=v0.18.5.4
if [ "$(git -C "$S" describe --tags --exact-match HEAD 2>/dev/null)" != "$CORE_TAG" ] ||
  ! git -C "$S" diff --quiet HEAD; then
  echo "MONERO_CORE_SRC must be an unmodified checkout of $CORE_TAG" >&2
  exit 1
fi
CORE_HOME=$(sed -n 's/^CMAKE_HOME_DIRECTORY:INTERNAL=//p' "$B/CMakeCache.txt" 2>/dev/null || true)
if [ -z "$CORE_HOME" ] ||
  [ "$(cd "$CORE_HOME" && pwd -P)" != "$(cd "$S" && pwd -P)" ]; then
  echo "MONERO_CORE_BUILD must be configured from MONERO_CORE_SRC" >&2
  exit 1
fi
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd -P)
if [ "$OUT" -ef "$HERE" ]; then
  echo "OUTDIR must differ from the checked-in header directory" >&2
  exit 1
fi
# Never open pre-existing output links while generating or checking records.
STAGE=$(mktemp -d "$OUT/.monero-tx-vectors.XXXXXXXX")
trap 'rm -rf "$STAGE"' EXIT
trap 'exit 1' HUP INT TERM

# The tests write a record per transaction instead of comparing it with the
# committed digest; Core decides below. This includes the no-change sweep
# and two-recipient cases; regenerate with this Core harness after changes,
# never insert transaction digests by hand.
KK_XMR_TX_RECORDS="$STAGE/tx_records.bin" \
  KEEPKEY_UDP_PORT=${KEEPKEY_UDP_PORT:-22050} \
  GTEST_FILTER='MoneroTx.*VerifiesWithMoneroCore' "$UNIT" \
  >"$STAGE/tx_unit.log" 2>&1 || {
  tail -30 "$STAGE/tx_unit.log"
  echo "the signer tests failed; header NOT updated" >&2
  exit 1
}

c++ -std=c++14 -O2 -I"$S/src" -I"$S/contrib/epee/include" \
  -I"$S/external/easylogging++" -I"$S/external" -I"$B" \
  -I"$DEPS/boost/include" -I"$DEPS/libsodium/include" \
  -I"$DEPS/openssl@3/include" \
  "$HERE/monero_tx_core_verify.cpp" -o "$STAGE/monero_tx_core_verify" \
  "$B/src/ringct/libringct.a" "$B/src/cryptonote_basic/libcryptonote_basic.a" \
  "$B/src/cryptonote_basic/libcryptonote_format_utils_basic.a" \
  "$B/src/ringct/libringct_basic.a" "$B/src/device/libdevice.a" \
  "$B/src/common/libcommon.a" "$B/src/crypto/libcncrypto.a" \
  "$B/src/checkpoints/libcheckpoints.a" "$B/src/libversion.a" \
  "$B/contrib/epee/src/libepee.a" "$B/external/easylogging++/libeasylogging.a" \
  "$B/external/randomx/librandomx.a" -L"$DEPS/boost/lib" -lboost_thread \
  -lboost_filesystem -lboost_chrono -lboost_serialization \
  -lboost_program_options -lboost_date_time -lboost_regex -lboost_locale \
  -lboost_atomic -L"$DEPS/openssl@3/lib" -lssl -lcrypto \
  -L"$DEPS/libsodium/lib" -lsodium -L"$DEPS/unbound/lib" -lunbound \
  -L"$DEPS/hidapi/lib" -lhidapi -framework AppKit -framework CoreFoundation \
  -framework IOKit -framework Security
if ! "$STAGE/monero_tx_core_verify" --generate "$STAGE/tx_records.bin" \
  "$STAGE/monero_tx_vectors.h" >"$STAGE/tx_core_verify.log"; then
  cat "$STAGE/tx_core_verify.log"
  echo "Monero Core disagrees with a record; header NOT updated" >&2
  exit 1
fi
cat "$STAGE/tx_core_verify.log"
for artifact in tx_records.bin tx_unit.log monero_tx_core_verify tx_core_verify.log monero_tx_vectors.h; do
  mv -f "$STAGE/$artifact" "$OUT/"
done
cp "$OUT/monero_tx_vectors.h" "$HERE/monero_tx_vectors.h"
echo "updated $HERE/monero_tx_vectors.h"

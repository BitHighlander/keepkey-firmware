#!/bin/sh
# usage: run_typed_data_coverage.sh <kkemu-build-dir> <python-keepkey> <udp-port> <log> [pytest args]
#
# Starts a blank-flash standalone emulator on a non-default UDP port (never the
# default one: its flash may hold a real wallet), links the coverage test into
# python-keepkey's tests directory, runs it and stops the emulator. Set
# KK_CLEARSIGN_TEST_ROOT to the public test root named in the certified class
# to run that class instead of skipping it. KK_TD_REPLAY_JSON=<file> records
# every screen of every replay.
set -e
B=$1; P=$2; PORT=$3; L=$4; shift 4
HERE=$(cd "$(dirname "$0")" && pwd)
ln -sf "$HERE/test_typed_data_coverage.py" "$P/tests/test_typed_data_coverage.py"
S=$(mktemp -d)
(cd "$S"; KEEPKEY_UDP_PORT=$PORT exec "$B/bin/kkemu" >"$S/e.log" 2>&1) & E=$!
trap 'kill $E 2>/dev/null' EXIT
sleep 1
printf PINGPING | nc -u -w2 127.0.0.1 "$PORT" >/dev/null 2>&1 || true
cd "$P/tests"
KK_UDP_TIMEOUT=${KK_UDP_TIMEOUT:-240} KK_FORCE_UDP=1 \
  KK_TRANSPORT_MAIN=127.0.0.1:$PORT KK_TRANSPORT_DEBUG=127.0.0.1:$((PORT+1)) \
  PYTHONPATH=.. python -m pytest -p no:warnings -q -rf --tb=short \
  test_typed_data_coverage.py "$@" > "$L" 2>&1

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
case "$PORT" in '' | 0* | *[!0-9]* | 11043 | 11044 | 11045) exit 1;; esac
[ "$PORT" -lt 65535 ] || exit 1
HERE=$(cd "$(dirname "$0")" && pwd)
ln -sf "$HERE/test_typed_data_coverage.py" "$P/tests/test_typed_data_coverage.py"
S=$(mktemp -d)
(cd "$S"; KEEPKEY_UDP_PORT=$PORT exec "$B/bin/kkemu" >"$S/e.log" 2>&1) & E=$!
trap 'kill $E 2>/dev/null' EXIT
i=0
until grep -Fq "UDP ports $PORT (main) and $((PORT+1)) (debug); both sockets bound" "$S/e.log" 2>/dev/null; do
  kill -0 "$E" 2>/dev/null && [ "$i" -lt 100 ] || { cat "$S/e.log" >&2; exit 1; }
  i=$((i+1))
  sleep 0.05
done
kill -0 "$E"
printf PINGPING | nc -u -w2 127.0.0.1 "$PORT" >/dev/null 2>&1 || true
cd "$P/tests"
KK_UDP_TIMEOUT=${KK_UDP_TIMEOUT:-240} KK_FORCE_UDP=1 \
  KK_TRANSPORT_MAIN=127.0.0.1:$PORT KK_TRANSPORT_DEBUG=127.0.0.1:$((PORT+1)) \
  PYTHONPATH=.. python -m pytest -p no:warnings -q -rf --tb=short \
  test_typed_data_coverage.py "$@" > "$L" 2>&1

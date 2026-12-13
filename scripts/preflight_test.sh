#!/bin/sh
set -eu
sed -n '/^  publish-emulator-libs:/,/^    steps:/p' .github/workflows/ci.yml |
  grep -qx '    concurrency: emulator-dylib-latest'

step() { :; }
fail() { failed=1; }
failed=0
git() { echo "submodule.probe.path ."; }
awk() { return 2; }
check=$(sed -n '/^step "submodules/,/^step "duplicate/p' scripts/preflight.sh)
eval "$check"
test "$failed" = 1
failed=0
git() { return 128; }
eval "$(sed -n '/^step "duplicate/,/^step "every unit/p' scripts/preflight.sh)"
test "$failed" = 1

failed=0
CF=false
find() { return 1; }
eval "$(sed -n '/^if \[ -z "\$CF"/,/^fi$/p' scripts/preflight.sh)"
test "$failed" = 1

part=all KK_CI_REHEARSAL=1 FW_VERSION=
eval "$(sed -n '/^export PYTHONPATH=/,/^if .* = broad /{ / = broad /d; s|/kkemu/|./|g; p; }' scripts/emulator/python-keepkey-tests.sh)"
sh -c ': "${FW_VERSION:?missing firmware version}"'

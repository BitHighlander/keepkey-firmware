#!/bin/sh
[ -n "${BASH_VERSION:-}" ] || exec bash "$0" "$@"
set -eu
set -o pipefail
sed -n '/^  publish-emulator-libs:/,/^    steps:/p' .github/workflows/ci.yml |
  grep -qx '    concurrency: emulator-dylib-latest'

d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
git init -q "$d"
mkdir "$d/unittests"
touch "$d/unittests/orphan.cpp"
echo 'add_executable(orphan EXCLUDE_FROM_ALL orphan.cpp)' > "$d/unittests/CMakeLists.txt"
git -C "$d" add .
python3 -B -c 'from scripts.preflight_checks import unbuilt_tests; import sys; assert unbuilt_tests(sys.argv[1]) == ["unittests/orphan.cpp"]' "$d"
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
check=$(sed -n '/^step "duplicate/,/^step "every unit/p' scripts/preflight.sh); eval "$check"
test "$failed" = 1

failed=0
CF=false
find() { return 1; }
check=$(sed -n '/^if \[ -z "\$CF"/,/^fi$/p' scripts/preflight.sh); eval "$check"
test "$failed" = 1

part=all KK_CI_REHEARSAL=1 FW_VERSION=
check=$(sed -n '/^export PYTHONPATH=/,/^if .* = broad /{ / = broad /d; s|/kkemu/|./|g; p; }' scripts/emulator/python-keepkey-tests.sh); eval "$check"
sh -c ': "${FW_VERSION:?missing firmware version}"'
ln -s /usr/bin/false "$d/grep"
PATH="$d:$PATH" make help && exit 1
sed() { echo 7.17.0; return 2; }
if (FW_VERSION=; eval "$check"); then exit 1; fi

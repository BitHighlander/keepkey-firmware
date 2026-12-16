#!/bin/sh
[ -n "${BASH_VERSION:-}" ] || exec bash "$0" "$@"
set -eu
set -o pipefail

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

ln -s /usr/bin/false "$d/grep"
if PATH="$d:$PATH" make help; then exit 1; fi

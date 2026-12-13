#!/bin/sh
set -eu
sed -n '/^  publish-emulator-libs:/,/^    steps:/p' .github/workflows/ci.yml |
  grep -qx '    concurrency: emulator-dylib-latest'

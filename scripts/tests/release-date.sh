#!/bin/sh
set -eu
stamp=$(grep '^[[:space:]]*date -u +built_at=' .github/workflows/ci.yml) || {
  echo "Missing release timestamp command" >&2
  exit 1
}
status=0
bash -ec "date() { return 7; }; $stamp" || status=$?
test "$status" -eq 7

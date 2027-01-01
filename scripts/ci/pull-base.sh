#!/usr/bin/env bash
# CI may use the local GHCR mirror. A release test cache miss uses Docker Hub.
set -euo pipefail

if [[ ! "$BASE_IMAGE" =~ ^kktech/firmware@sha256:[0-9a-f]{64}$ ]]; then
  echo "::error::Expected a digest-pinned firmware builder" >&2
  exit 1
fi

if [[ ${1:-} != --hub-only ]]; then
  owner=$(printf '%s' "$GITHUB_REPOSITORY_OWNER" | LC_ALL=C tr '[:upper:]' '[:lower:]')
  [[ "$owner" =~ ^[a-z0-9][a-z0-9-]*$ ]] || exit 1
  mirror="ghcr.io/$owner/firmware@${BASE_IMAGE#*@}"
  if docker pull "$mirror"; then
    echo "RESOLVED_BASE=$mirror" >> "$GITHUB_ENV"
    exit 0
  fi
  echo "::warning::Cannot pull the GHCR mirror. Trying the same digest on Docker Hub."
fi

for attempt in 1 2 3; do
  if docker pull "$BASE_IMAGE"; then
    echo "RESOLVED_BASE=$BASE_IMAGE" >> "$GITHUB_ENV"
    exit 0
  fi
  if [[ "$attempt" != 3 ]]; then
    sleep "$((5 * attempt))"
  fi
done
echo "::error::Failed to pull the pinned builder after three attempts" >&2
exit 1

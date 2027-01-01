#!/usr/bin/env bash
# These dependencies all come from Ubuntu. Unrelated vendor feeds on the
# hosted runner must not be required for a firmware test job.
set -euo pipefail
opts=(-o Acquire::Retries=3 -o APT::Update::Error-Mode=any)
if [[ -s /etc/apt/sources.list.d/ubuntu.sources ]]; then
  opts+=(-o Dir::Etc::sourcelist=/etc/apt/sources.list.d/ubuntu.sources -o Dir::Etc::sourceparts=-)
fi
sudo apt-get "${opts[@]}" update
sudo apt-get "${opts[@]}" install -y "$@"

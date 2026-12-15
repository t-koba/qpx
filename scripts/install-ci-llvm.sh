#!/usr/bin/env bash
set -euo pipefail

# A hosted runner's package mirror can recover between consecutive requests.
for attempt in 1 2 3; do
  if sudo apt-get -o APT::Update::Error-Mode=any update; then
    break
  else
    status=$?
    if [ "$attempt" -eq 3 ]; then
      echo "Package metadata update failed after ${attempt} attempts" >&2
      exit "$status"
    fi
    echo "Package metadata update failed on attempt ${attempt}; retrying in 15 seconds" >&2
    sleep 15
  fi
done

sudo apt-get -o Acquire::Retries=3 install -y clang llvm

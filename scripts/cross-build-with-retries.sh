#!/usr/bin/env bash
set -euo pipefail

cross_build_with_ghcr_retry() {
  local attempt log status attempts
  if [[ ! "${CROSS_IMAGE_PULL_ATTEMPTS:-}" =~ ^[1-9][0-9]*$ ||
        ! "${CROSS_IMAGE_PULL_RETRY_DELAY_SECONDS:-}" =~ ^[0-9]+$ ]]; then
    echo "Invalid cross image retry configuration" >&2
    return 2
  fi

  # Bash arithmetic uses signed integers; reject decimal values it cannot
  # represent before a positive retry count can wrap and skip the loop.
  if ! printf -v attempts '%d' "$CROSS_IMAGE_PULL_ATTEMPTS" 2>/dev/null ||
      [[ "$attempts" != "$CROSS_IMAGE_PULL_ATTEMPTS" ]]; then
    echo "Invalid cross image retry configuration" >&2
    return 2
  fi

  for ((attempt = 1; attempt <= attempts; attempt++)); do
    log=$(mktemp)
    if cross build "$@" 2>&1 | tee "$log"; then
      rm -f "$log"
      return 0
    else
      status=$?
    fi

    if [[ "$status" -ne 125 ]] ||
        ! grep -Eq 'docker: failed to copy: httpReadSeeker: failed open: failed to do request: Get "https://ghcr\.io/v2/cross-rs/[^"]+/blobs/sha256:[[:xdigit:]]+": EOF' "$log"; then
      rm -f "$log"
      return "$status"
    fi

    if (( attempt == CROSS_IMAGE_PULL_ATTEMPTS )); then
      echo "GHCR image blob fetch failed after $attempt attempts" >&2
      rm -f "$log"
      return "$status"
    fi
    echo "Transient GHCR image blob EOF; retrying in ${CROSS_IMAGE_PULL_RETRY_DELAY_SECONDS}s (attempt $((attempt + 1))/${CROSS_IMAGE_PULL_ATTEMPTS})" >&2
    rm -f "$log"
    sleep "$CROSS_IMAGE_PULL_RETRY_DELAY_SECONDS"
  done
}

cross_build_with_ghcr_retry "$@"

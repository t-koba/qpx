#!/usr/bin/env bash
set -euo pipefail

# Arguments are command names, optionally followed by :package.
missing=()
for tool in "$@"; do
  if [[ $tool == python3-venv ]]; then
    # Ubuntu splits ensurepip out of python3; importing venv alone isn't enough.
    python3 -c 'import venv, ensurepip' 2>/dev/null || missing+=(python3-venv)
  elif ! command -v "${tool%%:*}" >/dev/null; then
    missing+=("${tool#*:}")
  fi
done
((${#missing[@]})) || exit 0

# These ubuntu-latest jobs run on amd64. Pin both operations to the runner's
# Ubuntu release and archive keyring, independent of third-party runner feeds.
source /etc/os-release
sources=$(mktemp --suffix=.list)
trap 'rm -f "$sources"' EXIT
key=/usr/share/keyrings/ubuntu-archive-keyring.gpg
cat >"$sources" <<LIST
deb [signed-by=$key] https://archive.ubuntu.com/ubuntu $VERSION_CODENAME main universe
deb [signed-by=$key] https://archive.ubuntu.com/ubuntu $VERSION_CODENAME-updates main universe
deb [signed-by=$key] https://security.ubuntu.com/ubuntu $VERSION_CODENAME-security main universe
LIST
apt_opts=(-o Acquire::Retries=5 -o Dir::Etc::sourcelist="$sources" -o Dir::Etc::sourceparts=-)
sudo apt-get "${apt_opts[@]}" update --error-on=any
sudo apt-get "${apt_opts[@]}" install -y --no-install-recommends "${missing[@]}"

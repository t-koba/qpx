#!/usr/bin/env bash
set -euo pipefail

sources=/etc/apt/sources.list.d/ubuntu.sources
if [ "$#" -eq 0 ] || [ ! -r "$sources" ]; then
  echo "Package installation requires package names and Ubuntu distribution sources" >&2
  exit 1
fi

# Use the runner's signed distribution sources without querying unrelated vendor
# repositories. Apply the same source selection to index refresh and installation.
apt_options=(-o "Dir::Etc::sourcelist=$sources" -o "Dir::Etc::sourceparts=-")
sudo apt-get "${apt_options[@]}" -o APT::Update::Error-Mode=any update
sudo apt-get "${apt_options[@]}" install -y "$@"

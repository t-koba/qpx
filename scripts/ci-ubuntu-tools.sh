#!/usr/bin/env bash
set -euo pipefail

# Install missing Ubuntu CI tools through the Ubuntu archive only, so
# third-party runner feeds (e.g. the Microsoft feed behind exit-100 403s)
# can never fail an unrelated lane.
#
# Arguments are either command probes or explicit package names:
#   cmd[:package]  historical mode: `command -v cmd` decides; `package`
#                  (defaulting to `cmd`) is installed when absent. Existing
#                  callers (`nc:netcat-openbsd`, `lsof`, `curl`, ...) keep
#                  this behavior unchanged.
#   <pkg>          package mode: `dpkg-query -W -f='${Status}' <pkg>`
#                  decides; the named package is installed unless its status
#                  is `install ok installed`. This covers packages with no
#                  same-named command (`iproute2`, `libev-dev`,
#                  `nghttp2-client`, `netcat-openbsd`, `apache2-utils`, ...).
#   python3-venv   historical special case: the venv/ensurepip import decides.
#
# When nothing is missing the script exits before touching apt, so warm
# runners run zero package operations. Otherwise both update and install are
# restricted to a temporary sourcelist pinned to the release's Ubuntu
# archive/security pockets (third-party .list files stay disabled via
# sourceparts=-), and only the missing packages are installed.
#
# Install flags are unchanged (`--no-install-recommends`): apt still resolves
# every Depends, which is all the lanes need. The perf/proxy lanes generate
# their own nginx/lighttpd/squid/apache configs in-code with no distro
# `include` of companion files (apache modules resolve via the apache2-bin
# Depends chain; nginx/lighttpd/squid need only their core binaries and
# single-binary tools need nothing else), matching the flags the
# command-probe lanes already ran with.
missing=()
for tool in "$@"; do
  if [[ $tool == python3-venv ]]; then
    # Ubuntu splits ensurepip out of python3; importing venv alone isn't enough.
    python3 -c 'import venv, ensurepip' 2>/dev/null || missing+=(python3-venv)
  elif [[ $tool == *:* ]]; then
    command -v "${tool%%:*}" >/dev/null || missing+=("${tool#*:}")
  elif ! dpkg-query -W -f='${Status}' "$tool" 2>/dev/null | grep -q 'install ok installed'; then
    missing+=("$tool")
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

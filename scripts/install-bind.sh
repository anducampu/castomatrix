#!/usr/bin/env bash
# Finds or unpacks BIND, a DNS server, for tests/acme.rs, without installing it:
#
#   export CMX_NAMED=$(scripts/install-bind.sh)
#
# Debian and Ubuntu only. An installed one is copied: AppArmor lets /usr/sbin/named use only the
# system's own folders.
set -euo pipefail
cd "$(dirname "$0")/.."
dir=$(realpath -m "${CARGO_TARGET_DIR:-target}")/bind
if [[ ! -x $dir/named ]]; then
  rm -rf "$dir"
  mkdir -p "$dir/root"
  if [[ -x /usr/sbin/named ]]; then
    cp /usr/sbin/named "$dir/named"
  else
    (cd "$dir" && apt-get -qq download bind9 bind9-libs >&2 && for f in *.deb; do dpkg -x "$f" root; done)
    libs=$(dirname "$(find "$dir/root" -name 'libisc-*' | head -1)")
    printf '#!/bin/sh\nLD_LIBRARY_PATH=%q exec %q "$@"\n' "$libs" "$dir/root/usr/sbin/named" >"$dir/named"
    chmod +x "$dir/named"
  fi
  "$dir/named" -v >&2
fi
echo "$dir/named"

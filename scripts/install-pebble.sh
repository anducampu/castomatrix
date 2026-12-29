#!/usr/bin/env bash
# Installs Pebble, Let's Encrypt's ACME test server, and its DNS server, for tests/acme.rs:
#
#   export CMX_PEBBLE=$(scripts/install-pebble.sh)
#
# Pinned and checked by hash, into the target directory. x86_64 Linux only.
set -euo pipefail
cd "$(dirname "$0")/.."
version=2.10.3
dir=$(realpath -m "${CARGO_TARGET_DIR:-target}")/pebble-$version
if [[ ! -e $dir/ok ]]; then
  mkdir -p "$dir"
  for f in pebble pebble-challtestsrv; do
    curl -sSfL --retry 3 --max-time 120 -o "$dir/$f.tgz" \
      "https://github.com/letsencrypt/pebble/releases/download/v$version/$f-linux-amd64.tar.gz"
  done
  (cd "$dir" && sha256sum --quiet -c >&2 <<S
7e33cf3e426b67e9e647c44e8cc91683caa8ab331f7a99e5e27fcee291c4c7e2  pebble.tgz
00b2c5ef525cd8ad56cda898a7cac6169a10b0fd3f2a7456fe0cec92e7b36cb6  pebble-challtestsrv.tgz
S
  )
  for f in pebble pebble-challtestsrv; do
    tar -xzf "$dir/$f.tgz" -C "$dir" --strip-components=3 "$f-linux-amd64/linux/amd64/$f"
  done
  # The archives have them without it.
  chmod +x "$dir/pebble" "$dir/pebble-challtestsrv"
  touch "$dir/ok"
fi
echo "$dir"

#!/usr/bin/env bash
# Release artefacts: static musl binaries for x86_64 and aarch64, a .deb for each,
# and SHA256SUMS, in dist/.
#
#   scripts/build-release.sh [x86_64|aarch64 ...]   (default: both)
#
# Needs the Rust targets x86_64-unknown-linux-musl and aarch64-unknown-linux-musl (rustup target
# add ...), python3 with venv, and dpkg-deb. The C code of the TLS cryptography is compiled by a
# pinned zig (scripts/musl-env.sh) and aarch64 links with rust-lld, so no cross C toolchain is
# needed. MAINTAINER sets the .deb's Maintainer field.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/musl-env.sh
version=$(cargo metadata --format-version 1 --no-deps --locked \
  | python3 -c 'import json,sys; print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"] == "cmx-cli"))')
# For dpkg a "-alpha.1" is newer than the release itself; a "~alpha.1" is older. Not in the file name:
# GitHub changes a "~" there, and SHA256SUMS would no longer match.
deb_version=${version/-/\~}
maintainer=${MAINTAINER:-Castomatrix maintainers <maintainers@castomatrix.invalid>}
arches=("$@"); [[ ${#arches[@]} -gt 0 ]] || arches=(x86_64 aarch64)
rm -rf dist && mkdir -p dist
for arch in "${arches[@]}"; do
  case $arch in
    x86_64) deb=amd64 ;;
    aarch64) deb=arm64 ;;
    *) echo "unknown arch $arch" >&2; exit 2 ;;
  esac
  target=$arch-unknown-linux-musl
  cargo build --release --locked -p cmx-cli --target "$target"
  bin=${CARGO_TARGET_DIR:-target}/$target/release/castomatrix
  name=castomatrix-$version-$target
  mkdir -p "dist/$name"
  cp "$bin" "dist/$name/castomatrix"
  cp README.md LICENSE-MIT LICENSE-APACHE castomatrix.example.toml "dist/$name/"
  cp -r packaging/systemd "dist/$name/systemd"
  cp docs/DEPLOY.md scripts/update-cloudflare-ips.sh "dist/$name/"
  scripts/third-party-licenses.py "$target" > "dist/$name/THIRD-PARTY-LICENSES.txt"
  # Owned by root: extracted as root, the files must not go to whoever has the builder's uid.
  tar -C dist --owner=0 --group=0 --numeric-owner -czf "dist/$name.tar.gz" "$name"

  # .deb: the static binary, the hardened unit and socket, the example config as a conffile.
  root=dist/deb-$deb
  install -D -m 0755 "$bin" "$root/usr/bin/castomatrix"
  install -D -m 0644 packaging/systemd/castomatrix.service "$root/usr/lib/systemd/system/castomatrix.service"
  install -D -m 0644 packaging/systemd/castomatrix.socket "$root/usr/lib/systemd/system/castomatrix.socket"
  install -D -m 0644 castomatrix.example.toml "$root/etc/castomatrix/castomatrix.toml"
  install -D -m 0755 scripts/update-cloudflare-ips.sh "$root/usr/lib/castomatrix/update-cloudflare-ips.sh"
  doc=$root/usr/share/doc/castomatrix
  install -D -m 0644 README.md "$doc/README.md"
  install -D -m 0644 packaging/systemd/README.md "$doc/systemd.md"
  install -D -m 0644 castomatrix.example.toml "$doc/examples/castomatrix.example.toml"
  install -D -m 0644 "dist/$name/THIRD-PARTY-LICENSES.txt" "$doc/THIRD-PARTY-LICENSES.txt"
  { echo "Castomatrix is licensed under MIT OR Apache-2.0."; echo; cat LICENSE-MIT; echo; cat LICENSE-APACHE; } > "dist/copyright"
  install -m 0644 dist/copyright "$doc/copyright" && rm dist/copyright
  [[ -f docs/DEPLOY.md ]] && install -D -m 0644 docs/DEPLOY.md "$doc/DEPLOY.md"
  mkdir -p "$root/DEBIAN"
  cat > "$root/DEBIAN/control" <<C
Package: castomatrix
Version: $deb_version
Architecture: $deb
Maintainer: $maintainer
Section: net
Recommends: curl, ca-certificates
Priority: optional
Installed-Size: $(du -sk "$root" | cut -f1)
Homepage: https://github.com/anducampu/castomatrix
Description: Icecast-compatible audio streaming server
 Castomatrix streams MP3, AAC, Opus, Vorbis and FLAC from Icecast-compatible
 sources to listeners, with now-playing metadata on every codec. Static binary;
 runs under the hardened systemd unit it ships.
C
  echo /etc/castomatrix/castomatrix.toml > "$root/DEBIAN/conffiles"
  cat > "$root/DEBIAN/postinst" <<'P'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
  # Secrets named in the config (e.g. CMX_SOURCE_LIVE=...), read by systemd as root.
  if [ ! -e /etc/castomatrix/secrets.env ]; then
    install -m 0600 /dev/null /etc/castomatrix/secrets.env
  fi
  if [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi
  if [ -z "$2" ]; then
    echo "castomatrix: edit /etc/castomatrix/castomatrix.toml and secrets.env, check with"
    echo "  castomatrix check-config --config /etc/castomatrix/castomatrix.toml"
    echo "then: systemctl enable --now castomatrix"
  elif [ -d /run/systemd/system ] && systemctl is-active --quiet castomatrix; then
    systemctl restart castomatrix || true
  fi
fi
P
  cat > "$root/DEBIAN/prerm" <<'P'
#!/bin/sh
set -e
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then
  systemctl stop castomatrix.service castomatrix.socket 2>/dev/null || true
fi
P
  cat > "$root/DEBIAN/postrm" <<'P'
#!/bin/sh
set -e
if [ "$1" = purge ]; then rm -f /etc/castomatrix/secrets.env; rmdir /etc/castomatrix 2>/dev/null || true; fi
if [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi
P
  chmod 0755 "$root/DEBIAN/postinst" "$root/DEBIAN/prerm" "$root/DEBIAN/postrm"
  dpkg-deb --root-owner-group --build "$root" "dist/castomatrix_${version}_$deb.deb" >/dev/null
  rm -rf "$root"
done
(cd dist && sha256sum ./*.tar.gz ./*.deb | sed 's| \./| |' > SHA256SUMS)
ls -l dist

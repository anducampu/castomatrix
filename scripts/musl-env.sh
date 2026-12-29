# shellcheck shell=bash
# Source this before building for a musl target: it sets the C compiler for both targets.
#
#   source scripts/musl-env.sh
#
# aws-lc (the TLS library's cryptography) is C and assembler. One pinned `zig` compiles it for
# x86_64 and aarch64 alike, with its own musl headers, so no cross toolchain is needed. It is
# installed from PyPI into the target directory, checked against the hashes below. Needs python3 with venv.
# Like the Rust version: change the pin before a release soak, not after it.
_cmx_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
_cmx_zig_version=0.17.1
_cmx_venv=${CARGO_TARGET_DIR:-$_cmx_root/target}/zig-$_cmx_zig_version
if [[ ! -e $_cmx_venv/ok ]]; then
  rm -rf "$_cmx_venv" && mkdir -p "$(dirname "$_cmx_venv")" \
    && python3 -m venv "$_cmx_venv" \
    && "$_cmx_venv/bin/pip" install --quiet --disable-pip-version-check --no-deps \
      --only-binary :all: --require-hashes -r /dev/stdin <<REQ \
    && touch "$_cmx_venv/ok" || { echo "musl-env.sh: installing zig failed" >&2; return 1; }
ziglang==$_cmx_zig_version \
  --hash=sha256:ea6cc5d87b033cf0aedfbc8f9549a908cae6c50ac31f1698188fa48a74524b54 \
  --hash=sha256:b7c5f02fccd40f89b999ee16a1f5ddced56e6182370f8affe494bcf8a28cf07e
REQ
fi
CMX_ZIG=$(echo "$_cmx_venv"/lib/python3*/site-packages/ziglang/zig)
[[ -x $CMX_ZIG ]] || { echo "musl-env.sh: no zig at $CMX_ZIG" >&2; return 1; }
export CMX_ZIG
export CC_x86_64_unknown_linux_musl="$_cmx_root/scripts/zig-cc.sh x86_64"
export CC_aarch64_unknown_linux_musl="$_cmx_root/scripts/zig-cc.sh aarch64"
# aarch64 links with the linker Rust ships; x86_64 uses the host's.
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
unset _cmx_root _cmx_zig_version _cmx_venv

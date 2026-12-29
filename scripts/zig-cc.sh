#!/usr/bin/env bash
# C compiler for the static musl builds: `zig cc`, called by the cc crate through the variables
# that scripts/musl-env.sh sets. Not meant to be run by hand.
#
#   zig-cc.sh <x86_64|aarch64> <compiler arguments ...>
set -euo pipefail
arch=$1; shift
args=()
for a in "$@"; do
  # The cc crate passes Rust's target triple, which zig doesn't know; ours comes below.
  case $a in --target=*) ;; *) args+=("$a") ;; esac
done
# zig turns the undefined-behaviour sanitizer on by default; its runtime is not linked by Rust.
exec "$CMX_ZIG" cc -target "$arch-linux-musl" -fno-sanitize=undefined "${args[@]}"

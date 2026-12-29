#!/usr/bin/env bash
# The automatic part of the compatibility matrix: mpv and VLC (headless) play every test mount of
# a running scripts/compat-server.sh for 35 s each, all at once, and report per player and mount:
# errors logged, and how many titles they showed (the server changes them every 15 s, so 2 or 3
# is right). Prints Markdown table rows for docs/COMPATIBILITY.md.
#
#   scripts/compat-auto.sh [listener port]
set -euo pipefail
port=${1:-8080}
secs=35
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mpv_v=$( (mpv --version || true) | awk 'NR == 1 { print $2 }')
vlc_v=$( (cvlc --version 2>/dev/null || true) | awk 'NR == 1 { print $3 }')
mounts=(test.mp3 test.aac test.opus test.ogg test.flac test-native.flac test-legacy.mp3)
for m in "${mounts[@]}"; do
  url=http://127.0.0.1:$port/$m
  timeout $secs mpv --no-config --no-video --ao=null --log-file="$tmp/mpv-$m.log" "$url" >/dev/null 2>&1 &
  timeout $secs cvlc -vv --aout=dummy --no-video "$url" >"$tmp/vlc-$m.log" 2>&1 &
done
wait || true
echo "| Player | Mount | Errors logged | Titles shown |"
echo "| --- | --- | --- | --- |"
for m in "${mounts[@]}"; do
  f=$tmp/mpv-$m.log
  # mpv: one display-tags line per title (icy-title for ICY, Title for Ogg comments).
  titles=$( (grep -E '\[display-tags\] +(icy-title|Title|title):' "$f" || true) | sed 's/.*: //' | sort -u | wc -l)
  errors=$(grep -cE '^\[ *[0-9.]+\]\[e\]' "$f" || true)
  echo "| mpv $mpv_v | /$m | $errors | $titles |"
done
for m in "${mounts[@]}"; do
  f=$tmp/vlc-$m.log
  # VLC: ICY titles as "New Icy-Title=", Ogg titles as new chains ("beginning of a group").
  icy=$(grep -c 'New Icy-Title=' "$f" || true)
  chains=$(grep -c 'beginning of a group of logical streams' "$f" || true)
  titles=$icy; [[ $chains -gt 1 ]] && titles="$((chains - 1)) new chains"
  errors=$( (grep -E '\] [a-z0-9 _]+ error: ' "$f" || true) | grep -cv 'configured with' || true)
  echo "| VLC $vlc_v | /$m | $errors | $titles |"
done

#!/usr/bin/env bash
# A test station for the compatibility matrix (docs/COMPATIBILITY.md).
#
#   scripts/compat-server.sh [listener port] [source port]     (default 8080 and 8000)
#
# Starts the release binary on every interface (other devices on the LAN can reach it), publishes
# a test tone with ffmpeg on one mount per codec, and changes every test mount's title every 15 s
# ("Compat 1 — ăîșț ü", "Compat 2 — …", non-ASCII on purpose). Two more mounts take your own
# encoders (BUTT, Mixxx, Liquidsoap, the ESP32): /ext and /ext2, any codec. Passwords are new
# random ones each run and are printed. Ctrl+C stops everything.
set -euo pipefail
cd "$(dirname "$0")/.."
lport=${1:-8080} sport=${2:-8000}
cargo build --release --locked -q -p cmx-cli
tmp=$(mktemp -d)
pids=()
cleanup() { kill "${pids[@]}" 2>/dev/null || true; wait "${pids[@]}" 2>/dev/null || true; rm -rf "$tmp"; }
trap cleanup EXIT
trap 'exit 130' INT TERM
pw_test=$(head -c 18 /dev/urandom | base64 | tr -d '/+=')
pw_ext=$(head -c 12 /dev/urandom | base64 | tr -d '/+=')
cat >"$tmp/compat.toml" <<T
[server]
name = "Castomatrix compatibility test"
[[listen]]
address = "0.0.0.0:$lport"
roles = ["listeners", "api"]
[[listen]]
address = "0.0.0.0:$sport"
roles = ["sources", "admin"]
T
for m in test.mp3 test.aac test.opus test.ogg test.flac test-native.flac test-legacy.mp3; do
  printf '[[mount]]\npath = "/%s"\nsource_password_env = "CMX_TEST"\n' "$m" >>"$tmp/compat.toml"
done
printf '[[mount]]\npath = "/ext"\nsource_password_env = "CMX_EXT"\n[[mount]]\npath = "/ext2"\nsource_password_env = "CMX_EXT"\n' >>"$tmp/compat.toml"
CMX_TEST=$pw_test CMX_EXT=$pw_ext RUST_LOG=info target/release/castomatrix run -c "$tmp/compat.toml" 2>"$tmp/server.log" &
pids+=($!)
up=
for _ in $(seq 50); do curl -sf "http://127.0.0.1:$lport/healthz" >/dev/null && up=1 && break; sleep 0.1; done
[[ -n $up ]] || { echo "the server did not start:" >&2; cat "$tmp/server.log" >&2; exit 1; }

U="icecast://source:$pw_test@127.0.0.1:$sport"
IN=(-hide_banner -loglevel error -nostdin -re -f lavfi -i "sine=frequency=440:sample_rate=48000")
pub() { ffmpeg "${IN[@]}" "$@" & pids+=($!); }
pub -c:a libmp3lame -b:a 128k -content_type audio/mpeg -f mp3 "$U/test.mp3"
pub -c:a aac -b:a 96k -content_type audio/aac -f adts "$U/test.aac"
pub -c:a libopus -b:a 64k -content_type audio/ogg -f ogg "$U/test.opus"
pub -c:a libvorbis -b:a 96k -content_type audio/ogg -f ogg "$U/test.ogg"
pub -c:a flac -content_type audio/ogg -f ogg "$U/test.flac"
pub -c:a flac -content_type audio/flac -f flac "$U/test-native.flac"
pub -c:a libmp3lame -b:a 64k -content_type audio/mpeg -legacy_icecast 1 -f mp3 "$U/test-legacy.mp3"

ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}')
ip=${ip:-127.0.0.1}
cat <<EOF

Castomatrix compatibility test station
  Status page:   http://$ip:$lport/
  Test mounts:   http://$ip:$lport/test.mp3  test.aac  test.opus  test.ogg  test.flac
                 test-native.flac  test-legacy.mp3   (titles change every 15 s)
  Now playing:   http://$ip:$lport/test.opus/metadata  (SSE)   /test.opus/metadata.json
  Your encoders: server $ip, port $sport, mount /ext or /ext2, user "source",
                 password $pw_ext   (Icecast 2 settings; any codec)
  Server log:    $tmp/server.log
Ctrl+C stops it.

EOF
n=0
while sleep 15; do
  n=$((n + 1))
  for m in test.mp3 test.aac test.opus test.ogg test.flac test-native.flac test-legacy.mp3; do
    curl -s -o /dev/null -u "source:$pw_test" -G --data-urlencode mode=updinfo \
      --data-urlencode "mount=/$m" --data-urlencode "song=Compat $n — ăîșț ü" \
      "http://127.0.0.1:$sport/admin/metadata" || true
  done
done

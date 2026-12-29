#!/usr/bin/env bash
# Does a flood of wrong logins delay listeners?
#
#   scripts/bench-login-flood.sh [LISTENERS] [CASTOMATRIX_BINARY]
#
# The server gets one core (CPU 3), as on a small VPS, and a hashed source password. The same
# listeners are measured twice, 12 s each: alone, then with 60 clients guessing passwords as fast as
# they are answered, each guess from a new loopback address, so the lockout doesn't stop them.
# Needs: ffmpeg, curl, python3, taskset, at least 12 cores. Build first: cargo build --release.
set -euo pipefail
cd "$(dirname "$0")/.."
N=${1:-2000}
BIN=${2:-target/release/castomatrix}
ulimit -n 30000 2>/dev/null || echo "warning: ulimit -n is $(ulimit -n)" >&2
TMP=$(mktemp -d)
SRV='' FF=''
cleanup() {
  [ -z "$FF" ] || kill "$FF" 2>/dev/null || true
  [ -z "$SRV" ] || kill "$SRV" 2>/dev/null || true
  wait 2>/dev/null || true
  rm -rf "$TMP"
}
trap cleanup EXIT

PW=a-long-source-password
(umask 077; echo "$PW" | "$BIN" hash-password CMX_PW > "$TMP/secrets.toml")
cat > "$TMP/c.toml" <<EOF
[server]
secrets_file = "$TMP/secrets.toml"
[limits]
max_listeners = $((N + 100))
[[listen]]
address = "127.0.0.1:18190"
[[listen]]
address = "127.0.0.1:18191"
roles = ["metrics"]
[[mount]]
path = "/live"
source_password_env = "CMX_PW"
EOF
cat > "$TMP/flood.py" <<'EOF'
import asyncio, collections, sys, time
end, n, answers = time.time() + float(sys.argv[1]), 0, collections.Counter()
async def guess():
    global n
    while time.time() < end:
        n += 1
        ip = f"127.{1 + n // 62500 % 250}.{n // 250 % 250}.{1 + n % 250}"
        try:
            r, w = await asyncio.open_connection("127.0.0.1", 18190, local_addr=(ip, 0))
            w.write(b"PUT /live HTTP/1.1\r\nAuthorization: Basic c291cmNlOndyb25nLXBhc3N3b3JkLWhlcmU=\r\n\r\n")
            answers[(await r.read(12))[9:12].decode()] += 1
            w.close()
        except OSError:
            answers["error"] += 1
        await asyncio.sleep(0.02)
async def main():
    await asyncio.gather(*[guess() for _ in range(60)])
asyncio.run(main())
print("answers to the guesses:", dict(answers))
EOF

RUST_LOG=error taskset -c 3 "$BIN" run -c "$TMP/c.toml" & SRV=$!
sleep 0.5
taskset -c 4 ffmpeg -loglevel quiet -nostdin -re -f lavfi -i sine=440 -c:a libmp3lame -b:a 128k \
  -content_type audio/mpeg -f mp3 "icecast://source:$PW@127.0.0.1:18190/live" & FF=$!
sleep 1.5
ticks() { awk '{print $14 + $15}' "/proc/$SRV/stat"; }
rss() { awk '/^VmRSS/ {print $2 " KiB"}' "/proc/$SRV/status"; }

for run in alone flood; do
  echo "== $run"
  taskset -c 5-8 target/release/cmx-loadgen --url http://127.0.0.1:18190/live --listeners "$N" \
    --ramp 2000 --warmup 2 --window 12 > "$TMP/$run" & LG=$!
  sleep $((N / 2000 + 1))
  [ "$run" = alone ] || taskset -c 9-10 python3 "$TMP/flood.py" 12 &
  FLOOD=$!
  T=$(ticks); sleep 10
  echo "server: $((($(ticks) - T) / 10))% of the core, $(rss)"
  wait "$LG" "$FLOOD"
  grep -E '^(closed_early|slow_below|longest_gap)' "$TMP/$run"
done
sleep 1
echo "== after: $(rss)"
curl -s http://127.0.0.1:18191/metrics | grep -E '^castomatrix_(password_hashes|logins_refused|slow_client_skips)'

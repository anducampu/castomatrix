#!/usr/bin/env bash
# Listener benchmark: N local listeners on one MP3 128 kbps mount.
#
#   scripts/bench-listeners.sh [LISTENERS] [WINDOW_SECONDS]
#   CHUNK=100ms scripts/bench-listeners.sh 5000     # try another chunk_duration
#
# Starts a release castomatrix on 127.0.0.1:18180, publishes a tone with ffmpeg, opens the
# listeners with cmx-loadgen, and samples the server process during the measurement window:
# RSS (from /proc), CPU (utime+stime delta), and kernel socket memory of the server's
# listener sockets (ss -tm: the SO_SNDBUF caps and the bytes actually queued).
# Needs: ffmpeg, ss (iproute2), a high `ulimit -n`.
set -euo pipefail

N=${1:-5000}
WINDOW=${2:-20}
RAMP=1000          # connections per second
WARMUP=3
PORT=18180
cd "$(dirname "$0")/.."

ulimit -n 65536 2>/dev/null || echo "warning: could not raise ulimit -n (now $(ulimit -n))" >&2

cargo build --release --locked -q -p cmx-cli -p cmx-loadgen
BIN=target/release

TMP=$(mktemp -d)
cleanup() {
  [[ -n "${LG_PID:-}" ]] && kill "$LG_PID" 2>/dev/null || true
  [[ -n "${FF_PID:-}" ]] && kill "$FF_PID" 2>/dev/null || true
  [[ -n "${SRV_PID:-}" ]] && kill -TERM "$SRV_PID" 2>/dev/null || true
  wait 2>/dev/null || true
  rm -rf "$TMP"
}
trap cleanup EXIT

cat > "$TMP/bench.toml" <<EOF
[limits]
max_listeners = $((N + 100))
max_connections = $((N * 2 + 100))

[[listen]]
address = "127.0.0.1:$PORT"

[[mount]]
path = "/live"
source_password_env = "CMX_BENCH_PW"
${CHUNK:+chunk_duration = \"$CHUNK\"}
EOF

export CMX_BENCH_PW=bench-password-long
RUST_LOG=warn "$BIN/castomatrix" run -c "$TMP/bench.toml" > "$TMP/server.log" 2>&1 &
SRV_PID=$!
sleep 0.5

TOTAL=$((N / RAMP + WARMUP + WINDOW + 15))
ffmpeg -hide_banner -loglevel error -nostdin -re -f lavfi -i "sine=frequency=440:sample_rate=44100" \
  -t "$TOTAL" -c:a libmp3lame -b:a 128k -content_type audio/mpeg -f mp3 \
  "icecast://source:$CMX_BENCH_PW@127.0.0.1:$PORT/live" 2> "$TMP/ffmpeg.log" &
FF_PID=$!
for _ in $(seq 50); do
  curl -s -o /dev/null -I "http://127.0.0.1:$PORT/live" -w '%{http_code}' 2>/dev/null | grep -q 200 && break
  sleep 0.1
done

rss_kb() { awk '/^VmRSS/ {print $2}' "/proc/$SRV_PID/status"; }
cpu_ticks() { awk '{print $14 + $15}' "/proc/$SRV_PID/stat"; }

RSS_IDLE=$(rss_kb)

"$BIN/cmx-loadgen" --url "http://127.0.0.1:$PORT/live" --listeners "$N" --ramp "$RAMP" \
  --warmup "$WARMUP" --window "$WINDOW" > "$TMP/loadgen.txt" &
LG_PID=$!

# Sample inside the loadgen measurement window, a second in from each edge.
sleep "$(( N / RAMP + WARMUP + 1 ))"
T0=$(date +%s.%N); C0=$(cpu_ticks)
sleep "$(( WINDOW - 2 ))"
T1=$(date +%s.%N); C1=$(cpu_ticks)
RSS_LOAD=$(rss_kb)
SS=$(ss -tmnH state established "( sport = :$PORT )" 2>/dev/null || true)
CONNS=$(grep -c "skmem" <<< "$SS" || true)
SNDBUF_SUM=$(grep -o 'tb[0-9]*' <<< "$SS" | tr -d tb | awk '{s += $1} END {print s + 0}')
QUEUED_SUM=$(grep -o ',t[0-9]*,' <<< "$SS" | tr -d ',t' | awk '{s += $1} END {print s + 0}')

wait "$LG_PID"; LG_PID=""

HZ=$(getconf CLK_TCK)
CPU_PCT=$(awk -v c0="$C0" -v c1="$C1" -v t0="$T0" -v t1="$T1" -v hz="$HZ" \
  'BEGIN { printf "%.1f", (c1 - c0) / hz / (t1 - t0) * 100 }')

echo "== loadgen"
cat "$TMP/loadgen.txt"
echo "== server (pid $SRV_PID)"
echo "machine: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | xargs), $(nproc) threads, kernel $(uname -r)"
echo "commit: $(git rev-parse --short HEAD)$(git diff --quiet || echo '-dirty')"
echo "chunk_duration=${CHUNK:-profile default}"
echo "cpu_percent_of_one_core=$CPU_PCT"
echo "rss_idle_mib=$(( RSS_IDLE / 1024 )) rss_load_mib=$(( RSS_LOAD / 1024 ))"
echo "rss_per_listener_bytes=$(( (RSS_LOAD - RSS_IDLE) * 1024 / N ))"
echo "server_side_connections=$CONNS"
echo "kernel_sndbuf_cap_sum_mib=$(( SNDBUF_SUM / 1048576 )) kernel_queued_sum_kib=$(( QUEUED_SUM / 1024 ))"
if grep -q "ERROR\|WARN" "$TMP/server.log"; then
  echo "== server warnings"; grep "ERROR\|WARN" "$TMP/server.log" | head -5
fi

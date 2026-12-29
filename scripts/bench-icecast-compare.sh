#!/usr/bin/env bash
# Comparison with the reference Icecast, loopback, this machine:
#
#   ICECAST_ROOT=<dir> scripts/bench-icecast-compare.sh <output directory> [window seconds]
#
# 1,000 and 5,000 listeners on one MP3 128 kbit/s mount, without and with ICY titles, three runs of
# each in alternating order; the same source (an ffmpeg tone), the same burst (32,000 bytes = 2 s),
# limits raised so that neither server refuses a listener. Observes Icecast over the network only.
# Environment: ROUNDS (3), SIZES ("1000 5000"), ICYS ("0 1"), SERVERS ("castomatrix icecast").
# WORKERS sets castomatrix's `server.workers` (default: unset). TOKIO_WORKER_THREADS is removed
# for both servers and cmx-loadgen: it would change the load generator too, and that alone moved
# the server's CPU by half (2026-11-23). Needs ffmpeg, ss, a high `ulimit -n`.
# Writes <output>/results.csv, one line per run: what the server used (CPU in % of one core, RSS
# and PSS from /proc, kernel socket memory from ss) and what listeners got (cmx-loadgen).
set -euo pipefail
unset TOKIO_WORKER_THREADS

out=${1:?usage: $0 <output directory> [window seconds]}
window=${2:-30}
: "${ICECAST_ROOT:?set ICECAST_ROOT}"
cd "$(dirname "$0")/.."
ulimit -n 65536
cargo build --release --locked -q -p cmx-cli -p cmx-loadgen
bin=target/release
port=18190 pw=bench-password-long
mkdir -p "$out"
csv=$out/results.csv
tmp=$(mktemp -d)
srv= lg= ff= ice=
cleanup() {
  for p in $lg $ff $srv $ice; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT
[[ -s $csv ]] || echo "server,utc,round,listeners,icy,cpu_pct,rss_idle_kib,rss_load_kib,pss_load_kib,rss_per_listener_b,pss_per_listener_b,sk_sndbuf_cap_kib,sk_sndqueued_kib,connected,failed,closed_early,measured,slow,kbps_min,first_audio_p50,first_audio_p95,burst_p95,gap_p99,threads,load1" >"$csv"

start_castomatrix() {
  cat >"$tmp/bench.toml" <<T
$([[ -n ${WORKERS:-} ]] && printf '[server]\nworkers = %s\n' "$WORKERS")
[limits]
max_listeners = $(( $1 + 200 ))
max_connections = $(( $1 * 2 + 400 ))
[[listen]]
address = "127.0.0.1:$port"
[[mount]]
path = "/bench.mp3"
source_password_env = "CMX_BENCH_PW"
max_listeners = $(( $1 + 200 ))
T
  CMX_BENCH_PW=$pw MALLOC_ARENA_MAX=2 RUST_LOG=warn "$bin/castomatrix" run -c "$tmp/bench.toml" >"$tmp/server.log" 2>&1 &
  srv=$!
}
start_icecast() {
  ICECAST_CLIENTS=$(( $1 * 2 + 400 )) ICECAST_BURST=32000 ICECAST_ROOT=$ICECAST_ROOT \
    scripts/reference-icecast.sh "$port" >"$tmp/server.log" 2>&1 &
  ice=$!
  for _ in $(seq 50); do srv=$(pgrep -P "$ice" -x icecast2 | head -1 || true); [[ -n $srv ]] && break; sleep 0.1; done
}
stat() { awk -v k="$1" '$1 == k ":" { print $2 }' "/proc/$srv/status"; }
pss() { awk '$1 == "Pss:" { print $2 }' "/proc/$srv/smaps_rollup"; }
ticks() { awk '{ print $14 + $15 }' "/proc/$srv/stat"; }
get() { grep -hoE "(^| )$1=[^ ]+" "$tmp/lg.txt" | tail -1 | cut -d= -f2; }

# one <server> <round> <listeners> <icy 0|1>
one() {
  local s=$1 r=$2 n=$3 icy=$4 ramp=500 warm=5 c0 c1 t0 t1 idle pidle load p srvsock cap queued
  if [[ $s == castomatrix ]]; then start_castomatrix "$n"; else start_icecast "$n"; fi
  sleep 2
  ffmpeg -hide_banner -loglevel error -nostdin -re -f lavfi -i "sine=frequency=440:sample_rate=44100" -ac 2 \
    -t $(( n / ramp + warm + window + 90 )) -c:a libmp3lame -b:a 128k -content_type audio/mpeg -f mp3 \
    "icecast://source:$([[ $s == castomatrix ]] && echo "$pw" || echo observe-src)@127.0.0.1:$port/bench.mp3" 2>"$tmp/ff.log" &
  ff=$!
  for _ in $(seq 50); do [[ $(curl -s -o /dev/null -m 1 -w '%{http_code}' "http://127.0.0.1:$port/bench.mp3" || true) == 200 ]] && break; sleep 0.2; done
  sleep 5
  if [[ $icy == 1 ]]; then
    curl -sS -o /dev/null -u "$([[ $s == castomatrix ]] && echo "source:$pw" || echo "admin:observe-adm")" -G \
      --data-urlencode "mode=updinfo" --data-urlencode "mount=/bench.mp3" --data-urlencode "song=Bench title" \
      "http://127.0.0.1:$port/admin/metadata"
  fi
  idle=$(stat VmRSS); pidle=$(pss)
  "$bin/cmx-loadgen" --url "http://127.0.0.1:$port/bench.mp3" --listeners "$n" --ramp "$ramp" --warmup "$warm" \
    --window "$window" --kbps 128 --burst-bytes 30000 $([[ $icy == 1 ]] && echo --icy) >"$tmp/lg.txt" 2>"$tmp/lg.err" &
  lg=$!
  sleep $(( n / ramp + warm + 2 ))
  t0=$(date +%s.%N); c0=$(ticks)
  sleep $(( window - 6 ))
  t1=$(date +%s.%N); c1=$(ticks)
  load=$(stat VmRSS); p=$(pss)
  srvsock=$(ss -tmnH state established "( sport = :$port )")
  cap=$( { grep -o 'tb[0-9]*' <<<"$srvsock" || true; } | tr -d tb | awk '{ s += $1 } END { printf "%d", s / 1024 }')
  queued=$( { grep -o ',t[0-9]*,' <<<"$srvsock" || true; } | tr -d ',t' | awk '{ s += $1 } END { printf "%d", s / 1024 }')
  wait "$lg" || true; lg=
  local threads; threads=$(ls "/proc/$srv/task" | wc -l)
  echo "$s,$(date -u +%FT%TZ),$r,$n,$icy,$(awk -v a="$c0" -v b="$c1" -v x="$t0" -v y="$t1" -v hz="$(getconf CLK_TCK)" 'BEGIN { printf "%.1f", (b - a) / hz / (y - x) * 100 }'),$idle,$load,$p,$(( (load - idle) * 1024 / n )),$(( (p - pidle) * 1024 / n )),$cap,$queued,$(get connected),$(get failed_connect),$(get closed_early),$(get measured),$(get slow_below_90pct),$(get kbps_min),$(get first_audio_ms_p50),$(get first_audio_ms_p95),$(get burst_ms_p95),$(get longest_gap_ms_p99),$threads,$(cut -d' ' -f1 /proc/loadavg)" | tee -a "$csv"
  { echo "## $s n=$n icy=$icy round=$r"; cat "$tmp/lg.txt" "$tmp/lg.err"; tail -5 "$tmp/server.log"; tail -3 "$tmp/ff.log"; } >>"$out/raw.txt"
  kill "$ff" 2>/dev/null || true; wait "$ff" 2>/dev/null || true; ff=
  if [[ $s == castomatrix ]]; then kill "$srv"; wait "$srv" 2>/dev/null || true; else kill "$ice"; wait "$ice" 2>/dev/null || true; ice=; fi
  srv=; sleep 5
}

for r in $(seq "${ROUNDS:-3}"); do
  for n in ${SIZES:-1000 5000}; do
    for icy in ${ICYS:-0 1}; do
      if (( (r + icy) % 2 )); then order="castomatrix icecast"; else order="icecast castomatrix"; fi
      for s in $order; do
        [[ " ${SERVERS:-castomatrix icecast} " == *" $s "* ]] || continue
        one "$s" "$r" "$n" "$icy"
      done
    done
  done
done

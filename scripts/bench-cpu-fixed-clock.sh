#!/usr/bin/env bash
# CPU of several servers at the same time and at a fixed clock:
#
#   scripts/bench-cpu-fixed-clock.sh <output directory> <server>...
#
# <server> is `label=icecast` or `label=<castomatrix binary>[:workers][+tls]`; with
# `+tls` its listeners use HTTPS (TLS 1.3, an ECDSA P-256 certificate; the source stays on plain HTTP). Naming a server twice (with
# two labels) shows the noise. CPU in % of a core depends on the core's clock, so runs one after
# another are not comparable on a machine that changes it. Here all servers run at once, each on
# cores of its own with a load generator on others, and a lowest-priority spinner (SCHED_IDLE) keeps
# the servers' cores busy, so their clock stays up. Every round each server moves to the next cores
# and the starting order changes: run as many rounds as servers, or a multiple.
#
# Environment: ROUNDS (4), LISTENERS (5000), ICY (0), STALL (0: listeners that keep stopping),
# MOUNTS (1; castomatrix only), RAMP (1000/s), WINDOW (24 s), LOADGEN (built if unset),
# SERVER_CPUS and LOADGEN_CPUS (one CPU list per server; the defaults fit 8 P-cores with two threads
# each as CPUs 0-15 and 12 E-cores as 16-27), ICECAST_ROOT for the reference server, which is
# observed over the network only.
# Writes <output>/results.csv and raw.txt, prints the means. Needs ffmpeg and a high `ulimit -n`.
set -euo pipefail
unset TOKIO_WORKER_THREADS

out=$(realpath -m "${1:?usage: $0 <output directory> <server>...}"); shift
servers=("$@"); (( $# )) || { echo "no servers given" >&2; exit 2; }
cd "$(dirname "$0")/.."
ulimit -n 65536
n=${LISTENERS:-5000} icy=${ICY:-0} stall=${STALL:-0} mounts=${MOUNTS:-1} ramp=${RAMP:-1000} window=${WINDOW:-24}
read -ra scpus <<<"${SERVER_CPUS:-0,2 4,6 8,10 12,14}"
read -ra lcpus <<<"${LOADGEN_CPUS:-16-18 19-21 22-24 25-27}"
k=${#servers[@]}
(( k <= ${#scpus[@]} && k <= ${#lcpus[@]} )) || { echo "more servers than CPU lists" >&2; exit 2; }
if [[ -z ${LOADGEN:-} ]]; then cargo build --release --locked -q -p cmx-loadgen; LOADGEN=target/release/cmx-loadgen; fi
warm=5 pw=bench-password-long base=18291
mkdir -p "$out"; csv=$out/results.csv; tmp=$(mktemp -d)
spinners=() jobs=()
cleanup() {
  for p in "${jobs[@]}" "${spinners[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
[[ -s $csv ]] || echo "server,utc,round,cpus,listeners,icy,stall,mounts,user_pct,sys_pct,cpu_pct,connected,measured,slow,closed_early,kbps_min,gap_p99,first_audio_p99,stalling_closed,stalling_kbps_min,mhz,rss_per_listener" >"$csv"

secs=$(( n / ramp + warm + window + 30 ))
ffmpeg -hide_banner -loglevel error -nostdin -f lavfi -i "sine=frequency=440:sample_rate=44100" -ac 2 -t "$secs" \
  -c:a libmp3lame -b:a 128k "$tmp/tone.mp3"

for c in $(IFS=,; echo "${scpus[*]:0:k}" | tr , ' '); do
  taskset -c "$c" chrt -i 0 bash -c 'while :; do :; done' & spinners+=($!)
done

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$tmp/key.pem" -out "$tmp/cert.pem" -days 2 \
  -subj /CN=bench -addext subjectAltName=IP:127.0.0.1 -addext basicConstraints=critical,CA:FALSE 2>/dev/null

config() { # <workers> <port> <tls: 0 or 1>
  [[ -n $1 ]] && printf '[server]\nworkers = %s\n' "$1"
  printf '[limits]\nmax_listeners = %s\nmax_connections = %s\n[[listen]]\naddress = "127.0.0.1:%s"\n' $((n + 200)) $((n * 2 + 400)) "$2"
  (( $3 )) && printf 'tls = "on"\nroles = ["listeners"]\n[[listen]]\naddress = "127.0.0.1:%s"\nroles = ["sources"]\n[[tls.certificate]]\ncert = "%s"\nkey = "%s"\n' $(($2 + 50)) "$tmp/cert.pem" "$tmp/key.pem"
  for ((m = 0; m < mounts; m++)); do
    printf '[[mount]]\npath = "/b%s.mp3"\nsource_password_env = "CMX_BENCH_PW"\nmax_listeners = %s\n' "$m" $((n + 200))
  done
}

# one <index> <round> <slot>: runs in a subshell with its own children
one() {
  local spec=${servers[$1]} r=$2 cpus=${scpus[$3]} lc=${lcpus[$3]} port=$((base + $1)) d=$tmp/$1
  local label=${spec%%=*} what=${spec#*=} user=source pass=$pw a b t0 t1 mhz tls=0 scheme=http srcport rss0 rss1
  [[ $what == *+tls ]] && { what=${what%+tls} tls=1 scheme=https; }
  srcport=$((port + 50 * tls))
  srv='' ice='' ff='' lg='' # not local: the trap runs after the function
  trap 'for p in $lg $ff $srv $ice; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true' EXIT
  trap 'exit 1' INT TERM
  mkdir -p "$d"
  if [[ $what == icecast ]]; then
    pass=observe-src
    ICECAST_CLIENTS=$((n * 2 + 400)) ICECAST_BURST=32000 taskset -c "$cpus" scripts/reference-icecast.sh "$port" >"$d/server.log" 2>&1 & ice=$!
    for _ in $(seq 50); do srv=$(pgrep -P "$ice" -x icecast2 | head -1 || true); [[ -n $srv ]] && break; sleep 0.1; done
  else
    local workers=; [[ $what == *:* ]] && workers=${what##*:}
    config "$workers" "$port" "$tls" >"$d/c.toml"
    CMX_BENCH_PW=$pw MALLOC_ARENA_MAX=2 RUST_LOG=warn taskset -c "$cpus" "${what%%:*}" run -c "$d/c.toml" >"$d/server.log" 2>&1 & srv=$!
  fi
  sleep 1
  local outs=() lgargs=() m
  [[ $icy == 1 ]] && lgargs=(--icy)
  for ((m = 0; m < mounts; m++)); do outs+=(-c copy -content_type audio/mpeg -f mp3 "icecast://source:$pass@127.0.0.1:$srcport/b$m.mp3"); done
  taskset -c "$lc" ffmpeg -hide_banner -loglevel error -nostdin -re -i "$tmp/tone.mp3" "${outs[@]}" 2>"$d/ff.log" & ff=$!
  sleep 5
  if [[ $icy == 1 ]]; then
    [[ $what == icecast ]] && user=admin pass=observe-adm
    for ((m = 0; m < mounts; m++)); do
      curl -sS -m 5 -o /dev/null -u "$user:$pass" "http://127.0.0.1:$port/admin/metadata?mode=updinfo&mount=/b$m.mp3&song=Bench%20title"
    done
  fi
  taskset -c "$lc" "$LOADGEN" --url "$scheme://127.0.0.1:$port/b{}.mp3" --ca "$tmp/cert.pem" --mounts "$mounts" --listeners "$n" --ramp "$ramp" \
    --warmup $warm --window "$window" --kbps 128 --burst-bytes 30000 --stall "$stall" "${lgargs[@]}" >"$d/lg.txt" 2>&1 & lg=$!
  rss0=$(awk '/^VmRSS/ { print $2 }' "/proc/$srv/status")
  sleep $((n / ramp + warm + 1))
  t0=$(date +%s.%N); a=$(awk '{ print $14, $15 }' "/proc/$srv/stat")
  sleep $((window - 4))
  b=$(awk '{ print $14, $15 }' "/proc/$srv/stat"); t1=$(date +%s.%N)
  rss1=$(awk '/^VmRSS/ { print $2 }' "/proc/$srv/status")
  mhz=$(awk -v c="${cpus%%,*}" '$1 == "processor" { p = $3 } $2 == "MHz" && p == c { printf "%d", $4 }' /proc/cpuinfo)
  wait "$lg" || true; lg=
  get() { grep -hoE "(^| )$1=[^ ]+" "$d/lg.txt" | tail -1 | cut -d= -f2 || true; }
  local line
  line=$(awk -v hz="$(getconf CLK_TCK)" -v s="$(echo "$t0 $t1")" '{ split(s, t, " "); d = (t[2] - t[1]) * hz / 100; u = ($3 - $1) / d; y = ($4 - $2) / d; printf "%.2f,%.2f,%.2f", u, y, u + y }' <<<"$a $b")
  echo "$label,$(date -u +%FT%TZ),$r,${cpus//,/+},$n,$icy,$stall,$mounts,$line,$(get connected),$(get measured),$(get slow_below_90pct),$(get closed_early),$(get kbps_min),$(get longest_gap_ms_p99),$(get first_audio_ms_p99),$(get stalling_closed_early),$(get stalling_kbps_min),$mhz,$(( (rss1 - rss0) * 1024 / n ))" >"$d/line"
  { echo "## $label round=$r cpus=$cpus"; cat "$d/lg.txt"; tail -5 "$d/server.log"; tail -3 "$d/ff.log"; } >"$d/raw"
}

for ((r = 1; r <= ${ROUNDS:-4}; r++)); do
  jobs=(); rm -f "$tmp"/*/line
  for ((i = 0; i < k; i++)); do
    (sleep $(( (i + r * 3) % k * 4 / 10 )).$(( (i + r * 3) % k * 4 % 10 )); one "$i" "$r" $(( (i + r) % k ))) & jobs+=($!)
  done
  for p in "${jobs[@]}"; do wait "$p" || echo "round $r: a run failed" >&2; done
  jobs=()
  for ((i = 0; i < k; i++)); do
    [[ -f $tmp/$i/line ]] && { tee -a "$csv" <"$tmp/$i/line"; cat "$tmp/$i/raw" >>"$out/raw.txt"; }
  done
  sleep 2
done

echo
awk -F, 'NR > 1 { if (!($1 in c)) o[++m] = $1; c[$1]++; u[$1] += $9; y[$1] += $10; t[$1] += $11; g[$1] += $17; f[$1] += $18; mem[$1] += $22
    if (c[$1] == 1 || $11 < lo[$1]) lo[$1] = $11; if ($11 > hi[$1]) hi[$1] = $11; s[$1] += $14 + $15 + ($5 - $7 - $13) }
  END { for (i = 1; i <= m; i++) { k = o[i]; printf "%-12s user %.2f sys %.2f cpu %.2f (%.1f-%.1f) gap p99 %.0f ms, first audio p99 %.1f ms, %.0f B a listener, slow or lost %d, rounds %d\n", k, u[k]/c[k], y[k]/c[k], t[k]/c[k], lo[k], hi[k], g[k]/c[k], f[k]/c[k], mem[k]/c[k], s[k], c[k] } }' "$csv"

#!/usr/bin/env bash
# 1,000 plain listeners play while 5,000 more connect at 1,000 a second,
# over plain HTTP or HTTPS. Reports the players' longest gap between two reads.
#
#   scripts/bench-tls-surge.sh <castomatrix binary> <cmx-loadgen binary> <output directory>
#
# Two servers at once (one per kind), four rounds, cores swapped every round, clock kept up by
# lowest-priority spinners. The players' client and the newcomers' have cores of their own. The CPU
# lists fit 8 P-cores with two threads each as CPUs 0-15 and 12 E-cores as 16-27. Needs ffmpeg, openssl.
set -u; B=$1 LG=$2 O=$3; mkdir -p $O; T=$(mktemp -d); ulimit -n 65536
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout $T/k -out $T/c -days 2 -subj /CN=b -addext subjectAltName=IP:127.0.0.1 -addext basicConstraints=critical,CA:FALSE 2>/dev/null
SC=(0,2 8,10) LC=(16-18 22-24) NC=(19-21 25-27); spin=()
for c in ${SC[*]//,/ }; do taskset -c $c chrt -i 0 bash -c 'while :; do :; done' & spin+=($!); done
one() { # index round slot kind
 local p=$((18600+$1)) c=${SC[$3]} l=${LC[$3]} d=$T/$1; mkdir -p $d
 printf '[limits]\nmax_listeners = 7000\nmax_connections = 14000\n[[listen]]\naddress = "127.0.0.1:%s"\n[[listen]]\naddress = "127.0.0.1:%s"\ntls = "on"\n[[tls.certificate]]\ncert = "%s"\nkey = "%s"\n[[mount]]\npath = "/a"\nsource_password_env = "P"\nmax_listeners = 7000\n' $p $((p+50)) $T/c $T/k > $d/c.toml
 P=bench-password-long MALLOC_ARENA_MAX=2 RUST_LOG=warn taskset -c $c $B run -c $d/c.toml > $d/log 2>&1 & local s=$!
 sleep 1; taskset -c $l ffmpeg -loglevel error -nostdin -re -f lavfi -i sine=440:sample_rate=44100 -t 40 -c:a libmp3lame -b:a 128k -content_type audio/mpeg -f mp3 icecast://source:bench-password-long@127.0.0.1:$p/a 2>/dev/null & local f=$!
 sleep 3
 taskset -c $l $LG --url http://127.0.0.1:$p/a --listeners 1000 --ramp 1000 --warmup 2 --window 8 > $d/play & local g=$!
 sleep 3.7; local u=http://127.0.0.1:$p/a; [[ $4 == https ]] && u=https://127.0.0.1:$((p+50))/a
 taskset -c ${NC[$3]} $LG --url $u --ca $T/c --listeners 5000 --ramp 1000 --warmup 1 --window 2 > $d/new
 wait $g; kill $s $f 2>/dev/null; wait $s $f 2>/dev/null
 echo "$4 round=$2 slot=$3 players: $(grep -ohE '(measured|closed_early|slow_below_90pct|longest_gap_ms_p99|longest_gap_ms_max)=[^ ]+' $d/play | tr '\n' ' ') newcomers: $(grep -ohE '(connected|failed_connect|first_audio_ms_p50|first_audio_ms_p99)=[^ ]+' $d/new | tr '\n' ' ')"
}
K=(plain https)
for r in 1 2 3 4; do j=(); for i in 0 1; do one $i $r $(((i+r)%2)) ${K[$i]} & j+=($!); done; wait ${j[*]}; done | tee $O/surge.txt
kill ${spin[*]}; rm -rf $T
awk '{for(i=1;i<=NF;i++){split($i,a,"=");if(a[1]=="longest_gap_ms_p99"){g[$1]+=a[2];n[$1]++}if(a[1]=="first_audio_ms_p99")f[$1]+=a[2]}}END{for(k in g)printf "%s: players gap p99 %.1f ms, newcomers first audio p99 %.1f ms (%d runs)\n",k,g[k]/n[k],f[k]/n[k],n[k]}' $O/surge.txt

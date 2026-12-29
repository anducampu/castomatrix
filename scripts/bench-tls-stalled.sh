#!/usr/bin/env bash
# Do connections that stall in the TLS handshake delay the listeners?
#
#   scripts/bench-tls-stalled.sh <castomatrix binary> <cmx-loadgen binary>
#
# Two servers at once: "quiet", and "busy", where 2,000 connections stall in the
# handshake and the certificate is replaced once. 1,000 plain and 1,000 HTTPS listeners play on each.
set -u; B=$1 LG=$2; T=$(mktemp -d); ulimit -n 65536
cert() { openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout $1.k -out $1.c -days 2 -subj /CN=b -addext subjectAltName=IP:127.0.0.1 -addext basicConstraints=critical,CA:FALSE 2>/dev/null; }
cat > $T/stall.py <<'P'
import socket,sys,time,threading
port=int(sys.argv[1]); S=[]; t0=time.monotonic()
for i in range(2000):
    s=socket.create_connection(("127.0.0.1",port)); s.settimeout(30)
    if i%2: s.sendall(b"\x16\x03\x01\x02\x00\x01")
    S.append((s,time.monotonic()))
opened=time.monotonic()-t0; worst=0; answered=0
import selectors
sel=selectors.DefaultSelector()
for s,t in S: s.setblocking(False); sel.register(s,selectors.EVENT_READ,t)
left=len(S)
while left and time.monotonic()-t0<30:
    for k,_ in sel.select(1):
        try: d=k.fileobj.recv(100)
        except ConnectionResetError: d=b""
        if d: answered+=1; continue
        worst=max(worst,time.monotonic()-k.data); sel.unregister(k.fileobj); left-=1
print(f"stalled: opened 2000 in {opened:.2f} s, last closed {worst:.2f} s after it was opened, still open {left}, answered {answered}")
P
SC=(0,2 8,10) LC=(16-18 22-24) NC=(19-21 25-27); spin=()
for c in ${SC[*]//,/ }; do taskset -c $c chrt -i 0 bash -c 'while :; do :; done' & spin+=($!); done
one() { local p=$((18700+$1)) c=${SC[$3]} l=${LC[$3]} d=$T/$2-$1; mkdir -p $d; cert $d/a
 printf '[limits]\nmax_listeners = 7000\nmax_connections = 14000\nheader_timeout = "5s"\n[[listen]]\naddress = "127.0.0.1:%s"\n[[listen]]\naddress = "127.0.0.1:%s"\ntls = "on"\n[[tls.certificate]]\ncert = "%s"\nkey = "%s"\n[[mount]]\npath = "/a"\nsource_password_env = "P"\nmax_listeners = 7000\n' $p $((p+50)) $d/a.c $d/a.k > $d/c.toml; cp $d/a.c $d/ca
 P=bench-password-long MALLOC_ARENA_MAX=2 RUST_LOG=info taskset -c $c $B run -c $d/c.toml > $d/log 2>&1 & local s=$!
 sleep 1; taskset -c $l ffmpeg -loglevel error -nostdin -re -f lavfi -i sine=440:sample_rate=44100 -t 60 -c:a libmp3lame -b:a 128k -content_type audio/mpeg -f mp3 icecast://source:bench-password-long@127.0.0.1:$p/a 2>/dev/null & local f=$!
 sleep 2
 taskset -c $l $LG --url http://127.0.0.1:$p/a --listeners 1000 --ramp 1000 --warmup 2 --window 34 > $d/plain & local g=$!
 taskset -c ${NC[$3]} $LG --url https://127.0.0.1:$((p+50))/a --ca $d/ca --listeners 1000 --ramp 1000 --warmup 2 --window 34 > $d/https & local h=$!
 sleep 4
 if [[ $4 == busy ]]; then taskset -c ${NC[$3]} python3 $T/stall.py $((p+50)) > $d/stall & cert $d/n; mv $d/n.k $d/a.k; mv $d/n.c $d/a.c; fi
 wait $g $h
 for k in plain https; do echo "$4 round=$2 $k: $(grep -ohE '(measured|closed_early|slow_below_90pct|kbps_min|longest_gap_ms_p99)=[^ ]+' $d/$k | tr '\n' ' ')"; done
 [[ $4 == busy ]] && { cat $d/stall; echo "certificates loaded: $(grep -c 'certificate loaded' $d/log), warnings: $(grep -c ' WARN' $d/log)"; }
 kill $s $f 2>/dev/null; wait $s $f 2>/dev/null; }
K=(quiet busy)
r=${3:-1}; j=(); for i in 0 1; do one $i $r $(((i+r)%2)) ${K[$i]} & j+=($!); done; wait ${j[*]}
kill ${spin[*]}; rm -rf $T

#!/usr/bin/env bash
# Runs a reference Icecast in the foreground with a throwaway config, for observing its
# behaviour over the network (clean-room rule: observe, never read its source/XSL/docs).
#
# Usage: ICECAST_ROOT=/path/to/extracted/deb/root scripts/reference-icecast.sh [port]
#   ICECAST_ROOT is a directory containing usr/bin/icecast2 and usr/share/icecast2/{web,admin}
#   (e.g. `dpkg -x icecast2_*.deb root`). A system install works with ICECAST_ROOT=/.
# Environment: ICECAST_CLIENTS (200), ICECAST_BURST (65535) bytes, ICECAST_BIND (127.0.0.1).
# Credentials are fixed, local-only test values: source:observe-src, admin:observe-adm;
# /locked.mp3 asks its listeners for relay:observe-rel, /small.mp3 takes one listener.
set -euo pipefail

ROOT="${ICECAST_ROOT:?set ICECAST_ROOT to a directory with usr/bin/icecast2}"
PORT="${1:-8010}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/log"
echo "relay:$(printf observe-rel | md5sum | cut -d" " -f1)" >"$WORK/listeners"

# An extracted .deb ships web/admin files as absolute symlinks into /etc/icecast2; follow
# them into ROOT so status-json.xsl works without a system install.
for d in web admin; do
  mkdir -p "$WORK/$d"
  for f in "$ROOT/usr/share/icecast2/$d"/*; do
    t="$f"
    if [ -L "$f" ]; then
      l="$(readlink "$f")"
      case "$l" in /etc/icecast2/*) [ -e "$ROOT$l" ] && t="$ROOT$l" ;; esac
    fi
    ln -s "$t" "$WORK/$d/$(basename "$f")"
  done
done

cat > "$WORK/icecast.xml" <<EOF
<icecast>
  <location>Observe</location><admin>observe@localhost</admin>
  <limits><clients>${ICECAST_CLIENTS:-200}</clients><sources>20</sources><burst-on-connect>1</burst-on-connect>
    <burst-size>${ICECAST_BURST:-65535}</burst-size><source-timeout>10</source-timeout></limits>
  <authentication><source-password>observe-src</source-password>
    <admin-user>admin</admin-user><admin-password>observe-adm</admin-password></authentication>
  <hostname>localhost</hostname>
  <listen-socket><port>$PORT</port><bind-address>${ICECAST_BIND:-127.0.0.1}</bind-address></listen-socket>
  <mount><mount-name>/fb.mp3</mount-name></mount>
  <mount><mount-name>/live.mp3</mount-name><fallback-mount>/fb.mp3</fallback-mount>
    <fallback-override>1</fallback-override></mount>
  <mount><mount-name>/locked.mp3</mount-name><authentication type="htpasswd">
    <option name="filename" value="$WORK/listeners"/></authentication></mount>
  <mount><mount-name>/small.mp3</mount-name><max-listeners>1</max-listeners></mount>
  <fileserve>1</fileserve>
  <paths><basedir>$WORK</basedir><logdir>$WORK/log</logdir>
    <webroot>$WORK/web</webroot><adminroot>$WORK/admin</adminroot></paths>
  <logging><accesslog>access.log</accesslog><errorlog>error.log</errorlog><loglevel>3</loglevel></logging>
  <security><chroot>0</chroot></security>
</icecast>
EOF

echo "Reference Icecast on http://127.0.0.1:$PORT/ (logs in $WORK/log, Ctrl+C to stop)"
"$ROOT/usr/bin/icecast2" -v || true
"$ROOT/usr/bin/icecast2" -c "$WORK/icecast.xml" &
PID=$!
trap 'kill "$PID" 2>/dev/null; wait "$PID" 2>/dev/null; rm -rf "$WORK"' EXIT INT TERM
wait "$PID"

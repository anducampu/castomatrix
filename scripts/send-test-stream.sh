#!/usr/bin/env bash
# Publishes a 440 Hz test tone as MP3 to a Castomatrix (or Icecast) mount (ffmpeg, curl).
# The password comes from the environment and reaches curl through a pipe, so `ps` can't show it.
# Usage: [CMX_SOURCE_LIVE=...] scripts/send-test-stream.sh [host:port] [mount]
set -euo pipefail

HOST="${1:-localhost:8000}"
MOUNT="${2:-/live}"
PASS="${CMX_SOURCE_LIVE:-hackme}"
# As a curl config value: backslashes and quotes escaped.
PASS="${PASS//\\/\\\\}"
PASS="${PASS//\"/\\\"}"

ffmpeg -nostdin -hide_banner -loglevel warning -re \
  -f lavfi -i "sine=frequency=440:sample_rate=44100" \
  -c:a libmp3lame -b:a 128k -f mp3 - |
  curl -sS -K <(printf 'user = "source:%s"\n' "$PASS") -T - \
    -H "Content-Type: audio/mpeg" -H "Expect:" \
    -H "ice-name: Castomatrix test" -H "ice-genre: Test" "http://${HOST}${MOUNT}"

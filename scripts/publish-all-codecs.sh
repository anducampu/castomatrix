#!/usr/bin/env bash
# Publishes a 440 Hz test tone in every pass-through codec, one mount each, using ffmpeg:
#   /live.mp3 (MP3, PUT)   /live.aac (AAC-LC ADTS)   /live.opus (Ogg Opus)
#   /live.ogg (Ogg Vorbis) /live.flac (Ogg FLAC)     /legacy.mp3 (MP3 via legacy SOURCE)
# Works against Castomatrix or a reference Icecast (scripts/reference-icecast.sh).
# Test passwords only: ffmpeg takes the password on its command line, where `ps` shows it.
# Usage: [CMX_SOURCE_PASSWORD=...] scripts/publish-all-codecs.sh [host:port] [seconds]
set -euo pipefail

HOST="${1:-127.0.0.1:8010}"
PASS="${CMX_SOURCE_PASSWORD:-observe-src}"
SECS="${2:-300}"
U="icecast://source:${PASS}@${HOST}"
IN=(-hide_banner -loglevel error -re -f lavfi -i "sine=frequency=440:sample_rate=48000" -t "$SECS")

ffmpeg "${IN[@]}" -c:a libmp3lame -b:a 128k -content_type audio/mpeg \
  -ice_name "Test MP3" -ice_genre Test -ice_description "Castomatrix test" \
  -ice_url http://example.invalid -f mp3 "$U/live.mp3" &
ffmpeg "${IN[@]}" -c:a aac -b:a 96k -content_type audio/aac -ice_name "Test AAC" -f adts "$U/live.aac" &
ffmpeg "${IN[@]}" -c:a libopus -b:a 64k -content_type audio/ogg -ice_name "Test Opus" \
  -metadata title="Opus Tag Title" -metadata artist="Opus Artist" -f ogg "$U/live.opus" &
ffmpeg "${IN[@]}" -c:a libvorbis -b:a 96k -content_type application/ogg -ice_name "Test Vorbis" \
  -f ogg "$U/live.ogg" &
ffmpeg "${IN[@]}" -c:a flac -content_type audio/ogg -ice_name "Test FLAC" -f ogg "$U/live.flac" &
ffmpeg "${IN[@]}" -c:a libmp3lame -b:a 64k -content_type audio/mpeg -legacy_icecast 1 \
  -ice_name "Test Legacy" -f mp3 "$U/legacy.mp3" &

trap 'kill $(jobs -p) 2>/dev/null' INT TERM
wait

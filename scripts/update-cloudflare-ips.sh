#!/usr/bin/env bash
# Fetches Cloudflare's published IP ranges into the file used by the "cloudflare" preset of
# `trusted_proxies` (`[server] cloudflare_ips_file`). Run it from cron or a systemd timer, then
# reload Castomatrix so it re-reads the file.
#
# Usage: scripts/update-cloudflare-ips.sh /etc/castomatrix/cloudflare-ips.txt
set -euo pipefail
out="${1:?usage: $0 <output file>}"
tmp="$(mktemp "${out}.XXXXXX")"
trap 'rm -f "$tmp"' EXIT
{
  echo "# Cloudflare IP ranges, fetched $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "# from https://www.cloudflare.com/ips-v4 and https://www.cloudflare.com/ips-v6"
  curl -fsS --max-time 20 https://www.cloudflare.com/ips-v4
  echo
  curl -fsS --max-time 20 https://www.cloudflare.com/ips-v6
  echo
} > "$tmp"
# Refuse to replace a good file with an empty or odd one.
count="$(grep -cE '^[0-9a-fA-F:.]+/[0-9]+$' "$tmp" || true)"
if [ "$count" -lt 10 ]; then
  echo "only $count ranges fetched; keeping the old file" >&2
  exit 1
fi
chmod 644 "$tmp"
mv "$tmp" "$out"
trap - EXIT
echo "$count ranges written to $out"

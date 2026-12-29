#!/usr/bin/env python3
"""Relays every codec from a reference Icecast through Castomatrix, and checks what comes out.

Usage: scripts/check-relay.py <icecast host:port> [castomatrix binary]
Start scripts/reference-icecast.sh and then scripts/publish-all-codecs.sh first. Takes 20 s.
Checks: ffmpeg decodes each stream without an error, MP3 and AAC are the upstream's bytes, and a
title set on the Icecast arrives. Exit code 1 if anything is wrong.
"""
import base64
import concurrent.futures
import json
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

UPSTREAM = sys.argv[1]
BINARY = sys.argv[2] if len(sys.argv) > 2 else "target/debug/castomatrix"
PORT = 8092
MOUNTS = ["live.mp3", "live.aac", "live.opus", "live.ogg", "live.flac", "legacy.mp3"]
TITLE = "Trupa - Piesă 1"


def fetch(url):
    return subprocess.run(["curl", "-s", "--max-time", "8", url], capture_output=True).stdout


def check(mount):
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        source = pool.submit(fetch, f"http://{UPSTREAM}/{mount}")
        relayed = pool.submit(fetch, f"http://127.0.0.1:{PORT}/{mount}")
        source, relayed = source.result(), relayed.result()
    decode = ["ffmpeg", "-v", "error", "-i", "-", "-f", "null", "-"]
    errors = subprocess.run(decode, input=relayed, capture_output=True).stderr.decode()
    # ffmpeg says this of most joins in the middle of Ogg FLAC, also straight from Icecast.
    harmless = "non monotonically increasing dts to muxer"
    problems = [e for e in errors.splitlines() if e.strip() and harmless not in e]
    if len(relayed) < 10_000:
        problems.append(f"only {len(relayed)} bytes")
    # Icecast starts a listener elsewhere than Castomatrix: the middle part is in both.
    middle = relayed[len(relayed) // 3 : len(relayed) * 2 // 3]
    if mount.endswith(("mp3", "aac")) and middle not in source:
        problems.append("not the upstream's bytes")
    print(f"{'FAIL' if problems else 'ok  '} {mount}: {len(relayed)} bytes {'; '.join(problems)}")
    return not problems


def check_title():
    song = urllib.parse.quote(TITLE)
    url = f"http://{UPSTREAM}/admin/metadata?mount=/live.mp3&mode=updinfo&charset=UTF-8&song={song}"
    login = base64.b64encode(b"admin:observe-adm").decode()
    urllib.request.urlopen(urllib.request.Request(url, headers={"Authorization": f"Basic {login}"})).read()
    time.sleep(4)
    status = json.load(urllib.request.urlopen(f"http://127.0.0.1:{PORT}/status-json.xsl"))
    titles = {s["listenurl"].rsplit("/", 1)[1]: s.get("title") for s in status["icestats"]["source"]}
    ok = titles.get("live.mp3") == TITLE
    print(f"{'ok  ' if ok else 'FAIL'} title: {titles.get('live.mp3')!r}")
    return ok


with tempfile.NamedTemporaryFile("w", suffix=".toml") as config:
    config.write(f'[[listen]]\naddress = "127.0.0.1:{PORT}"\n')
    for m in MOUNTS:
        config.write(f'[[mount]]\npath = "/{m}"\n[mount.relay]\nurl = "http://{UPSTREAM}/{m}"\n')
    config.flush()
    server = subprocess.Popen([BINARY, "run", "--config", config.name], stderr=subprocess.DEVNULL)
    try:
        time.sleep(5)
        with concurrent.futures.ThreadPoolExecutor(len(MOUNTS)) as pool:
            results = list(pool.map(check, MOUNTS))
        results.append(check_title())
    finally:
        server.terminate()
        server.wait()
sys.exit(not all(results))

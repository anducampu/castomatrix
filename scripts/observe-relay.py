#!/usr/bin/env python3
"""What a relay sees of an Icecast server: connects as a listener and as a source of
known bytes, over the network only, and prints what it saw. Takes about a minute. Needs ffmpeg.

    ICECAST_ROOT=... scripts/reference-icecast.sh 8010      # in another terminal
    scripts/observe-relay.py 127.0.0.1:8010 > findings.txt

The passwords are the reference server's fixed test values.
"""
import base64, re, socket, subprocess, sys, threading, time

HOST, PORT = (sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1:8010").split(":")
ADDR = (HOST, int(PORT))
out, lock = {}, threading.Lock()
basic = lambda u, p: "Authorization: Basic " + base64.b64encode(f"{u}:{p}".encode()).decode() + "\r\n"


def say(section, line):
    with lock:
        out.setdefault(section, []).append(line)


def make(args):
    cmd = "ffmpeg -v error -f lavfi -i anoisesrc=r=48000:a=0.2:seed=7 -t 100 -ac 2".split() + args + ["-"]
    return subprocess.run(cmd, capture_output=True, check=True).stdout


class Source:
    """Sends `data` in real time from `start` s on, until stopped."""

    def __init__(self, mount, data, ctype="audio/mpeg", rate=16000, start=0.0, extra=""):
        self.data, self.rate, self.run, self.stalled = data, rate, True, False
        self.sock = socket.create_connection(ADDR)
        self.sock.sendall((f"PUT {mount} HTTP/1.1\r\nHost: x\r\n{basic('source', 'observe-src')}Content-Type: {ctype}\r\n"
                           f"ice-name: Observed\r\n{extra}\r\n").encode())
        self.pos = int(start * rate)
        self.thread = threading.Thread(target=self.feed, daemon=True)
        self.thread.start()

    def feed(self):
        t0, p0 = time.monotonic(), self.pos
        while self.run:
            due = p0 + int((time.monotonic() - t0) * self.rate)
            if not self.stalled and due > self.pos:
                try:
                    self.sock.sendall(self.data[self.pos:due])
                except OSError as e:
                    self.error = e
                    return
                self.pos = due
            time.sleep(0.02)

    def stop(self):
        self.run = False
        self.thread.join()
        self.sock.close()


class Listener:
    """A raw GET; keeps every byte with its arrival time."""

    def __init__(self, target, headers="Icy-MetaData: 1\r\n", version="1.0"):
        self.t0, self.got, self.end = time.monotonic(), [], None
        self.sock = socket.create_connection(ADDR)
        self.sock.sendall(f"GET {target} HTTP/{version}\r\nHost: {HOST}:{PORT}\r\n{headers}\r\n".encode())
        self.thread = threading.Thread(target=self.read, daemon=True)
        self.thread.start()

    def read(self):
        while True:
            try:
                b = self.sock.recv(65536)
            except OSError as e:
                self.end = (time.monotonic(), type(e).__name__)
                return
            if not b:
                self.end = (time.monotonic(), "EOF")
                return
            self.got.append((time.monotonic(), b))

    def close(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.thread.join(2)
        self.sock.close()

    def raw(self):
        return b"".join(b for _, b in list(self.got))

    def head(self):
        h = self.raw().partition(b"\r\n\r\n")[0].decode("latin1")
        return re.sub(r"(?m)^Date:.*$", "Date: ...", h.replace("\r", ""))

    def status(self):
        return self.head().split("\n")[0]

    def body(self):
        return self.raw().partition(b"\r\n\r\n")[2]

    def arrived(self, offset):
        """When byte `offset` of the body arrived."""
        n = -len(self.raw().partition(b"\r\n\r\n")[0]) - 4
        for t, b in self.got:
            n += len(b)
            if n > offset:
                return t

    def split(self):
        """(audio, [(audio offset, arrival, block)]); every block, empty ones as b''."""
        m = re.search(r"(?mi)^icy-metaint: *(\d+)", self.head())
        body = self.body()
        if not m:
            return body, []
        n, i, audio, blocks = int(m[1]), 0, b"", []
        while i + n < len(body):
            audio += body[i:i + n]
            i += n
            size = body[i] * 16
            if i + 1 + size > len(body):
                break
            blocks.append((len(audio), self.arrived(i), body[i + 1:i + 1 + size]))
            i += 1 + size
        return audio, blocks


def ask(target, headers="", version="1.0", wait=1.0):
    l = Listener(target, headers, version)
    time.sleep(wait)
    l.close()
    return l


def updinfo(mount, query):
    return ask(f"/admin/metadata?mode=updinfo&mount={mount}&{query}", basic("admin", "observe-adm"), wait=0.3)


def titles():
    s = Source("/t.mp3", MP3)
    time.sleep(3)
    l = Listener("/t.mp3")
    time.sleep(2)
    cases = [("plain", "song=A+-+One"), ("apostrophes", "song=Guns+N%27+Roses+-+Don%27t"), ("quote-semicolon", "song=a%27%3Bb%27%3B+c"),
             ("utf-8", "song=%C8%99%C4%83+%E2%80%99"), ("utf-8, charset given", "song=%C8%99%C4%83&charset=UTF-8"), ("latin-1 byte", "song=caf%E9"),
             ("markup", "song=a%26b%3Cc%3E%22d%26%23537%3B"), ("markup, charset given", "song=a%26b%3Cc%3E%22d%26%23537%3B%C8%99%C3%A9&charset=UTF-8"),
             ("newline and NUL", "song=a%0Ab%00c"), ("empty", "song="), ("artist and title", "artist=The+Artist&title=The+Title"),
             ("with url", "song=B&url=http%3A%2F%2Fexample.invalid%2Fx"), ("3000 letters", "song=" + "L" * 3000), ("5000 letters", "song=" + "L" * 5000), ("last", "song=Z")]
    sent = []
    for name, q in cases:
        sent.append((name, s.pos, time.monotonic()))
        r = updinfo("/t.mp3", q)
        if "200" not in r.status():
            say("titles", f"{name}: updinfo answered {r.status() or 'nothing, and closed the connection'}")
        time.sleep(2.2)
    l.close()
    audio, blocks = l.split()
    base = MP3.find(audio[:600])
    say("titles", f"audio without the blocks is the source's, byte for byte: {MP3[base:base + len(audio)] == audio} ({len(audio)} bytes)")
    say("titles", f"blocks: {len(blocks)}, of them not empty: {sum(1 for b in blocks if b[2])}; first block: {blocks[0][2]!r}")
    for i, (name, pos, t) in enumerate(sent):
        until = sent[i + 1][2] if i + 1 < len(sent) else 1e18
        for off, at, b in blocks:
            if b and t < at <= until:
                shown = repr(b.rstrip(b"\0")) if len(b) < 300 else f"{b[:20]!r}... {len(b)} bytes, ends {b[-6:]!r}"
                say("titles", f"{name}: after {at - t:.2f} s, {base + off - pos:+d} bytes from where the source was: {shown}")
    s.stop()


def variants():
    s = Source("/v.mp3", MP3, extra="ice-bitrate: 128\r\nice-genre: G\r\nice-description: D\r\nice-url: http://example.invalid\r\nice-public: 1\r\n")
    time.sleep(6)
    full = None
    for name, target, h, v in [("HTTP/1.0", "/v.mp3", "Icy-MetaData: 1\r\n", "1.0"), ("HTTP/1.1", "/v.mp3", "Icy-MetaData: 1\r\n", "1.1"),
                               ("HTTP/1.1, close, agent", "/v.mp3", "User-Agent: Castomatrix/0\r\nIcy-MetaData: 1\r\nConnection: close\r\n", "1.1"),
                               ("lower case", "/v.mp3", "icy-metadata:1\r\n", "1.0"), ("Icy-MetaData: 0", "/v.mp3", "Icy-MetaData: 0\r\n", "1.0"),
                               ("query", "/v.mp3?a=b", "Icy-MetaData: 1\r\n", "1.0"), ("Range", "/v.mp3", "Range: bytes=0-\r\n", "1.1"),
                               ("playlist", "/v.mp3.m3u", "", "1.0"), ("playlist xspf", "/v.mp3.xspf", "", "1.0"), ("unknown", "/nothing.mp3", "", "1.0")]:
        l = ask(target, h, v, 0.8)
        if full is None:
            full = l.head()
            say("requests", f"{name}:\n{full}")
        else:
            say("requests", f"{name}: " + (f"same head" if l.head() == full else l.head().replace("\n", " | ")))
        if "playlist" in name:
            say("requests", f"{name} body: {l.body()[:200]!r}")
    l = Listener("/v.mp3", "")
    time.sleep(1)
    pos, first = s.pos, l.body()
    at = MP3.find(first[:600])
    say("burst", f"first byte after {(l.arrived(0) - l.t0) * 1000:.0f} ms; it starts {pos - at - 16000} bytes before the source's place when asked, "
        f"on an MP3 frame: {at % 384 == MP3.find(bytes([0xff, 0xfb])) % 384}")
    l.close()
    s.stop()


def leaving():
    s = Source("/gone.mp3", MP3)
    time.sleep(6)
    l = Listener("/gone.mp3", "")
    time.sleep(3)
    s.stop()
    t = time.monotonic()
    time.sleep(1.5)
    say("source leaves", f"listener: {l.end and (l.end[1], round(l.end[0] - t, 2))} (s after the source closed)")
    b = l.body()
    at = MP3.find(b[:600])
    say("source leaves", f"the listener had everything the source sent: {at + len(b) == s.pos} ({s.pos - at - len(b)} bytes missing)")
    say("source leaves", f"GET meanwhile: {ask('/gone.mp3', '', wait=0.3).status()}")
    s2 = Source("/gone.mp3", MP3, start=s.pos / 16000)
    t = time.monotonic()
    while True:
        l2 = Listener("/gone.mp3", "")
        time.sleep(0.1)
        if "200" in l2.status() or time.monotonic() - t > 15:
            break
        l2.close()
    say("source returns", f"GET answers {l2.status()} after {l2.t0 - t:.2f} s")
    time.sleep(4)
    b2 = l2.body()
    at2 = MP3.find(b2[:600])
    say("source returns", f"first audio {l2.arrived(0) - t:.2f} s after the source came back; it starts {at2 - s.pos:+d} bytes from where the old one ended")
    # The relay's own connection breaks, the source stays.
    l2.close()
    end = at2 + len(l2.body())
    time.sleep(1)
    l3 = ask("/gone.mp3", "", wait=1)
    say("relay reconnects after 1 s", f"it starts {MP3.find(l3.body()[:600]) - end:+d} bytes from where the last connection ended")
    s2.stop()


def fallback():
    f = Source("/fb.mp3", FB, extra="ice-genre: Fallback\r\n")
    s = Source("/live.mp3", MP3, extra="ice-genre: Live\r\n")
    time.sleep(4)
    updinfo("/live.mp3", "song=On+live")
    updinfo("/fb.mp3", "song=On+fallback")
    l = Listener("/live.mp3")
    time.sleep(4)
    s.stop()
    t = time.monotonic()
    time.sleep(6)
    g = ask("/live.mp3", "Icy-MetaData: 1\r\n")
    say("fallback", "GET while on the fallback: " + g.head().replace("\n", " | "))
    s = Source("/live.mp3", MP3, start=20)
    t2 = time.monotonic()
    time.sleep(6)
    say("fallback", f"the listener stayed connected: {l.end is None}")
    l.close()
    audio, blocks = l.split()
    a = MP3.find(audio[:600])
    n = next((i for i in range(0, len(audio), 1) if MP3[a + i:a + i + 1] != audio[i:i + 1]), None)
    if n is not None:
        on = FB.find(audio[n + 64:n + 664])
        say("fallback", f"live audio stops after {n} bytes (frame boundary: {(n + a) % 384 == MP3.find(bytes([0xff, 0xfb])) % 384}); fallback audio found: {on >= 0}")
    for off, at, b in blocks:
        if b:
            say("fallback", f"title {b.rstrip(bytes(1))!r} at {at - t:+.2f} s from the source leaving, {at - t2:+.2f} s from its return")
    s.stop()
    f.stop()


def stall():
    s = Source("/stall.mp3", MP3)
    time.sleep(4)
    l = Listener("/stall.mp3", "")
    time.sleep(1)
    s.stalled, t = True, time.monotonic()
    while l.end is None and time.monotonic() - t < 25:
        time.sleep(0.1)
    say("source stalls", f"listener: {l.end and (l.end[1], round(l.end[0] - t, 1))} (s after the last audio)")
    l.close()
    s.stop()


def refused():
    a, b = Source("/locked.mp3", MP3), Source("/small.mp3", MP3)
    time.sleep(3)
    for name, h in [("no login", ""), ("wrong login", basic("relay", "wrong")), ("right login", basic("relay", "observe-rel"))]:
        l = ask("/locked.mp3", h)
        say("login", f"{name}: " + l.head().replace("\n", " | ") + ("" if "200" in l.status() else f" || body {l.body()[:160]!r}"))
    # A relay whose connection broke comes back with the same login.
    for gap in (0, 0.5, 2):
        time.sleep(3)
        ask("/locked.mp3", basic("relay", "observe-rel"))
        time.sleep(gap)
        t, seen = time.monotonic(), []
        while time.monotonic() - t < 6:
            seen.append((round(time.monotonic() - t, 1), ask("/locked.mp3", basic("relay", "observe-rel"), wait=0.2).status()[9:12]))
            if seen[-1][1] == "200":
                break
        say("login", f"same login {gap} s after its last connection closed: {seen}")
    time.sleep(3)
    first = Listener("/locked.mp3", basic("relay", "observe-rel"))
    time.sleep(1)
    say("login", f"same login while its last connection is open: {ask('/locked.mp3', basic('relay', 'observe-rel')).status()}; the open one: {first.status()}, ended: {first.end is not None}")
    first.close()
    keep = Listener("/small.mp3", "")
    time.sleep(0.5)
    l = ask("/small.mp3")
    say("mount full", l.head().replace("\n", " | ") + f" || body {l.body()[:160]!r}")
    keep.close()
    a.stop()
    b.stop()


def pages(data):
    i, res = 0, []
    while (i := data.find(b"OggS", i)) >= 0 and i + 27 <= len(data):
        segs = data[i + 26]
        size = 27 + segs + sum(data[i + 27:i + 27 + segs])
        res.append((data[i + 5], int.from_bytes(data[i + 6:i + 14], "little", signed=True), int.from_bytes(data[i + 14:i + 18], "little"),
                    int.from_bytes(data[i + 18:i + 22], "little"), size))
        i += max(size, 1)
    return res


def ogg(name, ctype, args):
    data = make(args)
    s = Source(f"/{name}", data, ctype, rate=len(data) / 100)
    time.sleep(12)
    l = Listener(f"/{name}")
    time.sleep(2)
    r = updinfo(f"/{name}", "song=New+-+Title")
    time.sleep(6)
    l.close()
    p = pages(l.body())
    say("ogg", f"{name}: head {[h for h in l.head().split(chr(10)) if h.lower().startswith(('content-type', 'icy-metaint'))]}; starts with a page: {l.body()[:4] == b'OggS'}; "
        f"first pages (flags, granule, serial, sequence, bytes): {[(f, g, f'{x:08x}', q, n) for f, g, x, q, n in p[:5]]}")
    say("ogg", f"{name}: serials {len({x[2] for x in p})}, streams begun after the first: {sum(1 for x in p[1:] if x[0] & 2)}, ended: {sum(1 for x in p if x[0] & 4)}; title update: "
        f"{re.sub(r'<[^>]*>', ' ', l and r.body().decode('latin1')).strip()!r}")
    s.stop()


def guarded(f, *a):
    try:
        f(*a)
    except Exception as e:  # one broken scenario must not hide the others
        say("ERRORS", f"{f.__name__}{a[:1]}: {type(e).__name__}: {e}")


MP3 = make("-c:a libmp3lame -b:a 128k -write_xing 0 -id3v2_version 0 -f mp3".split())
FB = make("-af volume=0.3 -c:a libmp3lame -b:a 128k -write_xing 0 -id3v2_version 0 -f mp3".split())
jobs = [(titles,), (variants,), (leaving,), (fallback,), (stall,), (refused,),
        (ogg, "o.opus", "audio/ogg", "-c:a libopus -b:a 64k -f ogg".split()), (ogg, "o.ogg", "application/ogg", "-c:a libvorbis -b:a 96k -f ogg".split()),
        (ogg, "o.flac", "audio/ogg", "-c:a flac -f ogg".split())]
threads = [threading.Thread(target=guarded, args=j, daemon=True) for j in jobs]
for t in threads:
    t.start()
for t in threads:
    t.join(90)
print("server:", re.search(r"Server: (.*)", ask("/v.mp3", wait=0.3).head())[1])
for k in sorted(out):
    print(f"\n== {k}")
    print("\n".join(out[k]))

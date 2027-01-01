#!/usr/bin/env python3
"""Runs the test files of `castomatrix import` on a reference Icecast, and what the import makes of them on Castomatrix,
and compares the two: the same encoder commands, fallbacks, private mounts, relays. Takes about a minute. Needs ffmpeg, openssl.

    ICECAST_ROOT=... scripts/check-import.py [castomatrix binary] [first port, 8100]

Exit code 1 if anything differs that shouldn't. Files that come with Icecast are linked into its web root, never read.
"""
import base64, collections, concurrent.futures, http.server, json, os, pathlib, re, signal, socket, subprocess, sys, tempfile, threading, time, urllib.parse, urllib.request

ROOT = pathlib.Path(os.environ["ICECAST_ROOT"]).resolve()
BINARY = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "target/debug/castomatrix").resolve()
FIRST = int(sys.argv[2]) if len(sys.argv) > 2 else 8100
FILES = pathlib.Path(__file__).parent.parent / "crates/cmx-cli/tests/icecast"
WORK = pathlib.Path(tempfile.mkdtemp(prefix="check-import-"))
UPSTREAM = FIRST + 90
BACKEND = FIRST + 91
frame = lambda fill: bytes([255, 251, 0x90, 0]) + bytes([fill]) * 413
failed, running, lock = [], [], threading.Lock()
slowest = [0.0, 0.0]


def check(ok, what):
    with lock:
        print("ok  " if ok else "FAIL", what, flush=True)
        if not ok:
            failed.append(what)


def start(command, env=None):
    p = subprocess.Popen(command, env={**os.environ, **(env or {})}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    running.append(p)
    return p


DENIED = "127.0.0.66"


def deny_file():
    """For both servers."""
    path = WORK / "deny"
    path.write_text(f"# nobody we know\n{DENIED}\n\n203.0.113.7\n")
    return path


def connects(port, address):
    """Whether a request from this address gets an answer."""
    try:
        with socket.create_connection(("127.0.0.1", port), 3, (address, 0)) as s:
            s.sendall(b"GET /none HTTP/1.0\r\n\r\n")
            return s.recv(12).startswith(b"HTTP/")
    except OSError:
        return False


def icecast(name, xml):
    d = WORK / f"icecast-{name}"
    d.mkdir()
    for kind in ("web", "admin"):
        (d / kind).mkdir()
        for f in (ROOT / "usr/share/icecast2" / kind).glob("*"):
            t = str(f.readlink()) if f.is_symlink() else ""
            (d / kind / f.name).symlink_to(ROOT / t[1:] if t.startswith("/etc/icecast2/") else f)
    # A missing user file or certificate would make it another test.
    (d / "users").write_text("")
    for tag, path in (("basedir", d), ("logdir", d), ("webroot", d / "web"), ("adminroot", d / "admin")):
        xml = re.sub(f"<{tag}>[^<]*<", f"<{tag}>{path}<", xml)
    xml = xml.replace("/etc/icecast2/users", str(d / "users")).replace("/etc/icecast2/deny", str(deny_file()))
    (d / "icecast.xml").write_text(xml)
    return start([ROOT / "usr/bin/icecast2", "-c", d / "icecast.xml"])


def castomatrix(name, xml, port, *options, status=None):
    """Imports `xml` and runs the result, on ports 40 above."""
    d = WORK / f"castomatrix-{name}"
    d.mkdir()
    (d / "in.xml").write_text(xml)
    command = [BINARY, "import", d / "in.xml", "--out", d / "new", *options]
    subprocess.run(command, input=status, check=True, capture_output=True)
    config = d / "new/castomatrix.toml"
    shift = lambda m: m[1] + str(int(m[2]) + 40) + '"'
    text = re.sub(r'(address = ".*:)(\d+)"', shift, config.read_text())
    text = text.replace("/etc/icecast2/deny", str(deny_file()))
    # All the wrong passwords come from one address here.
    config.write_text(text.replace("[limits]\n", "[limits]\nauth_max_failures = 0\n"))
    r = subprocess.run([BINARY, "check-config", "--config", config], capture_output=True)
    check(r.returncode == 0, f"{name}: check-config takes the new config")
    env = {}
    if (d / "new/secrets.env").exists():
        # As systemd or a shell reads it.
        read = subprocess.run(["sh", "-c", f'set -a; . "{d}/new/secrets.env"; env'], capture_output=True, text=True).stdout
        env = dict(l.split("=", 1) for l in read.splitlines() if l.startswith("CMX_"))
    return start([BINARY, "run", "--config", config], env)


def on_air(port):
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/status-json.xsl", timeout=5) as r:
        found = json.load(r)["icestats"].get("source", [])
    return ["/" + x["listenurl"].split("/", 3)[3] for x in (found if isinstance(found, list) else [found])]


def encoder(port, mount, user, password, legacy, tls=None):
    """Whether ffmpeg gets the mount on air. Its exit code doesn't tell: with SOURCE it never reads the answer."""
    command = ["ffmpeg", "-v", "error", "-re", "-f", "lavfi", "-i", "sine", "-t", "3", "-c:a", "libmp3lame", "-content_type", "audio/mpeg", "-f", "mp3"]
    command += ["-legacy_icecast", str(int(legacy))] + (["-tls", "1"] if tls else [])
    p = subprocess.Popen([*command, f"icecast://{user}:{password}@127.0.0.1:{tls or port}{mount}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    began, live = time.monotonic(), False
    while not live and p.poll() is None:
        live = mount in on_air(port)
        time.sleep(0.05)
    if live:
        slowest[port >= FIRST + 40] = max(slowest[port >= FIRST + 40], time.monotonic() - began)
    p.wait(20)
    return live


def encoders(name, port, logins):
    """Each login on both servers, over PUT and SOURCE; `ours` is said if it differs on purpose."""
    def one(args):
        (mount, user, password, theirs, *ours), legacy = args
        ours = ours[0] if ours else theirs
        with concurrent.futures.ThreadPoolExecutor() as two:
            got = list(two.map(lambda p: encoder(p, mount, user, password, legacy), (port, port + 40)))
        words = ["refused", "accepted"]
        check(got == [theirs, ours], f"{name}: {'SOURCE' if legacy else 'PUT'} {mount} as {user}: Icecast {words[got[0]]}, Castomatrix {words[got[1]]}")
    # A mount takes one encoder at a time.
    groups = collections.defaultdict(list)
    for login in logins:
        groups[login[0]] += [(login, False), (login, True)]
    with concurrent.futures.ThreadPoolExecutor() as pool:
        list(pool.map(lambda g: [(one(a), time.sleep(0.5)) for a in g], groups.values()))


class Source:
    def __init__(self, port, mount, password, fill):
        self.sock = socket.create_connection(("127.0.0.1", port), 3)
        login = base64.b64encode(f"source:{password}".encode()).decode()
        self.sock.sendall(f"PUT {mount} HTTP/1.1\r\nHost: x\r\nAuthorization: Basic {login}\r\nContent-Type: audio/mpeg\r\nExpect: 100-continue\r\n\r\n".encode())
        answer = self.sock.recv(4096)
        assert b" 100" in answer or b" 200" in answer, (port, mount, answer[:60])
        self.run, self.fill = True, fill
        self.thread = threading.Thread(target=self.feed, daemon=True)
        self.thread.start()

    def feed(self):
        t, n = time.monotonic(), 0
        try:
            while self.run:
                self.sock.sendall(frame(self.fill))
                n += 1
                time.sleep(max(0, t + n * 0.0261 - time.monotonic()))
        except OSError:
            pass

    def stop(self):
        self.run = False
        self.thread.join()
        self.sock.close()


class Listener:
    def __init__(self, port, path, more=""):
        self.sock = socket.create_connection(("127.0.0.1", port), 5)
        self.sock.sendall(f"GET {path} HTTP/1.0\r\nHost: localhost:{port}\r\nUser-Agent: Check/1\r\n{more}\r\n".encode())
        head = b""
        while b"\r\n\r\n" not in head and (b := self.sock.recv(1)):
            head += b
        self.status, self.last, self.ended = head.split(b"\r\n")[0].decode().partition(" ")[2], 0, False
        threading.Thread(target=self.read, daemon=True).start()

    def read(self):
        try:
            self.sock.settimeout(None)
            while b := self.sock.recv(4096):
                self.last = collections.Counter(b).most_common(1)[0][0]
        except OSError:
            pass
        self.ended = True


def fallback(port, mount, password, to, to_password):
    """What a listener of `mount` hears: with it, without it, with it again."""
    second, first = Source(port, to, to_password, 1), Source(port, mount, password, 2)
    time.sleep(1)
    x, heard = Listener(port, mount), []
    for step in ("up", "down", "back"):
        if step == "down":
            first.stop()
        if step == "back":
            first = Source(port, mount, password, 3)
        time.sleep(4)
        heard.append(x.last)
    first.stop(), second.stop()
    return "dropped" if x.ended and heard[2] == heard[1] == 2 else heard


def one_mount(xml, port):
    icecast("one", xml), castomatrix("one", xml, port)
    time.sleep(2)
    encoders("one mount", port, [("/live.mp3", "source", "studio77", True), ("/live.mp3", "source", "wrong", False), ("/live.mp3", "admin", "hackme", False)])


def no_mounts(xml, port):
    xml = xml.replace("127.0.0.1", "0.0.0.0")
    icecast("none", xml)
    time.sleep(2)
    on_air = Source(port, "/now", "a-long-source-password", 5)
    time.sleep(1)
    status = subprocess.run(["curl", "-s", f"http://127.0.0.1:{port}/status-json.xsl"], capture_output=True).stdout
    castomatrix("none", xml, port, "--mount", "/later", "--status", "-", status=status)
    on_air.stop()
    time.sleep(2)
    encoders("no mounts", port, [(m, "source", p, p != "wrong") for m in ("/now", "/later") for p in ("a-long-source-password", "wrong")])


def eight_mounts(xml, port):
    icecast("eight", xml), castomatrix("eight", xml, port)
    time.sleep(2)
    encoders("eight mounts", port, [
        ("/live", "source", "live-source-pw", True), ("/live", "source", "global-source-pw", False), ("/live", "source", "defaults-source-pw", False),
        ("/studio2", "source", "defaults-source-pw", True), ("/studio2", "source", "global-source-pw", False),
        ("/test_a", "source", "underscore-pw", True), ("/test-a", "source", "underscore-pw", False),
        ("/silence.mp3", "source", "defaults-source-pw", True),
        # In the report: the user is always `source` here.
        ("/dj", "dj", "dj-source-pw", True, False), ("/dj", "source", "dj-source-pw", False, True)])
    cases = [("/live", "live-source-pw", "/studio2", "defaults-source-pw", [2, 1, 3]),
             ("/autodj", "defaults-source-pw", "/silence.mp3", "defaults-source-pw", [2, 1, 1])]
    with concurrent.futures.ThreadPoolExecutor() as pool:
        runs = [(c, [pool.submit(fallback, p, *c[:4]) for p in (port, port + 40)]) for c in cases]
        for c, both in runs:
            heard = [r.result() for r in both]
            check(heard == [c[4]] * 2, f"eight mounts: {c[0]} falls back to {c[2]}{' and returns' if c[4][2] == 3 else ', and stays'}: Icecast {heard[0]}, Castomatrix {heard[1]}")


def relays(xml, port):
    icecast("relays", xml), castomatrix("relays", xml, port)
    time.sleep(5)
    for mount in ("/open.ogg", "/partner", "/backup"):
        both = [Listener(p, mount) for p in (port, port + 40)]
        time.sleep(3)
        check([x.last for x in both] == [9, 9], f"relays: {mount} plays on both ({', '.join(x.status for x in both)})")


def https(xml, port):
    icecast("https", xml), castomatrix("https", xml, port)
    time.sleep(2)
    encoders("https", port, [("/live", "source", "global-source-pw", True)])
    check([encoder(p, "/live", "source", "global-source-pw", False, tls=p + 3) for p in (port, port + 40)] == [True, True], "https: PUT over TLS on both")
    got = [[connects(p, a) for p in (port, port + 40)] for a in ("127.0.0.65", DENIED)]
    check(got == [[True, True], [False, False]], f"https: deny-ip keeps out {DENIED} and nobody else, on both: {got}")


def private(xml, port):
    # The relay of the locked mount isn't what is tested.
    icecast("private", re.sub("<relay>.*</relay>", "", xml)), castomatrix("private", xml, port, "--mount", "/premium")
    time.sleep(2)
    encoders("private", port, [("/live", "source", "global-source-pw", True), ("/premium", "source", "premium-source-pw", True, False)])
    # The backend of the second isn't there.
    for mount, expected in (("/premium", "404"), ("/members", "503")):
        status = Listener(port + 40, mount).status
        check(status.startswith(expected), f"private: {mount} on Castomatrix: {status}")


class Backend(http.server.BaseHTTPRequestHandler):
    """A station's own, for both servers: it lets in ana and whoever has the ticket, for 3 s with the second one."""
    asked = []

    def do_POST(self):
        form = urllib.parse.parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode(), keep_blank_values=True)
        form = {k: v[0] for k, v in form.items()}
        with lock:
            self.asked.append((self.path, self.headers.get("Authorization"), form))
        query = form["mount"].partition("?")[2]
        self.send_response(200)
        if form.get("pass") == "p&w=1" or query.startswith("ticket=good"):
            self.send_header("icecast-auth-user" if self.path == "/plain" else "X-Member", "1" if self.path == "/plain" else "yes")
        if query == "ticket=good%26short":
            self.send_header("X-Seconds", "3")
        self.end_headers()
        self.wfile.write(b"<html>")

    def log_message(self, *_):
        pass


def url_auth(xml, port):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", BACKEND), Backend)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    icecast("url", xml.replace(f'"http://127.0.0.1:{BACKEND}/studio"', '""')), castomatrix("url", xml, port)
    time.sleep(2)
    both = (port, port + 40)
    sources = [Source(p, m, "global-source-pw", 5) for p in both for m in ("/members", "/plain", "/open")]
    time.sleep(1)
    login = lambda text: "Authorization: Basic " + base64.b64encode(text.encode()).decode() + "\r\n"
    cases = [("nobody", "/members", "", "401"), ("ana", "/members", login("ana:p&w=1"), "200"), ("a wrong password", "/members", login("ana:no"), "401"),
             ("a ticket", "/members?ticket=good&x=%2f", "", "200"), ("a ticket for 3 s", "/members?ticket=good%26short", "", "200"),
             ("another header", "/plain", login("ana:p&w=1"), "200"), ("a mount for everybody", "/open", "", "200")]
    told = {}
    for p in both:
        Backend.asked.clear()
        for who, path, more, expected in cases:
            x = Listener(p, path, more)
            check(x.status.startswith(expected), f"url auth: {who} on {'Icecast' if p == port else 'Castomatrix'}: {x.status}")
            time.sleep(4.5 if "3 s" in who else 1.3)
            if "3 s" in who:
                check(x.ended, f"url auth: {who}: it has ended")
            x.sock.close()
            time.sleep(1)
        # Who it is about has another number on each, and a listener may be gone a little sooner.
        same = lambda f: {k: v for k, v in f.items() if k not in ("port", "client", "duration")}
        with lock:
            told[p] = [(path, auth, same(f)) for path, auth, f in Backend.asked]
            adds = [f["client"] for path, _, f in Backend.asked if path == "/add"]
            gone = {f["client"]: int(f["duration"]) for path, _, f in Backend.asked if path == "/remove"}
        check(len(set(adds)) == len(adds) and set(gone) <= set(adds) and len(gone) == 3, f"url auth: each of the three let in was told to have left, after {list(gone.values())} s")
    check(told[port] == told[port + 40], f"url auth: the backend got the same {len(told[port])} questions in the same order from both")
    if told[port] != told[port + 40]:
        print(*(f"  {a}\n  {b}" for a, b in zip(told[port], told[port + 40]) if a != b), sep="\n")
    for s in sources:
        s.stop()


def relay_from(xml, port):
    icecast("from", xml), castomatrix("from", xml, port, "--relay-from", f"http://127.0.0.1:{port}")
    time.sleep(1)
    mounts = {"/live": "live-source-pw", "/studio2": "defaults-source-pw", "/autodj": "defaults-source-pw", "/news": "defaults-source-pw", "/test_a": "underscore-pw"}
    sources = [Source(port, m, pw, 20 + i) for i, (m, pw) in enumerate(mounts.items())]
    # A relay tries again after 1, 2, 4 s.
    time.sleep(9)
    heard = {m: Listener(port + 40, m) for m in mounts}
    time.sleep(3)
    check([x.last for x in heard.values()] == [20 + i for i in range(len(mounts))], f"--relay-from: all {len(mounts)} mounts on air play through Castomatrix")
    for s in sources:
        s.stop()


def prepared(name, port):
    """The test file, on ports of its own and with things this machine has."""
    xml = (FILES / f"{name}.xml").read_text()
    for old, new in ((8000, port), (8010, port + 1), (8443, port + 3), (8444, port + 4)):
        xml = xml.replace(f"<listen-socket><port>{old}<", f"<listen-socket><port>{new}<")
    xml = xml.replace("<server>up.example.com</server><port>8000<", f"<server>127.0.0.1</server><port>{UPSTREAM}<").replace("up.example.com:8000", f"127.0.0.1:{UPSTREAM}")
    xml = xml.replace("127.0.0.1:8090", f"127.0.0.1:{BACKEND}").replace("<hostname>stream.example.com", "<hostname>localhost") if name == "url-auth" else xml
    return xml.replace("/etc/icecast2/bundle.pem", str(WORK / "bundle.pem"))


def upstream():
    """Answers every request with audio; /closed only with the login."""
    login = base64.b64encode(b"relay-user:it's a \"relay\" $ecret")
    def serve(c):
        try:
            request = c.recv(4096)
            if b"GET /closed " in request and login not in request:
                c.sendall(b"HTTP/1.0 401 No\r\n\r\n")
                return c.close()
            c.sendall(b"HTTP/1.0 200 OK\r\nContent-Type: audio/mpeg\r\n\r\n")
            t, n = time.monotonic(), 0
            while True:
                c.sendall(frame(9))
                n += 1
                time.sleep(max(0, t + n * 0.0261 - time.monotonic()))
        except OSError:
            c.close()
    l = socket.create_server(("127.0.0.1", UPSTREAM))
    while True:
        threading.Thread(target=serve, args=(l.accept()[0],), daemon=True).start()


subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-subj", "/CN=localhost", "-addext",
                "subjectAltName=DNS:localhost", "-days", "2",
                "-keyout", WORK / "key.pem", "-out", WORK / "cert.pem"], check=True, capture_output=True)
(WORK / "bundle.pem").write_bytes((WORK / "cert.pem").read_bytes() + (WORK / "key.pem").read_bytes())
(WORK / "bundle.pem").chmod(0o600)
threading.Thread(target=upstream, daemon=True).start()
TESTS = [(one_mount, "one-mount"), (no_mounts, "no-mounts"), (eight_mounts, "eight-mounts"), (relays, "relays"), (https, "https"), (private, "private"), (url_auth, "url-auth"),
         (relay_from, "eight-mounts")]
try:
    with concurrent.futures.ThreadPoolExecutor() as pool:
        jobs = [(t.__name__, pool.submit(t, prepared(f, FIRST + 5 * i), FIRST + 5 * i)) for i, (t, f) in enumerate(TESTS)]
        for name, job in jobs:
            if e := job.exception():
                check(False, f"{name}: {type(e).__name__}: {e}")
finally:
    for p in running:
        if p.poll() is None:
            os.killpg(p.pid, signal.SIGTERM)
    for p in running:
        p.wait(10)
    subprocess.run(["rm", "-rf", WORK])
print(f"slowest encoder start to on air: Icecast {slowest[0]:.1f} s, Castomatrix {slowest[1]:.1f} s")
print(f"{len(failed)} failed")
sys.exit(bool(failed))

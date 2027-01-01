#!/usr/bin/env python3
"""Who copes with the login of a private mount (docs/COMPATIBILITY.md): players and browsers get the user name and password in the
URL, or as a page would send them, over HTTPS. Who copes with signed links and the cookie for web players. And who with listen keys: in the address and as the
password, over HTTPS and over plain HTTP. And with a backend of the station that decides, asked with JSON and as Icecast asks. And who stops when their user starts a second
device and may have only one (max_streams). And who plays on when a preview is over and the message follows on the same connection (preview, on_denied), as MP3 and
as Opus, and plays the message with a link that is not good. Takes about two minutes, most of it until the browsers run. What isn't installed is left out.

    scripts/compat-private.py [castomatrix binary, target/release/castomatrix] [first port, 8700]

Uses ffmpeg, curl, openssl, and if there: mpv, VLC, Firefox and Chromium (geckodriver, chromedriver). Everything listens on
127.0.0.1 or ::1, with a certificate of a test authority made for this run. No sound is played. KEEP=1 keeps the logs.
"""
import concurrent.futures, http.server, json, os, pathlib, re, shutil, socket, ssl, subprocess, sys, tempfile, threading, time, urllib.parse, urllib.request

BINARY = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "target/release/castomatrix").resolve()
FIRST = int(sys.argv[2]) if len(sys.argv) > 2 else 8700
TLS, SOURCES, PAGE, GECKO, CHROME, GECKO_WS, PLAIN, PLAIN_PAGE, BACKEND = (FIRST + i for i in range(9))
WORK = pathlib.Path(tempfile.mkdtemp(prefix="compat-private-"))
SECS = 15
PW, SOURCE_PW = os.urandom(12).hex(), os.urandom(12).hex()
T = f"https://localhost:{TLS}/t"  # takes tokens
LINK = FORGED = None
# Leads to this machine, but isn't one of its own names: what comes over plain HTTP counts as coming from elsewhere.
FAR = "radio.localhost"
KEYS = {}
# Mounts whose backend decides: what the program is given, and whether it should play.
ASKED = {}
CALLED = {}
# One mount for each program, whose users may play one stream: the address with a key.
ONE = {}
# For each program and format a mount with a preview, and one for the message; none has a source of its own, they play what two others send.
FORMATS = {"mp3": ("libmp3lame", "audio/mpeg", "mp3"), "opus": ("libopus", "audio/ogg", "ogg")}
PREVIEW = 8
FREE = {}
OPEN, LOGIN, WRONG = f"https://localhost:{TLS}/p", f"https://ana:{PW}@localhost:{TLS}/p", f"https://ana:wrong@localhost:{TLS}/p"
running, failed, lock = [], [], threading.Lock()


def row(ok, *cells):
    with lock:
        print(f"{'ok  ' if ok else 'FAIL' if ok is False else 'note'} | {' | '.join(map(str, cells))}", flush=True)
        if ok is False:
            failed.append(cells)


def spawn(args, log, **more):
    p = subprocess.Popen(list(map(str, args)), stdin=subprocess.DEVNULL, stdout=(WORK / log).open("w"), stderr=subprocess.STDOUT, **more)
    running.append(p)
    return p


def until(what, seconds=15):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            if what():
                return True
        except (OSError, KeyError, ValueError):
            pass
        time.sleep(0.2)
    return False


def start():
    global LINK, FORGED
    def openssl(*args):
        subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True, cwd=WORK)
    key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    openssl("req", "-x509", *key, "-subj", "/CN=Test CA", "-days", 2, "-keyout", "ca.key", "-out", "ca.pem")
    openssl("req", *key, "-subj", "/CN=localhost", "-keyout", "key.pem", "-out", "req.pem")
    (WORK / "ext").write_text("subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\n")
    openssl("x509", "-req", "-in", "req.pem", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", 2, "-extfile", "ext", "-out", "cert.pem")
    (WORK / "trust").mkdir()
    shutil.copy(WORK / "ca.pem", WORK / "trust")
    def castomatrix(*args):
        return subprocess.run([BINARY, *map(str, args)], check=True, capture_output=True, text=True, cwd=WORK).stdout.strip()
    public = castomatrix("keygen", "good.pem")
    castomatrix("keygen", "other.pem")
    ID = re.search('id = "(.*)"', public)[1]
    programs = [n for n, tool in (("curl", "curl"), ("ffmpeg", "ffmpeg"), ("mpv", "mpv"), ("VLC", "cvlc"), ("VLC-http", "cvlc"), ("Firefox", "geckodriver"), ("Chromium", "chromedriver"), ("Chromium", "chromium.chromedriver")) if shutil.which(tool)]
    programs = list(dict.fromkeys(programs))
    LINK, FORGED = (T + "?token=" + castomatrix("token", "issue", "--key", k, "--key-id", ID, "--audience", "test", "--mounts", "/t", "--sub", "u123") for k in ("good.pem", "other.pem"))
    (WORK / "state").mkdir(mode=0o700)
    (WORK / "cmx.toml").write_text(f'''[server]
state_dir = "{WORK}/state"
control_socket = "{WORK}/control.sock"
[limits]
auth_max_failures = 0
[[listen]]
address = "127.0.0.1:{TLS}"
roles = ["listeners", "api"]
tls = "on"
[[listen]]
address = "127.0.0.1:{SOURCES}"
roles = ["sources", "metrics"]
[[listen]]
address = "127.0.0.1:{PLAIN}"
roles = ["listeners"]
[[listen]]
address = "[::1]:{PLAIN}"
roles = ["listeners"]
[[tls.certificate]]
cert = "{WORK}/cert.pem"
key = "{WORK}/key.pem"
[[mount]]
path = "/p"
source_password_env = "CMX_TEST"
access = "private"
auth = ["basic"]
cors_origins = ["https://localhost:{PAGE}"]
[mount.basic.users]
ana = "CMX_ANA"
[[mount]]
path = "/t"
source_password_env = "CMX_TEST"
access = "private"
auth = ["token"]
cors_origins = ["https://localhost:{PAGE}", "https://127.0.0.1:{PAGE}"]
[[mount]]
path = "/k"
source_password_env = "CMX_TEST"
access = "private"
auth = ["key"]
cors_origins = ["https://localhost:{PAGE}"]
[[mount]]
path = "/old"
source_password_env = "CMX_TEST"
access = "private"
auth = ["key"]
require_tls = false
cors_origins = ["http://{FAR}:{PLAIN_PAGE}"]
[[mount]]
path = "/c"
source_password_env = "CMX_TEST"
access = "private"
auth = ["callback"]
cors_origins = ["https://localhost:{PAGE}"]
[mount.callback]
url = "http://127.0.0.1:{BACKEND}/json"
[[mount]]
path = "/i"
source_password_env = "CMX_TEST"
access = "private"
auth = ["callback"]
require_tls = false
[mount.callback]
format = "icecast"
url = "http://127.0.0.1:{BACKEND}/add"
remove_url = "http://127.0.0.1:{BACKEND}/remove"
[listener_tokens]
audience = "test"
{public}
''' + "".join(f'''[[mount]]
path = "/one-{p}"
source_password_env = "CMX_TEST"
access = "private"
auth = ["key"]
require_tls = false
max_streams = 1
user_group = "{p}"
cors_origins = ["https://localhost:{PAGE}"]
''' for p in programs) + "".join(f'''[[mount]]
path = "/{what}-{f}"
source_password_env = "CMX_TEST"
''' for what in ("programme", "message") for f in FORMATS) + "".join(f'''[[mount]]
path = "/free-{f}-{p}"
access = "private"
auth = ["key"]
require_tls = false
preview = "{PREVIEW}s"
on_denied = "/say-{f}-{p}"
fallback = "/programme-{f}"
[[mount]]
path = "/say-{f}-{p}"
fallback = "/message-{f}"
''' for p in programs for f in FORMATS))
    spawn([BINARY, "run", "--config", WORK / "cmx.toml"], "server.log", env={**os.environ, "CMX_TEST": SOURCE_PW, "CMX_ANA": PW})
    assert until((WORK / "control.sock").exists), "the server didn't start"
    time.sleep(1)
    key = castomatrix("listen-key", "create", "--socket", WORK / "control.sock", "--name", "Radio", "--sub", "u123", "--mount", "/k", "--mount", "/old", "--expires", "1d")
    bad = key[:-32] + "0" * 32
    tls, plain = f"localhost:{TLS}", f"{FAR}:{PLAIN}"
    KEYS.update({"text": key, "https": f"https://{tls}/k?key={key}", "password": f"https://radio:{key}@{tls}/k", "wrong": f"https://{tls}/k?key={bad}",
                 "http": f"http://{plain}/old?key={key}", "http password": f"http://radio:{key}@{plain}/old", "http refused": f"http://{plain}/k?key={key}"})
    CALLED.update({LOGIN: "in the URL", WRONG: "a wrong one", LINK: "a signed link", FORGED: "a forged one", KEYS["https"]: "a listen key", KEYS["password"]: "a listen key as the password",
                   KEYS["wrong"]: "a wrong listen key", KEYS["http"]: "a listen key, plain HTTP", KEYS["http password"]: "a listen key as the password, plain HTTP",
                   KEYS["http refused"]: "a listen key, plain HTTP, not allowed"})
    one = castomatrix("listen-key", "create", "--socket", WORK / "control.sock", "--name", "One", "--sub", "u9", "--mount", "/*")
    ONE.update({p: (f"http://{plain}" if p.endswith("http") else f"https://{tls}") + f"/one-{p}?key={one}" for p in programs})
    FREE.update({(p, f): (f"http://{plain}" if p.endswith("http") else f"https://{tls}") + f"/free-{f}-{p}" for p in programs for f in FORMATS})
    for what, url, plays in (("backend, login in the URL", f"https://ana:{PW}@{tls}/c", True), ("backend, a wrong login", f"https://ana:wrong@{tls}/c", False), ("backend, a ticket", f"https://{tls}/c?ticket={PW}", True),
                             ("Icecast's backend, login in the URL, plain HTTP", f"http://ana:{PW}@{plain}/i", True), ("Icecast's backend, a wrong login, plain HTTP", f"http://ana:wrong@{plain}/i", False),
                             ("Icecast's backend, a ticket, plain HTTP", f"http://{plain}/i?ticket={PW}", True)):
        CALLED[url], ASKED[url] = what, plays
    for mount in ("p", "t", "k", "old", "c", "i", *(f"one-{p}" for p in programs)):
        spawn(["ffmpeg", "-hide_banner", "-v", "error", "-nostdin", "-re", "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=48000", "-c:a", "libmp3lame", "-b:a", "128k", "-metadata", "title=Secret Song",
               "-content_type", "audio/mpeg", "-f", "mp3", f"icecast://source:{SOURCE_PW}@localhost:{SOURCES}/{mount}"], f"source-{mount}.log")
    for f, (codec, kind, muxer) in FORMATS.items():
        for mount, tone in (("programme", 440), ("message", 880)):
            spawn(["ffmpeg", "-hide_banner", "-v", "error", "-nostdin", "-re", "-f", "lavfi", "-i", f"sine=frequency={tone}:sample_rate=48000", "-c:a", codec, "-b:a", "128k", "-content_type", kind, "-f", muxer,
                   f"icecast://source:{SOURCE_PW}@localhost:{SOURCES}/{mount}-{f}"], f"source-{mount}-{f}.log")
    for f in FORMATS:
        assert until(lambda: all(curl("-m", 2, f"https://localhost:{TLS}/{m}-{f}")[1] > 10000 for m in ("programme", "message")), 20), "not on air"
    for url in (LOGIN, LINK, KEYS["https"], KEYS["http"], *(u for u, plays in ASKED.items() if plays)):
        assert until(lambda: curl("-m", 3, url)[1] > 20000, 20), "not on air"


def curl(*args):
    out = WORK / f"curl-{threading.get_ident()}-{time.monotonic_ns()}"
    p = subprocess.run(["curl", "-sS", "--cacert", WORK / "ca.pem", "-o", out, "-w", "%{http_code}", *map(str, args)], capture_output=True, text=True)
    return p.stdout, out.stat().st_size if out.exists() else 0


def by_curl():
    for what, url, want in (("no login", OPEN, "401"), ("a wrong one", WRONG, "401"), ("in the URL", LOGIN, "200"), ("a signed link", LINK, "200"), ("a forged one", FORGED, "401"),
                            *((CALLED[KEYS[k]], KEYS[k], want) for k, want in (("https", "200"), ("password", "200"), ("wrong", "401"), ("http", "200"), ("http password", "200"), ("http refused", "403"))), *((CALLED[u], u, "200" if plays else "401") for u, plays in ASKED.items())):
        code, size = curl("-m", 2, url)
        row(code == want, "curl", what, code, f"{size} bytes")


def metric(name, mount, more=""):
    text = urllib.request.urlopen(f"http://127.0.0.1:{SOURCES}/metrics").read().decode()
    return int(re.search(re.escape(f'{name}{{mount="/{mount}"{more}}}') + r" (\d+)", text)[1])


def second_device(program):
    """The program plays. Another device of the same user starts: it has to play on, whatever the program does then."""
    mount = f"one-{program}"
    of = lambda result: metric("castomatrix_stream_limit_total", mount, f',result="{result}"')
    alone = until(lambda: metric("castomatrix_listeners", mount) == 1)
    time.sleep(4)
    alone = alone and metric("castomatrix_listeners", mount) == 1
    itself, began = of("replaced"), time.monotonic()
    code, size = curl("-m", 25, "-A", "another device", ONE[program])
    lasted = time.monotonic() - began
    # 128 kbit/s, and what it gets at the start.
    row(alone and code == "200" and lasted > 24.5 and size > 24 * 16000 and of("replaced") == itself + 1, program, "one stream for each user, a second device starts",
        f"it played {lasted:.0f} s, {size} bytes; the program was refused {of('refused')} times after that, and took its own place {itself} times before")


def one_stream(program, *args):
    p = spawn([*args, ONE[program], *(["-f", "null", "-"] if program == "ffmpeg" else [])], f"{program}-one.out")
    try:
        second_device(program)
    finally:
        p.terminate()


def goes_on(program, f):
    """The program plays a preview. Ten seconds after it is over, it has to hear the message, and on the connection that it had."""
    there = lambda what: metric("castomatrix_listeners", f"{what}-{f}-{program}")
    played = lambda: metric("castomatrix_denied_played_total", f"free-{f}-{program}", ',why="login"')
    if not until(lambda: there("free"), 20):
        return row(False, program, f"a preview, {f}", "never came")
    early = there("say")
    moved = until(lambda: there("say") and not there("free"), PREVIEW + 4)
    first = played()
    time.sleep(10)
    again = played() - first
    row(not early and moved and there("say") > 0 and not again, program, f"a preview, {f}", f"{'goes on with the message' if moved else 'not moved'}, 10 s later {there('say')} there, came again {again} times")


def preview(program, *args):
    def one(f):
        p = spawn([*args, FREE[program, f], *(["-f", "null", "-"] if program == "ffmpeg" else [])], f"{program}-free-{f}.out")
        try:
            goes_on(program, f)
        finally:
            p.terminate()
            p.wait(15)
        # Now with something that is not good.
        said = lambda: metric("castomatrix_denied_played_total", f"free-{f}-{program}", ',why="login"')
        before = said()
        p = spawn([*args, FREE[program, f] + "?key=cmxk_00000000_" + "0" * 32, *(["-f", "null", "-"] if program == "ffmpeg" else [])], f"{program}-bad-{f}.out")
        try:
            came = until(lambda: said() > before, 20)
            time.sleep(6)
            n = metric("castomatrix_listeners", f"say-{f}-{program}")
            row(came and n > 0, program, f"a key that is not good, {f}", "hears the message" if came and n else "hears nothing")
        finally:
            p.terminate()
            p.wait(15)
    with concurrent.futures.ThreadPoolExecutor(len(FORMATS)) as both:
        list(both.map(one, FORMATS))


def called(url):
    return CALLED[url]


def by_ffmpeg(url, want):
    p = subprocess.run(["ffmpeg", "-hide_banner", "-nostdin", "-v", "error", "-stats", *(["-tls_verify", "1", "-ca_file", WORK / "ca.pem"] if url.startswith("https") else []), "-i", url, "-t", "8", "-f", "null", "-"], capture_output=True, text=True, timeout=60)
    row((p.returncode == 0) == want, "ffmpeg", called(url), "plays" if p.returncode == 0 else next((c for c in ("401", "403") if c in p.stderr), p.stderr[-80:]))


def by_mpv(url, want):
    out = f"mpv-{called(url).replace(' ', '-')}.out"
    p = spawn(["mpv", "--no-config", "--no-video", "--ao=null", "--tls-verify=yes", f"--tls-ca-file={WORK}/ca.pem", "--length=8", "--term-status-msg=at ${=time-pos} ", url], out)
    try:
        p.wait(SECS)
    except subprocess.TimeoutExpired:
        p.terminate()
    at = [float(x) for x in re.findall(r"at (\d+\.\d+)", (WORK / out).read_text(errors="replace"))]
    played = at[-1] - at[0] if at else 0
    row((played > 5) == want, "mpv", called(url), f"played {played:.0f} s")


def by_vlc(url, want):
    out = f"vlc-{called(url).replace(' ', '-')}.out"
    p = spawn(["cvlc", "-vv", "--aout=dummy", "--no-video", f"--gnutls-dir-trust={WORK}/trust", "--run-time=8", url, "vlc://quit"], out)
    try:
        p.wait(SECS)
    except subprocess.TimeoutExpired:
        p.terminate()
    text = (WORK / out).read_text(errors="replace")
    plays = "Stream buffering done" in text
    row(plays == want, "VLC", called(url), "plays" if plays else "doesn't play")


# What a page can do: a player with the login in its address; fetch with a header; and, once the browser knows the login, a player
# and an event stream that use it.
SCRIPT = """
const [open, login, pw, t, link, keyed, keyLogin, oldRadio, ticket] = %s, out = window.out = {};
window.keep = [];
window.play = (name, src, credentials) => {
  const a = new Audio(), o = out[name] = {played: 0, error: null};
  if (credentials) a.crossOrigin = 'use-credentials';
  a.muted = true; a.src = src; keep.push(a);
  a.onerror = () => { o.error = a.error.code + ' ' + a.error.message; };
  a.play().catch(e => { o.error = o.error || String(e); });
  setInterval(() => { o.played = a.currentTime; }, 250);
};
window.events = (name, src, credentials) => {
  const e = new EventSource(src, {withCredentials: credentials}), o = out[name] = {titles: 0, error: null}; keep.push(e);
  const seen = m => { if (m.data.includes('Secret Song')) o.titles++; };
  e.onmessage = seen; e.addEventListener('metadata', seen); e.onerror = () => { o.error = 'error, state ' + e.readyState; };
};
const header = {headers: {Authorization: 'Basic ' + btoa('ana:' + pw)}};
const token = link.split('=')[1], titles = link.replace('/t?', '/t/metadata?');
const session = async () => {
  const r = await fetch(new URL('/auth/session', t), {method: 'POST', credentials: 'include', headers: {Authorization: 'Bearer ' + token}});
  out['the cookie is given'] = {ok: r.status === 204};
  play('cookie, audio', t, false); events('cookie, event stream', t + '/metadata', true);
};
window.elsewhere = () => {
  play('signed link on another site, audio', link, false); events('signed link on another site, event stream', titles, false);
  session().catch(e => { out['the cookie is given'] = {error: String(e)}; });
};
window.plain = () => {
  play('listen key over plain HTTP, audio', oldRadio, false); events('listen key over plain HTTP, event stream', oldRadio.replace('/old?', '/old/metadata?'), false);
};
window.early = () => {
  play('listen key, audio', keyed, false); events('listen key, event stream', keyed.replace('/k?', '/k/metadata?'), false);
  play('audio, listen key as the password in the address', keyLogin, false);
  play('signed link, audio', link, false); events('signed link, event stream', titles, false);
  play('audio, login in the address', login, false);
  play('backend, a ticket, audio', ticket, false); events('backend, a ticket, event stream', ticket.replace('/c?', '/c/metadata?'), false);
  fetch(open + '/metadata.json', header).then(r => r.json()).then(j => { out['fetch with a header, titles'] = {ok: j.title === 'Secret Song'}; }, e => { out['fetch with a header, titles'] = {error: String(e)}; });
  fetch(open, header).then(async r => { const d = r.body.getReader(); let n = 0; while (n < 50000) n += (await d.read()).value.length; d.cancel(); out['fetch with a header, sound'] = {ok: r.status === 200}; })
    .catch(e => { out['fetch with a header, sound'] = {error: String(e)}; });
};
window.late = () => { play('audio, after a login', open, false); play('audio with credentials, after a login', open, true); events('event stream, after a login', open + '/metadata', true); session(); };
"""


class Backend(http.server.BaseHTTPRequestHandler):
    """The station's own: lets in whoever has the password, as a login or as the ticket. Counts who is there."""
    there, most = set(), 0

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        if self.path == "/json":
            q = json.loads(body)
            allow = (q["credential"] or {}).get("password") == PW or q["query"] == f"ticket={PW}"
            answer = json.dumps({"allow": allow, "sub": "u123"}).encode()
        else:
            form = dict(urllib.parse.parse_qsl(body, keep_blank_values=True))
            allow, answer = form["pass"] == PW or form["mount"] == f"/i?ticket={PW}", b""
            with lock:
                if self.path == "/remove":
                    Backend.there.remove(form["client"])
                elif allow:
                    Backend.there.add(form["client"])
                    Backend.most = max(Backend.most, len(Backend.there))
        self.send_response(200)
        if allow and self.path != "/json":
            self.send_header("icecast-auth-user", "1")
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    def log_message(self, *_):
        pass


class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = ("<!doctype html><meta charset=utf-8><title>t</title><script>" + SCRIPT % json.dumps([OPEN, LOGIN, PW, T, LINK, KEYS["https"], KEYS["password"], KEYS["http"], next(u for u in ASKED if u.startswith("https") and "ticket" in u)]) + "</script>").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def page_server():
    class V6(http.server.ThreadingHTTPServer):
        address_family = socket.AF_INET6
    for plain in (http.server.ThreadingHTTPServer(("127.0.0.1", PLAIN_PAGE), Page), V6(("::1", PLAIN_PAGE), Page)):
        threading.Thread(target=plain.serve_forever, daemon=True).start()
    s = http.server.ThreadingHTTPServer(("127.0.0.1", PAGE), Page)
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.load_cert_chain(WORK / "cert.pem", WORK / "key.pem")
    s.socket = c.wrap_socket(s.socket, server_side=True)
    threading.Thread(target=s.serve_forever, daemon=True).start()


def works(o):
    return o.get("ok") or o.get("played", 0) > 3 or o.get("titles", 0) > 0


def must(what, page):
    """How browsers treat logins, and cookies for another site, is theirs to decide, and sound has no CORS headers, on public mounts either:
    written down, not judged. What a listed page may read has to work, and so do signed links."""
    return any(w in what for w in ("titles", "event", "signed", "cookie", "listen key", "ticket")) and "as the password" not in what and not ("cookie" in what and page == "elsewhere")


def browser(name, driver, port, options):
    spawn(driver, f"{name}.log")

    def call(method, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        r = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data, {"Content-Type": "application/json"}, method=method)
        return json.load(urllib.request.urlopen(r, timeout=60))["value"]
    assert until(lambda: call("GET", "/status")["ready"], 20), f"{name}: no driver"
    s = call("POST", "/session", {"capabilities": {"alwaysMatch": {"acceptInsecureCerts": True, **options}}})
    path, version = f"/session/{s['sessionId']}", s["capabilities"]["browserVersion"].split(".")[0]
    run = lambda script: call("POST", path + "/execute/sync", {"script": script, "args": []})
    found = {}
    try:
        for what in ("one", "elsewhere", "plain", "early", "late"):
            if what == "late":
                # As if the login had been typed into the browser's own question.
                call("POST", path + "/url", {"url": LOGIN + "/metadata.json"})
                row("Secret Song" in call("GET", path + "/source"), f"{name} {version}", "opened with the login in the address bar")
            page = {"elsewhere": f"https://127.0.0.1:{PAGE}/", "plain": f"http://{FAR}:{PLAIN_PAGE}/"}.get(what, f"https://localhost:{PAGE}/")
            call("POST", path + "/url", {"url": page})
            if what == "one":
                run(f"window.play('one stream for each user, audio', {json.dumps(ONE[name])}, false)")
                row(until(lambda: run("return window.out")["one stream for each user, audio"]["played"] > 3, 20), f"{name} {version}", "one stream for each user, audio", "plays alone")
                second_device(name)
                for f in FORMATS:
                    run(f"window.play('a preview, {f}', {json.dumps(FREE[name, f])}, false)")
                    goes_on(name, f)
                    o = run("return window.out")[f"a preview, {f}"]
                    row(o["played"] > PREVIEW + 6 and not o["error"], f"{name} {version}", f"a preview, {f}", f"played {o['played']:.0f} s, error: {o['error']}")
                    what_bad = f"a key that is not good, {f}"
                    run(f"window.play('{what_bad}', {json.dumps(FREE[name, f] + '?key=cmxk_00000000_' + '0' * 32)}, false)")
                    row(until(lambda: run("return window.out")[what_bad]["played"] > 3, 15), f"{name} {version}", what_bad, "hears the message")
                continue
            run(f"window.{what}()")
            # What may fail gets 6 s. A browser that has just started can take longer for its first sound.
            time.sleep(6)
            until(lambda: all(works(o) for k, o in run("return window.out").items() if must(k, what)), 20)
            found.update({(k, what): o for k, o in run("return window.out").items()})
    finally:
        call("DELETE", path)
    for (what, page), o in found.items():
        where = " (another site)" if page == "elsewhere" and "cookie" in what else ""
        row(True if works(o) else False if must(what, page) else None, f"{name} {version}", what + where, "works" if works(o) else f"doesn't work: {o.get('error')}")


try:
    backend = http.server.ThreadingHTTPServer(("127.0.0.1", BACKEND), Backend)
    threading.Thread(target=backend.serve_forever, daemon=True).start()
    start()
    page_server()
    tries = [(LOGIN, True), (WRONG, False), (LINK, True), (FORGED, False), *((KEYS[k], k != "wrong") for k in ("https", "password", "wrong", "http", "http password")), *ASKED.items()]
    jobs = [by_curl] + [lambda a=a: by_ffmpeg(*a) for a in tries]
    alone = [a for a in (
        ("curl", "curl", "-sS", "--cacert", WORK / "ca.pem", "-o", "/dev/null", "--retry", "20", "--retry-all-errors", "--retry-max-time", "60"),
        ("ffmpeg", "ffmpeg", "-hide_banner", "-nostdin", "-v", "error", "-reconnect", "1", "-reconnect_at_eof", "1", "-reconnect_streamed", "1", "-i"),
        ("mpv", "mpv", "--no-config", "--no-video", "--ao=null", "--loop-file=inf", f"--tls-ca-file={WORK}/ca.pem"),
        ("VLC", "cvlc", "--aout=dummy", "--no-video", "--loop", f"--gnutls-dir-trust={WORK}/trust"),
        ("VLC-http", "cvlc", "--aout=dummy", "--no-video", "--loop")) if a[0] in ONE]
    jobs += [lambda a=a: one_stream(*a) for a in alone] + [lambda a=a: preview(*a) for a in alone]
    for tool, play in (("mpv", by_mpv), ("cvlc", by_vlc)):
        if shutil.which(tool):
            jobs += [lambda play=play, a=a: play(*a) for a in tries]
    if shutil.which("geckodriver"):
        jobs.append(lambda: browser("Firefox", ["geckodriver", "--port", GECKO, "--websocket-port", GECKO_WS], GECKO, {"moz:firefoxOptions": {"args": ["-headless"], "prefs": {"media.autoplay.default": 0}}}))
    if driver := shutil.which("chromedriver") or shutil.which("chromium.chromedriver"):
        jobs.append(lambda: browser("Chromium", [driver, f"--port={CHROME}"], CHROME, {"goog:chromeOptions": {"args": ["--headless=new", "--autoplay-policy=no-user-gesture-required"]}}))
    with concurrent.futures.ThreadPoolExecutor(len(jobs)) as pool:
        for j in [pool.submit(j) for j in jobs]:
            if e := j.exception():
                row(False, "error", repr(e))
    until(lambda: not Backend.there, 10)
    row(not Backend.there and Backend.most > 0, "server", f"told Icecast's backend about everybody who left (most at once: {Backend.most})")
    log = (WORK / "server.log").read_text()
    signature = LINK.rsplit(".", 1)[1]
    row(not any(x in log for x in (PW, SOURCE_PW, signature, KEYS["text"][-32:])), "server", "no password, token or key in its log")
finally:
    for p in reversed(running):
        if p.poll() is None:
            p.terminate()
    for p in running:
        try:
            p.wait(15)
        except subprocess.TimeoutExpired:
            p.kill()
    if "KEEP" in os.environ:
        print("kept", WORK)
    else:
        shutil.rmtree(WORK, ignore_errors=True)
print(f"{len(failed)} failed")
sys.exit(bool(failed))

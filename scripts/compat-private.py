#!/usr/bin/env python3
"""Who copes with the login of a private mount (docs/COMPATIBILITY.md): players and browsers get the user name and password in the
URL, or as a page would send them, over HTTPS. And who copes with signed links and the cookie for web players. Takes one to two minutes, most of it until the browsers run. What isn't installed is left out.

    scripts/compat-private.py [castomatrix binary, target/release/castomatrix] [first port, 8700]

Uses ffmpeg, curl, openssl, and if there: mpv, VLC, Firefox and Chromium (geckodriver, chromedriver). Everything listens on
127.0.0.1, with a certificate of a test authority made for this run. No sound is played. KEEP=1 keeps the logs.
"""
import concurrent.futures, http.server, json, os, pathlib, re, shutil, ssl, subprocess, sys, tempfile, threading, time, urllib.request

BINARY = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "target/release/castomatrix").resolve()
FIRST = int(sys.argv[2]) if len(sys.argv) > 2 else 8700
TLS, SOURCES, PAGE, GECKO, CHROME, GECKO_WS = (FIRST + i for i in range(6))
WORK = pathlib.Path(tempfile.mkdtemp(prefix="compat-private-"))
SECS = 15
PW, SOURCE_PW = os.urandom(12).hex(), os.urandom(12).hex()
T = f"https://localhost:{TLS}/t"  # takes tokens
LINK = FORGED = None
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
    LINK, FORGED = (T + "?token=" + castomatrix("token", "issue", "--key", k, "--key-id", ID, "--audience", "test", "--mounts", "/t", "--sub", "u123") for k in ("good.pem", "other.pem"))
    (WORK / "cmx.toml").write_text(f'''[limits]
auth_max_failures = 0
[[listen]]
address = "127.0.0.1:{TLS}"
roles = ["listeners", "api"]
tls = "on"
[[listen]]
address = "127.0.0.1:{SOURCES}"
roles = ["sources"]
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
[listener_tokens]
audience = "test"
{public}
''')
    spawn([BINARY, "run", "--config", WORK / "cmx.toml"], "server.log", env={**os.environ, "CMX_TEST": SOURCE_PW, "CMX_ANA": PW})
    time.sleep(1)
    for mount in "pt":
        spawn(["ffmpeg", "-hide_banner", "-v", "error", "-nostdin", "-re", "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=48000", "-c:a", "libmp3lame", "-b:a", "128k", "-metadata", "title=Secret Song",
               "-content_type", "audio/mpeg", "-f", "mp3", f"icecast://source:{SOURCE_PW}@localhost:{SOURCES}/{mount}"], f"source-{mount}.log")
    for url in (LOGIN, LINK):
        assert until(lambda: curl("-m", 3, url)[1] > 20000, 20), "not on air"


def curl(*args):
    out = WORK / f"curl-{threading.get_ident()}-{time.monotonic_ns()}"
    p = subprocess.run(["curl", "-sS", "--cacert", WORK / "ca.pem", "-o", out, "-w", "%{http_code}", *map(str, args)], capture_output=True, text=True)
    return p.stdout, out.stat().st_size if out.exists() else 0


def by_curl():
    for what, url, want in (("no login", OPEN, "401"), ("a wrong one", WRONG, "401"), ("in the URL", LOGIN, "200"), ("a signed link", LINK, "200"), ("a forged one", FORGED, "401")):
        code, size = curl("-m", 4, url)
        row(code == want, "curl", what, code, f"{size} bytes")


def called(url):
    return {LOGIN: "in the URL", WRONG: "a wrong one", LINK: "a signed link", FORGED: "a forged one"}[url]


def by_ffmpeg(url, want):
    p = subprocess.run(["ffmpeg", "-hide_banner", "-nostdin", "-v", "error", "-stats", "-tls_verify", "1", "-ca_file", WORK / "ca.pem", "-i", url, "-t", "8", "-f", "null", "-"], capture_output=True, text=True, timeout=60)
    row((p.returncode == 0) == want, "ffmpeg", called(url), "plays" if p.returncode == 0 else "401" if "401" in p.stderr else p.stderr[-80:])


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
const [open, login, pw, t, link] = %s, out = window.out = {};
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
window.early = () => {
  play('signed link, audio', link, false); events('signed link, event stream', titles, false);
  play('audio, login in the address', login, false);
  fetch(open + '/metadata.json', header).then(r => r.json()).then(j => { out['fetch with a header, titles'] = {ok: j.title === 'Secret Song'}; }, e => { out['fetch with a header, titles'] = {error: String(e)}; });
  fetch(open, header).then(async r => { const d = r.body.getReader(); let n = 0; while (n < 50000) n += (await d.read()).value.length; d.cancel(); out['fetch with a header, sound'] = {ok: r.status === 200}; })
    .catch(e => { out['fetch with a header, sound'] = {error: String(e)}; });
};
window.late = () => { play('audio, after a login', open, false); play('audio with credentials, after a login', open, true); events('event stream, after a login', open + '/metadata', true); session(); };
"""


class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = ("<!doctype html><meta charset=utf-8><title>t</title><script>" + SCRIPT % json.dumps([OPEN, LOGIN, PW, T, LINK]) + "</script>").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def page_server():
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
    return any(w in what for w in ("titles", "event", "signed", "cookie")) and not ("cookie" in what and page == "elsewhere")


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
        for what in ("elsewhere", "early", "late"):
            if what == "late":
                # As if the login had been typed into the browser's own question.
                call("POST", path + "/url", {"url": LOGIN + "/metadata.json"})
                row("Secret Song" in call("GET", path + "/source"), f"{name} {version}", "opened with the login in the address bar")
            call("POST", path + "/url", {"url": f"https://{'127.0.0.1' if what == 'elsewhere' else 'localhost'}:{PAGE}/"})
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
    start()
    page_server()
    tries = [(LOGIN, True), (WRONG, False), (LINK, True), (FORGED, False)]
    jobs = [by_curl] + [lambda a=a: by_ffmpeg(*a) for a in tries]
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
    log = (WORK / "server.log").read_text()
    signature = LINK.rsplit(".", 1)[1]
    row(not any(x in log for x in (PW, SOURCE_PW, signature)), "server", "no password or token in its log")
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

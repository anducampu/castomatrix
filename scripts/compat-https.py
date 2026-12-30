#!/usr/bin/env python3
"""The compatibility matrix over HTTPS (docs/COMPATIBILITY.md): encoders publish over TLS in every codec, and players and
browsers play every mount over HTTPS while the titles change. Takes about a minute and a half. What isn't installed is left out.

    scripts/compat-https.py [castomatrix binary, target/release/castomatrix] [first port, 8600]

Uses ffmpeg, curl, openssl, and if there: Liquidsoap, mpv, VLC, Firefox and Chromium (geckodriver, chromedriver), nginx, Caddy.
Everything listens on 127.0.0.1, with a certificate of a test authority made for this run. The players and encoders check it,
except the browsers and ffmpeg as a source (it can't be told to). No sound is played. KEEP=1 keeps the logs.
PLAYERS_OVER=http plays the same over plain HTTP, to tell what comes from HTTPS and what doesn't.
"""
import concurrent.futures, http.server, json, os, pathlib, re, shutil, ssl, subprocess, sys, tempfile, threading, time, urllib.request

BINARY = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "target/release/castomatrix").resolve()
FIRST = int(sys.argv[2]) if len(sys.argv) > 2 else 8600
SOURCES, PLAIN, PAGE, NGINX, CADDY, GECKO, CHROME = (FIRST + i for i in range(7))
GECKO_WS = FIRST + 7
# Their encoder stops, returns, crashes and returns; the fallback is /b.… in the same codec.
DJ = ["dj.mp3", "dj.opus", "dj.ogg", "dj.flac"]
# A browser opens 6 connections to one address; a mount takes two (audio and titles).
LISTEN = [FIRST + 10 + i for i in range(6)]
WORK = pathlib.Path(tempfile.mkdtemp(prefix="compat-https-"))
SECS, EVERY = 45, 10
OVER = os.environ.get("PLAYERS_OVER", "https")
PW = os.urandom(12).hex()
MOUNTS = ["test.mp3", "test.aac", "test.opus", "test.ogg", "test.flac", "test-native.flac", "test-legacy.mp3"]
SOAP = {"ls.mp3": "%mp3(bitrate=128)", "ls.aac": '%ffmpeg(format="adts", %audio(codec="aac", b="96k"))', "ls.opus": "%opus(bitrate=64)",
        "ls.ogg": "%vorbis.cbr(bitrate=96)", "ls.flac": "%ogg(%flac)"}
running, failed, lock = [], [], threading.Lock()


def row(ok, *cells):
    with lock:
        print(f"{'ok  ' if ok else 'FAIL'} | {' | '.join(map(str, cells))}", flush=True)
        if not ok:
            failed.append(cells)


def spawn(args, log, **more):
    p = subprocess.Popen(list(map(str, args)), stdin=subprocess.DEVNULL, stdout=(WORK / log).open("w"), stderr=subprocess.STDOUT, **more)
    running.append(p)
    return p


def certificates():
    def openssl(*args):
        subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True, cwd=WORK)
    key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    openssl("req", "-x509", *key, "-subj", "/CN=Test CA", "-days", 2, "-keyout", "ca.key", "-out", "ca.pem")
    openssl("req", *key, "-subj", "/CN=localhost", "-keyout", "key.pem", "-out", "req.pem")
    (WORK / "ext").write_text("subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\n")
    openssl("x509", "-req", "-in", "req.pem", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", 2, "-extfile", "ext", "-out", "cert.pem")
    (WORK / "trust").mkdir()
    shutil.copy(WORK / "ca.pem", WORK / "trust")


def server():
    text = '[server]\nname = "Compatibility over HTTPS"\nadmin_password_env = "CMX_TEST"\n[limits]\nauth_max_failures = 0\n'
    text += f'[[listen]]\naddress = "127.0.0.1:{SOURCES}"\nroles = ["sources", "admin"]\ntls = "on"\n'
    text += f'[[listen]]\naddress = "127.0.0.1:{PLAIN}"\nroles = ["listeners", "api"]\ntrusted_proxies = ["127.0.0.1"]\n'
    # The first one takes both HTTP and HTTPS.
    text += "".join(f'[[listen]]\naddress = "127.0.0.1:{p}"\nroles = ["listeners", "api"]\ntls = "{"on" if i and OVER == "https" else "auto"}"\n' for i, p in enumerate(LISTEN))
    text += f'[tls]\npublic_port = {LISTEN[1]}\n[[tls.certificate]]\ncert = "{WORK}/cert.pem"\nkey = "{WORK}/key.pem"\n'
    for m in [*MOUNTS, *SOAP, "curl.mp3", "moved.mp3"]:
        text += f'[[mount]]\npath = "/{m}"\nsource_password_env = "CMX_TEST"\n' + ('redirect_to_https = "always"\n' if m == "moved.mp3" else "")
    for m in DJ:
        text += f'[[mount]]\npath = "/{m}"\nsource_password_env = "CMX_TEST"\nfallback = "/{m.replace("dj", "b")}"\n'
        text += f'[[mount]]\npath = "/{m.replace("dj", "b")}"\nsource_password_env = "CMX_TEST"\n'
    (WORK / "cmx.toml").write_text(text)
    spawn([BINARY, "run", "--config", WORK / "cmx.toml"], "server.log", env={**os.environ, "CMX_TEST": PW})
    until(lambda: get("/healthz"))


TRUST = None


def get(path, port=None, data=None):
    port = port or LISTEN[1]
    return urllib.request.urlopen(f"https://localhost:{port}{path}", data, 5, context=TRUST).read().decode()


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


def on_air():
    found = json.loads(get("/status-json.xsl"))["icestats"].get("source", [])
    return {s["listenurl"].rsplit("/", 1)[1] for s in (found if isinstance(found, list) else [found])}


def encoders():
    tone = ["ffmpeg", "-hide_banner", "-v", "error", "-nostdin", "-re", "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=48000"]
    mp3 = ["-c:a", "libmp3lame", "-b:a", "128k"]
    how = {"test.mp3": [*mp3, "-content_type", "audio/mpeg", "-f", "mp3"], "test.aac": ["-c:a", "aac", "-b:a", "96k", "-content_type", "audio/aac", "-f", "adts"],
           "test.opus": ["-c:a", "libopus", "-b:a", "64k", "-content_type", "audio/ogg", "-f", "ogg"], "test.ogg": ["-c:a", "libvorbis", "-b:a", "96k", "-content_type", "audio/ogg", "-f", "ogg"],
           "test.flac": ["-c:a", "flac", "-content_type", "audio/ogg", "-f", "ogg"], "test-native.flac": ["-c:a", "flac", "-content_type", "audio/flac", "-f", "flac"],
           "test-legacy.mp3": [*mp3, "-content_type", "audio/mpeg", "-legacy_icecast", "1", "-f", "mp3"], "moved.mp3": [*mp3, "-content_type", "audio/mpeg", "-f", "mp3"]}
    for m, args in how.items():
        spawn([*tone, *args, "-tls", "1", f"icecast://source:{PW}@localhost:{SOURCES}/{m}"], f"ffmpeg-source-{m}.log")
    global dj
    def dj():
        codec = lambda m: how["test." + m.split(".")[1]]
        return [spawn([*tone, *codec(m), "-tls", "1", f"icecast://source:{PW}@localhost:{SOURCES}/{m}"], f"ffmpeg-source-{m}.log") for m in DJ]
    for m in DJ:
        spawn([*tone, *how["test." + m.split(".")[1]], "-tls", "1", f"icecast://source:{PW}@localhost:{SOURCES}/{m.replace('dj', 'b')}"], f"ffmpeg-source-b-{m}.log")
    (WORK / "curlrc").write_text(f'user = "source:{PW}"\n')
    pipe = subprocess.Popen([*tone, *mp3, "-f", "mp3", "-"], stdout=subprocess.PIPE)
    running.append(pipe)
    running.append(subprocess.Popen(["curl", "-sS", "--cacert", WORK / "ca.pem", "-K", WORK / "curlrc", "-T", "-", "-H", "Content-Type: audio/mpeg", f"https://localhost:{SOURCES}/curl.mp3"],
                                    stdin=pipe.stdout, stdout=subprocess.DEVNULL, stderr=(WORK / "curl.log").open("w")))
    if shutil.which("liquidsoap"):
        script = f'''settings.init.allow_root := false
tls = http.transport.ssl(certificate="{WORK}/ca.pem")
s = insert_metadata(sine())
n = ref(0)
thread.run(every={EVERY}., {{ n := n() + 1; s.insert_metadata([("title", "Soap #{{n()}} ăîșț")]) }})
'''
        for m, encoder in SOAP.items():
            method = "source" if m == "ls.mp3" else "put"
            script += f'output.icecast({encoder}, transport=tls, host="localhost", port={SOURCES}, password="{PW}", mount="{m}", method="{method}", fallible=true, s)\n'
        (WORK / "radio.liq").write_text(script)
        spawn(["liquidsoap", WORK / "radio.liq"], "liquidsoap.log")


def switches(playing):
    """The DJ's connection ends properly, and later breaks. Each time listeners go to the fallback and back."""
    time.sleep(9)
    for stop_it in (subprocess.Popen.terminate, subprocess.Popen.kill):
        for p in playing:
            stop_it(p)
        time.sleep(7)
        playing = dj()
        time.sleep(9)


def titles(stop):
    """As playout software does it, over TLS."""
    n = 0
    while not stop.wait(EVERY):
        n += 1
        for m in MOUNTS:
            subprocess.run(["curl", "-sSf", "-o", "/dev/null", "--cacert", WORK / "ca.pem", "-K", WORK / "curlrc", "-G", "--data-urlencode", "mode=updinfo", "--data-urlencode", f"mount=/{m}",
                            "--data-urlencode", f"song=Compat {n} — ăîșț ü", f"https://localhost:{SOURCES}/admin/metadata"], check=False)


def url(mount):
    return f"{OVER}://localhost:{LISTEN[1]}/{mount}"


def finished(p, seconds):
    try:
        p.wait(seconds)
    except subprocess.TimeoutExpired:
        p.terminate()
        p.wait(10)


def play_ffmpeg(mount, address=None):
    log = f"ffmpeg-{mount}.log"
    began = time.monotonic()
    p = spawn(["ffmpeg", "-hide_banner", "-nostdin", "-v", "warning", "-progress", WORK / f"progress-{mount}", *(["-tls_verify", 1, "-ca_file", WORK / "ca.pem"] if OVER == "https" else []), "-i", address or url(mount),
               "-t", SECS - 5, "-f", "null", "-"], log)
    finished(p, SECS + 15)
    text = (WORK / log).read_text()
    progress = (WORK / f"progress-{mount}").read_text() if (WORK / f"progress-{mount}").exists() else ""
    seconds = max([int(x) / 1e6 for x in re.findall(r"out_time_us=(\d+)", progress)], default=0)
    # Sent without a burst it would take as long as it plays.
    errors = [l for l in text.splitlines() if l.strip() and "non monoton" not in l and "timestamp discontinuity" not in l and "Last message repeated" not in l]
    row(p.returncode == 0 and seconds > SECS - 7 and not errors, "ffmpeg", mount, f"{seconds:.0f} s decoded in {time.monotonic() - began:.0f} s", f"{len(errors)} messages", *errors[:1])


def play_mpv(mount, address=None):
    log = WORK / f"mpv-{mount}.log"
    p = spawn(["mpv", "--no-config", "--no-video", "--ao=null", "--tls-verify=yes", f"--tls-ca-file={WORK}/ca.pem", f"--log-file={log}", "--term-status-msg=at ${=time-pos} ", address or url(mount)], f"mpv-{mount}.out")
    finished(p, SECS)
    text = log.read_text(errors="replace")
    shown = set(re.findall(r"\[display-tags\] +(?:icy-title|Title|title): (.*)", text))
    # What it says when it is stopped, in the middle of a TLS record, doesn't count.
    playing = text.split("EOF code: 5")[0].split("Run command: quit")[0]
    errors = re.findall(r"^\[ *[0-9.]+\]\[e\].*", playing, re.M)
    at = [float(x) for x in re.findall(r"at (\d+\.\d+)", (WORK / f"mpv-{mount}.out").read_text(errors="replace"))]
    played = at[-1] - at[0] if at else 0
    row(played > SECS - 10 and not errors, "mpv", mount, f"played {played:.0f} s", f"{len(shown)} titles, {'ăîșț intact' if any('ăîșț' in s for s in shown) else 'none of ours'}", *errors[:1])


def play_vlc(mount, address=None):
    log = f"vlc-{mount}.log"
    p = spawn(["cvlc", "-vv", "--aout=dummy", "--no-video", f"--gnutls-dir-trust={WORK}/trust", address or url(mount)], log)
    finished(p, SECS)
    text = (WORK / log).read_text(errors="replace")
    icy = len(re.findall("New Icy-Title=", text))
    chains = max(0, len(re.findall("beginning of a group of logical streams", text)) - 1)
    errors = [l for l in re.findall(r".*\] [a-z0-9 _]+ error: .*", text) if "configured with" not in l and not re.search("Timestamp conversion failed|Could not convert timestamp", l)]  # "Broken Ogg stream" is one
    # On Vorbis it fills its buffer again soon after the start, and rarely once more (note 15).
    refills = [l for l in errors if "pts_delay increased" in l]
    if mount.endswith(".ogg") and len(refills) <= 2:
        errors = [l for l in errors if l not in refills]
    # It goes on "playing" while it drops the sound. With the server's short pages about 10 at the start of Opus, and 10 more at
    # each move to a fallback (notes 15 and 16).
    late = len(re.findall("buffer too late|discarded audio buffer", text))
    most = 80 if mount == "dj.opus" else 40
    row("decoder" in text and p.returncode is not None and re.search(r"Stream buffering done|decoded|Received first picture|buffering done", text) and not errors and late < most, "VLC", mount,
        f"{icy} ICY titles, {chains} new chains", f"{late} buffers dropped", *([f"{len(refills)} refills"] if refills else []), *errors[:1])


PLAY = """
const mounts = %s, out = {};
for (const [m, base] of mounts) {
  const o = out[m] = {titles: [], waits: 0, error: null, first: null, begun: null, now: 0, ready: 0};
  const a = new Audio(base + '/' + m), t = performance.now();
  a.muted = true;
  a.onplaying = () => { if (o.first === null) { o.first = (performance.now() - t) / 1000; o.begun = a.currentTime; } };
  a.onwaiting = () => { if (o.first !== null) o.waits++; };
  a.onerror = () => { o.error = a.error.code + ' ' + a.error.message; };
  a.play().catch(e => { o.error = o.error || String(e); });
  setInterval(() => { if (a.currentTime !== o.now) { o.now = a.currentTime; o.moved = performance.now(); } o.silent = (performance.now() - o.moved) / 1000; }, 250);
  const es = new EventSource(base + '/' + m + '/metadata');
  const seen = e => { try { const d = JSON.parse(e.data); const s = d.title ?? d.song; if (s && !o.titles.includes(s)) o.titles.push(s); } catch {} };
  es.onmessage = seen; es.addEventListener('metadata', seen);
  o.keep = null; window['k' + m] = [a, es];
}
window.out = out;
"""


class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        mounts = json.dumps([[m, f"{OVER}://localhost:{LISTEN[i // 2]}"] for i, m in enumerate([*MOUNTS, "", *DJ]) if m])
        body = ("<!doctype html><meta charset=utf-8><title>t</title><script>" + PLAY % mounts + "</script>").encode()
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
    if OVER == "https":
        s.socket = c.wrap_socket(s.socket, server_side=True)
    threading.Thread(target=s.serve_forever, daemon=True).start()


def browser(name, driver, port, options):
    """A page on HTTPS that plays all mounts at once and follows their titles, driven over WebDriver."""
    spawn(driver, f"{name}.log")

    def call(method, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        r = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data, {"Content-Type": "application/json"}, method=method)
        return json.load(urllib.request.urlopen(r, timeout=60))["value"]
    assert until(lambda: call("GET", "/status")["ready"], 20), f"{name}: no driver"
    s = call("POST", "/session", {"capabilities": {"alwaysMatch": {"acceptInsecureCerts": True, **options}}})
    path, version = f"/session/{s['sessionId']}", s["capabilities"]["browserVersion"].split(".")[0]
    try:
        call("POST", path + "/url", {"url": f"{OVER}://localhost:{PAGE}/"})
        time.sleep(SECS)
        out = call("POST", path + "/execute/sync", {"script": "return window.out", "args": []})
    finally:
        call("DELETE", path)
    for m, o in out.items():
        if m in DJ:
            row(not o["error"] and o["silent"] < 3, f"{name} {version}", m, f"4 switches, silent for the last {o['silent']:.0f} s", f"{o['waits']} waits", *([o["error"]] if o["error"] else []))
            continue
        played = o["now"] - (o["begun"] or 0)
        ours = [t for t in o["titles"] if "ăîșț" in t]
        # Live Vorbis takes browsers 9 to 12 s to start, with Icecast too (docs/COMPATIBILITY.md, note 4).
        row(not o["error"] and played > SECS - (o["first"] or 0) - 5 and len(ours) >= 3, f"{name} {version}", m, f"started after {o['first'] or -1:.1f} s, played {played:.0f} s", f"{len(ours)} SSE titles, {o['waits']} waits",
            *([o["error"]] if o["error"] else []))


def redirect():
    """An http:// link to a mount that is served over HTTPS only for those who follow."""
    link = f"http://localhost:{PLAIN}/moved.mp3"
    head = subprocess.run(["curl", "-sSI", link], capture_output=True, text=True).stdout
    row(re.search(r"^HTTP/1.1 30[278]", head) and f"https://localhost:{LISTEN[1]}/moved.mp3" in head, "redirect", "moved.mp3", head.splitlines()[0] if head else "no answer")
    if OVER != "https":
        return []
    return [lambda: play_ffmpeg("moved.mp3", link), lambda: play_mpv("moved.mp3", link), lambda: play_vlc("moved.mp3", link)]


def proxy(name, port):
    """A proxy that ends TLS, in front of the plain port: rate, ICY titles, SSE."""
    assert until(lambda: get("/healthz", port)), f"{name} did not start"
    out = WORK / f"{name}.mp3"
    sse = spawn(["curl", "-sSN", "--cacert", WORK / "ca.pem", "-m", SECS, f"https://localhost:{port}/test.opus/metadata"], f"{name}-sse")
    p = spawn(["curl", "-sS", "--cacert", WORK / "ca.pem", "-m", SECS, "-H", "Icy-MetaData: 1", "-D", WORK / f"{name}.head", "-o", out, f"https://localhost:{port}/test.mp3"], f"{name}.out")
    p.wait(), sse.wait()
    data, head = out.read_bytes(), (WORK / f"{name}.head").read_text().lower()
    n = len(set(re.findall("Compat (\\d+) — ăîșț".encode(), data)))
    events = len(set(re.findall("Compat (\\d+) — ăîșț", (WORK / f"{name}-sse").read_text())))
    rate = len(data) * 8 / SECS / 1000
    row("icy-metaint" in head and 120 < rate < 145 and n >= 3 and events >= 3, name, "test.mp3, test.opus", f"{rate:.0f} kbit/s", f"{n} ICY titles, {events} SSE titles")


def proxies():
    jobs = []
    if shutil.which("nginx"):
        # The example of docs/DEPLOY.md, section 7.
        guide = (pathlib.Path(__file__).parent.parent / "docs/DEPLOY.md").read_text()
        location = re.search(r"```nginx\n(.*?)```", guide, re.S)[1].replace("8080", str(PLAIN))
        d = WORK / "nginx"
        d.mkdir()
        temp = "".join(f"{k}_temp_path {d}/{k};" for k in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
        (d / "nginx.conf").write_text(f"daemon off; pid {d}/pid; error_log {d}/error.log; events {{}}\nhttp {{ access_log off; {temp}\nserver {{ listen 127.0.0.1:{NGINX} ssl; server_name localhost;"
                                      f"ssl_certificate {WORK}/cert.pem; ssl_certificate_key {WORK}/key.pem;\n{location}}} }}")
        spawn(["nginx", "-p", d, "-c", d / "nginx.conf"], "nginx.log")
        jobs.append(lambda: proxy("nginx", NGINX))
    if shutil.which("caddy"):
        (WORK / "Caddyfile").write_text(f"{{\n admin off\n auto_https disable_redirects\n}}\nhttps://localhost:{CADDY} {{\n bind 127.0.0.1\n tls {WORK}/cert.pem {WORK}/key.pem\n reverse_proxy 127.0.0.1:{PLAIN} {{\n  flush_interval -1\n }}\n}}\n")
        spawn(["caddy", "run", "--config", WORK / "Caddyfile", "--adapter", "caddyfile"], "caddy.log", env={**os.environ, "XDG_DATA_HOME": str(WORK), "XDG_CONFIG_HOME": str(WORK)})
        jobs.append(lambda: proxy("Caddy", CADDY))
    return jobs


def published():
    """What the encoders sent, as the server saw it."""
    time.sleep(SECS)
    log = re.sub(r"\x1b\[[0-9;]*m", "", (WORK / "server.log").read_text())
    for m in [*MOUNTS, "curl.mp3", *(SOAP if shutil.which("liquidsoap") else [])]:
        starts = len(re.findall(rf"source connected mount=/{re.escape(m)} ", log))
        name = "Liquidsoap" if m in SOAP else "curl -T" if m == "curl.mp3" else "ffmpeg"
        history = re.findall(r"Soap \d+ ăîșț", get(f"/{m}/metadata.json") if m in SOAP else "")
        live = m in on_air()
        said = re.findall(rf"metadata .*mount=/{re.escape(m)} .*title=\S*\s?(.*)", log)
        row(live and starts == 1 and (m not in SOAP or history), f"{name} as source", m, f"on air {live}, connected {starts} time(s)", f"{len(set(said))} titles from the encoder" if m in SOAP else "")


stop = threading.Event()
try:
    certificates()
    TRUST = ssl.create_default_context(cafile=WORK / "ca.pem")
    server()
    encoders()
    on_the_air = dj()
    want = {*MOUNTS, *DJ, "curl.mp3", "moved.mp3", *(SOAP if shutil.which("liquidsoap") else [])}
    if not until(lambda: on_air() >= want, 20):
        row(False, "not on air", sorted(want - on_air()))
    page_server()
    jobs = [lambda: switches(on_the_air), published, *redirect(), *proxies()]
    for tool, play in (("ffmpeg", play_ffmpeg), ("mpv", play_mpv), ("cvlc", play_vlc)):
        if shutil.which(tool):
            jobs += [lambda play=play, m=m: play(m) for m in [*MOUNTS, *DJ]]
    if shutil.which("geckodriver"):
        jobs.append(lambda: browser("Firefox", ["geckodriver", "--port", GECKO, "--websocket-port", GECKO_WS], GECKO, {"moz:firefoxOptions": {"args": ["-headless"], "prefs": {"media.autoplay.default": 0}}}))
    if driver := shutil.which("chromedriver") or shutil.which("chromium.chromedriver"):
        jobs.append(lambda: browser("Chromium", [driver, f"--port={CHROME}"], CHROME, {"goog:chromeOptions": {"args": ["--headless=new", "--autoplay-policy=no-user-gesture-required"]}}))
    threading.Thread(target=titles, args=(stop,), daemon=True).start()
    with concurrent.futures.ThreadPoolExecutor(len(jobs)) as pool:
        for j in [pool.submit(j) for j in jobs]:
            if e := j.exception():
                row(False, "error", repr(e))
finally:
    stop.set()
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
        shutil.rmtree(WORK)
print(f"{len(failed)} failed")
sys.exit(bool(failed))

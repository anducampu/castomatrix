#!/usr/bin/env python3
"""What a running Icecast asks the backend of its URL authentication, and what it makes of the answers.

    ICECAST_ROOT=... scripts/observe-url-auth.py      # needs ffmpeg; PORT (8015) and the next one free; about 45 s

DEFAULT=1: also with an authentication for all mounts (2.5.0 asks that one about encoders and the admin pages too).

Starts that server with a throwaway config and a backend that prints what it gets. Clean-room: only what goes over
the network is looked at, never Icecast's source, XSL or documentation. Findings: tests/fixtures/observed/.
"""
import http.server, os, re, urllib.request, pathlib, signal, socket, subprocess, tempfile, threading, time, base64
ROOT = pathlib.Path(os.environ["ICECAST_ROOT"]); P = int(os.environ.get("PORT", 8015)); B = P + 1
W = pathlib.Path(tempfile.mkdtemp(prefix="obs-")); [(W/d).mkdir() for d in ("web","admin","log")]
mode = {"m": "allow"}
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        print("  >> backend got:", self.requestline, "|", "; ".join(f"{k}: {v}" for k, v in self.headers.items()), "|", body, flush=True)
        m = mode["m"]
        if m == "slow": time.sleep(6)
        self.send_response({"403": 403, "403+header": 403, "500": 500}.get(m, 200))
        if m not in ("deny", "403", "500"): self.send_header("icecast-auth-user", {"zero": "0", "1x": "1x", "upper": "1 "}.get(m, "1"))
        if m == "deny": self.send_header("icecast-auth-message", "no subscription")
        if m.startswith("limit"): self.send_header("icecast-auth-timelimit", m[5:] or "3")
        self.send_header("Content-Length", "0"); self.end_headers()
    def log_message(self, *a): pass
srv = http.server.ThreadingHTTPServer(("127.0.0.1", B), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
U = f"http://127.0.0.1:{B}"
DEFAULT = bool(os.environ.get('DEFAULT'))
opts = lambda add: f'<option name="listener_add" value="{add}"/><option name="listener_remove" value="{U}/remove"/><option name="auth_header" value="icecast-auth-user: 1"/><option name="timelimit_header" value="icecast-auth-timelimit:"/>'
DEFAULTS = f'<mount type="default"><authentication type="url">{opts(U+"/default")}</authentication></mount>' if DEFAULT else ''
(W/"i.xml").write_text(f'''<icecast><location>x</location><admin>x@localhost</admin><limits><clients>50</clients><sources>5</sources></limits>
<authentication><source-password>observe-src</source-password><admin-user>admin</admin-user><admin-password>observe-adm</admin-password></authentication><hostname>localhost</hostname>
<listen-socket><port>{P}</port><bind-address>127.0.0.1</bind-address></listen-socket>
<mount><mount-name>/u.mp3</mount-name><authentication type="url">{opts(U+"/add")}</authentication></mount>
<mount><mount-name>/down.mp3</mount-name><authentication type="url">{opts("http://127.0.0.1:1/add")}</authentication></mount>
{DEFAULTS}
<paths><basedir>{W}</basedir><logdir>{W}/log</logdir><webroot>{W}/web</webroot><adminroot>{W}/admin</adminroot></paths>
<logging><accesslog>a</accesslog><errorlog>e</errorlog><loglevel>2</loglevel></logging><security><chroot>0</chroot></security></icecast>''')
run = [subprocess.Popen([ROOT/"usr/bin/icecast2", "-c", W/"i.xml"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)]
time.sleep(1.5)
for m in ("u", "down", "unlisted"):
    run.append(subprocess.Popen(["ffmpeg","-v","error","-nostdin","-re","-f","lavfi","-i","sine","-c:a","libmp3lame","-b:a","64k","-content_type","audio/mpeg","-f","mp3",f"icecast://source:observe-src@127.0.0.1:{P}/{m}.mp3"]))
time.sleep(2)
def ask(what, m, path="/u.mp3", head="", method="GET", stay=1.0):
    mode["m"] = m; print(f"== {what} [backend: {m}]", flush=True)
    s = socket.create_connection(("127.0.0.1", P)); s.settimeout(12); t = time.monotonic()
    s.sendall(f"{method} {path} HTTP/1.0\r\nHost: localhost:{P}\r\nUser-Agent: Obs/1\r\n{head}\r\n".encode())
    try: d = s.recv(4096)
    except TimeoutError: d = b"(nothing for 12 s)"
    print(f"  << after {time.monotonic()-t:.1f} s:", d.split(b"\r\n\r\n")[0].decode("latin1").replace("\r\n", " | ")[:330], flush=True)
    end = time.monotonic() + stay; n = len(d)
    while time.monotonic() < end and d:
        try: d = s.recv(65536); n += len(d)
        except TimeoutError: break
    if not d: print(f"  << closed by the server {time.monotonic()-t:.1f} s after the request, {n} bytes", flush=True)
    s.close(); time.sleep(1.2)
login = "Authorization: Basic " + base64.b64encode(b"ana:p&w=1").decode() + "\r\n"
try:
    ask("no login", "allow"); ask("login", "allow", head=login); ask("a query", "allow", "/u.mp3?token=a%26b&x=1")
    ask("refused, 200 without the header", "deny"); ask("header says 0", "zero"); ask("backend 403", "403"); ask("backend 403 with the header", "403+header"); ask("backend 500", "500")
    ask("a time limit of 3 s", "limit", stay=8); ask("HEAD", "allow", method="HEAD"); ask("slow backend, 6 s", "slow"); ask("backend not there", "allow", "/down.mp3")
    ask("header says 1x", "1x"); ask("a limit of 0", "limit0", stay=3); ask("a limit that is no number", "limitabc", stay=3); ask("a limit below 0", "limit-5", stay=3)
    if DEFAULT: ask("a mount that only the defaults are for", "allow", "/unlisted.mp3")
    mode["m"] = "allow"; print("== the client's number in the admin list", flush=True)
    s = socket.create_connection(("127.0.0.1", P)); s.sendall(b"GET /u.mp3 HTTP/1.0\r\nUser-Agent: Obs/1\r\n\r\n"); time.sleep(1)
    r = urllib.request.Request(f"http://127.0.0.1:{P}/admin/listclients?mount=/u.mp3", headers={"Authorization": "Basic " + base64.b64encode(b"admin:observe-adm").decode()})
    print("  <<", " ".join(re.findall(r"<(?:ID|id)>[^<]*<|<listener id=[^>]*>", urllib.request.urlopen(r, timeout=5).read().decode())), flush=True); s.close(); time.sleep(1.2)
finally:
    for p in reversed(run): p.terminate()
    for p in run: p.wait(10)

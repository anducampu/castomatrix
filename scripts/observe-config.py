#!/usr/bin/env python3
"""What settings of an icecast.xml do: runs a reference Icecast with config files written
here, connects as sources and listeners, and prints what it saw. Takes about a minute. Needs openssl.

    ICECAST_ROOT=... scripts/observe-config.py [first port, 8020] > findings.txt

Only behaviour over the network is looked at; files that come with Icecast are linked into its web root, never read.
"""
import base64, collections, concurrent.futures, json, os, pathlib, signal, socket, ssl, subprocess, sys, tempfile, threading, time

ROOT = pathlib.Path(os.environ["ICECAST_ROOT"]).resolve()
P = int(sys.argv[1]) if len(sys.argv) > 1 else 8020
WORK = pathlib.Path(tempfile.mkdtemp(prefix="observe-config-"))
FRAME = lambda fill: bytes([255, 251, 0x90, 0]) + bytes([fill]) * 413


def basic(login):
    return "Authorization: Basic " + base64.b64encode(login.encode()).decode() + "\r\n" if login else ""


def request(port, text, wait=2.0, tls=False):
    """Sends `text`; the socket and what came back within `wait` s up to the end of the head."""
    try:
        s = socket.create_connection(("127.0.0.1", port), 2)
        if tls:
            c = ssl.create_default_context()
            c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
            s = c.wrap_socket(s)
        s.settimeout(wait)
        s.sendall(text.encode())
        got = b""
        while b"\r\n\r\n" not in got:
            b = s.recv(4096)
            if not b:
                break
            got += b
        return s, got
    except OSError as e:
        return None, f"({type(e).__name__})".encode()


class Source:
    def __init__(self, port, mount, login="source:global-pw", fill=85, extra="", tls=False):
        self.sock, got = request(port, f"PUT {mount} HTTP/1.1\r\nHost: x\r\n{basic(login)}Content-Type: audio/mpeg\r\nExpect: 100-continue\r\n{extra}\r\n", tls=tls)
        self.status = got.split(b"\r\n")[0].decode() or "(closed)"
        # 2.5.0 says nothing before the audio, unless it is asked with `Expect`.
        self.ok, self.run, self.fill = " 200" in self.status or " 100" in self.status, True, fill
        self.thread = threading.Thread(target=self.feed, daemon=True)
        if self.ok:
            self.thread.start()

    def feed(self):
        t, n = time.monotonic(), 0
        try:
            while self.run:
                self.sock.sendall(FRAME(self.fill))
                n += 1
                time.sleep(max(0, t + n * 0.0261 - time.monotonic()))
        except OSError:
            pass

    def stop(self):
        self.run = False
        if self.ok:
            self.thread.join()
        if self.sock:
            self.sock.close()


class Listener:
    """Keeps which source each second's bytes came from."""

    def __init__(self, port, path):
        self.sock, got = request(port, f"GET {path} HTTP/1.0\r\n\r\n")
        self.head, _, _ = got.partition(b"\r\n\r\n")
        self.status, self.last, self.ended = self.head.split(b"\r\n")[0].decode(), 0, False
        threading.Thread(target=self.read, daemon=True).start()

    def read(self):
        try:
            self.sock.settimeout(None)
            while b := self.sock.recv(4096):
                self.last = collections.Counter(b).most_common(1)[0][0]
        except (OSError, AttributeError):
            pass
        self.ended = True

    def close(self):
        if self.sock:
            self.sock.close()


def icecast(name, xml, certificate="ssl-certificate"):
    d = WORK / name
    (d / "log").mkdir(parents=True)
    for kind in ("web", "admin"):
        (d / kind).mkdir()
        for f in (ROOT / "usr/share/icecast2" / kind).iterdir():
            t = str(f.readlink()) if f.is_symlink() else ""
            t = ROOT / t[1:] if t.startswith("/etc/icecast2/") else f
            (d / kind / f.name).symlink_to(t)
    paths = f"<paths><basedir>{d}</basedir><logdir>{d}/log</logdir><webroot>{d}/web</webroot><adminroot>{d}/admin</adminroot>"
    xml = xml.replace("PATHS", paths + f"<{certificate}>{WORK}/pair.pem</{certificate}></paths>"
                      "<logging><accesslog>access.log</accesslog><errorlog>error.log</errorlog><loglevel>3</loglevel></logging>")
    (d / "icecast.xml").write_text(xml)
    return subprocess.Popen([ROOT / "usr/bin/icecast2", "-c", d / "icecast.xml"], stdout=(d / "said").open("w"), stderr=subprocess.STDOUT,
                            start_new_session=True)


def status(port):
    try:
        import urllib.request
        s = json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/status-json.xsl", timeout=3))["icestats"]
        src = s.get("source", [])
        return s, {x["listenurl"].split("/", 3)[3]: x for x in (src if isinstance(src, list) else [src])}
    except Exception as e:
        return {"error": type(e).__name__}, {}


AUTH = "<authentication><source-password>global-pw</source-password><admin-user>boss</admin-user><admin-password>boss-pw</admin-password></authentication>"
LIMITS = "<limits><clients>50</clients><sources>40</sources><burst-size>4000</burst-size><source-timeout>5</source-timeout></limits>"
MAIN = f"""<icecast><location>Here</location><admin>me@example.com</admin><hostname>localhost</hostname>{LIMITS}{AUTH}
<listen-socket><port>{P}</port></listen-socket>
<listen-socket><port> {P+1} </port><bind-address>127.0.0.1</bind-address></listen-socket>
<listen-socket><port>{P+2}</port><ssl>1</ssl></listen-socket>
<listen-socket><port>{P+3}</port><shoutcast-mount>/shout</shoutcast-mount></listen-socket>
<mount><mount-name>/own</mount-name><password>own-pw</password></mount>
<mount><mount-name>/user</mount-name><username>dj</username><password>dj-pw</password></mount>
<mount><mount-name>/useronly</mount-name><username>dj</username></mount>
<mount><mount-name>/fnone</mount-name><fallback-mount>/fnone-fb</fallback-mount></mount>
<mount><mount-name>/fone</mount-name><fallback-mount>/fone-fb</fallback-mount><fallback-override>1</fallback-override></mount>
<mount><mount-name>/fyes</mount-name><fallback-mount>/fyes-fb</fallback-mount><fallback-override>yes</fallback-override></mount>
<mount><mount-name>/ftrue</mount-name><fallback-mount>/ftrue-fb</fallback-mount><fallback-override>true</fallback-override></mount>
<mount><mount-name>/fzero</mount-name><fallback-mount>/fzero-fb</fallback-mount><fallback-override>0</fallback-override></mount>
<mount><mount-name>/pulls</mount-name><fallback-mount>/shared</fallback-mount><fallback-override>1</fallback-override></mount>
<mount><mount-name>/stays</mount-name><fallback-mount>/shared</fallback-mount><fallback-override>0</fallback-override></mount>
<mount><mount-name>/hidden</mount-name><hidden>1</hidden></mount>
<mount><mount-name>/named</mount-name><stream-name>From File</stream-name><genre>G</genre><stream-description>D</stream-description>
  <stream-url>http://f.example.com/</stream-url><bitrate>64</bitrate></mount>
<mount><mount-name> /spaces </mount-name><stream-name>Spaces</stream-name></mount>
<mount><mount-name>noslash</mount-name><stream-name>No Slash</stream-name></mount>
<mount><mount-name>/twice</mount-name><stream-name>First</stream-name></mount>
<mount><mount-name>/twice</mount-name><stream-name>Second</stream-name></mount>
<mount><mount-name>/maxzero</mount-name><max-listeners>0</max-listeners></mount>
<mount><mount-name>/maxminus</mount-name><max-listeners>-1</max-listeners></mount>
<mount><mount-name>/locked</mount-name><authentication type="htpasswd"><option name="filename" value="{WORK}/none"/></authentication></mount>
PATHS<security><chroot>0</chroot></security></icecast>"""
DEFAULTS = f"""<icecast><hostname>localhost</hostname>{LIMITS}{AUTH}<listen-socket><port>{P+6}</port></listen-socket>
<mount type="default"><password>default-pw</password><stream-name>Default Name</stream-name><max-listeners>1</max-listeners></mount>
<mount type="normal"><mount-name>/listed</mount-name><genre>Listed</genre></mount>
<mount><mount-name>/listedpw</mount-name><password>listed-pw</password></mount>PATHS</icecast>"""
RELAYS = f"""<icecast><hostname>localhost</hostname>{LIMITS}{AUTH}<listen-socket><port>{P+5}</port></listen-socket>
<relay><server>127.0.0.1</server><port>{P}</port><mount>/up</mount><local-mount>/always</local-mount><on-demand>0</on-demand></relay>
<relay><server>127.0.0.1</server><port>{P}</port><mount>/up</mount><local-mount>/unsaid</local-mount></relay>
<relay><server>127.0.0.1</server><port>{P}</port><mount>/up</mount><local-mount>/demand</local-mount><on-demand>1</on-demand></relay>
<relay><server>127.0.0.1</server><port>{P}</port><mount>/up</mount></relay>
<relay><server>127.0.0.1</server><port>{P}</port><mount>/up</mount><local-mount>/disabled</local-mount><enable>0</enable></relay>
<relay><local-mount>/nested</local-mount><upstream type="normal"><uri>http://127.0.0.1:{P}/up</uri></upstream></relay>PATHS</icecast>"""

TWICE = f"""<icecast><location>One</location><location>Two</location><hostname>localhost</hostname>{LIMITS}
<authentication><source-password>one-pw</source-password><source-password>two-pw</source-password><admin-password>x</admin-password></authentication>
<listen-socket><port>{P+7}</port></listen-socket><relays-on-demand>1</relays-on-demand>
<mount><mount-name>/spacepw</mount-name><password> space-pw </password></mount>
<mount><mount-name>/two</mount-name><stream-name>One</stream-name><stream-name>Two</stream-name></mount>
<relay><server>127.0.0.1</server><port>{P}</port><mount>/up</mount><local-mount>/unsaid</local-mount></relay>PATHS</icecast>"""

# Socket by socket: what it says about TLS. The second server names its certificate the other way.
SPELLINGS = ["<ssl>1</ssl>", "<ssl>yes</ssl>", "<ssl>true</ssl>", "<tls>1</tls>", "<tls>yes</tls>", "<ssl>0</ssl>", "<ssl>no</ssl>"]


def tls_config(first):
    sockets = "".join(f"<listen-socket><port>{first + i}</port>{s}</listen-socket>" for i, s in enumerate(SPELLINGS))
    return f"<icecast><hostname>localhost</hostname>{LIMITS}{AUTH}{sockets}PATHS</icecast>"


def tls_spellings():
    for n, certificate in enumerate(("ssl-certificate", "tls-certificate")):
        first = P + 500 + 10 * n
        servers.append(icecast(f"tls{n}", tls_config(first), certificate))
        time.sleep(2)
        for i, spelling in enumerate(SPELLINGS):
            ask = "GET /status-json.xsl HTTP/1.0\r\n\r\n"
            plain, tls = (request(first + i, ask, tls=t)[1].startswith(b"HTTP/") for t in (False, True))
            print(f"<{certificate}>, socket with {spelling}: plain {plain}, TLS {tls}")


def logins():
    tries = [("/unlisted", "source:global-pw"), ("/unlisted", "other:global-pw"), ("/unlisted", "boss:boss-pw"), ("/unlisted", "source:boss-pw"),
             ("/own", "source:own-pw"), ("/own", "source:global-pw"), ("/own", "boss:boss-pw"),
             ("/user", "dj:dj-pw"), ("/user", "source:dj-pw"), ("/user", "source:global-pw"),
             ("/useronly", "dj:global-pw"), ("/useronly", "source:global-pw"), ("/locked", "source:global-pw")]
    for mount, login in tries:
        s = Source(P, mount, login)
        print(f"PUT {mount} as {login}: {s.status}")
        s.stop()
        time.sleep(0.3)


def fallback(name):
    """What a listener hears: the mount, then without it, then with it again, for longer than the burst lasts."""
    main = Source(P, name, fill=2)
    time.sleep(1)
    x, heard = Listener(P, name), []
    late = None
    for step in ("up", "down", "back"):
        if step == "down":
            main.stop()
        if step == "back":
            late = Listener(P, name)
            main = Source(P, name, fill=3)
        time.sleep(5)
        heard.append(x.last)
    label = {1: "fallback", 2: "mount", 3: "mount again"}
    line = f"fallback {name}: " + ", ".join(label.get(h, str(h)) for h in heard) + (" (dropped)" if x.ended else "")
    line += f"; one who came during the fallback: {label.get(late.last, late.last)}"
    main.stop(), x.close(), late.close()
    return line


def shared():
    """Two mounts with the same fallback, of which one takes listeners back. Only that one returns."""
    fb, a, b = Source(P, "/shared", fill=1), Source(P, "/pulls", fill=2), Source(P, "/stays", fill=4)
    time.sleep(1)
    x, y, z = Listener(P, "/pulls"), Listener(P, "/stays"), Listener(P, "/shared")
    time.sleep(2)
    a.stop(), b.stop()
    time.sleep(3)
    a = Source(P, "/pulls", fill=3)
    time.sleep(5)
    label = {1: "/shared", 3: "/pulls"}
    line = "fallback shared, only /pulls is back: " + ", ".join(
        f"the listener of {n} hears {label.get(l.last, l.last)}" for n, l in (("/pulls", x), ("/stays", y), ("/shared", z)))
    for c in (fb, a):
        c.stop()
    for c in (x, y, z):
        c.close()
    return line


def fallbacks():
    names = ["/fnone", "/fone", "/fyes", "/ftrue", "/fzero"]
    fbs = [Source(P, n + "-fb", fill=1) for n in names]
    with concurrent.futures.ThreadPoolExecutor() as pool:
        both = pool.submit(shared)
        result = list(pool.map(fallback, names)) + [both.result()]
    for f in fbs:
        f.stop()
    return result


def names_and_limits():
    mounts = ["/hidden", "/named", "/spaces", "/noslash", "/twice", "/maxzero", "/maxminus", "/tls"]
    src = [Source(P, m, extra="ice-name: From Source\r\nice-genre: SG\r\nice-bitrate: 128\r\n") for m in mounts[:-1]]
    src.append(Source(P + 2, "/tls", tls=True))
    time.sleep(1.5)
    server, live = status(P)
    print("status, server:", {k: server.get(k) for k in ("location", "admin", "host", "error") if k in server})
    print("status, mounts:", sorted(live))
    for m in ("named", "spaces", "noslash", "twice"):
        print(f"status /{m}:", {k: v for k, v in live.get(m, {}).items() if k in ("server_name", "genre", "server_description", "server_url", "bitrate")})
    print("source over TLS:", src[-1].status)
    for m in mounts:
        print(f"listener {m}:", (x := Listener(P, m)).status)
        x.close()
    for q in (P + 1, P + 3):
        print(f"listener on socket {q - P}:", (x := Listener(q, "/named")).status)
        x.close()
    for s in src:
        s.stop()


def defaults():
    q = P + 6
    for mount, login in [("/new", "source:default-pw"), ("/new", "source:global-pw"), ("/listed", "source:default-pw"), ("/listed", "source:global-pw"),
                         ("/listedpw", "source:listed-pw"), ("/listedpw", "source:default-pw")]:
        s = Source(q, mount, login, extra="ice-name: From Source\r\n")
        line = f"PUT {mount} as {login}: {s.status}"
        if s.ok:
            time.sleep(1)
            a, b = Listener(q, mount), Listener(q, mount)
            line += f"; name {status(q)[1].get(mount[1:], {}).get('server_name')!r}; listeners {a.status!r}, {b.status!r}"
            a.close(), b.close()
        print("defaults:", line)
        s.stop()
        time.sleep(0.5)


def relays():
    up = Source(P, "/up", fill=7)
    time.sleep(1)
    servers.append(icecast("relays", RELAYS))
    time.sleep(4)
    print("relays, upstream listeners before anybody listens:", status(P)[1].get("up", {}).get("listeners"))
    print("relays, mounts:", sorted(status(P + 5)[1]))
    for m in ("/always", "/unsaid", "/demand", "/up", "/disabled", "/nested"):
        x = Listener(P + 5, m)
        time.sleep(2)
        print(f"relays, listener {m}: {x.status!r}, audio: {x.last == 7}")
        x.close()
    before = status(P)[1].get("up", {}).get("listeners")
    servers.append(icecast("twice", TWICE))
    time.sleep(4)
    print("relays-on-demand 1, a relay that says nothing connects by itself:", status(P)[1].get("up", {}).get("listeners") != before)
    up.stop()
    s = Source(P + 7, "/two", "source:one-pw")
    t = Source(P + 7, "/two", "source:two-pw")
    time.sleep(1.5)
    server, live = status(P + 7)
    print(f"twice: location {server.get('location')!r}, password one {s.status!r}, two {t.status!r}, name {live.get('two', {}).get('server_name')!r}")
    s.stop(), t.stop()
    for pw in (" space-pw ", "space-pw"):
        s = Source(P + 7, "/spacepw", "source:" + pw)
        print(f"password in the file with spaces around it, sent as {pw!r}: {s.status}")
        s.stop()
        time.sleep(0.5)


subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-subj", "/CN=localhost",
                "-days", "2", "-keyout", WORK / "key.pem", "-out", WORK / "cert.pem"], check=True, capture_output=True)
(WORK / "pair.pem").write_bytes((WORK / "cert.pem").read_bytes() + (WORK / "key.pem").read_bytes())
(WORK / "none").write_text("")
servers = [icecast("main", MAIN), icecast("defaults", DEFAULTS)]
try:
    time.sleep(2)
    for p, name in zip(servers, ("main", "defaults")):
        if p.poll() is not None:
            print(f"{name} ended with {p.returncode}:", *(WORK / name / "said").read_text().splitlines()[-4:], sep="\n  ")
    with concurrent.futures.ThreadPoolExecutor() as pool:
        moved = pool.submit(fallbacks)
        logins()
        print("\n".join(moved.result()))
    names_and_limits()
    defaults()
    relays()
    tls_spellings()
finally:
    for p in servers:
        if p.poll() is None:
            os.killpg(p.pid, signal.SIGTERM)
        p.wait(10)
    subprocess.run(["rm", "-rf", WORK])

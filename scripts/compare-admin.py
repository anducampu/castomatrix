#!/usr/bin/env python3
"""Compares the admin endpoints with those of Icecast: the same sources, listeners and requests on
both servers, and what differs without being on the list below is a failure. Takes about 20 s.
Needs ffmpeg and curl.

    ICECAST_ROOT=... scripts/compare-admin.py [castomatrix]     # default: target/debug/castomatrix

Icecast is only asked over the network. Written for 2.4.4, whose format we have.
"""
import base64, os, re, shutil, socket, subprocess, sys, tempfile, time
from threading import Thread
from xml.parsers import expat

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BINARY = sys.argv[1] if len(sys.argv) > 1 else f"{ROOT}/target/debug/castomatrix"
ADMIN, SOURCE = "admin:observe-adm-long-enough", "source:observe-src-long-enough"

# What differs, by the name of the request, and why.
KNOWN = {
    "listclients by the source": "a source login doesn't open these: it would see who listens",
    "killsource by the source": "as above",
    "nonsense": "404 instead of 400: there is nothing at this address",
    "listmounts by POST": "Icecast takes only GET; a POST is the better way to change something",
    "move to another format": "Icecast reports success and moves nobody; we say that nobody was moved",
    "move": "the message has the number of listeners",
    "move back": "the message has the number of listeners",
    "hears the fallback": "Icecast lists who hears a fallback on the fallback, we on the mount they asked for",
    "listmounts after it": "as above",
}

CONFIG = """
[server]
name = "Compare"
location = "Observe"
admin_contact = "observe@localhost"
admin_password_env = "CMX_COMPARE_ADMIN"
[[listen]]
address = "127.0.0.1:8020"
""" + "".join(f'[[mount]]\npath = "{m}"\nsource_password_env = "CMX_COMPARE_SOURCE"\n{more}' for m, more in
              [("/fb.mp3", ""), ("/live.mp3", 'fallback = "/fb.mp3"\nfallback_override = true\n'), ("/b.mp3", ""), ("/c.opus", "")])


class Server:
    def __init__(self, port, admin, source):
        self.port, self.admin, self.source, self.got, self.running = port, admin, source, {}, []

    def ask(self, target, login=None, method="GET"):
        s = socket.create_connection(("127.0.0.1", self.port), 4)
        auth = base64.b64encode((login or self.admin).encode()).decode()
        s.sendall(f"{method} /admin/{target} HTTP/1.0\r\nHost: localhost:{self.port}\r\nAuthorization: Basic {auth}\r\n\r\n".encode())
        s.settimeout(4)
        got = b""
        try:
            while b := s.recv(65536):
                got += b
        except OSError:
            pass
        head, _, body = got.partition(b"\r\n\r\n")
        return int(head.split()[1]), body

    def note(self, name, target, **how):
        self.got[name] = (target, self.ask(target, **how))

    def start(self, *command):
        self.running.append(subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        return self.running[-1]

    def publish(self, mount, codec="libmp3lame", ctype="audio/mpeg", fmt="mp3"):
        return self.start("ffmpeg", "-v", "quiet", "-nostdin", "-re", "-f", "lavfi", "-i", "sine=r=48000", "-c:a", codec, "-b:a", "128k", "-content_type", ctype,
                          "-ice_name", "A & <B>", "-ice_genre", "Test", "-f", fmt, f"icecast://{self.source}@127.0.0.1:{self.port}{mount}")

    def number(self, mount, player):
        body = self.ask(f"listclients?mount={mount}")[1].decode()
        one = next(x for x in body.split("</listener>") if player in x)
        return re.search(r"<id>(\d+)</id>", one, re.I)[1]

    def go(self):
        live = self.publish("/live.mp3")
        for more in (("/fb.mp3",), ("/b.mp3",), ("/c.opus", "libopus", "application/ogg", "ogg")):
            self.publish(*more)
        time.sleep(2)
        for player in ('One/1.0 <x> & "q"', "Two", "Broken \xff"):
            self.start("curl", "-s", "-N", "-A", player.encode("latin-1"), "-o", "/dev/null", f"http://127.0.0.1:{self.port}/live.mp3")
        self.ask("metadata?mode=updinfo&mount=/live.mp3&song=A%20%26%20B%20-%20%3CC%3E%20%C3%A9&charset=UTF-8")
        time.sleep(1.5)
        n = self.note
        n("stats", "stats")
        n("stats of a mount", "stats?mount=/live.mp3")
        n("stats of no mount", "stats?mount=/none")
        n("listmounts", "listmounts")
        n("listclients", "listclients?mount=/live.mp3")
        n("listclients, nobody", "listclients?mount=/c.opus")
        n("listclients, mount missing", "listclients")
        n("listclients of no mount", "listclients?mount=/none")
        n("nonsense", "nonsense")
        n("stats with a wrong password", "stats", login="admin:wrong")
        n("stats by the source", "stats", login=self.source)
        n("listclients by the source", "listclients?mount=/live.mp3", login=self.source)
        n("killsource by the source", "killsource?mount=/none", login=self.source)
        n("listmounts by POST", "listmounts", method="POST")
        n("killclient, nobody", "killclient?mount=/live.mp3&id=99999")
        n("killclient, a word", "killclient?mount=/live.mp3&id=abc")
        n("killclient, id missing", "killclient?mount=/live.mp3")
        two = self.number("/live.mp3", "Two")
        n("killclient, other mount", f"killclient?mount=/b.mp3&id={two}")
        n("killclient", f"killclient?mount=/live.mp3&id={two}")
        time.sleep(1)
        n("listclients after it", "listclients?mount=/live.mp3")
        n("move, destination missing", "moveclients?mount=/live.mp3")
        n("move to no mount", "moveclients?mount=/live.mp3&destination=/none")
        n("move to the same", "moveclients?mount=/live.mp3&destination=/live.mp3")
        n("move from no mount", "moveclients?mount=/none&destination=/b.mp3")
        n("move to another format", "moveclients?mount=/live.mp3&destination=/c.opus")
        n("move", "moveclients?mount=/live.mp3&destination=/b.mp3")
        time.sleep(1)
        n("listclients, moved", "listclients?mount=/b.mp3")
        n("move back", "moveclients?mount=/b.mp3&destination=/live.mp3")
        time.sleep(1)
        n("killsource of no mount", "killsource?mount=/none")
        n("killsource, mount missing", "killsource")
        n("killsource", "killsource?mount=/live.mp3")
        time.sleep(1)
        self.got["the encoder"] = ("", (int(live.poll() is None), b""))
        n("hears the fallback", "listclients?mount=/fb.mp3")
        n("listmounts after it", "listmounts")


def shape(body):
    """The elements in their order, attributes, and the values that must be the same. Strict."""
    out, text = [], []
    p = expat.ParserCreate()
    same = {"message", "return", "mount", "fallback", "Listeners", "listeners", "content-type", "server_type", "server_name", "genre", "title", "public", "max_listeners",
            "current_source", "sources", "location", "admin", "host", "source_ip", "IP", "UserAgent", "listener_peak"}

    def start(name, attributes):
        out.append((name, tuple(attributes.items())))
        text.clear()

    def end(name):
        value = re.sub(r"\d+ (removed|not found)", r"N \1", "".join(text)) if out[-1][0] == name else ""
        out.append(("/" + name, value if name in same else ""))
        text.clear()
    # Two differences that are everywhere: Ogg is `audio/ogg` here, and the bitrate is there also
    # when the source doesn't say it, because it was measured.
    body = body.replace(b"application/ogg", b"audio/ogg")
    body = re.sub(rb"<bitrate>\d+</bitrate>", b"", body)
    # Icecast lists the newest listener first, we by ID.
    listeners = sorted(re.findall(rb"<listener>.*?</listener>", body), key=lambda l: re.search(rb"<UserAgent>.*?</UserAgent>", l)[0])
    body = re.sub(rb"<listener>.*?</listener>", lambda _: listeners.pop(0), body)
    p.StartElementHandler, p.EndElementHandler, p.CharacterDataHandler = start, end, text.append
    p.Parse(body, True)
    return out


def compare(name, theirs, ours):
    """What differs, in words; None: nothing."""
    (their_status, their_body), (our_status, our_body) = theirs, ours
    if their_status != our_status:
        return f"status {their_status}, ours {our_status}"
    if name == "the encoder" or their_status == 401:
        return None
    mine = shape(our_body)
    if their_status != 200:  # Icecast's errors are HTML pages: not compared.
        return None
    try:
        his = shape(their_body)
    except expat.ExpatError as e:
        print(f"  note: {name}: Icecast's answer is not valid XML ({e}), ours is")
        return None
    if his == mine:
        return None
    return "; ".join(f"{a} | ours: {b}" for a, b in zip(his + [None] * 99, mine + [None] * 99) if a != b)[:300]


icecast, castomatrix = Server(8010, "admin:observe-adm", "source:observe-src"), Server(8020, ADMIN, SOURCE)
folder = tempfile.mkdtemp()
servers = []
try:
    with open(f"{folder}/c.toml", "w") as f:
        f.write(CONFIG)
    env = dict(os.environ, CMX_COMPARE_ADMIN=ADMIN.split(":")[1], CMX_COMPARE_SOURCE=SOURCE.split(":")[1], RUST_LOG="warn")
    servers.append(subprocess.Popen([f"{ROOT}/scripts/reference-icecast.sh", "8010"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    servers.append(subprocess.Popen([BINARY, "run", "--config", f"{folder}/c.toml"], env=env))
    time.sleep(1.5)
    both = [Thread(target=s.go) for s in (icecast, castomatrix)]
    [t.start() for t in both]
    [t.join() for t in both]
finally:
    for p in icecast.running + castomatrix.running + servers:
        p.terminate()
    for p in icecast.running + castomatrix.running + servers:
        p.wait()
    shutil.rmtree(folder)

wrong = 0
for name, (target, theirs) in icecast.got.items():
    if name not in castomatrix.got:
        print(f"FAILED {name}: not asked")
        wrong += 1
        continue
    found = compare(name, theirs, castomatrix.got[name][1])
    if found and name in KNOWN:
        print(f"differs {name}: {KNOWN[name]}\n        {found}")
    elif found:
        print(f"FAILED {name}: {found}")
        wrong += 1
    elif name in KNOWN:
        print(f"FAILED {name}: is on the list of differences, but there is none")
        wrong += 1
    else:
        print(f"same    {name}")
print(f"{len(icecast.got)} requests, {wrong} failed")
sys.exit(bool(wrong or not icecast.got))

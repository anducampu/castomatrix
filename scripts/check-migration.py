#!/usr/bin/env python3
"""Walks through docs/MIGRATION.md with a reference Icecast, an encoder and a player that reconnect, and listeners that
don't, and prints what each of them noticed. Takes about a minute. Needs ffmpeg.

    ICECAST_ROOT=... scripts/check-migration.py [castomatrix binary] [first port, 8500]

Files that come with Icecast are linked into its web root, never read. Exit code 1 if a step of the guide doesn't hold.
"""
import collections, concurrent.futures, json, os, pathlib, signal, socket, subprocess, sys, tempfile, threading, time, urllib.request

ROOT = pathlib.Path(os.environ["ICECAST_ROOT"]).resolve()
BINARY = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "target/debug/castomatrix").resolve()
FIRST = int(sys.argv[2]) if len(sys.argv) > 2 else 8500
WORK = pathlib.Path(tempfile.mkdtemp(prefix="check-migration-"))
PW = "the-source-password"
T0 = time.monotonic()
failed, running, lock = [], [], threading.Lock()


def check(route, ok, what):
    with lock:
        print(f"{'ok  ' if ok else 'FAIL'} {route}: {what}", flush=True)
        if not ok:
            failed.append(what)


class Icecast:
    def __init__(self, name, port):
        self.d = WORK / name
        for kind in ("web", "admin"):
            (self.d / kind).mkdir(parents=True)
            for f in (ROOT / "usr/share/icecast2" / kind).iterdir():
                t = str(f.readlink()) if f.is_symlink() else ""
                (self.d / kind / f.name).symlink_to(ROOT / t[1:] if t.startswith("/etc/icecast2/") else f)
        d = self.d
        # /extra is not in the file, as with many stations.
        (d / "icecast.xml").write_text(f"""<icecast><location>Here</location><admin>me@example.com</admin><hostname>localhost</hostname>
<limits><clients>100</clients><sources>10</sources><source-timeout>10</source-timeout></limits>
<authentication><source-password>{PW}</source-password><admin-user>admin</admin-user><admin-password>the-admin-password</admin-password></authentication>
<listen-socket><port>{port}</port></listen-socket>
<mount><mount-name>/live</mount-name><fallback-mount>/autodj</fallback-mount><fallback-override>1</fallback-override><stream-name>Main</stream-name></mount>
<mount><mount-name>/autodj</mount-name></mount>
<paths><basedir>{d}</basedir><logdir>{d}</logdir><webroot>{d}/web</webroot><adminroot>{d}/admin</adminroot></paths>
<logging><accesslog>a.log</accesslog><errorlog>e.log</errorlog></logging></icecast>""")
        self.start()

    def start(self):
        self.p = subprocess.Popen([ROOT / "usr/bin/icecast2", "-c", self.d / "icecast.xml"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        running.append(self.p)

    def stop(self):
        self.p.terminate()
        self.p.wait(10)


def castomatrix(config, log):
    p = subprocess.Popen([BINARY, "run", "--config", config], stdout=subprocess.DEVNULL, stderr=log.open("a"))
    running.append(p)
    return p


def guide(d, old, new, first, last):
    """Runs the guide's own commands from the one starting with `first` to `last`, with this trial's paths and ports, and without
    what needs root or systemd."""
    text = (pathlib.Path(__file__).parent.parent / "docs/MIGRATION.md").read_text()
    lines = [l.strip() for block in text.split("```sh\n")[1:] for l in block.split("```")[0].splitlines()]
    begin = next(i for i, l in enumerate(lines) if l.startswith(first))
    end = next(i for i, l in enumerate(lines) if i >= begin and l.startswith(last))
    for line in lines[begin : end + 1]:
        line = line.removeprefix("sudo ")
        if line.startswith(("groupadd", "systemctl")):
            continue
        line = line.replace("-g castomatrix-secrets -m 0640", "-m 0600")
        for a, b in (("/etc/icecast2/icecast.xml", d / "icecast.xml"), ("/etc/castomatrix", d / "etc"), ("8000", old), ("8080", new)):
            line = line.replace(a, str(b))
        env = {**os.environ, "PATH": f"{BINARY.parent}:{os.environ['PATH']}"}
        r = subprocess.run(["sh", "-ec", line], cwd=d, env=env, capture_output=True, text=True)
        assert r.returncode == 0, f"{line}: {r.stderr}"


class Encoder:
    """ffmpeg, started again 2 s after it ends, as encoders do. `tone` tells the streams apart: its bit rate."""

    def __init__(self, port, mount, rate):
        self.port, self.mount, self.rate, self.run = port, mount, rate, True
        self.thread = threading.Thread(target=self.loop, daemon=True)
        self.thread.start()

    def loop(self):
        while self.run:
            self.p = subprocess.Popen(["ffmpeg", "-v", "error", "-re", "-f", "lavfi", "-i", "sine", "-c:a", "libmp3lame", "-b:a", f"{self.rate}k", "-content_type",
                                       "audio/mpeg", "-f", "mp3", f"icecast://source:{PW}@127.0.0.1:{self.port}{self.mount}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.p.wait()
            for _ in range(20):
                if self.run:
                    time.sleep(0.1)

    def move(self, port):
        self.port = port
        self.p.terminate()

    def stop(self):
        self.run = False
        self.p.terminate()
        self.thread.join()


class Player:
    """Listens; with `again` it reconnects after half a second. Remembers when audio came, and of which bit rate."""

    def __init__(self, port, mount, again):
        self.port, self.mount, self.again, self.run = port, mount, again, True
        self.connections, self.at, self.rate, self.ended = 0, [], None, False
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while self.run:
            try:
                s = socket.create_connection(("127.0.0.1", self.port), 2)
                s.sendall(f"GET {self.mount} HTTP/1.0\r\n\r\n".encode())
                f = s.makefile("rb")
                ok = b" 200 " in f.readline()
                while ok and f.readline() not in (b"\r\n", b""):
                    pass
                self.connections += ok
                while ok and self.run and (b := f.read(417)):
                    self.at.append(time.monotonic())
                    # The bit rate in the header of an MPEG-1 Layer III frame.
                    i = b.find(b"\xff\xfb")
                    if 0 <= i < len(b) - 2:
                        self.rate = {5: 64, 9: 128}.get(b[i + 2] >> 4, self.rate)
                s.close()
            except OSError:
                pass
            if not self.again:
                self.ended = True
                return
            time.sleep(0.5)

    def silence(self, since):
        """The longest time without audio after `since`, until now."""
        times = [since, *[t for t in self.at if t > since], time.monotonic()]
        return max(b - a for a, b in zip(times, times[1:]))


def status(port):
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/status-json.xsl", timeout=5) as r:
        found = json.load(r)["icestats"].get("source", [])
    return {x["listenurl"].rsplit("/", 1)[1]: x for x in (found if isinstance(found, list) else [found])}


def until(what, seconds=15):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            if what():
                return True
        except (OSError, KeyError, ValueError):
            pass
        time.sleep(0.1)
    return False


def title(port, song):
    import base64
    login = base64.b64encode(b"admin:the-admin-password").decode()
    url = f"http://127.0.0.1:{port}/admin/metadata?mount=/live&mode=updinfo&song={song}"
    urllib.request.urlopen(urllib.request.Request(url, headers={"Authorization": f"Basic {login}"})).read()


def side_by_side(route, old, new):
    """Steps 1 to 3 of the guide, the same for both routes."""
    ice = Icecast(route, old)
    time.sleep(1)
    encoders = {m: Encoder(old, m, r) for m, r in (("/live", 128), ("/autodj", 64), ("/extra", 128))}
    until(lambda: len(status(old)) == 3)
    d = WORK / f"new {route}".replace(" ", "-")
    (d / "etc").mkdir(parents=True)
    (d / "icecast.xml").write_text((ice.d / "icecast.xml").read_text())
    guide(d, old, new, "curl -s", "sudo castomatrix check-config")
    config = d / "etc/castomatrix.toml"
    server = castomatrix(config, d / "log")
    same = until(lambda: set(status(new)) == set(status(old)) == {"live", "autodj", "extra"})
    check(route, same, "the trial has all three mounts, /extra included, which the file doesn't name")
    title(old, "One%20Song")
    check(route, until(lambda: status(new)["live"]["title"] == status(old)["live"]["title"] == "One Song"), "a title sent to Icecast shows on both")
    x = Player(new, "/live", False)
    time.sleep(2)
    test = Encoder(new, "/live", 64)
    check(route, until(lambda: x.rate == 64) and not x.ended, "a test encoder replaces the relay, and the listener stays")
    test.stop()
    check(route, until(lambda: x.rate == 128) and not x.ended, "the relay is back when the test encoder leaves")
    x.run = False
    return ice, encoders, server, config, d


def same_machine(route, old, new):
    ice, encoders, server, config, d = side_by_side(route, old, new)
    stays, player = Player(new, "/live", False), Player(old, "/live", True)
    time.sleep(3)
    began = time.monotonic()
    ice.stop()
    guide(d, old, new, "sudo install -m 0644 final", "sudo castomatrix check-config")
    server.send_signal(signal.SIGHUP)
    back = until(lambda: len(status(old)) == 3)
    time.sleep(3)
    check(route, back, f"Icecast stopped, Castomatrix on its port: all encoders are back by themselves")
    check(route, player.connections >= 2 and player.rate == 128, f"a player on the old port reconnected, with {player.silence(began):.1f} s without audio")
    print(f"     {route}: a listener on the trial's port {'was dropped' if stays.ended else 'stayed'}, longest silence {stays.silence(began):.1f} s")
    began = time.monotonic()
    server.terminate()
    server.wait(20)
    ice.start()
    back = until(lambda: len(status(old)) == 3)
    time.sleep(2)
    check(route, back and player.rate == 128 and player.at[-1] > time.monotonic() - 1, f"way back: Castomatrix stopped, Icecast started, everybody returned; {player.silence(began):.1f} s without audio")
    player.run = False
    for e in encoders.values():
        e.stop()


def new_server(route, old, new):
    ice, encoders, server, config, d = side_by_side(route, old, new)
    moved, left = Player(new, "/live", False), Player(old, "/live", False)
    time.sleep(3)
    began = time.monotonic()
    encoders["/live"].move(new)
    until(lambda: moved.silence(began) > 0 and "Lavf" in str(status(new)["live"]) or time.monotonic() - began > 6, 8)
    time.sleep(3)
    check(route, not moved.ended and moved.rate == 128, f"the encoder moved: a listener of the new server stayed, longest silence {moved.silence(began):.1f} s")
    print(f"     {route}: one still on Icecast now hears {'nothing' if left.ended else 'the fallback' if left.rate == 64 else 'the mount'}")
    for m in ("/autodj", "/extra"):
        encoders[m].move(new)
    until(lambda: not status(old), 10)
    time.sleep(3)
    began = time.monotonic()
    # Both "servers" are this machine: the new one keeps its port.
    final = d / "final/castomatrix.toml"
    final.write_text(final.read_text().replace(f'"0.0.0.0:{old}"', f'"0.0.0.0:{new}"'))
    guide(d, old, new, "sudo install -m 0644 final", "sudo castomatrix check-config")
    server.send_signal(signal.SIGHUP)
    time.sleep(4)
    check(route, not moved.ended and moved.silence(began) < 1.5 and len(status(new)) == 3, f"relays removed by a reload: nobody dropped, longest silence {moved.silence(began):.1f} s")
    for e in encoders.values():
        e.stop()


try:
    with concurrent.futures.ThreadPoolExecutor() as pool:
        jobs = [pool.submit(f, name, FIRST + i, FIRST + i + 50) for i, (f, name) in enumerate(((same_machine, "same machine"), (new_server, "new server")))]
        for j in jobs:
            if e := j.exception():
                import traceback
                traceback.print_exception(e)
                failed.append(str(e))
finally:
    for p in running:
        if p.poll() is None:
            p.terminate()
            p.wait(20)
    subprocess.run(["rm", "-rf", WORK])
print(f"{len(failed)} failed, {time.monotonic() - T0:.0f} s")
sys.exit(bool(failed))

#!/usr/bin/env python3
"""What the admin endpoints of an Icecast server answer: sources and listeners connect, requests are
made over the network only, and the answers are printed. Takes about 15 s. Needs ffmpeg.

    ICECAST_ROOT=... scripts/reference-icecast.sh 8010      # in another terminal
    scripts/observe-admin.py 127.0.0.1:8010 > admin.txt

The passwords are the reference server's fixed test values.
"""
import base64, re, socket, subprocess, sys, time

HOST, PORT = (sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1:8010").split(":")
ADMIN, SOURCE = "admin:observe-adm", "source:observe-src"
# The same for every answer, and looked at elsewhere.
SKIP = ("cache-control", "expires", "pragma", "date", "accept-encoding", "allow", "content-length")
running = []


# Not `/admin/` itself nor any `.xsl`: those pages are made from Icecast's templates.
def ask(target, login=ADMIN, method="GET", say=True, extra=""):
    """One request; prints the answer. Returns its body."""
    s = socket.create_connection((HOST, int(PORT)), 4)
    auth = f"Authorization: Basic {base64.b64encode(login.encode()).decode()}\r\n" if login else ""
    s.sendall(f"{method} /admin/{target} HTTP/1.0\r\nHost: {HOST}:{PORT}\r\n{auth}{extra}\r\n".encode())
    s.settimeout(1.5)
    got = b""
    try:
        while b := s.recv(65536):
            got += b
    except OSError:
        pass
    head, _, body = got.decode("utf-8", "replace").partition("\r\n\r\n")
    if say:
        who = " (no login)" if not login else "" if login == ADMIN else f" (as {login.split(':')[0]}{', wrong password' if login.endswith('wrong') else ''})"
        print(f"=== {method} /admin/{target}{who}")
        print("\n".join(l for l in head.split("\r\n") if l.split(":")[0].lower() not in SKIP))
        print("\n" + (body.strip() or "(no body)") + "\n", flush=True)
    return body


def note(text):
    print(f"--- {text}\n", flush=True)


def publish(mount, codec="libmp3lame", ctype="audio/mpeg", fmt="mp3"):
    p = subprocess.Popen(["ffmpeg", "-v", "quiet", "-nostdin", "-re", "-f", "lavfi", "-i", "sine=r=48000", "-c:a", codec, "-b:a", "128k", "-content_type", ctype,
                          "-ice_name", "A & <B>", "-ice_genre", "Test", "-f", fmt, f"icecast://{SOURCE}@{HOST}:{PORT}{mount}"])
    running.append(p)
    return p


def listen(mount, agent):
    p = subprocess.Popen(["curl", "-s", "-N", "-A", agent, "-o", "/dev/null", f"http://{HOST}:{PORT}{mount}"])
    running.append(p)
    return p


def where(player):
    """The mounts on which a player of this name is listed."""
    return [m for m in ("/live.mp3", "/fb.mp3", "/b.mp3", "/c.opus") if player in ask(f"listclients?mount={m}", say=False)]


def number(mount, player):
    body = ask(f"listclients?mount={mount}", say=False)
    one = next((x for x in re.split(r"</listener>", body) if player in x), "")
    found = re.search(r"<id>(\d+)</id>", one, re.I)
    return found[1] if found else "?"


try:
    live, fb, b = publish("/live.mp3"), publish("/fb.mp3"), publish("/b.mp3")
    opus = publish("/c.opus", "libopus", "application/ogg", "ogg")
    time.sleep(2)
    one = listen("/live.mp3", 'One/1.0 <x> & "q"')
    two = listen("/live.mp3", "Two")
    ask("metadata?mode=updinfo&mount=/live.mp3&song=A%20%26%20B%20-%20%3CC%3E%20%C8%99", say=False)
    time.sleep(1.5)

    note("Reading")
    for t in ("stats", "stats?mount=/live.mp3", "stats?mount=/none", "listmounts", "listclients?mount=/live.mp3", "listclients?mount=/c.opus", "listclients", "listclients?mount=/none", "nonsense"):
        ask(t)

    note("Who may")
    for login in (None, "admin:wrong", SOURCE):
        for t in ("stats", "listclients?mount=/live.mp3", "killclient?mount=/live.mp3&id=99999", "killsource?mount=/none"):
            ask(t, login)
    ask("listmounts", method="POST")
    ask("listmounts", method="HEAD")

    note("Ending a listener")
    ask("killclient?mount=/live.mp3&id=99999")
    ask("killclient?mount=/live.mp3&id=abc")
    ask("killclient?mount=/live.mp3")
    ask(f"killclient?mount=/b.mp3&id={number('/live.mp3', 'Two')}")
    note(f"with the ID, but another mount: the listener is {'gone' if two.poll() is not None else 'still there'}")
    ask(f"killclient?mount=/live.mp3&id={number('/live.mp3', 'Two')}")
    time.sleep(1)
    note(f"after killclient the listener is {'gone' if two.poll() is not None else 'still there'}")

    note("Moving listeners")
    for t in ("moveclients?mount=/live.mp3", "moveclients?mount=/live.mp3&destination=/none", "moveclients?mount=/live.mp3&destination=/live.mp3", "moveclients?mount=/none&destination=/b.mp3", "moveclients?mount=/live.mp3&destination=/c.opus"):
        ask(t)
    time.sleep(1)
    note(f"after the move to another format the listener is on {where('One')}")
    ask("moveclients?mount=/live.mp3&destination=/b.mp3")
    time.sleep(1)
    note(f"after the move it is on {where('One')}")
    ask("moveclients?mount=/b.mp3&destination=/live.mp3")
    time.sleep(1)
    note(f"back: on {where('One')}. Now the source of /live.mp3 is ended, which has /fb.mp3 as its fallback")
    ask("killsource?mount=/live.mp3")
    time.sleep(1)
    note(f"the encoder is {'gone' if live.poll() is not None else 'still there'}, the listener on {where('One')}")
    ask("moveclients?mount=/fb.mp3&destination=/b.mp3")
    time.sleep(1)
    b.terminate()
    time.sleep(1.5)
    note(f"moved to /b.mp3, whose source then left: the listener is {'gone' if one.poll() is not None else 'still there'}")
    ask("killsource?mount=/none")
    ask("killsource")
finally:
    for p in running:
        p.terminate()
    for p in running:
        p.wait()

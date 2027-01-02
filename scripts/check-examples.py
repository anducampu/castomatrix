#!/usr/bin/env python3
"""Runs the examples against a server with new keys, for each language:
- examples/signing: sound comes with its link; the same token opens no other private mount; a link signed with a key that
  the server doesn't know is refused.
- examples/webhooks: the receiver takes what the server sends, each event once; a wrong or old signature is refused.
A language that isn't installed is left out, but not with CMX_REQUIRE_EXAMPLES=1 (CI).

    scripts/check-examples.py [castomatrix binary, target/debug/castomatrix] [port, 8740]

The libraries come from npm, PyPI, GitHub and Go's proxy, in the versions of the lock files, into a temporary folder.
"""
import base64, concurrent.futures, hashlib, hmac, http.client, json, os, pathlib, re, shutil, socket, subprocess, sys, tempfile, threading, time, urllib.parse

BINARY = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "target/debug/castomatrix").resolve()
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 8740
ROOT = pathlib.Path(__file__).resolve().parent.parent / "examples"
EXAMPLES = ROOT / "signing"
REQUIRED = os.environ.get("CMX_REQUIRE_EXAMPLES") == "1"
SOURCE_PW = os.urandom(12).hex()
HOOK_SECRET = os.urandom(32).hex()
# What has to be there, the key's algorithm, what installs the library, and what signs.
LANGUAGES = {
    "node": (["node", "npm"], "EdDSA", [["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"]], ["node", "sign.mjs"]),
    "python": (["python3"], "EdDSA", [
        ["python3", "-m", "venv", "venv"],
        ["venv/bin/pip", "install", "-q", "--disable-pip-version-check", "--only-binary", ":all:", "--require-hashes", "-r", "requirements.txt"],
    ], ["venv/bin/python", "-W", "error", "sign.py"]),
    # From git, whose commit ID is the only hash that Composer checks here.
    "php": (["php", "composer"], "ES256", [
        ["composer", "validate", "--no-interaction", "--no-check-publish"],
        ["composer", "install", "--no-interaction", "--no-scripts", "--no-plugins", "--prefer-source"],
    ], ["php", "sign.php"]),
    "go": (["go"], "EdDSA", [["go", "vet", "."], ["go", "build", "-o", "sign", "."]], ["./sign"]),
}

# What has to be there, what builds the receiver, and what runs it.
RECEIVERS = {
    "node": (["node"], [], ["node", "receive.mjs"]),
    "python": (["python3"], [], ["python3", "-W", "error", "receive.py"]),
    "php": (["php"], [["php", "-l", "receive.php"]], ["php", "-S", "127.0.0.1:{port}", "receive.php"]),
    "go": (["go"], [["go", "vet", "."], ["go", "build", "-o", "receive", "."]], ["./receive"]),
}
TITLE = "Ana \u2013 Ploaie"


def run(args, cwd, **env):
    env = {**os.environ, "GOTOOLCHAIN": "local", "GOFLAGS": "-mod=readonly", **env}
    done = subprocess.run(list(map(str, args)), cwd=cwd, env=env, capture_output=True, text=True, timeout=240)
    if done.returncode:
        raise RuntimeError(f"{' '.join(map(str, args))}:\n{done.stdout[-2000:]}{done.stderr[-2000:]}")
    return done.stdout.strip()


def source(mount):
    """Sends MP3 frames without sound for as long as this runs."""
    s = socket.create_connection(("127.0.0.1", PORT), 10)
    login = base64.b64encode(f"source:{SOURCE_PW}".encode()).decode()
    s.sendall(f"SOURCE {mount} HTTP/1.0\r\nAuthorization: Basic {login}\r\nContent-Type: audio/mpeg\r\n\r\n".encode())
    answer = s.recv(500)
    assert b" 200 " in answer, answer
    def send():
        frame = b"\xff\xfb\x90\x00" + bytes(413)
        try:
            while True:
                s.sendall(frame * 4)
                time.sleep(0.1)
        except OSError:
            pass
    threading.Thread(target=send, daemon=True).start()


def listen(link):
    """The status, and how much sound came (up to 5,000 bytes)."""
    url = urllib.parse.urlsplit(link)
    c = http.client.HTTPConnection(url.hostname, url.port, timeout=15)
    try:
        c.request("GET", f"{url.path}?{url.query}")
        answer = c.getresponse()
        return answer.status, len(answer.read(5000)) if answer.status == 200 else 0
    finally:
        c.close()


def check(name, work, ids):
    _, algorithm, install, sign = LANGUAGES[name]
    folder = work / name
    shutil.copytree(EXAMPLES / name, folder, ignore=shutil.ignore_patterns("node_modules", "vendor", "venv", "sign"))
    for step in install:
        run(step, folder)
    def link(key):
        return run([*sign, "u123"], folder, CMX_KEY_FILE=str(work / f"{key}-{algorithm}.pem"), CMX_KEY_ID=ids[algorithm],
                   CMX_AUDIENCE="stream.example.com", CMX_SERVER=f"http://localhost:{PORT}", CMX_MOUNT="/premium/live")
    good = link("good")
    body = good.split("token=")[1].split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    assert claims["sub"] == "u123" and claims["exp"] - claims["iat"] in (600, 601), claims
    got = listen(good)
    assert got == (200, 5000), f"its link: {got}"
    got = listen(good.replace("/premium/live", "/premium/other"))
    assert got[0] == 401, f"another mount: {got}"
    got = listen(link("unknown"))
    assert got[0] == 401, f"an unknown key: {got}"


def hook_port(name):
    return PORT + 10 + list(RECEIVERS).index(name)


def until(what, done, server=None):
    for _ in range(150):
        if done():
            return
        if server and server.poll() is not None:
            break
        time.sleep(0.1)
    raise RuntimeError(what)


def is_open(port):
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) == 0


def start_receiver(name, work):
    _, build, command = RECEIVERS[name]
    folder = work / f"hook-{name}"
    shutil.copytree(ROOT / "webhooks" / name, folder)
    (folder / "seen").mkdir()
    for step in build:
        run(step, folder)
    port = hook_port(name)
    env = {**os.environ, "CMX_WEBHOOK_SECRET": HOOK_SECRET, "PORT": str(port), "CMX_SEEN": str(folder / "seen")}
    with (folder / "log").open("w") as log:
        receiver = subprocess.Popen([a.format(port=port) for a in command], cwd=folder, env=env, stdout=log, stderr=log)
    return receiver


def check_receiver(name, work):
    log = work / f"hook-{name}" / "log"
    def post(body, age=0, secret=HOOK_SECRET):
        t = int(time.time()) - age
        signature = hmac.new(secret.encode(), f"{t}.{body}".encode(), hashlib.sha256).hexdigest()
        c = http.client.HTTPConnection("127.0.0.1", hook_port(name), timeout=15)
        c.request("POST", "/", body, {"Castomatrix-Signature": f"t={t},v1={signature}"})
        status = c.getresponse().status
        c.close()
        return status
    for line in ("on_air /premium/live", f"metadata /premium/live {TITLE}"):
        until(f"never printed: {line}\n{log.read_text()}", lambda: line in log.read_text())
    run([BINARY, "webhook", "test", name, "--socket", "control.sock"], work)
    def body(number):
        return json.dumps({"v": 1, "webhook": name, "events": [{"id": f"id-{number}", "event": "test", "at": "", "data": {"mount": f"/n{number}"}}]})
    got = [post(body(1)), post(body(1)), post(body(2), secret="x" * 32), post(body(3), age=400), post(body(4), age=-400)]
    assert got == [204, 204, 401, 401, 401], got
    time.sleep(0.3)
    printed = log.read_text()
    times = [printed.count(f"test /n{n}") for n in (1, 2, 3, 4)]
    assert times == [1, 0, 0, 0], f"{times}\n{printed}"


def set_title():
    login = base64.b64encode(f"source:{SOURCE_PW}".encode()).decode()
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=15)
    query = urllib.parse.urlencode({"mode": "updinfo", "mount": "/premium/live", "song": TITLE, "charset": "UTF-8"})
    c.request("GET", f"/admin/metadata?{query}", headers={"Authorization": f"Basic {login}"})
    status = c.getresponse().status
    assert status == 200, f"the title: {status}"


def main():
    names = {n: [t for t in tools if not shutil.which(t)] for n, (tools, *_) in LANGUAGES.items()}
    hooks = {n: [t for t in tools if not shutil.which(t)] for n, (tools, *_) in RECEIVERS.items()}
    failed = False
    for what, all_names in (("signing", names), ("webhooks", hooks)):
        for name, missing in all_names.items():
            if missing:
                failed |= REQUIRED
                print(f"{'FAIL' if REQUIRED else 'skip'}  {what} {name}: not installed: {', '.join(missing)}")
    hooks = [n for n, missing in hooks.items() if not missing]
    receivers = []
    with tempfile.TemporaryDirectory(prefix="cmx-examples-") as work:
        work = pathlib.Path(work)
        ids, blocks = {}, ""
        for algorithm in ("EdDSA", "ES256"):
            block = run([BINARY, "keygen", "--algorithm", algorithm, f"good-{algorithm}.pem"], work)
            run([BINARY, "keygen", "--algorithm", algorithm, f"unknown-{algorithm}.pem"], work)
            ids[algorithm] = re.search('id = "(.*)"', block)[1]
            blocks += block + "\n"
        mounts = "".join(f'[[mount]]\npath = "{m}"\nsource_password_env = "PW"\naccess = "private"\nauth = ["token"]\n' for m in ("/premium/live", "/premium/other"))
        webhooks = "".join(f'[[webhook]]\nname = "{n}"\nurl = "http://127.0.0.1:{hook_port(n)}/"\nsecret_env = "HOOK"\n'
                           f'events = ["metadata", "on_air", "off_air"]\nmounts = ["/premium/live"]\n' for n in hooks)
        (work / "cmx.toml").write_text(f'[server]\ncontrol_socket = "{work}/control.sock"\n[[listen]]\naddress = "127.0.0.1:{PORT}"\nroles = ["listeners", "sources", "admin"]\n'
                                       f'[listener_tokens]\naudience = "stream.example.com"\n{blocks}{mounts}{webhooks}')
        server = None
        try:
            for name in hooks:
                receivers.append(start_receiver(name, work))
            for name, receiver in zip(hooks, receivers):
                until(f"the receiver for {name} does not start", lambda: is_open(hook_port(name)), receiver)
            with (work / "server.log").open("w") as log:
                server = subprocess.Popen([BINARY, "run", "--config", "cmx.toml"], cwd=work, stdout=log, stderr=log,
                                          env={**os.environ, "PW": SOURCE_PW, "HOOK": HOOK_SECRET})
            try:
                until("the server does not start", lambda: is_open(PORT), server)
            except RuntimeError as e:
                sys.exit(f"{e}\n{(work / 'server.log').read_text()}")
            source("/premium/live")
            source("/premium/other")
            set_title()
            with concurrent.futures.ThreadPoolExecutor() as pool:
                runs = {f"signing {n}": pool.submit(check, n, work, ids) for n, missing in names.items() if not missing}
                runs |= {f"webhooks {n}": pool.submit(check_receiver, n, work) for n in hooks}
            for name, result in runs.items():
                error = result.exception()
                failed |= error is not None
                print(f"{'FAIL' if error else 'ok  '}  {name}{f': {error}' if error else ''}")
        finally:
            for process in [*receivers, server]:
                if process:
                    process.terminate()
                    process.wait(20)
    sys.exit(failed)


main()

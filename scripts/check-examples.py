#!/usr/bin/env python3
"""Runs the examples for signing listener links (examples/signing) against a server with new keys. For each language:
sound comes with its link; the same token opens no other private mount; a link signed with a key that the server doesn't
know is refused. A language that isn't installed is left out, but not with CMX_REQUIRE_EXAMPLES=1 (CI).

    scripts/check-examples.py [castomatrix binary, target/debug/castomatrix] [port, 8740]

The libraries come from npm, PyPI, GitHub and Go's proxy, in the versions of the lock files, into a temporary folder.
"""
import base64, concurrent.futures, http.client, json, os, pathlib, re, shutil, socket, subprocess, sys, tempfile, threading, time, urllib.parse

BINARY = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "target/debug/castomatrix").resolve()
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 8740
EXAMPLES = pathlib.Path(__file__).resolve().parent.parent / "examples/signing"
REQUIRED = os.environ.get("CMX_REQUIRE_EXAMPLES") == "1"
SOURCE_PW = os.urandom(12).hex()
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


def main():
    names = {n: [t for t in tools if not shutil.which(t)] for n, (tools, *_) in LANGUAGES.items()}
    failed = False
    for name, missing in names.items():
        if missing:
            failed |= REQUIRED
            print(f"{'FAIL' if REQUIRED else 'skip'}  {name}: not installed: {', '.join(missing)}")
    with tempfile.TemporaryDirectory(prefix="cmx-examples-") as work:
        work = pathlib.Path(work)
        ids, blocks = {}, ""
        for algorithm in ("EdDSA", "ES256"):
            block = run([BINARY, "keygen", "--algorithm", algorithm, f"good-{algorithm}.pem"], work)
            run([BINARY, "keygen", "--algorithm", algorithm, f"unknown-{algorithm}.pem"], work)
            ids[algorithm] = re.search('id = "(.*)"', block)[1]
            blocks += block + "\n"
        mounts = "".join(f'[[mount]]\npath = "{m}"\nsource_password_env = "PW"\naccess = "private"\nauth = ["token"]\n' for m in ("/premium/live", "/premium/other"))
        (work / "cmx.toml").write_text(f'[[listen]]\naddress = "127.0.0.1:{PORT}"\nroles = ["listeners", "sources"]\n'
                                       f'[listener_tokens]\naudience = "stream.example.com"\n{blocks}{mounts}')
        with (work / "server.log").open("w") as log:
            server = subprocess.Popen([BINARY, "run", "--config", "cmx.toml"], cwd=work, env={**os.environ, "PW": SOURCE_PW}, stdout=log, stderr=log)
        try:
            for _ in range(100):
                try:
                    socket.create_connection(("127.0.0.1", PORT), 1).close()
                    break
                except OSError:
                    if server.poll() is not None:
                        break
                    time.sleep(0.1)
            if server.poll() is not None:
                sys.exit((work / "server.log").read_text())
            source("/premium/live")
            source("/premium/other")
            with concurrent.futures.ThreadPoolExecutor() as pool:
                runs = {n: pool.submit(check, n, work, ids) for n, missing in names.items() if not missing}
            for name, result in runs.items():
                error = result.exception()
                failed |= error is not None
                print(f"{'FAIL' if error else 'ok  '}  {name}{f': {error}' if error else ''}")
        finally:
            server.terminate()
            server.wait(20)
    sys.exit(failed)


main()

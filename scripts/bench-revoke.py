#!/usr/bin/env python3
"""What it costs to end all streams of a user (docs/BENCHMARKS.md), for everybody else.

    scripts/bench-revoke.py [castomatrix binary, target/release/castomatrix] [users, 5000] [of them revoked, 1000] [first port, 8775]

All users listen to one mount with signed tokens. Some are revoked one after the other, as fast as the server answers, and
somebody who stays looks for pauses. Then users who aren't there are revoked, for the memory. Less than a minute. Everything is on
this machine; the state file is in $TMPDIR.
"""
import asyncio, base64, concurrent.futures, itertools, json, os, pathlib, resource, shutil, subprocess, sys, tempfile, time

BINARY = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "target/release/castomatrix").resolve()
N, GONE, PORT = (int(sys.argv[i]) if len(sys.argv) > i else d for i, d in ((2, 5000), (3, 1000), (4, 8775)))
REMEMBERED = 20_000
WORK = pathlib.Path(tempfile.mkdtemp(prefix="bench-revoke-"))
TICKS = os.sysconf("SC_CLK_TCK")
FRAME = bytes([255, 251, 0x90, 0]) + b"U" * 413


def castomatrix(*args):
    return subprocess.run([BINARY, *map(str, args)], check=True, capture_output=True, text=True).stdout.strip()


def usage(pid):
    stat = pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    rss = next(l for l in pathlib.Path(f"/proc/{pid}/status").read_text().splitlines() if l.startswith("VmRSS"))
    return (int(stat[11]) + int(stat[12])) / TICKS, int(rss.split()[1])


async def source(w):
    began = time.monotonic()
    for n in itertools.count(1):
        w.write(FRAME)
        await asyncio.sleep(max(0, began + n * 0.0261 - time.monotonic()))


async def drain(r, pauses=None):
    last = time.monotonic()
    while await r.read(65536):
        now = time.monotonic()
        if pauses is not None:
            pauses.append(now - last)
        last = now
    return time.monotonic()


async def revoke(sub):
    r, w = await asyncio.open_unix_connection(WORK / "s")
    body = json.dumps({"sub": sub})
    w.write(f"POST /api/v1/sessions/revoke HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {len(body)}\r\n\r\n{body}".encode())
    head, _, answer = (await r.read(-1)).partition(b"\r\n\r\n")
    w.close()
    assert head.startswith(b"HTTP/1.1 200"), head + answer
    return json.loads(answer)["disconnected"]


async def main():
    public = castomatrix("keygen", WORK / "k.pem")
    issue = lambda i: castomatrix("token", "issue", "--key", WORK / "k.pem", "--audience", "bench", "--mounts", "/a", "--ttl", "1h", "--sub", f"user-{i:08}")
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        tokens = list(pool.map(issue, range(N)))
    (WORK / "state").mkdir()
    (WORK / "c.toml").write_text(f'[server]\ncontrol_socket = "{WORK}/s"\nstate_dir = "{WORK}/state"\n[[listen]]\naddress = "127.0.0.1:{PORT}"\nroles = ["listeners", "sources"]\n'
                                 f'[[mount]]\npath = "/a"\nsource_password_env = "PW"\naccess = "private"\nauth = ["token"]\n[listener_tokens]\naudience = "bench"\nmax_ttl = "1h"\n{public}\n')
    with (WORK / "log").open("w") as log:
        p = subprocess.Popen([BINARY, "run", "--config", WORK / "c.toml"], env={**os.environ, "PW": "a-long-source-password", "RUST_LOG": "warn"}, stdout=log, stderr=subprocess.STDOUT)
    tasks, writers, pauses = [], [], []
    try:
        await asyncio.sleep(1)
        _, w = await asyncio.open_connection("127.0.0.1", PORT)
        w.write(b"PUT /a HTTP/1.1\r\nHost: x\r\nContent-Type: audio/mpeg\r\nAuthorization: Basic " + base64.b64encode(b"source:a-long-source-password") + b"\r\n\r\n")
        tasks.append(asyncio.create_task(source(w)))
        await asyncio.sleep(3)
        places = asyncio.Semaphore(250)

        async def listen(i):
            async with places:
                r, w = await asyncio.open_connection("127.0.0.1", PORT, local_addr=(f"127.1.{i // 250}.{1 + i % 250}", 0), limit=4096)
                w.write(f"GET /a HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tokens[i]}\r\n\r\n".encode())
                head = await r.readuntil(b"\r\n\r\n")
            assert head.startswith(b"HTTP/1.1 200"), head
            writers.append(w)
            return asyncio.create_task(drain(r, pauses if i == N - 1 else None))
        listeners = await asyncio.gather(*(listen(i) for i in range(N)))
        await asyncio.sleep(2)
        pauses.clear()
        cpu, _ = usage(p.pid)
        await asyncio.sleep(5)
        cpu2, _ = usage(p.pid)
        quiet, idle = max(pauses), (cpu2 - cpu) / 5
        pauses.clear()
        began, slowest, late = time.monotonic(), 0, 0
        for i in range(GONE):
            asked = time.monotonic()
            n = await revoke(f"user-{i:08}")
            assert n == 1, f"user {i}: {n} streams ended, done: {listeners[i].done()}, all done: {sum(t.done() for t in listeners)}; {(WORK / 'log').read_text()[:600]}"
            answered = time.monotonic()
            slowest = max(slowest, answered - asked)
            late = max(late, await asyncio.wait_for(asyncio.shield(listeners[i]), 5) - asked)
        took = time.monotonic() - began
        cpu3, _ = usage(p.pid)
        await asyncio.sleep(1)
        busy = max(pauses)
        assert sum(t.done() for t in listeners) == GONE, "somebody else was ended"
        print(f"{GONE} of {N} listeners were revoked one after the other in {took:.1f} s: {took / GONE * 1000:.1f} ms each, CPU {((cpu3 - cpu2) - idle * took) / GONE * 1000:.2f} ms each. "
              f"The slowest answer took {slowest * 1000:.0f} ms, and the last sound came at most {late * 1000:.0f} ms after the request. "
              f"Longest pause of somebody who stayed: {busy * 1000:.0f} ms (before: {quiet * 1000:.0f}).")
        _, rss = usage(p.pid)
        for i in range(0, REMEMBERED, 50):
            await asyncio.gather(*(revoke(f"absent-{i + n:08}") for n in range(50)))
        print(f"{REMEMBERED} more remembered: {(usage(p.pid)[1] - rss) * 1024 / REMEMBERED:.0f} bytes of memory each, state file {(WORK / 'state/state.redb').stat().st_size / 1e6:.1f} MB.")
    finally:
        for t in tasks:
            t.cancel()
        for w in writers:
            w.close()
        p.terminate()
        p.wait(15)

soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
resource.setrlimit(resource.RLIMIT_NOFILE, (min(4 * N + 200, hard), hard))
try:
    asyncio.run(main())
finally:
    shutil.rmtree(WORK)

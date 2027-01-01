#!/usr/bin/env python3
"""What the limits of streams and previews cost (docs/BENCHMARKS.md): listeners with signed tokens, whom nobody counts, who are counted, and who have a limit.

    scripts/bench-streams.py [castomatrix binary, target/release/castomatrix] [users, 5000] [first port, 8770]

For each: connections per second, the server's CPU time and memory for each listener, and the longest pause of somebody who already
listens. In the last run every user comes with a second device, and the first has to go. Then as many
hear a preview, which ends for all in the same seconds. About a minute. Everything is on this machine, each
device with an address of its own.
"""
import asyncio, base64, concurrent.futures, itertools, os, pathlib, re, resource, subprocess, sys, tempfile, time

BINARY = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "target/release/castomatrix").resolve()
N = int(sys.argv[2]) if len(sys.argv) > 2 else 5000
PORT = int(sys.argv[3]) if len(sys.argv) > 3 else 8770
AT_ONCE = 250
WORK = pathlib.Path(tempfile.mkdtemp(prefix="bench-streams-"))
TICKS = os.sysconf("SC_CLK_TCK")
FRAME = bytes([255, 251, 0x90, 0]) + b"U" * 413


def castomatrix(*args):
    return subprocess.run([BINARY, *map(str, args)], check=True, capture_output=True, text=True).stdout.strip()


async def source(w):
    began = time.monotonic()
    for n in itertools.count(1):
        w.write(FRAME)
        await asyncio.sleep(max(0, began + n * 0.0261 - time.monotonic()))


async def connect(i, token, path="/a"):
    r, w = await asyncio.open_connection("127.0.0.1", PORT, local_addr=(f"127.{1 + i // 62500}.{i // 250 % 250}.{1 + i % 250}", 0), limit=4096)
    w.write(f"GET {path} HTTP/1.1\r\nHost: localhost\r\nUser-Agent: bench\r\n".encode() + (f"Authorization: Bearer {token}\r\n" if token else "").encode() + b"\r\n")
    head = await r.readuntil(b"\r\n\r\n")
    return head.startswith(b"HTTP/1.1 200"), r, w


async def drain(r, pauses=None):
    last = time.monotonic()
    while await r.read(65536):
        now = time.monotonic()
        if pauses is not None:
            pauses.append(now - last)
        last = now


def usage(pid):
    stat = pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    rss = next(l for l in pathlib.Path(f"/proc/{pid}/status").read_text().splitlines() if l.startswith("VmRSS"))
    return (int(stat[11]) + int(stat[12])) / TICKS, int(rss.split()[1])


async def metrics(mount="a"):
    r, w = await asyncio.open_connection("127.0.0.1", PORT)
    w.write(b"GET /metrics HTTP/1.0\r\n\r\n")
    text = (await r.read(-1)).decode()
    w.close()
    return int(re.search(r'castomatrix_listeners\{mount="/' + mount + r'"\} (\d+)', text)[1])


async def run(what, config, tokens, public, devices=1):
    private = f'access = "private"\nauth = ["token"]\n{config}\n[listener_tokens]\naudience = "bench"\nmax_ttl = "1h"\n{public}\n' if tokens else ""
    (WORK / "c.toml").write_text(f'[server]\ncontrol_socket = "{WORK}/s"\n[[listen]]\naddress = "127.0.0.1:{PORT}"\nroles = ["listeners", "sources", "metrics"]\n[[mount]]\npath = "/a"\nsource_password_env = "PW"\n{private}')
    p = subprocess.Popen([BINARY, "run", "--config", WORK / "c.toml"], env={**os.environ, "PW": "a-long-source-password", "RUST_LOG": "warn"}, stdout=(WORK / "log").open("w"), stderr=subprocess.STDOUT)
    tasks, writers = [], []
    token = lambda i: tokens[i % N] if tokens else None
    try:
        await asyncio.sleep(1)
        r, w = await asyncio.open_connection("127.0.0.1", PORT)
        w.write(b"PUT /a HTTP/1.1\r\nHost: x\r\nContent-Type: audio/mpeg\r\nAuthorization: Basic " + base64.b64encode(b"source:a-long-source-password") + b"\r\n\r\n")
        tasks.append(asyncio.create_task(source(w)))
        await asyncio.sleep(3)
        ok, first, keep = await connect(devices * N, tokens and tokens[N])
        assert ok, "the first listener was not let in: " + (WORK / "log").read_text()
        writers.append(keep)
        pauses, places = [], asyncio.Semaphore(AT_ONCE)
        tasks.append(asyncio.create_task(drain(first, pauses)))
        await asyncio.sleep(2)
        refused = 0

        async def one(i):
            nonlocal refused
            async with places:
                ok, r, w = await connect(i, token(i))
            refused += not ok
            writers.append(w)
            tasks.append(asyncio.create_task(drain(r)))
        for device in range(devices):
            pauses.clear()
            cpu, rss = usage(p.pid)
            began = time.monotonic()
            await asyncio.gather(*(one(device * N + i) for i in range(N)))
            took = time.monotonic() - began
            cpu2, _ = usage(p.pid)
            pause = max(pauses, default=0)
            await asyncio.sleep(2)
            memory = f"{(usage(p.pid)[1] - rss) / N:.2f}" if device == 0 else "-"
            there = await metrics()
            assert there == N + 1 and not refused, f"{there} listeners, {refused} refused"
            print(f"| {what}{', the second device' if device else ''} | {N / took:,.0f} | {(cpu2 - cpu) / N * 1e6:.0f} | {memory} | {pause * 1000:.0f} |", flush=True)
    finally:
        for t in tasks:
            t.cancel()
        for w in writers:
            w.close()
        p.terminate()
        p.wait(15)


async def previews(token, public):
    """N previews that end together, and the pauses of who has a login there, and of who hears the message already."""
    length = 15
    mount = f'[[mount]]\npath = "/a"\nsource_password_env = "PW"\naccess = "private"\nauth = ["token"]\npreview = "{length}s"\non_denied = "/msg"\n[[mount]]\npath = "/msg"\nsource_password_env = "PW"\n'
    (WORK / "c.toml").write_text(f'[limits]\nmax_listeners = {2 * N + 10}\n[server]\ncontrol_socket = "{WORK}/s"\n[[listen]]\naddress = "127.0.0.1:{PORT}"\nroles = ["listeners", "sources", "metrics"]\n[defaults.mount]\nmax_listeners = {2 * N + 10}\n{mount}[listener_tokens]\naudience = "bench"\nmax_ttl = "1h"\n{public}\n')
    p = subprocess.Popen([BINARY, "run", "--config", WORK / "c.toml"], env={**os.environ, "PW": "a-long-source-password", "RUST_LOG": "warn"}, stdout=(WORK / "log").open("w"), stderr=subprocess.STDOUT)
    tasks, writers, pauses = [], [], {"/a": [], "/msg": []}
    try:
        await asyncio.sleep(1)
        for m in pauses:
            _, w = await asyncio.open_connection("127.0.0.1", PORT)
            w.write(f"PUT {m} HTTP/1.1\r\nHost: x\r\nContent-Type: audio/mpeg\r\nAuthorization: Basic ".encode() + base64.b64encode(b"source:a-long-source-password") + b"\r\n\r\n")
            tasks.append(asyncio.create_task(source(w)))
        await asyncio.sleep(3)
        for n, m in enumerate(pauses):
            ok, r, w = await connect(N + n, token if m == "/a" else None, m)
            assert ok, (WORK / "log").read_text()
            writers.append(w)
            tasks.append(asyncio.create_task(drain(r, pauses[m])))
        places = asyncio.Semaphore(AT_ONCE)
        ended = 0

        async def one(i):
            nonlocal ended
            async with places:
                ok, r, w = await connect(i, None)
            assert ok
            writers.append(w)
            await drain(r)
            ended += 1
        began = time.monotonic()
        tasks += [asyncio.create_task(one(i)) for i in range(N)]
        while await metrics() < N + 1:
            await asyncio.sleep(0.2)
            assert time.monotonic() - began < length - 3, "too slow to see them together"
        took = time.monotonic() - began
        [x.clear() for x in pauses.values()]
        await asyncio.sleep(length - 2 - took)
        quiet, (cpu, _) = {m: max(x) for m, x in pauses.items()}, usage(p.pid)
        [x.clear() for x in pauses.values()]
        seen = time.monotonic()
        await asyncio.sleep(took + 5)
        cpu2, _ = usage(p.pid)
        moved = await metrics("msg") - 1
        assert moved == N and not ended, f"{moved} moved, {ended} ended"
        ms = lambda x: f"{x * 1000:.0f}"
        print(f"\n{N} previews came within {took:.1f} s and were over as fast; all {moved} went on with the message. CPU {(cpu2 - cpu) / (time.monotonic() - seen) * 100:.0f}% of one core in those seconds. "
              f"Longest pause, ms: who has a login there {ms(max(pauses['/a']))} (before: {ms(quiet['/a'])}), who heard the message already {ms(max(pauses['/msg']))} (before: {ms(quiet['/msg'])}).")
    finally:
        for t in tasks:
            t.cancel()
        for w in writers:
            w.close()
        p.terminate()
        p.wait(15)


async def main():
    public = castomatrix("keygen", WORK / "k.pem")
    issue = lambda *more: castomatrix("token", "issue", "--key", WORK / "k.pem", "--audience", "bench", "--mounts", "/a", "--ttl", "1h", *more)
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        users = list(pool.map(lambda i: issue("--sub", f"user-{i:08}"), range(N + 1)))
        nameless = list(pool.map(lambda _: issue(), range(N + 1)))
    print("| Listeners | Connections/s | CPU, µs each | Memory, KiB each | Longest pause, ms |\n| --- | --- | --- | --- | --- |")
    await run("public", "", None, public)
    await run("token without `sub`: not counted", "", nameless, public)
    await run("token with `sub`: counted", "", users, public)
    await run("`max_streams = 1`", "max_streams = 1", users, public, devices=2)
    await previews(users[N], public)

soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
resource.setrlimit(resource.RLIMIT_NOFILE, (min(4 * N + 200, hard), hard))
asyncio.run(main())
subprocess.run(["rm", "-rf", WORK])

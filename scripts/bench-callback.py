#!/usr/bin/env python3
"""How fast listeners get in where a station's backend decides ([mount.callback]), and what they cost (docs/BENCHMARKS.md).

    scripts/bench-callback.py [castomatrix binary, target/release/castomatrix] [listeners, 2000] [first port, 8760]

For a public mount and for both forms, with a backend that takes 1 ms and one that takes 100 ms: connections per second, the
server's CPU time and memory for each listener, and the longest pause of somebody who already listens. About a minute. Everything
is on this machine, each listener with an address of its own.
"""
import asyncio, base64, itertools, os, pathlib, resource, subprocess, sys, tempfile, time

BINARY = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "target/release/castomatrix").resolve()
N = int(sys.argv[2]) if len(sys.argv) > 2 else 2000
PORT = int(sys.argv[3]) if len(sys.argv) > 3 else 8760
AT_ONCE = 250
WORK = pathlib.Path(tempfile.mkdtemp(prefix="bench-callback-"))
TICKS = os.sysconf("SC_CLK_TCK")
FRAME = bytes([255, 251, 0x90, 0]) + b"U" * 413


def backend(delay):
    asked = itertools.count()

    async def serve(r, w):
        try:
            while True:
                head = await r.readuntil(b"\r\n\r\n")
                await r.readexactly(int(head.lower().split(b"content-length: ")[1].split(b"\r")[0]))
                next(asked)
                await asyncio.sleep(delay)
                w.write(b'HTTP/1.1 200 OK\r\nicecast-auth-user: 1\r\nContent-Length: 14\r\n\r\n{"allow":true}')
        except (asyncio.IncompleteReadError, ConnectionError):
            w.close()
    return asyncio.start_server(serve, "127.0.0.1", PORT + 1, backlog=1024), asked


async def source(w):
    began = time.monotonic()
    for n in itertools.count(1):
        w.write(FRAME)
        await asyncio.sleep(max(0, began + n * 0.0261 - time.monotonic()))


async def connect(i):
    r, w = await asyncio.open_connection("127.0.0.1", PORT, local_addr=(f"127.{1 + i // 62500}.{i // 250 % 250}.{1 + i % 250}", 0), limit=4096)
    w.write(b"GET /a HTTP/1.1\r\nHost: localhost\r\nUser-Agent: bench\r\nAuthorization: Basic " + base64.b64encode(f"user{i}:a-password".encode()) + b"\r\n\r\n")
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


async def run(form, delay):
    server, asked = backend(delay)
    server = await server
    private = f'access = "private"\nauth = ["callback"]\n[mount.callback]\nformat = "{form}"\nurl = "http://127.0.0.1:{PORT + 1}/a"\n' if form else ""
    if form == "icecast":
        private += f'remove_url = "http://127.0.0.1:{PORT + 1}/b"\n'
    (WORK / "c.toml").write_text(f'[server]\ncontrol_socket = "{WORK}/s"\n[[listen]]\naddress = "127.0.0.1:{PORT}"\n[[mount]]\npath = "/a"\nsource_password_env = "PW"\n{private}')
    p = subprocess.Popen([BINARY, "run", "--config", WORK / "c.toml"], env={**os.environ, "PW": "a-long-source-password", "RUST_LOG": "warn"}, stdout=(WORK / "log").open("w"), stderr=subprocess.STDOUT)
    tasks, writers = [], []
    try:
        await asyncio.sleep(1)
        r, w = await asyncio.open_connection("127.0.0.1", PORT)
        w.write(b"PUT /a HTTP/1.1\r\nHost: x\r\nContent-Type: audio/mpeg\r\nAuthorization: Basic " + base64.b64encode(b"source:a-long-source-password") + b"\r\n\r\n")
        tasks.append(asyncio.create_task(source(w)))
        await asyncio.sleep(3)
        ok, first, keep = await connect(N)
        assert ok, "the first listener was not let in: " + (WORK / "log").read_text()
        writers.append(keep)
        await asyncio.sleep(1)
        pauses, places = [], asyncio.Semaphore(AT_ONCE)
        tasks.append(asyncio.create_task(drain(first, pauses)))
        await asyncio.sleep(1)
        pauses.clear()
        cpu, rss = usage(p.pid)
        refused = 0

        async def one(i):
            nonlocal refused
            async with places:
                ok, r, w = await connect(i)
            refused += not ok
            writers.append(w)
            tasks.append(asyncio.create_task(drain(r)))
        began = time.monotonic()
        await asyncio.gather(*(one(i) for i in range(N)))
        took = time.monotonic() - began
        cpu2, _ = usage(p.pid)
        pause = max(pauses, default=0)
        await asyncio.sleep(2)
        rss2 = usage(p.pid)[1]
        print(f"| {form or 'public'} | {f'{delay * 1000:.0f} ms' if form else '-'} | {N / took:,.0f} | {(cpu2 - cpu) / N * 1e6:.0f} | {(rss2 - rss) / N:.2f} | {pause * 1000:.0f} | {refused} |", flush=True)
        if form:
            assert next(asked) >= N
    finally:
        for t in tasks:
            t.cancel()
        for w in writers:
            w.close()
        p.terminate()
        p.wait(15)
        server.close()


async def main():
    print("| Form | Backend takes | Connections/s | CPU, µs each | Memory, KiB each | Longest pause, ms | Refused |\n| --- | --- | --- | --- | --- | --- | --- |")
    for form, delay in ((None, 0), ("json", 0.001), ("json", 0.1), ("icecast", 0.001), ("icecast", 0.1)):
        await run(form, delay)

need = 2 * N + 200
soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
if soft < need:
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(need, hard), hard))
asyncio.run(main())
subprocess.run(["rm", "-rf", WORK])

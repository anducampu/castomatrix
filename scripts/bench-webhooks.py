#!/usr/bin/env python3
"""What webhooks for listeners cost ([[webhook]], docs/BENCHMARKS.md).

    scripts/bench-webhooks.py [castomatrix binary, target/release/castomatrix] [listeners, 5000] [first port, 8770]

Without a webhook, with one, and with one whose website never answers: the listeners come, and half of them leave at once. The
server's CPU time and memory for it, the longest pause of somebody who goes on listening, and whether every event came. About a
minute. Everything is on this machine, each listener with an address of its own.
"""
import asyncio, base64, itertools, json, os, pathlib, resource, subprocess, sys, tempfile, time

BINARY = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "target/release/castomatrix").resolve()
N = int(sys.argv[2]) if len(sys.argv) > 2 else 5000
PORT = int(sys.argv[3]) if len(sys.argv) > 3 else 8770
AT_ONCE = 250
WORK = pathlib.Path(tempfile.mkdtemp(prefix="bench-webhooks-"))
TICKS = os.sysconf("SC_CLK_TCK")
FRAME = bytes([255, 251, 0x90, 0]) + b"U" * 413


def website(dead):
    got = {"requests": 0, "session_started": 0, "session_ended": 0}

    async def serve(r, w):
        try:
            while True:
                head = await r.readuntil(b"\r\n\r\n")
                body = await r.readexactly(int(head.split(b"Content-Length: ")[1].split(b"\r")[0]))
                got["requests"] += 1
                if dead:
                    await r.read()
                    return
                for event in json.loads(body)["events"]:
                    got[event["event"]] += 1
                w.write(b"HTTP/1.1 204 No Content\r\n\r\n")
        except (asyncio.IncompleteReadError, ConnectionError):
            w.close()
    return asyncio.start_server(serve, "127.0.0.1", PORT + 1, limit=1 << 21), got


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


async def run(mode):
    server, got = website(mode == "dead")
    server = await server
    hook = f'[[webhook]]\nname = "w"\nurl = "http://127.0.0.1:{PORT + 1}/"\nsecret_env = "HOOK"\nevents = ["session_started", "session_ended"]\nmounts = ["/a"]\n' if mode != "off" else ""
    (WORK / "c.toml").write_text(f'[server]\ncontrol_socket = "{WORK}/s"\n[limits]\nmax_listeners = {N + 100}\n[[listen]]\naddress = "127.0.0.1:{PORT}"\n[[mount]]\npath = "/a"\nsource_password_env = "PW"\n{hook}')
    p = subprocess.Popen([BINARY, "run", "--config", WORK / "c.toml"], env={**os.environ, "PW": "a-long-source-password", "HOOK": "x" * 32, "RUST_LOG": "error"}, stdout=(WORK / "log").open("w"), stderr=subprocess.STDOUT)
    tasks, writers = [], []
    try:
        await asyncio.sleep(1)
        r, w = await asyncio.open_connection("127.0.0.1", PORT)
        w.write(b"PUT /a HTTP/1.1\r\nHost: x\r\nContent-Type: audio/mpeg\r\nAuthorization: Basic " + base64.b64encode(b"source:a-long-source-password") + b"\r\n\r\n")
        tasks.append(asyncio.create_task(source(w)))
        await asyncio.sleep(2)
        ok, first, keep = await connect(N)
        assert ok, "the first listener was not let in: " + (WORK / "log").read_text()
        pauses, places = [], asyncio.Semaphore(AT_ONCE)
        tasks.append(asyncio.create_task(drain(first, pauses)))
        await asyncio.sleep(1)
        cpu, rss = usage(p.pid)

        async def one(i):
            async with places:
                ok, r, w = await connect(i)
            assert ok
            writers.append(w)
            tasks.append(asyncio.create_task(drain(r)))
        await asyncio.gather(*(one(i) for i in range(N)))
        cpu_in, _ = usage(p.pid)
        await asyncio.sleep(3)
        _, rss_in = usage(p.pid)
        pauses.clear()
        cpu, cpu_before = cpu_in - cpu, usage(p.pid)[0]
        for w in writers[: N // 2]:
            w.transport.abort()
        await asyncio.sleep(3)
        cpu_out = usage(p.pid)[0] - cpu_before
        if mode == "on":
            assert got["session_started"] == N + 1 and got["session_ended"] == N // 2, got
        print(f"| {mode} | {cpu / N * 1e6:.0f} | {(rss_in - rss) / N:.2f} | {cpu_out:.2f} | {max(pauses) * 1000:.0f} | {got['session_started'] + got['session_ended']} in {got['requests']} |", flush=True)
        keep.close()
    finally:
        for t in tasks:
            t.cancel()
        for w in writers:
            w.close()
        p.terminate()
        p.wait(20)
        server.close()


async def main():
    print("| Webhook | CPU to come, µs each | Memory, KiB each | CPU of 3 s with half leaving, s | Longest pause then, ms | Events |\n| --- | --- | --- | --- | --- | --- |")
    for mode in ("off", "on", "dead", "off", "on", "dead"):
        await run(mode)

need = 2 * N + 200
soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
if soft < need:
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(need, hard), hard))
asyncio.run(main())
subprocess.run(["rm", "-rf", WORK])

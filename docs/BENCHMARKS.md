# Benchmarks

What Castomatrix costs, measured during the development of v0.1 and v0.2. These are results of our own, on our own machines: use them to compare,
not as a promise for yours. The targets for 1.0 are in [`SPEC.md`](SPEC.md) ("Scaling and performance").

## Against Icecast 2.4.4

2026-12-24, loopback on one desktop PC, one MP3 mount at 128 kbit/s, default settings, 5,000 listeners. Icecast was observed over the network and
through `/proc` only. The CPU figures are from a run of their own, with both servers side by side.

| | Castomatrix | Icecast | Castomatrix, ICY titles | Icecast, ICY titles |
| --- | --- | --- | --- | --- |
| Server CPU, % of a core at a fixed 4.0 GHz | 13.2 | 16.3 | 13.5 | 18.0 |
| Memory (RSS) | 9.9 MiB | 25.0 MiB | 9.8 MiB | 25.5 MiB |
| Memory (PSS) | 7.7 MiB | 12.5 MiB | 7.7 MiB | 13.2 MiB |
| Memory per listener | 854 B | 1,674 B | 871 B | 1,803 B |
| Longest gap between two reads, p99 | 138 ms | 127 ms | 137 ms | 125 ms |

- **Icecast is ahead in the longest gap,** by about 5 ms at a fixed clock and 11 ms in this run.
- **The first audio** reached 99% of the listeners within 14 to 17 ms, against about 2 s from Icecast.
- **With the clock free** our CPU % at 5,000 listeners read higher than Icecast's (32.9 against 29.2), because the PC ran our server at a lower
  clock. In cycles it was 23% less.
- The static musl binaries, which the packages ship, take 1,036 B per listener.

## More cores

2026-12-24, loopback, 15,000 listeners on one mount (1.9 Gbit/s). Each listener thread has a core of its own; the clock was free, so compare these
only with each other.

| `server.workers` | Server CPU, % of a core | First audio, p99 | Longest gap, p99 |
| --- | --- | --- | --- |
| 1 | 62 | 3 ms | 180 ms |
| 2 | 66–71 | 4 ms | 182 ms |
| 4 | 108–112 | 5–6 ms | 167 ms |
| 8 | 111–115 | 9 ms | 188–203 ms |

The default is one per core, at most two. More pay off only when two are full.

## HTTPS

2026-12-27, loopback, 5,000 listeners, TLS 1.3 with an ECDSA P-256 certificate.

| | HTTP | HTTPS |
| --- | --- | --- |
| Server CPU, % of a core | 13.1 | 18.5 |
| Memory per listener | 865 B | 8,802 B |

- 5,000 HTTPS listeners connecting within 5 s made the longest gap of 1,000 others 2.6 ms longer.
- 2,000 connections that stalled in the TLS handshake were closed within 5 s and delayed nobody.

## Over a real network

2026-11-22, a server with 1 vCPU and 1 GiB, 37 ms away, older code than above. 400 MP3 listeners (53 Mbit/s) took 5.2% of its vCPU, all at full
rate. The link was the limit, not the server. Chunks of 200 or 400 ms saved CPU but made the gaps 280 ms to 1.4 s longer, so 100 ms stayed the default.

## Wrong logins

2026-12-28. Passwords are checked with Argon2id, which is slow on purpose. 2,000 listeners on one core, with 60 clients guessing passwords: the core
was full, and no listener was dropped, slow or skipped. The longest gap stayed at 121 ms.

## A backend that decides about listeners

2027-01-01, loopback, 2,000 listeners who connect as fast as they can, 250 at a time, each from an address of its own. Measured with a simple backend that waits 1 ms or 100 ms.

| `[mount.callback]` | Backend takes | New listeners per second | Server CPU for each | Memory for each |
| --- | --- | --- | --- | --- |
| none, a public mount | – | 8,166 | 40 µs | 2.4 KiB |
| JSON | 1 ms | 6,279 | 65 µs | 3.8 KiB |
| JSON | 100 ms | 303 | 395 µs | 3.7 KiB |
| Icecast's format | 1 ms | 4,646 | 75 µs | 4.4 KiB |
| Icecast's format | 100 ms | 304 | 435 µs | 4.4 KiB |

- **Who listened already** noticed nothing: the longest pause was 106 to 125 ms in all five, and audio goes out every 100 ms.
- **With 100 ms** the limit is the 32 questions at once. The CPU time there includes serving those who are in already, for 7 s instead of 0.3 s.
- **The memory** is that of the whole process, with what the allocator keeps after a rush, so it is higher than in the tables above.

## Limits of streams

2027-01-01, loopback, 5,000 users with signed tokens who connect as fast as they can, 250 at a time, each from an address of its own (`max_streams`, `docs/DEPLOY.md`, section 2). Two runs; the speeds differ by up to a third between them.

| Listeners | New listeners per second | Server CPU for each | Memory for each |
| --- | --- | --- | --- |
| a public mount | 7,100–7,400 | 46 µs | 1.6–1.7 KiB |
| a token without `sub`: not counted | 8,800–9,300 | 72–76 µs | 3.3–3.4 KiB |
| a token with `sub`: counted | 8,900–9,300 | 72–74 µs | 3.7–3.8 KiB |
| the same with `max_streams = 1` | 7,300–8,600 | 78–98 µs | 3.7–3.8 KiB |
| then a second device of each, and the first has to go | 3,700–4,900 | 210–262 µs | – |

- **Counting** costs 0.3 to 0.4 KiB for each listener and no CPU time that could be measured. Public mounts pay nothing.
- **Who listened already** noticed nothing: the longest pause was 115 to 121 ms, and 157 ms in the last row, where 5,000 streams start and 5,000 end within a second or so. Audio goes out every 100 ms.
- **The limit held:** after each run exactly one stream for each user was left.

**Previews that end together** (2027-01-01, the same setup, `preview` and `on_denied`): 5,000 listeners without a login came within 0.5 s, and 15 s later their time was up. All 5,000 went on with the message, on the same connection.
That took 15 to 16% of one core in those seconds, the sound for everybody included. Nobody noticed: the longest pause of a listener with a login was 107 and 113 ms (106 and 108 ms before), and of one who heard the message already 112 and 113 ms (116 and 118 ms before).

**Ending all streams of a user** (2027-01-02, two runs, everything on one machine, the state file in memory): 1,000 of 5,000 listeners with signed tokens were revoked one after the other, each by a request of its own. An answer took 2.1 ms on average and 66 ms at
most, and the last sound came at most 66 ms after the request. It cost 2.4 ms of CPU time each, as everybody on the mount looks again. Who stayed had no pause longer than 139 ms (123 ms before). Each user
who is remembered takes about 0.5 KiB of memory. A real disk adds the time that it takes to write.

## Session records and listening hours

2027-01-02, loopback, 5,000 listeners of a public mount, each with an address of its own (28 threads, MP3 at 128 kbit/s). Half of them are cut at the same moment. One run each way.

| | Off | Hours, songs and records on |
| --- | --- | --- |
| Memory for each listener | 1,061 B | 1,087 B |
| CPU while all listen, of one core | 32% | 33% |
| CPU in the 3 s after the cut, of one core | 18% | 19% |
| Longest pause of who stayed | 126 ms | 127 ms |
| Records, of 5,000 | – | 5,000 |

The differences in CPU time and pauses are within what two runs differ by anyway.

**Reading** a full directory (941 MB, 2.9 million records, in the page cache): the last 100 in 0.02 s, all of a user who isn't there in 2 s.

## Webhooks for listeners

2027-01-02, loopback, 5,000 listeners of a public mount, each with an address of its own. The website is told when each comes and leaves; or it takes the connection and never answers. Half of the listeners are cut at the same moment. Two runs each way.

| | No webhook | Webhook | Dead website |
| --- | --- | --- | --- |
| CPU for a listener to come | 40, 44 µs | 40, 40 µs | 50, 40 µs |
| Memory for each listener | 1.48, 1.53 KiB | 1.71, 1.66 KiB | 2.28, 2.13 KiB |
| CPU in the 3 s with the cut | 0.45, 0.48 s | 0.48, 0.49 s | 0.46, 0.47 s |
| Longest pause of who stayed | 106 ms | 106 ms | 106 ms |
| Events that arrived, of 7,501 | – | 7,501, in 51 and 55 requests | 0; they wait |

The differences in CPU time are within what two runs differ by anyway.

## Endurance

Every release runs for at least 24 hours on a 1 vCPU server with about 235 listeners. Some of them come and go; the source flaps, titles change,
encoders take over, the config is reloaded, and for some hours the network loses 1% of its packets.

| Run | Result |
| --- | --- |
| 72 h, before v0.1 | No restart. Heap level at 6.9 MiB after 32 h; CPU 2.4%; 1 TB sent |
| 24 h, v0.1.0 and v0.1.1 | Passed. Heap about 4.2 MiB; CPU 2.3–2.4% |
| 48 h, listener threads (v0.2) | Passed with one exception: listeners that stall on purpose were cut 4 times while packets were lost, as in v0.1.1 |
| 24 h, HTTPS (v0.2 preview) | No restart, CPU 3.5%. **One limit missed:** the heap rose too fast in the last six hours (limit 5 KiB an hour), at 5.2 MiB |
| 72 h, HTTPS (the same build) | Passed. The heap levels off at about 5.4 MiB: 0.4 KiB an hour in the last 24 hours; CPU 3.6%; 1.5 TB sent |

## Run them yourself

- `scripts/bench-listeners.sh 5000`: listeners on one mount (needs ffmpeg and `ss`).
- `scripts/bench-icecast-compare.sh`: the comparison with Icecast.
- `scripts/bench-cpu-fixed-clock.sh`: servers side by side at a fixed clock.
- `scripts/bench-tls-surge.sh`, `scripts/bench-tls-stalled.sh`: TLS handshakes. `scripts/bench-login-flood.sh`: wrong logins.
- `scripts/bench-callback.py`: a backend that decides about listeners. `scripts/bench-streams.py`: limits of streams, and previews that end together. `scripts/bench-revoke.py`: ending all streams of a user. `scripts/bench-webhooks.py`: webhooks for listeners.

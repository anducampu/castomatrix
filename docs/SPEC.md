# Castomatrix — Technical Specification

Version: draft. The current version is this file; what each release brings is in [`ROADMAP.md`](ROADMAP.md).

## Summary and goals

Castomatrix is a new open-source audio streaming server, written in Rust, for online radio in 2026–2027 and beyond. It speaks the Icecast wire protocol, so every existing encoder and player works with it unchanged. But it is not bound by Icecast's design or limitations: it is built to be much faster, to scale out, to be secure by default, and to be configurable down to each mount. It adds the parts Icecast never had: real metadata for every codec (MP3, AAC, Opus, Vorbis, FLAC), built-in transcoding, adaptive HLS, low-latency WebRTC, and a modern security and operations model.

Icecast compatibility is the floor, not the ceiling. Where Icecast behaves badly (for example, it silently refuses metadata on Opus and FLAC mounts), Castomatrix does the right thing while keeping the wire format clients expect.

Goals for 1.0:

- **Icecast-compatible on the wire.** Existing sources (BUTT, Traktor, Mixxx, Liquidsoap, ffmpeg, embedded encoders such as ESP32 boards) and listeners (browsers, car radios, smart speakers, TuneIn-style apps) work unchanged. Stations can also migrate from Icecast by changing a hostname.
- **Metadata for every codec, from the first release.** Now-playing works the same on MP3, AAC (LC, HE, HEv2), Opus, Vorbis and FLAC.
- **Much better performance** than Icecast per CPU core and per MB of memory, measured by a public benchmark.
- **Scales with the machine.** The same simple config runs on a 1-vCPU server and on a large multi-core server, and uses what the machine offers. Defaults follow the hardware (worker count from the cores), so nothing needs tuning to start, and more cores carry more listeners (decided 2026-11-23). Two listener threads cost about a tenth more CPU than one for the same listeners, four or eight about 1.8 times as much (measured 2026-12-24, see "Data path").
- **Easy scale-out to hundreds of thousands of listeners.** Add an edge with one command, nothing else to configure. Every feature, including metadata, premium auth and accounting, works the same on one node or a hundred (see "Scaling out"). HLS can additionally be offloaded to any CDN.
- **Secure by default.** Memory-safe code, hashed secrets, per-mount tokens, TLS with automatic certificates.
- **Metadata everywhere.** Now-playing data reaches every output format and codec, timed to what the listener actually hears.
- **Operable.** REST API, Prometheus metrics, hot-reloadable config, one static binary or a container image.
- **Configurable.** Every behaviour that matters to a station (buffers, burst, limits, metadata handling, charset, fallback, auth) can be set per mount, with sensible global defaults.
- **A Swiss Army knife for audio streaming.** Every combination of transport (HTTP, HTTPS, both), access (public, per-user premium, private), format and metadata channel is a configuration choice, not a fork or a plugin.
- **Linux first.** The supported platform is a Linux server (see "Platform"). Other platforms are not built or tested until there is demand.

Non-goals: video streaming, playout and automation (Liquidsoap and AzuraCast already do this well), and a hosted SaaS offering.

## Icecast pain points we address

Icecast 2.5.0 (released December 2025, seven years after 2.4.4) is stable and widely deployed, but its design dates from the early 2000s.

| Area | Icecast today | Castomatrix |
| --- | --- | --- |
| Delivery | One endless HTTP response per listener; not cacheable by CDNs; no adaptive bitrate | ICY plus HLS/LL-HLS (CDN-friendly, adaptive) plus WebRTC |
| Transcoding | None; needs Liquidsoap or FFmpeg alongside | Built-in pipeline: one input, many renditions |
| Metadata | ICY in-band only for MP3/AAC; `updinfo` is refused on Opus and FLAC mounts while still reporting success (observed, 2.4.4); browsers can't read ICY, so players poll `status-json.xsl` | One metadata model carried in every format, including Ogg chaining for Opus/Vorbis/FLAC, plus a push channel (SSE/WebSocket) |
| Text encoding | `updinfo` text is treated as Latin-1 unless `charset` is given; UTF-8 titles show as mojibake or HTML entities in status JSON (observed, 2.4.4) | UTF-8 end to end; Latin-1 only as an opt-in output transliteration for old radios |
| HTTP | Always answers `HTTP/1.0`; `HEAD` on a mount returns `400` (observed, 2.4.4) | Correct HTTP/1.1 on the streaming port, `HEAD` supported, HTTP/2 and HTTP/3 for HLS and the API |
| Security | Plaintext passwords in XML, shared source password, HTTP Basic admin, no roles, no 2FA, no rate limiting | Argon2id hashes, per-mount tokens, RBAC, 2FA, signed URLs, rate limits |
| TLS | OpenSSL, HTTP/1.1 only, cert changes need reload | rustls, HTTP/2 and HTTP/3, built-in ACME, hot cert reload |
| Scaling | Manual relays, no clustering | Origin/edge roles in one binary |
| Operations | XSLT admin pages, limited XML stats | REST API (OpenAPI), Prometheus metrics, structured logs |
| Code | C, history of memory-safety CVEs | Rust, fuzzed parsers |

## Architecture

One binary serves both roles. The origin ingests and encodes each rendition once. Edges and a CDN carry it to listeners.

```
 Sources                    Origin                                Delivery          Listeners
 ┌──────────────────┐      ┌───────────────────────────────┐
 │ Encoders         │──┐   │ Ingest and auth               │
 │ BUTT/Traktor/... │  │   │ tokens, fallback chain        │
 │ SOURCE / PUT     │  ├──▶│              │                │
 └──────────────────┘  │   │              ▼                │
 ┌──────────────────┐  │   │ Transcode (optional)          │
 │ Contribution     │──┤   │ one input → Opus / AAC / MP3  │
 │ SRT, WebRTC WHIP │  │   │              │                │      QUIC
 └──────────────────┘  │   │              ▼                │   ┌────────────┐
 ┌──────────────────┐  │   │ Ring buffer per rendition ────┼──▶│ Edge nodes │──▶ Radios,
 │ Icecast server   │──┘   │ encoded once, frames shared   │   │ ICY,WebRTC │    browsers,
 │ relay pull       │      │   ▲                 │         │   └────────────┘    mobile apps,
 └──────────────────┘      │   │                 ▼         │   ┌────────────┐    speakers
                           │ Metadata bus     HLS packager ┼──▶│ CDN (HLS)  │──▶
                           │ (with frames)    segments+ID3 │   └────────────┘
                           └───────────────────────────────┘
```

Sources publish to the origin, which checks auth and optionally transcodes. It writes every rendition once into a shared ring buffer, with metadata events riding alongside the frames. Edges pull frames and metadata over QUIC to serve ICY and WebRTC listeners, while HLS segments go out through any CDN. A small deployment (one station, a few hundred listeners) runs origin and edge in one process on one server.

Single-node performance comes first. One well-tuned node should fill a 10 Gbit/s NIC before origin/edge work starts. Most stations never need more than one node.

## Platform

Decision (2026-11-18): Castomatrix targets **Linux servers only** for now: x86_64 and aarch64, kernel 5.10 or newer, run under systemd or in a container. CI builds and tests on Linux only.

Linux-only means the design can rely on, and the docs can recommend:

- Per-socket options: `SO_SNDBUF`, `TCP_NOTSENT_LOWAT`, `TCP_NODELAY`, `TCP_USER_TIMEOUT`, `SO_REUSEPORT` (see "Data path").
- Kernel tuning: `net.ipv4.tcp_congestion_control = bbr` with `fq` qdisc (fewer stalls for mobile listeners), `fs.nr_open`, `net.core.somaxconn`. These are documented in a tuning guide, never changed by the server.
- systemd integration: `sd_notify` readiness and watchdog, socket activation (listening sockets survive a restart, so clients see no "connection refused"), a hardened unit (`DynamicUser`, `ProtectSystem=strict`, `NoNewPrivileges`, only `CAP_NET_BIND_SERVICE`, `LimitNOFILE`, `MemoryMax`).
- `SIGHUP` for config reload. No file-watch fallback is needed.
- Packaging: static musl binaries, a `.deb`, and a small OCI image.

The code stays on `std` and `tokio` abstractions where that costs nothing, so a port stays possible later. Linux-specific socket calls live in one module.

## Ingest

Every source lands on a mount, the unit of configuration, auth and fan-out. v1 accepts the protocols existing encoders already speak. Newer protocols follow in later releases.

| Protocol | Clients | Release |
| --- | --- | --- |
| Icecast `SOURCE` (HTTP/1.0 style; deprecated by Icecast 2.5 but still sent by many encoders) | Older encoders, BUTT, Traktor | v0.1 |
| HTTP `PUT`, chunked or raw body until close, with or without `Expect: 100-continue` | Liquidsoap, FFmpeg, Mixxx, libshout 2.4+, embedded encoders (ESP32) | v0.1 |
| Relay pull from an Icecast or Castomatrix URL | Side-by-side migration, edges | v0.2 |
| SRT (caller and listener) | Remote contribution over lossy links | v0.6 |
| WebRTC WHIP | Browser-based studio, guests | v0.6 |

Ingest rules:

- Formats accepted as-is: MP3, AAC (ADTS: LC, HE-AAC, HE-AACv2), Ogg Opus, Ogg Vorbis, Ogg FLAC and native FLAC (`audio/flac`). For native FLAC the `fLaC` marker and `STREAMINFO` block are captured and sent to every new listener first, like Ogg header pages. Codec and parameters are detected from the stream, not trusted from headers. A stream that matches none of these is rejected unless the mount sets `allow_unknown_format`. Then it is relayed as opaque bytes, without burst alignment or metadata.
- Some MP3 encoders send an ID3v2 tag at the start of the stream. It is parsed for metadata and kept out of the ring buffer, so a listener joining mid-stream never gets a stray tag. MP3 Xing/Info frames are treated the same way.
- HE-AAC (v1/v2) signals SBR/PS implicitly, so ADTS headers report half the real sample rate. Stats show the effective rate when it can be inferred.
- **Fallback chain per mount.** If the live source drops, listeners move to a fallback mount or file (files: v0.4) without disconnecting. When live returns they move back, with a short crossfade if transcoding is on.
- **Source takeover** (`takeover`, per mount). A new source replaces the one on air, and listeners stay connected: `false` (default) never, `true` if its priority is the same or higher, `"higher"` only if it is higher. The priority (1 to 100, default 50) belongs to the access token; a source password counts as 50. With `true`, two encoders of the same priority that reconnect by themselves go on replacing each other; `"higher"` can't do that. A refused source gets `403` and may try again as often as it likes. A source may always replace **its own** connection (the same token) once nothing has arrived on that for 3 s, so a DJ whose network broke needn't wait for the idle timeout.
- **Relay pull** (`[mount.relay]`). The mount's stream comes from another server's mount over HTTP or HTTPS, and goes through the same path as an encoder's. ICY titles become metadata events with origin `inband`. After a break the mount stays on air for `reconnect_grace` (10 s) while the relay reconnects (1 s, doubling to 30 s, for ever). An encoder that publishes to the mount replaces the relay, whatever `takeover` says, and gives the mount back when it leaves. `on_demand` connects only while somebody listens. Redirects: at most three, never from HTTPS to HTTP, never from the internet into a private network, and the login goes only to the configured server.
- Every source connection has a bounded buffer and an idle timeout, so a stalled encoder can't pin memory. One that goes on sending but no audio (`source_no_audio_timeout`, 60 s) is disconnected too, so its listeners get the fallback.

## Delivery outputs

Each mount can publish several renditions (codec × bitrate). Each rendition is served over up to three transports, and the listener's client picks the transport.

| Transport | Best for | Latency (typical) | Scales via |
| --- | --- | --- | --- |
| ICY / HTTP progressive | Hardware radios, legacy apps, VLC, `<audio>` tags | 2–10 s (burst buffer) | More edge nodes |
| HLS and LL-HLS (fMP4 or TS segments) | Browsers, mobile apps, smart speakers, mobile networks | 6–30 s; 2–5 s with LL-HLS | Any HTTP CDN |
| WebRTC WHEP | Live call-ins, interactive shows | under 1 s | Edge nodes (no CDN) |

Delivery rules:

- **ICY compatibility.** It honours `Icy-MetaData: 1`, sends `icy-name`, `icy-genre`, `icy-br`, `icy-url` and `icy-metaint`, and offers a configurable burst-on-connect for fast start.
- **Slow clients never block the mount.** A listener that falls behind the ring buffer skips forward to the newest frame boundary. If it lags repeatedly, it is disconnected.
- **HLS.** Adaptive master playlists group renditions by codec. Segments are immutable and cacheable, and only playlists are short-lived.
- **Stable URLs.** A mount is reachable at `/live` (ICY), `/live.m3u8` (HLS) and `/live/whep` (WebRTC). Players can switch transports without new configuration.
- **Browser reality.** Chromium and Firefox play Ogg Opus. Safari added Ogg Opus/Vorbis in 18.4 but still has open bugs (WebKit bug 293310, wrong media time for Ogg Opus, unchanged in Safari 26.1). A station that wants every browser needs an AAC or MP3 rendition (or HLS) next to Opus. The bundled player picks a rendition per browser.

**Latency.** On ICY, delay = encoder buffer + server burst + kernel socket buffer + any proxy + player buffer. The server controls only the second and third, and makes both explicit:

- `burst` is a duration (for example `"2s"`), converted to bytes from the detected bitrate and aligned to a frame boundary. A bigger burst starts playback faster but puts the listener further behind live.
- The kernel send buffer is kept small (see "Data path"), so audio waits in the shared ring, not in a per-listener kernel queue that adds hidden latency.
- `latency_profile = "standard" | "low"` per mount sets defaults for burst, chunk size and socket buffers. `low` aims at under 1 s server-added delay on a LAN, for talkback and monitoring mounts.
- Every listener's distance from live (head minus cursor, in milliseconds) is exported as a histogram metric, so latency is measured, not guessed.

## Metadata

All metadata flows through one internal model and is written into each output in that format's native way. Opus, Vorbis and FLAC get real metadata, not just MP3 and AAC.

**Canonical model.** One event per change, per mount:

- `title`, `artist`, `album`, `artwork` (URL, or a small embedded image), `duration` (optional)
- free-form `tags` (key → UTF-8 value), for example `ISRC`, `DJ`, `SHOW`
- `seq`, a monotonically increasing number, and `media_time`, the stream position the change applies to

**Where metadata comes from**, in priority order, configurable per mount:

1. The metadata API, `POST /api/v1/mounts/{mount}/metadata` (below). This is the recommended way for playout software, scripts and embedded encoders.
2. Icecast-compatible `GET /admin/metadata?mode=updinfo&mount=…&song=…`, as sent today by BUTT, Traktor, Mixxx and RadioDJ.
3. In-band comments from the source: Ogg `OpusTags` or `VorbisComment` on a new chain, or ID3 in MP3. (Icecast 2.4.4 does not surface in-band `OpusTags` titles; observed.)

`updinfo` works on every mount whatever the codec, decodes `song` as UTF-8 by default (a `charset` parameter is honoured), and reports failure honestly. Because it carries a password in a GET request, the `pass` query parameter and the `Authorization` header are always redacted in logs, and `updinfo` can be switched off per mount (`allow_updinfo = false`). It is refused (`403`) when a browser says that a page of another origin sent it (`Sec-Fetch-Site`, `Origin`, `Referer`): the browser would add the login it has for the server by itself. Over plain HTTP browsers may say nothing; a browser (`Mozilla/` and `Accept-Language`) is then refused, also when the address was typed by hand.

### Sending metadata: the metadata API (v0.1)

One small JSON endpoint, easy to call from any language, `curl` or an ESP32:

```
POST /api/v1/mounts/live/metadata
Authorization: Bearer <token>
Content-Type: application/json

{"title": "Song", "artist": "Artist", "album": "Album",
 "artwork_url": "https://cdn.example.com/cover.jpg",
 "duration_ms": 215000, "tags": {"DJ": "Ana", "ISRC": "…"}, "delay_ms": 0}
```

- Every field is optional, but at least one of `title`, `artist` or `stream_title` must be present. `stream_title` sets the ICY `Artist - Title` text directly, for sources that only have one string.
- **Credentials.** v0.1 accepts the mount's source password, or a separate `metadata_password_env` (write metadata only, cannot publish audio), sent as a Bearer token or Basic auth. From v0.3 also an access token with the role `metadata` on named mounts, so playout software never holds a credential that can publish or hijack audio.
- **Strict input.** The body is capped at 16 KiB and must match the schema. Unknown fields are rejected and types are checked. Text is sanitised (control characters, per-field length caps). `artwork_url` must be `https:` (or a relative path on the same server), and the server never fetches it, so it can't be used for server-side requests to internal addresses. Auth failures count towards the per-IP lockout. The per-mount rate limit applies.
- **Scheduling.** `delay_ms` (0–60,000) applies the change that many milliseconds of stream time after the current head. Playout software that knows its encoder delay can line a title change up with the real start of a track.
- **Honest answers.** `200` with `{"seq": 42, "media_time_ms": 8123400}`, or `4xx` with `{"error": "rate_limited" | "invalid_field" | "no_source" | …, "detail": "…"}`.
- **`PATCH`** (v0.3) changes only the fields it has, as a JSON merge patch (RFC 7396), of the current title, whoever set it. It doesn't take over: titles in the stream go on, and a scheduled title still
  comes, so it has no `delay_ms`. A changed `title` or `artist` removes a `stream_title` that isn't given. **`DELETE`** (v0.3) clears the title, also a scheduled one. Both take `If-Match` with the `seq` of the title that
  is meant, else `412 changed`. Same logins and rate limit as `POST`. A change is an event with a new `seq`; one that changes nothing isn't. An Ogg stream gets a new chain only if title, artist, album or tags changed.
- Outgoing webhooks (below).

### Receiving metadata: one JSON format everywhere

Every out-of-band channel carries the same versioned object, so a client parses one format whatever the codec or transport:

```json
{"v": 1, "mount": "/live", "seq": 42, "media_time_ms": 8123400,
 "at": "2026-11-18T10:15:02Z", "stream_title": "Artist - Song",
 "title": "Song", "artist": "Artist", "album": "Album",
 "artwork_url": "https://cdn.example.com/cover.jpg", "duration_ms": 215000,
 "tags": {"DJ": "Ana"}, "origin": "api"}
```

- `v` is the schema version. New fields may be added within v1. Removing or changing a field means v2, offered side by side (`?v=2`). The schema is published as JSON Schema in the repository.
- `seq` increases with every change. A client that sees a gap knows it missed an event and can fetch the snapshot. It goes on across restarts: a mount counts from the time it was created (Unix milliseconds), so an `ETag` or `Last-Event-ID` kept from before never matches a newer title.
- `media_time_ms` is the position in the mount's stream where the change takes effect (see "Timing"). `at` is the server's wall-clock time when it was accepted. `origin` is `api`, `updinfo`, `inband` or `server`.
- A title belongs to its source session. When the session ends, the mount sends an event with no title fields and `origin: "server"`, so the next source doesn't start with the old programme's title. A title sent while no source is connected is refused (`updinfo`: `400`, as observed on Icecast 2.4.4; the metadata API: `409 no_source`), so the sender knows to send it again. A connected source is enough, before its first audio. In a takeover, titles sent after the new source asked for the mount are the new source's and stay.
- Empty fields are left out, never sent as `""` or `null`.

| Channel | URL | Use | Release |
| --- | --- | --- | --- |
| Server-Sent Events | `/live/metadata` | Browsers and apps. The current event is sent on connect. `id:` = `seq`, so a reconnecting client sends `Last-Event-ID` and gets what it missed from the history. Keepalive comment every 15 s | v0.1 |
| Snapshot | `/live/metadata.json` | Polling clients, ESP32 radios, widgets. `ETag` = `seq`, so an unchanged poll costs a `304`. `Cache-Control: max-age=1` lets a CDN absorb polls | v0.1 |
| Status JSON | `/status-json.xsl` and `/api/v1/mounts` | The same object per mount | v0.1 / v0.3 |
| WebSocket | `/live/metadata/ws` | Clients that already use WebSockets | v0.4 |
| Outgoing webhooks | `[[webhook]]`, for the mounts it names | Websites, bots, scrobblers, royalty logs. Titles, on and off air, listeners who come and leave ([`schema/webhook-v1.json`](schema/webhook-v1.json)). Each request is signed with HMAC-SHA256 over the time and body (`Castomatrix-Signature` header), so an old one can be told. Sent at least once and in order, again with growing waits, from a bounded queue in memory; what is lost is counted and said | v0.3 |

Hardware radios and plain players that never read JSON still get the title inside the audio. That means ICY for MP3, AAC and HE-AAC, and a new Ogg chain for Opus, Vorbis and Ogg FLAC. Native FLAC (`audio/flac`, not in Ogg) has no way to update metadata mid-stream, so its titles reach clients only through the JSON channels.

**Cross-origin access.** Public mounts send `Access-Control-Allow-Origin: *` on the JSON channels by default, so any website can show now-playing. A mount can restrict this to a list of origins (`cors_origins`). Private mounts (see "Listener authentication") never use `*`.

**How each output carries it:**

| Output | Codec | Carriage |
| --- | --- | --- |
| ICY | MP3, AAC (LC, HE, HEv2) | `StreamTitle='Artist - Title';StreamUrl='…';` every `icy-metaint` bytes |
| Ogg over HTTP | Opus | New chained logical stream: `OpusHead` + `OpusTags` (TITLE, ARTIST, ALBUM, METADATA_BLOCK_PICTURE) |
| Ogg over HTTP | Vorbis, FLAC | Same chaining, with `VorbisComment` |
| HLS (fMP4 / TS) | Opus, AAC, MP3, FLAC | Timed ID3 (`emsg` in fMP4, ID3 PES in TS), aligned to the segment timestamp |
| WebRTC | Opus | Data-channel JSON message, timed against RTP |
| JSON channels | Any, including native FLAC | SSE, snapshot, WebSocket and webhooks, one format (above) |

**Opus specifics.**

- For Ogg Opus there is no in-band field to update mid-stream. A change means starting a new Ogg chain (a new serial number with fresh `OpusHead` and `OpusTags`), cut on a packet boundary. The encoder's pre-skip and granule position restart cleanly, so playback is gapless.
- This works on **pass-through** streams too (v0.1): the server demuxes the source's Ogg pages into packets, and on a metadata change re-muxes the following packets into a new chain with the stored codec header and fresh comments. The same applies to Vorbis and FLAC. Icecast does this only for Vorbis (observed, 2.4.4). FLAC pages longer than 250 ms are cut into short ones, as VLC loses the sound at a new chain otherwise (`docs/COMPATIBILITY.md`, note 14).
- Every new Ogg listener first receives the current chain's header pages (`OpusHead`/`OpusTags`, the three Vorbis headers, or the FLAC mapping header and `STREAMINFO`), and receives them again after a slow-client skip. Without them a listener joining mid-stream can't decode anything.
- Chaining is a per-mount switch (`ogg_chain_on_metadata`). Some players handle chained Ogg poorly, so operators can turn it off and rely on the push channel. Before 1.0 we publish a compatibility table from real tests (Firefox, Chromium, Safari, VLC, ffplay, common hardware radios).
- Cover art in `METADATA_BLOCK_PICTURE` is optional and capped (default 64 KB). Base64 images in every chain waste bandwidth, so the default is an artwork URL on the push channel.
- When transcoding, metadata from any input codec (for example ICY from an MP3 source) is re-emitted natively on Opus outputs, and the reverse.

**Timing.** A title should change when the listener *hears* the new song, not when the server receives it. The gap is 2–10 s on ICY and 5–30 s on HLS. The server knows the stream position of every event, but not where each player is, so it tells the player where it started:

- Every ICY/Ogg listener response carries `Castomatrix-Start-Time: <media_time_ms>`, the stream position of the first byte sent (burst included), and `Castomatrix-Session: <id>`.
- A player that reads headers (`fetch`, apps) computes `heard = start_time + playback_position` and shows each event once `heard ≥ media_time_ms`.
- An `<audio>` element can't read response headers. The bundled player therefore adds `?session=<random id>` to both the stream URL and the SSE URL. The SSE channel then sends a `sync` event with that session's start time first. Session IDs are random, short-lived and give access to nothing.
- The start time holds on the mount the listener asked for, whose clock its events use. A listener that starts on a fallback gets no `Castomatrix-Start-Time` and no `sync`, and its player shows events as they arrive. After a later fallback move or a slow-listener skip the start time no longer matches the audio (a re-sync event is left for later).
- HLS (v0.5) uses the segment timestamps; WebRTC uses RTP time.
- Clients that don't care about timing just show events as they arrive.

**Safety and limits.**

- Everything is UTF-8 internally. ICY output can transliterate to Latin-1 per mount for old radios.
- Values are stripped of control characters. Apostrophes in `StreamTitle` pass through unchanged, as Icecast sends them (observed); only a `';` sequence inside a value, which would end the field early, is neutralised.
- ICY blocks are capped at 4080 bytes, the maximum the length byte allows. The text is always followed by at least one NUL byte (observed, Icecast 2.4.4), so the text limit is 4079 bytes. An oversized title is truncated inside its quotes so the framing survives.
- ICY in-band metadata is only interleaved into MP3 and AAC streams. Ogg streams never get `icy-metaint` (observed, Icecast 2.4.4); their metadata travels as Ogg chains and on the push channel.
- Updates are rate-limited per mount (default 1 per second).
- **Titles are untrusted text.** JSON is produced by a serialiser, never by string concatenation. The status page escapes all text, and the bundled player inserts it only as text (`textContent`), never as HTML. Song titles have been a cross-site-scripting vector in Icecast status pages.
- SSE and WebSocket connections are limited per IP and per mount, and count towards `max_listeners`-style global limits.
- On private mounts the JSON channels need the same credential as the stream (see "Listener authentication"), so now-playing can't leak from a premium stream.

**History.** The last 50 events per mount are available at `/api/v1/mounts/{id}/history`. SSE clients that reconnect with `Last-Event-ID` receive the events they missed.

## Icecast compatibility and migration

A station can move from Icecast to Castomatrix by changing a hostname, without touching encoders or players.

| Icecast surface | Castomatrix behaviour | Release |
| --- | --- | --- |
| `SOURCE` / `PUT` on a mount path, Basic auth `source:<password>` | Accepted as-is, with the same `100 Continue` / `200` / `401` / `403` replies. v0.1: the password comes from an environment variable. v0.2: or an Argon2id hash in a secrets file; v0.3: a per-mount token | v0.1 to v0.3 |
| ICY response headers and `icy-metaint` metadata | Same wire format | v0.1 |
| `/admin/metadata?mode=updinfo` | Same parameters and auth, but accepted on **every** codec, UTF-8 by default, and failures are reported as failures | v0.1 |
| `/status-json.xsl` | Same JSON shape, generated natively, not by XSLT: no `source` key with 0 sources, an object with 1, an array with 2 or more (observed, 2.4.4). Text is always valid UTF-8 | v0.1 |
| `HEAD /<mount>` | Same headers as `GET`, no body (Icecast 2.4.4 answers `400`) | v0.1 |
| `/admin/stats`, `listmounts`, `listclients`, `killclient`, `killsource`, `moveclients` (XML) | Same elements as 2.4.4, for the admin password or an access token, not for source passwords. `moveclients` reports how many were moved | v0.3 |
| `<fallback-mount>`, `<fallback-override>` | Mapped to the fallback chain | v0.1 |
| `<relay>` | Mapped to relay pull | v0.2 |
| `<master-server>` | The import reports it (`--relay-from` with named mounts replaces it); the edge role | v0.5 |
| URL listener auth (`listener_add`, `listener_remove`) | Same POST fields to the same backend | v0.3 |
| YP directory submission | Supported, off by default | v0.4 |

The XSL web pages and the XSLT templating engine are not reproduced. A modern admin UI replaces them.

**Catching up (decided 2026-11-23).** Everything Icecast 2.4.4 does that Castomatrix v0.1 doesn't is closed by v0.5 at the latest:

| Icecast has | Castomatrix | Release |
| --- | --- | --- |
| Less CPU and memory per listener (measured, `docs/BENCHMARKS.md` 2026-11-23) | Listener shards, remaining per-listener memory | v0.2 |
| Built-in TLS | `tls = on/auto`, ACME | v0.2 |
| Relays, master/slave | Relay pull, edge role | v0.2 |
| Listener authentication | Tokens, keys, URL auth backend, Basic | v0.3 |
| Admin endpoints (`stats`, `listclients`, `killsource`, `killclient`, `moveclients`) | The same endpoints plus the REST API | v0.3 |
| Its config file | `castomatrix import icecast.xml` | v0.2 |
| YP directory listing | Off by default | v0.4 |
| A file as fallback, intro files | File sources | v0.4 |
| Serving static files (`webroot`) | Files under a configured directory | v0.4 |
| Admin web pages with actions | Admin UI with control (kick, move listeners, metadata editor) | v0.5 |

Not caught up on purpose: Windows and macOS builds ("Platform": Linux only until there is demand), and XSLT templates (replaced by the status page, the API and the admin UI).

**Migration path:**

1. Run `castomatrix import icecast.xml`. It writes `castomatrix.toml`, hashes the passwords, and lists anything it couldn't map. Mounts with a listener login are left out until v0.3; mounts that the file doesn't name come from `--mount` or `--status`.
2. Start Castomatrix in relay mode (`import --relay-from`), pulling each mount from the running Icecast. Compare streams, metadata and stats side by side.
3. Try one encoder on Castomatrix directly. Then move the listeners, by switching DNS, the reverse proxy or the port, and the encoders last: relays go one way, so a listener still on Icecast loses a mount whose encoder has moved. Step by step: `docs/MIGRATION.md`.
4. Turn on new features per mount (TLS via ACME, tokens, HLS, Opus renditions), then retire Icecast.

The import tool and relay mode are tested against Icecast 2.4.4 and 2.5.0, including real-world multi-mount configs.

Observed Icecast behaviour is recorded as fixtures in `tests/fixtures/observed/icecast-<version>/`, each with a README listing date, setup and findings. `scripts/reference-icecast.sh` runs a reference server with a throwaway config for this.

## Security model

The defaults are safe. An operator has to opt out of security, never opt in.

**Identity and access**

- **Roles (RBAC):** `admin` (everything), `operator` (see and end sources and listeners, set titles), `source` (publish to named mounts and set their titles), `metadata` (only set the titles of named mounts), `viewer` (read stats), `keys` (manage the listen keys of its own mounts, and nothing else: for a platform's website; of other mounts' keys it learns nothing, not even that they exist). A role is bound to a user or to an API token.
- **Per-mount, per-DJ source tokens.** Each can be revoked and given an expiry. One leaked token no longer exposes every mount. Revoking one ends its source at once; an expired one starts nothing new, but a show on air goes on. Each has a priority for takeovers, which can be changed at any time.
- **Form:** `cmxt_<ID>_<secret>`, 160 random bits, stored as SHA-256 (there is nothing to guess, so no slow hash). The ID is public and appears in logs.
- **Control socket.** `castomatrix token` manages them on the server's own machine, through a Unix socket that answers only root and the server's user. So there is no default admin password.
- **A state file that can't be used** never takes the server off air: passwords from the config work, tokens are refused, `/readyz` fails. It is never replaced by an empty one.
- The secrets file holds passwords only as Argon2id hashes; tokens are stored only as hashes. A password can also come from an environment variable, plain or hashed. Never in the main config.
- Hashes are checked off the streaming threads, one at a time, with a bounded queue.
- Admin UI: session cookies (`Secure`, `HttpOnly`, `SameSite=Strict`), TOTP and WebAuthn 2FA, login rate limiting.
- **Private or paid streams:** see "Listener authentication and premium streams".
- **Audit log.** Records every admin action, token use, refused login and source connect/disconnect, apart from the server's log (`schema/audit-v1.json`):
  - JSON lines in `<state_dir>/audit/`, a file per day (UTC), mode 0600; kept for `audit.keep_days` (90) and up to `audit.max_size` (100 MB). On wherever there is a state directory.
  - Never passwords, tokens or sent user names. Addresses in full, as networks, or not at all (`audit.addresses`).
  - What can come often is counted: uses of a token per hour, refused logins per minute and at most 100 lines of them, 2,000 a day. One holder has at most 30 lines of a kind per mount and hour, then a count. So nobody but an admin can fill the log and push out older lines.
  - A bounded queue to one writing thread: a full or hanging disk never holds up a source, a listener or a change. Lost lines are counted, and the log says so itself.
  - Only admins read it, and nobody can delete lines before their time. It is no proof against root on the same machine.

**Transport**

- rustls only, TLS 1.2 and 1.3, modern cipher suites. Full options under "Network listeners, HTTP and HTTPS".

**Already in v0.1** (the server faces the Internet from the first release; guessing source passwords is a common attack on public Icecast servers):

- Password checks in constant time, and a per-IP lockout after repeated auth failures on source and admin endpoints.
- Startup refuses passwords shorter than 12 characters or well-known defaults such as `hackme`, unless the operator explicitly overrides this.
- Separate listeners per role (`[[listen]]` with `roles`), so sources and admin can be bound to a private address or limited to CIDRs.
- Secrets in URLs (`pass=`, `token=`, `key=`) and `Authorization` headers are redacted in every log line.

**Abuse resistance**

- **Limits per IP and globally:** connections, new connections per second, listeners per mount.
  - One IP: 500 open connections (`max_connections_per_ip`); once it has opened that many, 50 a second (`max_new_connections_per_ip`). IPv6 per `/64`, and four times that per `/48`.
  - Counted apart on `[[listen]]` blocks without the `listeners` role. Not counted: loopback, Unix sockets, `no_ip_limits`, trusted proxies (their clients are).
  - Beyond that, a direct connection is closed before TLS, without an answer; a trusted proxy's client gets `429`. Neither is logged one by one.
  - Everybody together: `max_new_connections` per second (off by default) makes connections wait in the kernel's queue, and refuses none.
- Slowloris protection: header and first-byte timeouts.
- Bounded per-connection buffers. A `max_listeners` cap stops overload before the network saturates.
- **Address lists (CIDR).** `limits.deny_cidrs` and `deny_cidrs_file` for every port, for new connections. `allow_cidrs` and `deny_cidrs` per mount, for its listeners, metadata channels
  and history: deny wins, `403`, and the mount that was asked for counts. The status page and `/status-json.xsl` leave it out for the others. GeoIP rules later.

## Listener authentication and premium streams

A mount is `access = "public"` (default) or `access = "private"`. A private mount needs a credential for the stream **and** for its metadata channels. The goal is that a platform selling premium streams can add per-user access in an afternoon, without weakening security, and that it works on every client: browsers, apps, VLC, smart speakers and hardware radios that only accept a URL.

### Credential methods

A private mount lists one or more methods, tried in order (`auth = ["token", "key"]`):

| Method | Best for | How it works | Release |
| --- | --- | --- | --- |
| `token`: signed listener tokens | Web and app platforms, per-user premium access | The platform's backend signs a short JWT with its **private** Ed25519 key. Castomatrix holds only the **public** key, so a leaked server config can't mint tokens. No call to the platform per listener; it scales and works on edges | v0.3 |
| `key`: personal listen keys | Devices that need a permanent URL (hardware radios, smart speakers, car and podcast apps) | A random key (`cmxk_…`) per user and device, created through the API or on the server, stored only as a SHA-256 hash, revocable at any time. See "Personal listen keys" | v0.3 |
| `callback`: auth backend | Platforms that want to decide every connection themselves | Castomatrix POSTs `{mount, channel, credential, query, ip, user_agent, session}` to the platform. The answer is allow or deny, plus `sub`, limits and how long to cache the decision. The Icecast `listener_add`/`listener_remove` form format is also supported. See "Auth backend" | v0.3 |
| `basic`: user and password | Small private streams (staff, family, studio monitor) | HTTP Basic against Argon2id hashes in the secrets file | v0.3 |
| `mtls`: client certificates | Business-to-business feeds, studio links, relays | The TLS client certificate is checked against a CA and the allowed subjects | v0.4 |

### Signed listener tokens

The token is a JWT, because every language has a library for it. Its pitfalls are closed off:

- **Algorithms are pinned per key** (`EdDSA`, or `ES256` for platforms without Ed25519). `none` and HMAC algorithms are rejected, so algorithm-confusion attacks don't work. `kid` is required and selects the key. Several keys can be active at once for rotation, and a JWKS URL can be configured later (v0.4).
- **Claims:**

  | Claim | Meaning |
  | --- | --- |
  | `aud` (required) | Must match this server's `listener_tokens.audience`, so a token for another service or station is useless here |
  | `exp` (required) | Must be no more than `max_token_ttl` ahead (`max_ttl`, default 15 min, at most 7 days). Clocks may differ by a minute, here and for `nbf` |
  | `sub` | The platform's opaque user ID; Castomatrix never needs names or emails |
  | `mounts` (required without a `tier`) | A mount path, everything below one (`/premium/*`), or a list |
  | `tier` | The platform's plan, which `[[tier]]` in the config maps to mounts. Besides `mounts`, or instead. An unknown one opens nothing |
  | `max_streams` | Concurrent streams allowed for this `sub`, 1 to 1000. Refused without a `sub` |
  | `session_ttl` | Maximum listening time for this connection, in seconds. Its end is at most two seconds late |
  | `ip` / `cidr` | Optional binding to the listener's address |
  | `jti` | Token ID, for revocation |
  | `iat` | When it was signed, for revocation by `sub`. Not in the future, and `exp` no more than `max_ttl` after it, but for the minute |

  A claim in this table that can't be enforced refuses the token. Others are ignored.
- **A key can be for some mounts only** (`mounts` in `[[listener_tokens.key]]`), so that two stations on one server can't sign for each other.

- **Checked at connect.** Streams last hours, so a token only needs to be valid when the connection starts. A mount can set `enforce_expiry = true`: the server then ends sound and titles at `exp` (plus the minute by which clocks may differ), for pay-per-event access. A listen key's expiry is enforced the same way, at the date it has then: one that was renewed plays on. `session_ttl` always ends the connection. Players reconnect with a fresh token.
- **Where the token goes:**
  - `Authorization: Bearer` for apps.
  - `?token=` in the URL for `<audio>`, VLC and radios.
  - A cookie set by `POST /auth/session`, which exchanges a token for an `HttpOnly; Secure; SameSite` cookie. This keeps tokens out of browser history. The cookie is the token itself and ends with it: no session store, and every edge understands it.
  - The first of these that is there counts: the address, the header, the cookie. A cookie that isn't good is the same as none.
- **Tooling for platforms:** `castomatrix keygen` writes the key pair. `castomatrix token issue --sub u123 --mounts /premium --ttl 15m` makes test tokens. `examples/signing` has short examples for Node, Python, PHP and Go with standard JWT libraries; CI runs them against the server.

Typical flow: the user logs in on the platform → the platform's backend signs a token → the player opens `https://stream.example.com/premium?token=…`.

### Personal listen keys

- **Form:** `cmxk_<ID>_<secret>`, 46 characters, 160 random bits, like access tokens: people type these into radios, and 160 bits can't be guessed either. The ID is public and appears in logs.
- **What a key has:** a name (the device), `sub` (the same opaque user ID as in signed tokens), the mounts it opens (paths, or `/premium/*`), and optionally an expiry and a limit of streams for this key. At most 100,000 per server.
- **Where it goes:** `?key=` in the address, `Authorization: Bearer`, or the password of a login with any user name, for players and relays that have only those fields. Not a cookie: web players have signed tokens.
- **Checked at connect,** in memory. An expired key starts nothing new, and who listens goes on (unless the mount has `enforce_expiry`). Revoking a key, or taking a mount away from it, disconnects at once whoever it no longer lets in, sound and titles.
- **Renewing keeps the key,** so a device keeps its address.
- **If the state file can't be used,** keys are answered `503`, never let in.

### Auth backend

- **Our own ways come first.** With `token` or `key` in `auth`, what has their form is decided here and never sent to the backend. `basic` and `callback` exclude each other: both want the user name and password.
- **A request without a login is asked about too;** the backend may decide by address. Everybody is asked about once, at connect.
- **No answer is not a refusal:** a timeout, no connection, any status but 200, an answer that can't be read: `503` with `Retry-After`. With `callback_fail = "allow"` listeners get in if the backend can't be reached, doesn't answer in time, or a proxy says so (502 to 504), and never after an answer that a listener could have caused. A "no" is always a no.
- **Where it is:** `https://`, or an address of this machine or a private network, checked at the address that is connected to. Redirects are not followed.
- **Bounded:** 32 questions at once for a mount, 4 for one address, 256 more wait; the rest get `503`. Nobody who listens waits for any of it. The same question is sent once.
- **Remembered** (JSON): an allow for `cache_seconds` (30 s, at most 1 h), a refusal for 10 s, for one mount, login and address together; at most 10,000, as keyed fingerprints.
- **Ends and moves:** `session_ttl` ends a connection. `max_streams` and `tier` are as in a token; an answer whose limit can't be kept (no `sub`, an unknown tier) can't be used. A tier without the mount is a refusal that doesn't count towards the lockout. A fallback needs the same backend; an operator's move, the mount in the answer's `mounts`.
- **Icecast's format:** the form and header of Icecast 2.4.4, observed over the network. Nothing is remembered, since those backends count: every listener let in gets one `listener_remove`, from a queue of 10,000 with three attempts. The login is kept in memory for it while the listener is there.

### Features for monetised streams

- **Concurrent-stream limits per user** stop account sharing.
  - **The user** is the `sub`, over tokens, listen keys and the backend's answers; logins with a password count by name, apart. Counted over all mounts with the same `user_group` (default: all), sound only.
  - **The limit** is the newcomer's: from its token or answer, else the mount's `max_streams`, else none. A listen key can have one of its own besides.
  - **`on_limit = "kick_oldest"`** (default: the user's newest device wins, which is friendlier) or `"reject_new"`. In both, an older stream of the same player at the same address goes first.
  - **No swapping for ever:** a player that was thrown out is refused while there is no room, until it was quiet for 30 s; so is one that took its own place more than four times in a row.
  - **The refusal** is `429` with `Retry-After: 30`, and doesn't count towards the lockout.
  - **Whose streams can't be told** don't get in where the mount has a limit: a token or an answer without `sub`. A listen key without one does, as the operator made it so. Icecast's format and `max_streams` exclude each other.
  - Looking and entering are one step under one lock. A reload disconnects nobody for a new limit.
- **Tiers.** `[[tier]] name = "premium" mounts = ["/live-hq", "/live-flac"]` maps the `tier` of a token or answer to mounts, so the platform changes a user's plan without touching Castomatrix. What the signing key may open stays the most. A reload that takes a mount from a tier disconnects those who came with it.
- **What a refused listener gets:** `on_denied = "401"` (default), or a public mount, for example a low-bitrate free stream or a "subscribe to listen" loop. A hardware radio can't show a 401 error, but it can play that message.
  - **Instead of `401` only,** and only for sound; the same for every reason. `503`, the lockout and `403` stay, and so do the counting of failed logins and the refusal of titles and history.
  - **Played as if it had been asked for,** without a redirect. If it is off air, full or not for this client, the refusal is the answer.
  - **`on_too_many`** (default `"429"`) is the same for a user with too many streams. That one has a subscription, so the message is another one.
  - **The header `Castomatrix-Denied`** has the reason. A relay takes it as a refusal, so that it doesn't send the message out as the station's programme.
  - **Not with `basic`:** most players send a name and password only after a `401` (observed 2027-01-01: ffmpeg, mpv, Firefox, Chromium).
- **Previews.** `preview = "60s"` lets listeners without any login hear a private mount for a set time before they are moved to the `on_denied` mount.
  - **The end:** on the same connection if the format fits, like an operator's move; otherwise the connection ends.
  - **One for each player, address and mount** in `preview_every` (default 24 h), from the first connection on; 20 for one address (IPv6: a /64). Otherwise reconnecting would be a free subscription. Kept in memory as keyed hashes, 100,000 at most.
  - **At most half of `max_listeners`,** of the mount and of the server, so that they keep no subscriber out.
  - Sound and its ICY titles only. Marked in the API's list, and with `Castomatrix-Denied: preview` in the answer.
- **Instant revocation.** `POST /api/v1/sessions/revoke` with a `sub`, `jti` or `listen_key` disconnects matching sessions within a second, however they came; `castomatrix sessions revoke` does the same.
  - **A `sub`:** tokens signed until then (`iat`) are refused, later ones work. One without `iat` is refused for `max_ttl` and two minutes, when the old ones have run out. A remembered answer of the backend is forgotten. The user's listen keys are left unless the request says so.
  - **A `jti`** is refused for as long as such a token can be good.
  - **Remembered** in the state file for the longest life a token can have (7 days), 100,000 at most. Stations on one server share these, and the 100,000 listen keys, in equal parts: a station is the mounts of a valid `keys` token, and its part counts the revocations it made and every listen key for its own mounts only. If the file can't be used, signed tokens still work (they need no state) and revocations from before the restart are unknown.
  - **Scope:** a `keys` token revokes on its own mounts only: two stations on one server can both have a user "17".
- **Accounting.** With `[sessions] enabled = true` every connection produces a record when it ends: an ID of its own, session ID, `sub`, how they logged in, listen key, mount, start, length, bytes, player, why it ended, and the IP, hashed (the default), in full, as its network or not at all. Country: later.
  - Records are lines in files of their own (`<state_dir>/sessions/`, a file per day, [`schema/session-v1.json`](schema/session-v1.json)), for `keep_days` and up to `max_size`; not in the state file, which would grow to gigabytes. `GET /api/v1/sessions` and `castomatrix sessions list` read them; a `[[webhook]]` gets them at once, without the address.
  - The hash is an HMAC with a random key that changes every day (UTC); the old one is deleted.
  - Nobody waits for the disk: a bounded queue, and what is lost is counted. After 60 records a minute those of one address on one mount are only counted.
  - Hours listened (by mount and hour) and the listeners of each song are added up as people listen, not from the records: they are right also if those are off or lost. They are in `stats.redb`, a file of its own: nothing that is wrong with it can stop tokens and listen keys. `GET /api/v1/stats/hours` and `/stats/songs`, `castomatrix hours` and `songs`.
  - A mount's hours are those of who asked for it, also on its fallback; its songs are what they heard. Nothing in hours and songs is about a person, so they are on by default.
  - Icecast's `listener_remove` callback is sent for compatibility.

### Security rules

- **HTTPS is required on private mounts by default** (`require_tls = true`), because a token or key sent over plain HTTP can be sniffed. Over plain HTTP the login is not even checked; only the machine itself may use it. Some legacy radios can't do modern TLS, so `require_tls = false` lets `key` credentials, and nothing else, in over plain HTTP. The one exception is a callback in Icecast's format, whose stations have radios on plain HTTP today and would lose them all by moving. `check-config` warns, and the docs recommend a key for that one device and mount (with `max_streams = 1`).
- Private mounts are not on the status page or in the status JSON. CORS on them never allows `*`; what their channels send is `Cache-Control: no-store`.
- A fallback lets nobody in: a public mount can't fall back to a private one, and a private one only to one that all its users may hear. For tokens, which aren't known beforehand, every key that may open the first has to be allowed to open the second. For listen keys the second mount has to take them too; whoever configures the fallback decides that both belong to the same offer. An operator's move lets nobody in either: a listen key has to name the other mount.
- A reload ends the sessions of those who would not get in any more, and reports them as drops.
- Credentials are never logged. Logs show only `sub`, `jti`, or the public ID of a key.
- Failed credential checks count towards a per-IP lockout of the listeners' own, and hashes are checked in a queue of their own, so a radio with an old password can't lock out or hold up an encoder at the same address. Of signed tokens only possible forgeries count (unreadable, unknown key, wrong signature), not an old link. A refused listen key of the right form never counts: a radio with a revoked key tries again all day and would lock out everybody behind its address, and there is nothing to guess. It is still in the metrics and the audit log. A deny response is the same whatever the reason (unknown key, expired token, wrong mount), so a refused client learns nothing.
- The auth backend has a 2 s timeout and fails closed by default (`callback_fail = "deny" | "allow"`). Its answers are cached briefly, so a slow backend can't stall the server. What it refuses counts towards the lockout, the same login from the same address once; a request without a login, or no answer, never does.
- `Referer`/`Origin` checks are offered against hotlinking only. They are not treated as security.
- Keys, revocations and session state live in a small embedded database (v0.3, see "Technology stack"), so they survive restarts. With edges (v0.5) the origin stays the authority for concurrent-stream counts.
- Private HLS (v0.5): the token is checked on the playlist. Segment URLs carry a short-lived signature per session, and segments are cached only at Castomatrix edges or at a CDN that can validate the signature.

## Network listeners, HTTP and HTTPS

Any way a station wants to expose streams should be a config choice: plain HTTP for old radios, HTTPS for browsers (an HTTPS page can't play an HTTP stream), both at once, behind a proxy or not.

**Any number of `[[listen]]` blocks**, each with:

| Setting | Values |
| --- | --- |
| `address` | `"0.0.0.0:8080"`, `"[::]:443"`, or `"unix:/run/castomatrix/http.sock"` (for a local reverse proxy or Liquidsoap) |
| `roles` | Any of `listeners`, `sources`, `admin`, `api`, `metrics`. Default: all except `metrics` |
| `tls` | `"off"`; `"on"`; or `"auto"`, where one port serves both: the first byte of a TLS ClientHello (`0x16`) selects TLS, anything else is plain HTTP, so `http://host:8000` and `https://host:8000` both work |
| `hostnames` | Only answer for these `Host`/SNI names (virtual hosts; `*.example.com` covers subdomains). Other names and requests without `Host` get `404`; `/healthz` and `/readyz` are answered for any host |
| `proxy_protocol` | `off`, `v1`, `v2`, for layer-4 load balancers (HAProxy, cloud load balancers, Cloudflare Spectrum). Needs `trusted_proxies`; a connection without the configured header is closed; `allow_cidrs` then checks the client the header names |
| `trusted_proxies`, `allow_cidrs` | Per listener, overriding `[server]` |
| `client_ca` | Require or accept client certificates (mTLS) |
| Socket options | `send_buffer`, `notsent_lowat` and the other "Data path" settings, overridable per listener |

v0.1 implements `address` (TCP and Unix), `roles`, `hostnames`, `trusted_proxies` and `allow_cidrs` with `tls = "off"`. `proxy_protocol` and `tls` are in v0.2 (built); mTLS follows in v0.4, so the config format doesn't change.

**Per mount:**

- `transport = "any"` (default), `"https_only"` or `"http_only"`, for listening and the mount's metadata channels (push, snapshot, history); a client that comes the wrong way gets `403`. Sources, admin and the pages about the whole server are not affected.
- `redirect_to_https = "never" | "browsers" | "always"`. With `browsers`, only clients whose `User-Agent` starts with `Mozilla/` and that also send `Accept-Language` are redirected (browsers send `Sec-Fetch-*` over plain HTTP only to loopback addresses; observed 2026-12-27). Old radios that can't follow a redirect to HTTPS keep working over HTTP. The answer is a `307` to the same path and query on the requested host, and only if a certificate or a listener's `hostnames` covers that host, so a made-up `Host` header sends nobody elsewhere.
- The port is `[tls] public_port`, otherwise the listener's own if it speaks TLS, otherwise that of the first public listener with TLS.
- A request counts as HTTPS if it came over our own TLS, or if a trusted proxy says so (`X-Forwarded-Proto`, or the TLS field of the PROXY header).

**Certificates** (v0.2; DNS-01 in v0.3):

- PEM files, in any number of `[[tls.certificate]]` blocks (`cert`, `key`), reloaded when they change, with no dropped listeners. They are looked at every 30 seconds and on a config reload. Files that can't be used (half-written, or a key that doesn't match) leave the certificate in use as it is, with a warning and a metric. At startup, or for a pair new to the config, they are an error.
- Built-in ACME (`[tls.acme]`) with HTTP-01, TLS-ALPN-01 and DNS-01 (v0.3), renewed with no restart.
  - One certificate for all `domains`, after the `[[tls.certificate]]` blocks. Nothing is requested without `accept_terms = true`. The account and the certificate with its key are private files under `storage` (`/var/lib/castomatrix/acme`), in a folder per authority, replaced in one step.
  - HTTP-01 is answered on every listener whatever its `hostnames` and roles, TLS-ALPN-01 on every listener with TLS. `allow_cidrs` and `require_trusted_proxy` still apply.
  - DNS-01 also allows wildcards. `[tls.acme.dns]` names the provider: Cloudflare's API, or a name server that takes updates signed with HMAC-SHA-2 (RFC 2136, RFC 8945). A `CNAME` at `_acme-challenge.…` is followed, so that the secret can belong to a small zone of its own. All records are set first; the authority is told once every name server of the zone that answers has them (at most 2 minutes). Only our own records are removed, by exact name and value, also after a failure, and after a crash with the next order. The secret comes from the environment and is never logged.
  - Renewal is at a random time in the window the authority suggests (RFC 9773), otherwise after two thirds of the lifetime, and at the latest a tenth of it before the end.
  - A failure is logged with the authority's reason and counted (`castomatrix_tls_acme_orders_total`); the next try comes after 5 minutes, doubling up to a day, or at once when `[tls.acme]` changes. The certificate in use stays. Without a certificate yet, the server runs and only HTTPS fails.
- Cloudflare Origin CA certificates work as ordinary files.
- Several certificates chosen by SNI: the exact name first, then a wildcard, otherwise the first one in the config.

**The handshake** counts towards `max_connections` from the start and shares one `header_timeout` with the PROXY header before it and the request after it. With `auto`, a client that sends nothing or something else than TLS is treated as on a plain port. Plain HTTP on a `tls = "on"` port gets a short `400` that says to use `https://`.

**TLS policy:** TLS 1.2 and 1.3 by default, `min_tls = "1.3"` optional, modern cipher suites only. HSTS is optional per hostname (`[tls.hsts]`, host name = max-age), off by default and sent only over HTTPS, with a docs note on what it means for mixed HTTP/HTTPS stations.

**HTTP versions:**

- Streams use HTTP/1.1 everywhere. Over TLS, browsers can also use HTTP/2 (ALPN `h2`, v0.5), so the audio and the metadata SSE share one connection.
- The API and HLS use HTTP/1.1 and HTTP/2, plus HTTP/3 in v0.5.

**Sources** can connect over HTTPS too: libshout, ffmpeg and Liquidsoap support TLS. The `sources` role can require mTLS or a token.

**Virtual hosts (v0.4):** a mount namespace, certificates, status page and limits per hostname, so one server can host several stations or customers.

**Supply chain and code**

- `#![forbid(unsafe_code)]` everywhere except audited FFI wrappers (libopus and other codecs).
- Continuous fuzzing (`cargo-fuzz`) of every parser: HTTP, ICY, Ogg, ADTS, MP3 and FLAC frames, in-stream titles, config, PROXY protocol, TLS records. Besides panics it checks that a stream cut anywhere gives the same result, that buffers stay bounded and that what we send is valid (`fuzz/`).
- `cargo-deny` and `cargo-audit` in CI. Reproducible, signed releases with an SBOM.
- The container runs as non-root, read-only rootfs. A hardened systemd unit is provided.
- A coordinated disclosure policy in `SECURITY.md`.

## Scaling and performance

At tens of thousands of listeners, network bandwidth is the limit, not CPU. The design minimises bytes per listener and spreads them across edges and CDNs.

| Concurrent listeners | Egress at MP3 128 kbps | Egress at Opus 64 kbps |
| --- | --- | --- |
| 10,000 | 1.28 Gbps | 0.64 Gbps |
| 20,000 | 2.56 Gbps | 1.28 Gbps |
| 50,000 | 6.40 Gbps | 3.20 Gbps |

How we get there:

- **Zero-copy fan-out.** Each rendition is encoded once into a per-mount ring buffer of reference-counted `Bytes`. A listener only holds a read cursor, and the audio is never copied per listener (details under "Data path").
- **Listener shards.** Each listener belongs to one of a few *shards*: OS threads with a single-threaded Tokio runtime each, one per core, at most two unless `[server] workers` says otherwise. A listener stays on its shard for life. One more runtime with one worker, the control runtime, accepts connections, reads requests, runs sources, SSE and the API, and sends a new listener its response head and the first of its burst before handing it to the shard with the fewest listeners. For each mount it has listeners on, a shard runs one relay that follows the mount's ring and keeps a local copy of the ring's index (the audio is shared, not copied), so a chunk costs the source one wake-up per shard. A relay that falls behind skips, and its listeners see it as their own skip. The listeners that are up to date have no task of their own: one *group* task per mount and shard writes each new chunk to all of them in a loop ("Data path", 2). Measured at 15,000 loopback listeners before the group task (`docs/BENCHMARKS.md` 2026-12-24): one shard uses 62% of a core, two 69%, four and eight about 110%, for the same delivery; before the shards, four workers used 160–168%. `SO_REUSEPORT` with several accept loops is an option if accept becomes a bottleneck. `io_uring` is not used unless a benchmark shows the server is syscall-bound.
- **Origin/edge.** The same binary runs as origin (ingest, transcoding, HLS packaging) or edge (ICY/WebRTC fan-out). Edges first reuse the relay-pull code (v0.2): they pull an internal framed stream from the origin over HTTP, which carries chunks, codec header pages and metadata events together so they stay in sync. QUIC (or MoQ) is used only if this simpler link proves inadequate.

### Data path

This is the design that decides CPU and memory use. It is fixed now so the v0.1 code is built on it.

1. **Chunks, not frames.** The source reader splits input on frame boundaries (MP3 frame, ADTS frame, Ogg page) and groups frames into **chunks** of about `chunk_duration` (default 100 ms, 20 ms in the `low` profile). The ring stores chunks. A 128 kbps MP3 stream has ~38 frames per second. Waking 10,000 listeners per frame would mean 380,000 task wake-ups per second. Per 100 ms chunk it is 100,000, and every wake-up writes more bytes per syscall. Chunk boundaries are frame boundaries, so burst and skips stay aligned.
   - **Why 100 ms** (decided 2026-11-19 from the first benchmark, `docs/BENCHMARKS.md`): CPU scales with the number of writes, not bytes (about 20 µs per `writev` on loopback), so 100 ms halves the cost of 50 ms. The extra delay is at most 50 ms, inaudible next to the burst and player buffers; title changes and fallback switches stay aligned within 100 ms.
   - **Bitrate-adaptive chunks: not built** (decided 2026-11-22 after the network benchmark, `docs/BENCHMARKS.md`). The idea was a target *size* per chunk, bounded in time, so that low-bitrate streams get longer chunks. At 200 ms server CPU fell by about 40% for Opus and MP3, but the p99 longest gap between reads grew by 282 ms (MP3) and 461 ms (Opus), past the limit set beforehand (250 ms), and the saving was about 2% of one small vCPU at 40 Mbit/s. Whether the gap comes from the shared test link was not settled. Reopen only with listeners on many networks.
2. **One wake-up per chunk, mount and shard.** The writer publishes the new head sequence (`tokio::sync::watch`). On each shard one group task wakes, takes a short read lock, clones the `Bytes` handles of the new chunks (reference-count increments only), drops the lock, then writes them to every listener that is up to date, with writes that never wait. It yields after every 32 listeners. No lock is held across an `.await`.
   - **Anything unusual happens on a task of the listener's own:** the rest of the burst, a socket that is full, a skip, a fallback, a takeover, the end of the mount. The listener leaves the group with what was not written yet, reads the ring by itself, and joins again when it has caught up. So a slow listener costs the group one refused write.
   - At 5,000 listeners it uses a quarter less CPU than waking one task per listener.
3. **Vectored writes.** All chunks a listener still needs go out with one `writev` (up to a bounded number of iovecs), a single one with a plain `send`. ICY interleaving splits a chunk with `Bytes::slice` at the `metaint` boundary and inserts the metadata block between the slices. Nothing is copied.
4. **Metadata blocks are encoded once per change, per mount**, and shared as `Bytes` by every listener. A listener stores only the `seq` of the last block it sent.
5. **Bounded kernel buffers.** By default Linux auto-tunes each socket's send buffer up to `net.ipv4.tcp_wmem` max (often 4 MB). At 10,000 listeners that is gigabytes of kernel memory holding duplicate audio, plus seconds of hidden latency. Castomatrix sets `SO_SNDBUF` per listener (default 64 KiB, configurable) and `TCP_NOTSENT_LOWAT` (default 16 KiB), so data waits in the shared ring. Slow-client detection is then accurate: a client that can't keep up shows up as cursor lag, not as a silently filling kernel buffer.
6. **Per-listener state is small and plain:** cursor, ICY byte counter, last metadata `seq`, counters, peer address. The target is under 2 KB of user-space memory per listener (measured: about 0.9 KB). The state is plain data so that live connections can later be handed to a new process during an upgrade (see "Stability").
7. **Stall timeouts.** `TCP_USER_TIMEOUT` plus an application write-stall timer close dead peers (mobile clients that vanished) in seconds, not after the kernel's default of about 15 minutes.

Memory budget for a mount is the ring (`buffer` duration × bitrate, for example 10 s × 128 kbps = 160 KB) plus listeners × (user-space state + `SO_SNDBUF`). With defaults, 10,000 listeners fit in well under 1 GB including kernel buffers.
- **CDN for HLS.** Immutable segments with long cache lifetimes. Origin load is roughly constant whatever the audience size.
- **Opus by default** for new renditions. MP3 and AAC stay available for compatibility.

Performance targets for 1.0, to be checked by a public benchmark suite in CI:

- One edge node with 4 vCPUs and a 10 Gbit/s NIC serves **25,000 concurrent ICY listeners** at 128 kbps.
- Memory: **under 32 KB per idle-state listener**, excluding shared ring buffers but including the kernel socket buffer actually used.
- **24-hour soak**: steady listener churn and source reconnects, with no growth in RSS or file descriptors.
- Time to first audio on ICY: **under 300 ms** with burst-on-connect, on a LAN.
- A failover to the fallback mount leaves **no listener disconnected**.

## Scaling out: every feature on many nodes

Easy scale-out to very large audiences is a headline feature, not an afterthought. The rule: **adding capacity means starting another edge, with nothing else to configure.** Every feature in this spec (metadata, listener auth, accounting, HTTPS) is designed to work the same on one node or on a hundred.

### Topology

```
 Sources ──▶ Origin (active) ◀──standby── Origin (standby)
               │  relay link: chunks + header pages + metadata + control messages
      ┌────────┼─────────┐
      ▼        ▼         ▼
    Edge     Edge      Edge  ◀── tier-2 edges can pull from edges (fan-out tree)
      │        │         │
   listeners (ICY, SSE, WebRTC)        HLS segments ──▶ any CDN
```

- **Origin:** ingest, transcoding, HLS packaging, the source of truth for metadata, keys, revocations and session counts.
- **Edge:** the same binary with `role = "edge"`. Started with only `origin = "https://origin:9000"` and a join token, it fetches mounts, policies, public keys and listen-key hashes from the origin, and keeps the last known copy on disk so it can restart while the origin is unreachable. Fifty edges don't need fifty config files.
- **Tiers:** an edge can pull from another edge, so origin egress stays constant (one stream per mount per first-tier edge) however many listeners there are.
- **Stateless edges:** an edge holds no data that matters beyond its own connections. It can be killed, replaced or autoscaled at any time. Container and Kubernetes friendly (Helm chart after 1.0).

### How each feature scales

| Feature | Design for many nodes |
| --- | --- |
| Audio fan-out | Each edge pulls each mount **once** from its parent and fans out locally with the zero-copy data path. The relay link resumes from the last `seq` after a short drop, so listeners hear no gap while the ring still holds the missing chunks |
| Metadata | `seq` and `media_time_ms` are assigned **only at the origin** and travel inside the relay link with the audio. Every edge emits identical events, so an SSE client that reconnects to a different edge still resumes with `Last-Event-ID`, and timed titles stay correct on any edge |
| SSE / WebSocket at scale | A metadata event is serialised to JSON **once per node** and shared as `Bytes` by every subscriber, like audio. The snapshot `metadata.json` is CDN-cacheable for 1 s, so millions of polls cost the origin almost nothing |
| Webhooks | Sent by the origin only, never again by edges |
| Signed listener tokens | Verified locally on every edge with the public key, with no network call per listener. This is why tokens are the recommended method at scale |
| Personal listen keys | Only the key hashes are replicated to edges and updated live over the control channel, so checks are local |
| Auth backend (`callback`) | Called by each edge with caching. The docs warn that it needs a backend that scales with connection rate, and recommend tokens instead for large audiences |
| Concurrent-stream limits | Edges report session start and stop to the origin's session registry over the control channel. With `kick_oldest` (the default) enforcement is eventually consistent within about 1 s: the origin tells the edge holding the oldest session to close it. `reject_new` makes the edge ask the origin before admitting, which adds one round-trip at connect time |
| Revocation and kicks | Broadcast by the origin to every edge, applied within 1 s |
| Session accounting | Each edge batches its session records to the origin (or straight to the configured sink), at least once, deduplicated by the record's own ID (a session ID is used again). Hours and songs are added up, peaks are not |
| Stats | Edges push per-mount counters every second. `status-json.xsl`, the API and the dashboard show cluster-wide totals by default (`?scope=node` for one node). Prometheus scrapes each node, labelled with `node` |
| Config reload | Applied at the origin and pushed to edges as a versioned config. Each edge applies only what changed, without dropping listeners |
| TLS certificates | ACME runs on the origin; certificates are distributed to edges over the control channel. Edges can also use their own files or certificates from a load balancer |

### Getting listeners onto edges

- **Any load balancer works:** DNS round robin, L4 load balancers with PROXY protocol, anycast, or Kubernetes services. A listener connection depends only on the edge it lands on.
- **Built-in director (optional).** A small `role = "director"` endpoint answers `GET /live` with a `302` to the least-loaded healthy edge, close to the listener when GeoIP is configured. Most players, browsers and many radios follow redirects. `.m3u` and `.pls` playlists list several edges, so players that support it fail over themselves.
- **Capacity signals.** `/readyz` reports not ready when an edge reaches its `max_listeners` or its egress limit, so load balancers stop sending it traffic before it saturates. An edge can also answer new connections with a `302` to a sibling when full.
- **Drain.** `castomatrix drain` (or the API) stops new connections on an edge, fails `/readyz`, and lets existing listeners finish or reconnect elsewhere. Live connection handoff to a new binary (see "Stability") later makes upgrades seamless even without draining.

### High availability

- **Origin standby:** a second origin relays every mount from the active one and receives a copy of its state (keys, revocations, sessions) over the same link. Sources reconnect to whichever origin is active (a floating IP or DNS). Edges fail over to the standby automatically and resume by `seq`.
- **No mandatory external database.** One binary is enough at every size. For very large or multi-region clusters, a pluggable shared store for the session registry (for example Valkey, BSD-3-Clause) is an option, not a requirement.

### Rules for v0.1 code, so scale-out needs no rewrite

1. `seq` and `media_time_ms` are mount-global values produced in one place (the mount's ingest), never per listener or per node.
2. Metadata events, codec header pages and audio chunks move through the same ordered pipeline, so the relay link can later carry all three unchanged.
3. Listener admission (auth, limits) is one function that takes the request and returns a decision, so it can later consult replicated state or the origin.
4. Stats come from counters that can be summed across nodes (counts, bytes, histograms). No per-node-only identifiers in public outputs.
5. Nothing on the listener path does blocking I/O or calls a remote service without a timeout and a cache.

### Targets

- One edge: 25,000 ICY listeners at 128 kbps on 4 vCPUs and 10 Gbit/s (see "Scaling and performance").
- **One cluster: 250,000 concurrent listeners** with one origin, a standby and ten or more edges, before 1.0, demonstrated by the public benchmark.
- Adding an edge to a running cluster takes one command and serves traffic within 10 seconds.

## Deploying behind Cloudflare and reverse proxies

Many stations put their server behind Cloudflare (proxied DNS or `cloudflared` Tunnel) or a reverse proxy such as nginx or Caddy. Castomatrix is designed for this from v0.1, with the following facts in mind:

| Fact | Consequence |
| --- | --- |
| Request bodies are limited to 100 MB on Free and Pro plans (200 MB Business). Observed on Free: a chunked source `PUT` is cut at 100 MiB by a stream reset, without a `413` | At 128 kbit/s a source through Cloudflare is cut after about 1 h 49 min. **Sources must not go through the Cloudflare proxy.** |
| Observed: Cloudflare holds a request body until about 1 MiB has arrived, then streams it; a body sent without `Content-Length` or chunked encoding (ffmpeg's `icecast://`, legacy `SOURCE` encoders) reaches the origin empty | A chunked source through Cloudflare starts about 65 s late at 128 kbit/s; most encoders send no audio at all, and report no error |
| `SOURCE` is not a standard HTTP method, but Cloudflare forwards it (observed) | Legacy-SOURCE encoders still cannot publish through Cloudflare: their body has no framing (row above) |
| Cloudflare closes an origin connection that sends nothing for 125 s (observed with the headers already sent: the listener's stream just ends; before the headers, Cloudflare documents error 524); only Enterprise can change this | A listener connection must never go silent. With no source and no fallback, the server closes the connection itself rather than leaving it hanging. SSE sends a keepalive comment every 15 s |
| Cloudflare proxies only certain ports (80, 443, 8080, 8443, 2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096, 8880) | The Icecast-default port 8000 does not work behind a proxied record. The example config uses 8080 for listeners |
| Cloudflare's Service-Specific Terms let it limit CDN use on Free/Pro/Business plans for sites that serve video or a "disproportionate percentage of … audio files, or other large files" | A busy ICY stream through Cloudflare is an account risk for the operator. The docs say so plainly. HLS (cacheable segments) and the web UI, API and SSE are the natural Cloudflare traffic. A large audience on ICY should be served directly with Castomatrix's own TLS (v0.2) |
| Behind a proxy, the TCP peer is the proxy, not the listener | Real client IPs come from `CF-Connecting-IP` or `X-Forwarded-For`, **only when the TCP peer is a trusted proxy** |

**Recommended topology:**

- `stream.example.com`, proxied: listeners (ICY, later HLS), status page, SSE, player.
- Cloudflare's SSL mode decides the origin port (observed): **Flexible** sends HTTPS on 443 to the origin's port 80 as plain HTTP: what a v0.1 origin needs when nothing in front of it terminates TLS. Other HTTPS ports (8443, …) reach the origin over TLS even with Flexible, and Full or Full (strict) go to 443. A Configuration Rule can set Flexible for the stream host name alone.
- `ingest.example.com`, DNS-only (not proxied): sources and admin, on a separate `[[listen]]` block with `roles = ["sources", "admin"]`, optionally limited to source CIDRs. This also keeps the admin surface off the public proxy.

**Server features this needs:**

- `[server] trusted_proxies`: a list of CIDRs, plus a `"cloudflare"` preset loaded from a file the operator refreshes (Cloudflare publishes its IP ranges). Forwarding headers from untrusted peers are ignored, so they can't be spoofed. Per-IP limits, logs, stats and analytics all use the real client IP.
- `require_trusted_proxy = true` (optional) refuses direct connections on the listener port, so the origin can't be reached around Cloudflare.
- Correct headers for proxies: streams get `Cache-Control: no-cache, no-store`. SSE gets `Cache-Control: no-cache, no-transform` and `X-Accel-Buffering: no`, so neither Cloudflare nor nginx buffers or compresses it. HLS segments get long `immutable` cache lifetimes.
- The status line is always `HTTP/1.x`, never `ICY 200 OK`, which proxies reject.
- A `cloudflared` Tunnel has the same body limit and terms. It is documented, but listed as untested until observed.

Proxy behaviour is verified by observation (`tests/fixtures/observed/cloudflare/`), the same way as Icecast.

## Stability

Long-running radio servers must not need babysitting.

- **Failure isolation.** Every source runs in its own task. Listeners that share a group task are isolated from each other: a panic while writing to one closes that one. Network input is never `unwrap`ped (clippy `unwrap_used`/`expect_used` deny outside tests). A bug triggered by one connection closes that connection, not the server.
- **Bounded everything.** Every queue, buffer, header, metadata value and connection count has a limit, and every wait has a timeout: header, first byte, source idle, listener write stall.
- **Graceful operations.** Config reload applies a diff without touching unaffected mounts. On shutdown, sources and listeners are closed cleanly and stats are flushed. `sd_notify` readiness and the watchdog let systemd restart a hung process.
- **Restarts without refused connections.** With systemd socket activation the listening sockets live outside the process, so a restart or upgrade drops current listeners (players reconnect) but never refuses new ones. Later (after v0.5): hand live connections to the new binary (`SCM_RIGHTS`) so an upgrade drops no listener at all. Icecast cannot do this.
- **Tested for endurance.** Before each release: a 24 h soak test, plus chaos tests under `tc netem` (loss, delay, reordering), source flapping and abrupt listener disconnects.

## Configuration model

- One TOML file. Durations and sizes are human-readable (`"2s"`, `"500ms"`, `"64KiB"`).
- `[defaults.mount]` holds values every mount inherits. Each `[[mount]]` overrides only what differs. Buffer and burst are durations, so they stay correct when the bitrate changes.
- Secrets are referenced by environment variable name (v0.1) and looked up in the environment and in `server.secrets_file` (v0.2, hashes only, re-read on reload), never written inline.
- `castomatrix check-config` validates and prints warnings (unset secrets, weak passwords, ports Cloudflare won't proxy, `burst` larger than `buffer`). `--print-effective` shows the fully resolved config with defaults applied.
- Later: a JSON Schema for editor completion, and mount templates (`path = "/dj-*"`) for dynamic mounts.

## Operations and observability

Everything an operator does in the UI is also possible through the API and config. A station can be run fully as code.

- **Config:** a single `castomatrix.toml`, validated at load, with clear error messages (see "Configuration model"). `SIGHUP` or `POST /api/v1/reload` (v0.3) applies changes without dropping listeners. A change that would drop a mount is reported before it applies.
- **REST API** `/api/v1`, described with OpenAPI 3.1: mounts, sources, listeners (list and kick), metadata, tokens, users, certificates, stats. (v0.3)
  - The description is `crates/cmx-api/openapi.json`, served at `/api/v1/openapi.json`.
  - Everything but the metadata endpoints needs an access token as a `Bearer` token, and HTTPS (`[api] require_tls`; not from the machine itself, or through a trusted proxy that says its client used HTTPS). Config passwords are not good for it.
  - The config file stays the only place where mounts and settings are made: the API shows mounts, and reloads the file.
  - Listener addresses are personal data: only operators and admins get them, and they are not in the log.
  - A reload through the API refuses to disconnect anybody unless told to (`allow_drops`), and can only show the changes (`dry_run`).
  - `/listen-keys` makes, lists, changes and revokes listen keys, for `admin` and for `keys` tokens. Keys are shown once, when they are made.
  - `/sessions/revoke` ends all streams of a user, for the same two.
  - `GET /audit` answers from the audit log, the newest first, with filters and pages.
  - `/stats/hours`, `/stats/songs` and `/sessions`: see "Accounting". Records only for `operator` (its own mounts) and `admin`.
  - How to use it: [`API.md`](API.md).
- **Metrics:** Prometheus at `/metrics`, covering listeners per mount and rendition, relays, egress bytes, source bitrate and drops, buffer lag, slow-client skips, TLS handshakes, certificate expiry and auth failures. A Grafana dashboard ships in the repo.
- **Logs:** structured JSON via `tracing`, with access logs in combined format optional for existing log tooling. OpenTelemetry tracing is optional.
- **Health:** `/healthz` (liveness) and `/readyz` (mounts loaded, certificates valid, origin reachable for edges).
- **Analytics** (privacy-first, GDPR-friendly): unique listeners, total listening hours, average session length, client type, country. IPs are hashed with a daily rotating salt and never stored in plain form.
- **Packaging:** static Linux binaries (x86_64, aarch64, including Raspberry Pi), an OCI image under 30 MB, a Debian package and a hardened systemd unit first. RPM and a Helm chart after 1.0.

## Web interface and player

Icecast's XSLT pages are what most listeners and operators see. Castomatrix replaces them in three layers, each usable on its own:

1. **Status page** (v0.1): server-rendered HTML at `/`, readable without JavaScript, mobile-first, dark mode by default following the system setting. Now-playing on it updates every few seconds when JavaScript is available, by polling `status-json.xsl` over one connection (one SSE stream per mount would use up the connections a browser opens per site).
2. **Listener player** (v0.4): an embeddable `<castomatrix-player>` web component and a `/<mount>/player` page. It picks the best rendition the browser can play (Ogg Opus where it is reliable, AAC/MP3 on Safari, HLS when available). It shows title and artwork when the listener actually hears them (`media_time`), reconnects with backoff, and is keyboard- and screen-reader-accessible.
3. **Admin UI**: a read-only dashboard over the REST API in v0.4 (mounts, sources, listeners, now-playing, live graphs), control in v0.5 (metadata editor, kick, move listeners: what Icecast's admin pages do), the rest in v0.6 (tokens, users, config diff before applying a reload).

The UI is a small SPA (Preact, decided 2026-12-24), built to static files and embedded in the binary. `cargo build` never needs Node: CI builds the assets, and a prebuilt copy is used for local builds.

## Transcoding and audio quality

Pass-through is always the default and is bit-exact: the server never touches audio it doesn't need to.

- **v0.4 runs transcoding in a supervised `ffmpeg` child process** per mount, fed through pipes. This settles the AAC question (FFmpeg's native AAC encoder; `libfdk_aac` if the operator's FFmpeg has it), avoids linking LGPL or patent-encumbered libraries, isolates codec crashes from the server, and lets the operator cap codec CPU with cgroups. Castomatrix still owns framing, the ring buffers, metadata and Ogg chaining on every output.
- In-process transcoding (`symphonia` decode plus `libopus` via the FFI crate) follows later, for efficiency, once the pipeline is proven.
- **Quality rules:** decode once, resample once (high-quality resampler), encode each rendition from the same PCM. Never transcode lossy to lossy when a pass-through rendition with the same codec and bitrate exists. Opus renditions run at 48 kHz.
- **Optional processing per mount:** EBU R128 loudness normalisation and a true-peak limiter.
- **Dead-air detection:** decoding makes it possible to notice when a "live" source is connected but sending silence, and to switch to the fallback after a configurable time. Icecast can't do this.
- Fallback switches with transcoding on use a short crossfade. Without transcoding they cut on a frame boundary.

## Technology stack

Castomatrix is written in Rust. It has no garbage-collection pauses, has compile-time memory safety, and uses little memory per long-lived connection. Codec work goes through a few well-known C libraries behind narrow, audited FFI wrappers.

| Concern | Choice | License |
| --- | --- | --- |
| Async runtime | `tokio` | MIT |
| Streaming port (ICY listeners, `SOURCE`/`PUT` ingest) | Hand-written HTTP/1.x on `httparse`: raw bodies until close, `100 Continue`, ICY quirks | MIT / Apache-2.0 |
| HTTP/1.1 and HTTP/2 for the API and HLS | `hyper`, `axum` | MIT |
| TLS, ACME | `rustls`, `instant-acme` | Apache-2.0 / MIT |
| HTTP/3, edge links | `quinn`, `h3` | MIT / Apache-2.0 |
| WebRTC (WHIP/WHEP) | `str0m` (sans-I/O) | MIT |
| SRT | `srt-tokio`, or `libsrt` via FFI | Apache-2.0 / MPL-2.0 |
| Demux and decode (MP3, AAC, FLAC, Vorbis) | `symphonia` | MPL-2.0 |
| Opus encode and decode | `libopus` via `audiopus` | BSD-3-Clause |
| Transcoding (v0.4) | `ffmpeg` child process, not linked | Operator-installed |
| MP3 encode (in-process, later) | LAME via `mp3lame-encoder`, linked dynamically | LGPL-2.0 |
| AAC encode | Through `ffmpeg` (v0.4); no in-process encoder planned | — |
| Linux socket options | `socket2` | MIT / Apache-2.0 |
| systemd notify and socket activation | `sd-notify`, `listenfd` | MIT / Apache-2.0 |
| Ogg mux and demux | `ogg` crate | BSD-3-Clause |
| Resampling | `rubato` | MIT |
| Config | `serde` + `toml` | MIT / Apache-2.0 |
| Password hashing | `argon2` | MIT / Apache-2.0 |
| Listener tokens (JWT, EdDSA/ES256 only) | `jsonwebtoken` | MIT |
| HMAC and SHA-2 (webhook signatures, key hashes) | `aws-lc-rs` | ISC / Apache-2.0 |
| Embedded state (keys, revocations, listening hours; v0.3) | `redb` | MIT / Apache-2.0 |
| Rate limiting | own code (`cmx-server`, `gate.rs`): open connections and rate in one entry per address, in a table that open connections bound | |
| Metrics, logs | `metrics` + Prometheus exporter, `tracing` | MIT |
| Admin UI | TypeScript SPA embedded in the binary | MIT |

The workspace is split into crates so each part can be tested, fuzzed and reused on its own: `cmx-core` (mounts, ring buffer, config, path rules), `cmx-icy` (ICY and the HTTP/1.x request parser), `cmx-codec` (MP3/ADTS/FLAC frame splitting, chunking), `cmx-server` (listeners, limits, routing, handlers), `cmx-ogg` (from v0.1: page parsing, header capture, chaining), `cmx-hls`, `cmx-webrtc`, `cmx-transcode`, `cmx-meta`, `cmx-auth`, `cmx-audit`, `cmx-api`, `cmx-dns` (questions to name servers, signed zone changes), `cmx-cli`.

## v1 scope and roadmap

Each release is usable in production on its own. The first one already works with every Icecast encoder and player, with metadata on every codec.

1. **v0.1 — Compatible core, metadata everywhere.** `SOURCE`/`PUT` ingest; pass-through delivery of MP3, AAC and Ogg (Opus, Vorbis, FLAC); metadata on **every** codec: ICY for MP3/AAC, Ogg chaining for Opus/Vorbis/FLAC, and an SSE push channel for browsers; `updinfo` and `status-json.xsl`; fallback mounts; TOML config with hot reload; Prometheus metrics.
   Also in v0.1, because the server is Internet-facing from day one on Linux: the data-path design above (chunks, bounded socket buffers), trusted-proxy and Cloudflare support, `[[listen]]` blocks with roles, auth-failure rate limiting, a hardened systemd unit and socket activation. Metadata: the `POST` metadata API, JSON format v1 over SSE and the snapshot endpoint, the session start-time header for timed titles, and native FLAC pass-through.
   - Gate: the v0.1 compatibility matrix passes. Sources: ffmpeg (`PUT` and legacy `SOURCE`), Liquidsoap, BUTT, Mixxx and the ESP32 mic streamer. Players: VLC, mpv/ffplay, Firefox, Chromium, Safari and an Android phone. Now-playing must update on every codec. A 5,000-listener local load test against Icecast 2.4.4 on the same machine is run and recorded. Decided 2026-11-23 (option B): with `workers = 1` Castomatrix uses less CPU and less total RSS than Icecast; with the default workers, and in memory per listener and PSS, it doesn't yet. That part of the criterion moves to the v0.2 gate. A 24 h soak shows no RSS or fd growth. Listeners work through Cloudflare with real client IPs logged.
2. **v0.2 — Leave Icecast.** Built-in TLS (`tls = on/auto`), ACME and PROXY protocol; listener shards; relay mode; Argon2id password hashes; `import icecast.xml`; fuzzing of every parser.
   - Gate: every parser is fuzzed in CI with no open findings, and at least one outside station has run a preview. The 5,000-listener comparison with Icecast 2.4.4 shows less CPU, RSS, PSS and memory per listener with default settings, and four cores carry more listeners than one, with server CPU at most 140% on four cores for 15,000 listeners.
3. **v0.3 — Private and paid streams.** Scoped API tokens; RBAC; full rate limits; **listener authentication** (signed tokens, personal keys, auth backend, Basic) with concurrent-stream limits, tiers, previews, revocation and session accounting; signed metadata and session webhooks; REST API; Icecast admin endpoints (`stats`, `listclients`, `killsource`, `killclient`, `moveclients`); ACME with DNS-01.
   - Gate: an external security review of auth and parsers, with no high findings open.
4. **v0.4 — Dashboard and transcoding.** A read-only admin dashboard over the REST API. One input to many renditions through a supervised `ffmpeg`, with metadata re-emitted natively on every output codec; dead-air detection and loudness normalisation; WebSocket push channel; virtual hosts; mTLS; JWKS key fetching; YP support; file sources (fallback and intro files) and static files from a configured directory; the bundled JS player.
5. **v0.5 — Scale out.** Origin/edge over the relay link with a control channel (config, keys, revocations, sessions, stats); zero-config edges with a join token; tiered edges; the director; capacity-aware `/readyz` and drain; origin standby; cluster-wide stats and concurrent-stream limits; HLS and LL-HLS with timed ID3; Cloudflare/CDN guide for HLS; HTTP/2 and HTTP/3; admin UI with control (kick, move listeners, metadata editor). With v0.5 nothing Icecast 2.4.4 does is missing ("Icecast compatibility and migration" → Catching up).
   - Gate: the public benchmark shows 25,000 listeners on one edge and 250,000 on one cluster.
6. **v0.6 — Live and interactive.** WebRTC WHIP/WHEP; SRT ingest; the rest of the admin UI; privacy-first analytics.
7. **v1.0 — Hardened.** API and config marked stable, docs site, migration guides, packaging for all targets, a published compatibility matrix for players and encoders.

## Licensing and clean-room rules

Castomatrix is dual-licensed **MIT OR Apache-2.0**, the Rust ecosystem standard. Icecast is GPL-2.0-only, so not a single line of its code may enter this repository. This is not legal advice; get a lawyer's review before 1.0.

- **Implement behaviour, never copy code.** Protocol and wire formats (ICY, `SOURCE`, `updinfo`, the `status-json` shape) are implemented from public specs and from observing a running Icecast over the network. No Icecast source, XSL files or documentation text are copied, translated or used as a template.
- **Contributors** sign off every commit (DCO) and confirm they did not port GPL code. PRs that look like a port of Icecast internals are rejected.
- **Dependency policy** is enforced by `cargo-deny`. Permissive licenses and MPL-2.0 are allowed. LGPL is allowed only when dynamically linked or optional. GPL and AGPL are denied.
- **Trademark.** "Icecast" is used only to describe compatibility ("Icecast-compatible", "migrate from Icecast"), never in the product name, logo or domain.
- Before announcing, check the name "Castomatrix" against EUIPO and USPTO trademark records, and secure the domains and the GitHub organisation.

## Open questions

- [x] **Bitrate-adaptive chunk sizes.** Resolved 2026-11-22: fixed `chunk_duration`, 100 ms in `standard` (spec "Data path", `docs/BENCHMARKS.md`).
- [x] **AAC encoding.** Resolved 2026-11-18: transcoding (v0.4) runs through an `ffmpeg` child process, which provides AAC without linking anything. AAC pass-through works from v0.1.
- [ ] **Chained Ogg Opus in browsers.** Measure real behaviour in Chromium, Firefox and Safari before choosing the default for `ogg_chain_on_metadata`. Safari 18.4+ plays Ogg Opus but has known timing bugs (WebKit 293310), so Safari needs its own column.
- [ ] **Per-user watermarking** of premium streams (to trace restreaming) needs transcoding per listener, which conflicts with zero-copy fan-out. Not planned; revisit if platforms ask.
- [ ] **Cloudflare request-body limit on a streaming `PUT`.** Confirm by observation whether the documented 100 MB cap cuts a long chunked or raw source upload, and after how long.
- [ ] **Icecast 2.5.0 observations.** Only 2.4.4 is available locally so far. Repeat the fixture capture against 2.5.0 (for example in a container) and record any differences.
- [x] **SHOUTcast v1/v2 source protocol.** Resolved 2026-12-24: left out until someone asks for it.
- [x] **Admin UI framework.** Resolved 2026-12-24: Preact, built into the binary; its size is checked when the work starts (v0.4).
- [ ] **Edge protocol.** Start with the HTTP relay link (decided 2026-11-18). Revisit QUIC or MoQ (Media over QUIC) only if benchmarks show the need.
- [ ] **Governance.** Solo maintainer at first, then a small core team. Decide where the project lives: a GitHub organisation, or self-hosted Forgejo with a GitHub mirror.
- [ ] **Name check.** EUIPO/USPTO search, plus domains.

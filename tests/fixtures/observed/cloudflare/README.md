# Observed behaviour: Cloudflare proxy

What Cloudflare does to a Castomatrix origin behind a proxied DNS record, measured over the
network from both ends: a client on a home connection, and `tcpdump` on the origin.

- Date: 2026-11-20
- Plan: Cloudflare Free. Proxied `A` record (orange cloud), no `AAAA` record. A Configuration
  Rule sets SSL to **Flexible** for this host name only (the rest of the zone is Full); the zone
  has Always Use HTTPS and HSTS on.
- Origin: a 1 vCPU / 1 GiB virtual server, Ubuntu 24.04, Castomatrix 0.0.1 under `packaging/systemd/castomatrix.service`. Listeners on
  `0.0.0.0:80`/`[::]:80` and `8080`, sources on `8000`, `trusted_proxies = ["cloudflare"]` with
  the ranges in `cloudflare-ips.txt` (fetched by `scripts/update-cloudflare-ips.sh` that day).
- Sources on the server: ffmpeg 6.1 tone, MP3 128k on `/autodj` and Ogg Opus 96k on `/opus`.
- Tools: curl 8.5, ffmpeg 6.1, Python 3 (small clients, a throwaway origin for the idle tests),
  `tcpdump`.
- The host name is written as `stream.example.com`, the client address as `203.0.113.7`, and
  the country as `XX`. `cf-ray`, `Report-To`/`NEL`, dates and session ids are replaced.

Files:

| File | What it shows |
| --- | --- |
| `origin-request-*.txt` | Request heads as they reached the origin (from `tcpdump`): a listener with `Icy-MetaData: 1`, `HEAD`, `/status-json.xsl`, SSE with `Last-Event-ID`, a `Range` request |
| `origin-request-put-*.txt` | Source `PUT` heads as forwarded (`Authorization` redacted; the source ran on the origin host, written as `198.51.100.20`): ffmpeg `icecast://` (no body framing) and a short chunked curl upload |
| `listener-*.headers` | Response heads the client got: MP3 over HTTP/2, HTTP/1.1 and HTTP/1.0, Opus, `HEAD`, SSE, `Range` |
| `cloudflare-ips.txt` | Cloudflare's published ranges that day (used by the fixture test in `crates/cmx-server/src/proxy.rs`) |

## Findings

### What the origin receives
1. Cloudflare connects over **HTTP/1.1** with `Connection: Keep-Alive`, whatever the client
   spoke (HTTP/2, 1.1 or 1.0). Castomatrix answers `Connection: close`; Cloudflare opens a new
   origin connection per request.
2. Added on every request: `CF-Connecting-IP` (the client), `X-Forwarded-For` (the client
   only, one hop), `X-Forwarded-Proto: https`, `CF-Visitor: {"scheme":"https"}`,
   `CF-IPCountry`, `CF-Ray`, `CDN-Loop: cloudflare; loops=1`, and
   `Accept-Encoding: gzip, br` (replacing the client's). Header names keep the client's case;
   the ones Cloudflare adds are mixed case.
3. Passed through unchanged: `Icy-MetaData`, `User-Agent`, `Range`, `Last-Event-ID`, `Accept`,
   and the method (`HEAD` stays `HEAD`; `SOURCE` too, see below).
4. The TCP peer is a Cloudflare edge address inside the published ranges (seen: 104.22.x,
   104.23.x, 162.158.x, 172.70.x, 172.71.x). Castomatrix logs `peer=203.0.113.7 via
   172.71.247.90:12980`: **the real client IP works**.
5. **Flexible SSL maps only 443 → origin port 80 over plain HTTP.** On another HTTPS port
   (8443), Cloudflare still connects to the same port on the origin **with TLS** (ClientHello
   seen in the capture), even with the Flexible rule; it accepted a self-signed P-256
   certificate and refused an Ed25519 one (525). With Full mode, a listener on port 80 gets
   nothing: Cloudflare goes to 443 (522 when that port is closed).

### What the listener receives
6. Status, `Content-Type`, `Cache-Control`, `Expires`, `Pragma`, `X-Content-Type-Options`,
   every `icy-*` header (UTF-8 value intact, `icy-name: Castomatrix test — AutoDJ`), and the
   `Castomatrix-*` headers arrive unchanged. `Server` becomes `cloudflare`; Cloudflare adds
   `cf-cache-status: DYNAMIC`, `cf-ray`, `report-to`/`nel`, and the zone's HSTS header.
   Cloudflare writes `icy-name: x` with a space where the origin sent `icy-name:x`.
7. **HTTP/1.1 clients get the stream as `Transfer-Encoding: chunked`** with
   `Connection: keep-alive`, although the origin sent an unframed body with `Connection: close`.
   **HTTP/1.0 clients get the raw body** (first bytes `ff fb`, an MP3 frame) with
   `Connection: close` under an `HTTP/1.1 200 OK` status line. Old radios that speak HTTP/1.0
   and can't parse chunked encoding still play.
8. ICY metadata survives byte for byte: 24 blocks in 22 s, each exactly `icy-metaint` (16000)
   audio bytes apart, UTF-8 titles (`Ștefan Hrușcă – Colind ’96`) intact, about 0.4 s after
   `updinfo` (the next block boundary).
9. `HEAD` gets the `GET` headers and no body. `Range: bytes=0-100` is ignored (200, full
   stream), as from the origin directly.
10. Plain `http://` gets a `301` to `https://` (the zone's Always Use HTTPS). Hardware radios
   that can't do HTTPS need a host name without it, or a direct DNS-only record.

### Buffering
11. **No response buffering** for audio or SSE. Bytes arrive at the same rate as from the origin
   directly: about 45 KB in the first second (the 2 s burst), then 16 KB/s for MP3 128k; time to
   first byte 0.15–0.16 s through Cloudflare against 0.09–0.13 s direct. SSE events arrive
   10–20 ms after the same events on a direct connection; keepalive comments pass through.

### Idle cut-off (a throwaway origin on 8443 that goes silent on purpose)
12. **A response that sends nothing for 125 s is cut**: headers then silence → closed at
   125.2 s; 5 s of bytes then silence → closed at 130.1 s. The client already has a `200`, so
   it sees the stream end (HTTP/2 `INTERNAL_ERROR`), not a 524.
13. Any byte resets the timer: one byte every 30 s, and one every 110 s, both stayed open for
   the whole 7-minute test. The 15 s SSE keepalive is well inside this
   (`crates/cmx-server/src/sse.rs` checks it at compile time).

### Sources through Cloudflare (`PUT` to `https://stream.example.com/live`)
14. **ffmpeg's `icecast://` protocol cannot publish through Cloudflare.** It sends
   `PUT … HTTP/1.1` with `Expect: 100-continue` and neither `Content-Length` nor
   `Transfer-Encoding`, then streams. Cloudflare forwards the head without a body framing
   header, so the origin sees an empty body: 0 bytes arrived (`source idle timeout` with the
   default 10 s; with 10 min, Cloudflare closed it after about 125 s). ffmpeg reports no error.
   The same happens with `-legacy_icecast 1` (`SOURCE`).
15. **`SOURCE` itself is forwarded**: an unauthenticated `SOURCE /live` got Castomatrix's `401`
   (`WWW-Authenticate: Basic realm="Castomatrix"`) through Cloudflare. It fails only for the
   framing reason above.
16. **A chunked `PUT` works, after a delay.** Cloudflare holds the start of the request until it
   has about **1 MiB** of body, then forwards it in one go and streams the rest in real time:
   FLAC at about 140 KB/s reached the origin after 7 s; MP3 128k (16 KB/s) after **65 s**
   (1035 KB at once, then 15–16 KB/s). A live source through Cloudflare starts a minute late at
   128 kbit/s, and later at lower bitrates.
17. How the body is forwarded: a chunked body that ends before about 1 MiB is held whole and
   forwarded with a `Content-Length` (`origin-request-put-chunked-short.txt`: 243297 bytes,
   15 s of MP3); a longer one is forwarded as `Transfer-Encoding: chunked` once the first ~1 MiB
   is in. ffmpeg's unframed request reaches the origin without `Expect` and without any framing
   header (`origin-request-put-ffmpeg-unframed.txt`), with `Host: stream.example.com:443`.
18. **Body limit: 100 MiB.** A chunked FLAC `PUT` (about 140 KB/s) was cut after
   104,877,333 bytes sent (100 MiB plus a few KB in flight), 760 s in: the request stream was
   reset (HTTP/2 `INTERNAL_ERROR`) with no `413`, and the origin saw the connection close
   (`source closed the connection`, 104.9 MB received). At 128 kbit/s that is about 1 h 49 min
   of audio.

### Not observed (yet)
- IPv6 between Cloudflare and the origin (no `AAAA` record) and an IPv6 client
  (the client network had none); `CF-Connecting-IP` with an IPv6 address.
- `cloudflared` Tunnel.
- Cloudflare's behaviour under heavy load or for long-running listeners (the 24 h soak of
  2026-11-20 ran over loopback, not through Cloudflare).

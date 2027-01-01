# Compatibility matrix

First over HTTP (v0.1), then [over HTTPS](#over-https-v02) (v0.2).

Which sources and players work with Castomatrix, per codec, and whether they show the title. It is
the v0.1 release gate (spec "v1 scope"). Each cell shows: **plays** (✓, or what goes wrong), then
**title** (how the player shows it). "–" means not tested yet.

Test station: `scripts/compat-server.sh` runs the release build on your PC. It publishes a test
tone on one mount per codec, with ffmpeg, and changes every title every 15 s
(`Compat N — ăîșț ü`, non-ASCII on purpose). It also has two mounts, `/ext` and `/ext2`, for your
own encoders. `scripts/compat-auto.sh` runs the mpv and VLC rows.

## Players

Run on 2026-11-23 (release build), 35 s per mount for mpv and VLC, 20 s per mount
for Chromium. There were no decode errors in any run. Firefox: 2026-11-26, headless
over WebDriver, 35 s per mount, an `<audio>` element and the mount's SSE channel. The Ogg columns
were run again on 2026-11-27 after the fix in note 8, 50 s per mount with four or five title changes
each, in Firefox, Chromium 158 (WebDriver too), mpv, VLC and ffmpeg.

| Player | MP3 | AAC | Opus | Vorbis | FLAC in Ogg | FLAC (native) | MP3, legacy `SOURCE` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| ffmpeg 6.1 (CI tests) | ✓ ICY title | ✓ (title see note 1) | ✓ across chains | ✓ across chains | ✓ across chains | ✓ | ✓ |
| mpv 0.37 | ✓ every title | ✓ every title | ✓ every title | ✓ every title | ✓ first title only (note 2) | ✓ no title (note 3) | ✓ every title |
| VLC 3.0.20 | ✓ every title | ✓ every title | ✓ follows chains (since the fix in note 15) | ✓ follows chains (since the fix in note 15) | ✓ follows chains (since the fix in note 14) | ✓ no title (note 3) | ✓ every title |
| Chromium 157/158 (`<audio>` + SSE) | ✓ SSE titles | ✓ SSE titles | ✓ SSE titles | starts after ~9–12 s (note 4) | ✓ SSE titles, a wait of up to 1 s now and then (note 4) | ✓ SSE titles (note 5) | ✓ SSE titles |
| Firefox 161 (`<audio>` + SSE) | ✓ SSE titles | ✓ SSE titles | ✓ SSE titles, across chains (note 8) | starts after ~11 s (note 4), then ✓ (note 8) | ✓ SSE titles, across chains (note 8) | ✓ SSE titles | ✓ SSE titles |
| Safari (macOS; no device yet, not a v0.1 blocker) | – | – | – | – | – | – | – |
| Safari (iOS; no device yet, not a v0.1 blocker) | – | – | – | – | – | – | – |
| Android phone: Chrome, Brave, Vanadium, VLC, StreamJockey (note 10) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| VLC (desktop, title in the window), 2026-12-23 | ✓ the window title changes (note 12) | – | – | – | – | – | – |

**Notes**

1. **ffmpeg and the AAC title.** ffmpeg's AAC probe prints the metadata before the first ICY block
   arrives, so the AAC title isn't shown there. AAC decodes cleanly through title changes, and the
   socket tests check where the title blocks sit.
2. **mpv on FLAC in Ogg** plays across the new chains (it logs "Linearizing discontinuity") but keeps
   showing the first chain's title. With Opus and Vorbis it shows every change.
3. **Native FLAC** carries a title only in its header, at the start (mpv, VLC and ffmpeg show it,
   note 7). It has no way to change it in the stream (spec "Metadata"), so `updinfo` titles go over
   the JSON channels: SSE, `/metadata.json` and the history endpoint.
4. **Browsers and live Vorbis; Chromium and new Ogg chains.** Chromium and Firefox both take 9–12 s
   to start live Vorbis. That is the browsers': Icecast 2.4.4 gives Chromium the same delay with
   the same source (observed). Before the fix in note 8, Chromium stalled for 1–2 s at each new
   Vorbis or FLAC chain; on 2026-11-27 it played every chain, with a wait of up to 1 s twice in
   50 s on FLAC and once on Opus, not tied to the title changes. Stations that care can set
   `ogg_chain_on_metadata = false` and rely on SSE, or use Opus.
5. **Chromium's `currentTime` on native FLAC** starts at the stream's age (it reads the sample number
   in the frame headers). It plays normally.

**Browsers** open at most 6 connections per host over HTTP/1.1. A page that plays one stream and
follows its SSE channel uses 2. Test pages that open many streams at once stall the later ones,
which says nothing about the server.

## Sources

| Source | `PUT`/`SOURCE` | MP3 | AAC | Opus | Vorbis | FLAC | Title from the encoder |
| --- | --- | --- | --- | --- | --- | --- | --- |
| ffmpeg 6.1 | `PUT` and legacy `SOURCE` | ✓ | ✓ | ✓ | ✓ | ✓ (Ogg, native) | ✓ the file's tags, in every codec (note 7); `updinfo` ✓ |
| A new title from inside the stream (`curl -T`): a second Ogg chain, a second ID3v2 tag, or (native FLAC) files joined end to end | `PUT` | ✓ | ✓ | ✓ | ✓ | ✓ Ogg FLAC; native FLAC since the fix in note 9 | ✓ every change (notes 7, 9) |
| Maintainer's shell encoder over the LAN (ffmpeg; fdkaac for HE-AAC), 2026-11-23 | `PUT` | ✓ | ✓ AAC-LC and HE-AAC v2 (note 6) | ✓ | ✓ | ✓ | – |
| Liquidsoap 2.2.4 (2026-11-26) | legacy `SOURCE` (its default) and `PUT` with chunked transfer | ✓ | ✓ (its ffmpeg encoder) | ✓ | ✓ | ✓ (Ogg, native) | ✓ every track: `updinfo` for MP3, AAC and native FLAC, a new chain for Ogg |
| BUTT 0.1.37, 2026-12-23 | – | ✓ (note 12) | – | – | – | – | ✓ `updinfo` |
| Mixxx 2.5.7, 2026-12-23 | – | ✓ (note 12) | – | – | – | – | ✓ `updinfo` |
| ESP32 mic streamer (raw `PUT`, `Expect: 100-continue`), 2026-12-23 | `PUT` | – | – | ✓ (note 11) | – | – | – (it sends none) |

6. **HE-AAC v2 (and HE-AAC) need the full fdk-aac library.** Ubuntu's `libfdk-aac2` refuses
   profiles 5 and 29 (`ERROR: unsupported profile`) and only encodes AAC-LC, and ffmpeg's own AAC
   encoder is LC only. With fdk-aac built from source, `fdkaac -p 29 -f 2` piped into ffmpeg
   (`-c:a copy -f adts`) streamed and played without problems. An ADTS header can only describe
   the AAC-LC core, at half the sample rate and in mono, so players may show 22.05 or 24 kHz mono
   while they play the full rate in stereo.

7. **Titles from the encoder, inside the stream** (2026-11-23, a tagged music file). ffmpeg sent the
   file's tags (ID3v2 for MP3 and AAC, Vorbis comments for Ogg and native FLAC, including large
   Serato tags). The server took the title in every codec. It showed in `/metadata.json`, SSE,
   mpv and VLC (ICY title on MP3 and AAC, the item's name on Ogg and FLAC), and ffmpeg; no decode
   errors. A title change from inside the stream (a new Ogg chain with new tags, as Liquidsoap
   sends, or a second ID3v2 tag in MP3) showed in SSE, mpv and VLC every time, with `ăîșț`
   intact. The server takes the ID3v2 tag out of the audio, so listeners never decode it. Read
   from the file directly, ffmpeg gives decoder errors there. ffmpeg's warning "non
   monotonically increasing dts" at a new Vorbis chain comes from the same file without the
   server too.

8. **Firefox and the server's own chains (fixed 2026-11-27).** With `ogg_chain_on_metadata` (the
   default) the server starts a new Ogg chain on every `updinfo` title. It used to end the old
   chain with an empty EOS page, and Firefox froze there, with no error event, while the SSE
   titles went on. Chains the source makes itself (Liquidsoap, a chained file) played through,
   because their EOS flag sits on the last audio page. Checked with the same captured stream
   served without the server: an empty EOS page, no EOS at all, or an empty one with granule −1
   all stopped Firefox; the EOS flag on the last audio page played through every chain. The
   server now does the same: the EOS flag goes on the next page of the old chain that ends with
   a whole packet, and the new chain starts after it. Firefox then plays through every chain on
   Opus, Vorbis and FLAC in Ogg, and reloads the stream's metadata at each one. Chromium, mpv,
   VLC and ffmpeg play them as before. (VLC's "lose synchronization" warning after each FLAC
   `STREAMINFO` shows with a plain ffmpeg FLAC-in-Ogg file too.)

9. **Native FLAC files joined end to end** (2026-11-26). Each file starts with its own `fLaC`
   header, the only place native FLAC can carry a title. The server used to drop the later
   headers, together with the last frame before each, and keep the first title. Since the fix
   it takes each file's title for SSE, `/metadata.json` and the history, keeps every frame, and
   still sends listeners one continuous stream with the first header (a player can't take a
   second one mid-stream), so players themselves show only the first title.

10. **Android** (2026-12-23), by the maintainer over Wi-Fi: every test mount plays, the
    titles change and `ăîșț ü` shows correctly. Reported for the five apps together, not per app
    and codec.

11. **ESP32** (2026-12-23), over Wi-Fi: Opus, 48 kbit/s mono. A 60 s capture from the
    mount decodes with no warnings, and the station name (`Ice-Name`) reaches listeners as
    `icy-name`. The firmware's other codecs (MP3, AAC) were not run.

12. **BUTT, Mixxx and VLC's window title** (2026-12-23), by the maintainer.
    BUTT and Mixxx each streamed MP3 at 128 kbit/s to `/ext2` in a short session (61 s and 21 s in
    the server log), each with one title, no junk bytes and no warnings. Their other codecs were
    not run. In desktop VLC the window title follows the title changes; checked on MP3.

13. **After another source took the mount over** (2026-12-30, `takeover = "higher"`). Liquidsoap 2.2.4 tries again
    every 4 s, is refused while the source with the higher priority is on air, and is back by itself after that one
    leaves (2.8 s later in the test). ffmpeg 6.1 ends with an error (`Broken pipe`), so it needs something that starts it
    again. Listeners stay connected; the longest gap was 0.12 s, the same as with `takeover = true`. BUTT and Mixxx
    were not run.

Also on 2026-11-23, the maintainer played every test mount of `scripts/compat-server.sh` by hand
over the LAN with VLC and a browser, with no problems.

## Over HTTPS (v0.2)

Run on 2026-12-29 by `scripts/compat-https.py` (release build) on one PC: every encoder and player at the same time,
45 s, a new title every 10 s, a certificate from a test authority that the clients checked (not the browsers, nor ffmpeg as a source).
The same run over plain HTTP (`PLAYERS_OVER=http`) is the comparison. The only difference is VLC's ICY titles (note 13).

| Player over HTTPS | MP3 | AAC | Opus | Vorbis | FLAC in Ogg | FLAC (native) |
| --- | --- | --- | --- | --- | --- | --- |
| ffmpeg 6.1 | ✓ | ✓ | ✓ across chains | ✓ across chains | ✓ across chains | ✓ |
| mpv 0.37 | ✓ every title | ✓ every title | ✓ every title | ✓ every title | ✓ (note 2) | ✓ (note 3) |
| VLC 3.0.20 | ✓ **no titles** (note 13) | ✓ **no titles** (note 13) | ✓ follows chains (since the fix in note 15) | ✓ follows chains (since the fix in note 15) | ✓ follows chains (since the fix in note 14) | ✓ (note 3) |
| Chromium 159 (`<audio>` + SSE) | ✓ SSE titles | ✓ SSE titles | ✓ SSE titles | starts after ~10 s (note 4) | ✓ SSE titles | ✓ SSE titles |
| Firefox 161 (`<audio>` + SSE) | ✓ SSE titles | ✓ SSE titles | ✓ SSE titles | starts after ~10 s (note 4) | ✓ SSE titles | ✓ SSE titles |

| Source over HTTPS | MP3 | AAC | Opus | Vorbis | FLAC | Titles |
| --- | --- | --- | --- | --- | --- | --- |
| ffmpeg 6.1 (`-tls 1`) | ✓ `PUT` and legacy `SOURCE` | ✓ | ✓ | ✓ | ✓ (Ogg, native) | `updinfo` over HTTPS ✓ |
| Liquidsoap 2.2.4 (`http.transport.ssl`) | ✓ `SOURCE` | ✓ `PUT` | ✓ `PUT` | ✓ `PUT` | ✓ `PUT` (Ogg) | ✓ every one |
| `curl -T -` | ✓ | – | – | – | – | – |
| BUTT, Mixxx, ESP32 | – | – | – | – | – | – |

- **`redirect_to_https = "always"`:** ffmpeg, mpv and VLC follow an `http://` link to HTTPS and play.
- **nginx 1.24 and Caddy 2.6 that end TLS** in front of a plain port, nginx with the example of `docs/DEPLOY.md`: full rate, every ICY and SSE title.
- **Not tried over HTTPS:** BUTT, Mixxx, the ESP32, Android and Safari.

13. **VLC 3 shows no ICY titles over HTTPS.** It doesn't ask for them there (no `Icy-MetaData` in its request, seen in its log), so no server can
    send any. Over HTTP it asks. Opus and Vorbis titles work over both, as they are in the stream.

14. **VLC went silent on FLAC in Ogg after a title change** (found and fixed 2026-12-29; HTTP and HTTPS). It went on, but its log said `buffer too
    late: dropped` for all audio after the first new chain. It takes two things: a new chain, which the server starts at each `updinfo` title, and
    Ogg pages of about 1 s, which ffmpeg writes for FLAC. It is VLC's: FLAC files of ffmpeg joined end to end and served without Castomatrix do the
    same. The server now cuts FLAC pages longer than 250 ms into pages of up to 100 ms, or of one frame. With three title changes in 40 s VLC then
    dropped nothing, against 171 buffers before. The ✓ here before was wrong: the check counted chains, not dropped sound.

15. **VLC lost sound at every title change on Opus and Vorbis** (found and fixed 2026-12-30). With ffmpeg's pages of 1 s, VLC 3.0.20 skipped about
    1 s of the programme at each new chain and was then silent for 0.7 to 0.9 s. It is VLC's: files of ffmpeg joined end to end and served without
    Castomatrix do the same, and mpv plays the same streams without a gap. The server now cuts Opus and Vorbis pages as in note 14, with the packets
    unchanged. Measured in what VLC plays (a tone that rises steadily, so that skipped sound shows too), three to six changes in 44 to 80 s:

    | VLC at a title change | Before | Now |
    | --- | --- | --- |
    | Opus | 1 s skipped, 0.7–0.9 s silent | up to 0.04 s silent |
    | Vorbis | 1 s skipped, 0.9 s silent | up to 0.08 s silent |
    | FLAC in Ogg (cut since note 14) | – | 0.12 s silent |

    - **What is left on Vorbis:** VLC now starts at once instead of after about 4 s, but is silent one time for about 1.6 s soon after the start,
      while it fills its buffer again. In both runs of `scripts/compat-https.py` it did
      so a second time later on; in ten recordings of its sound it did not.
    - **At the start of Opus** it used to drop about 100 buffers of 20 ms; now about 10.
    - **Cost:** about 2 kbit/s per listener for the added page headers. Pages of 250 ms or less are left as they are.
    - Firefox, Chromium, mpv and ffmpeg play as before; both browsers started live Vorbis about 2 s sooner in this run.

16. **Firefox and VLC stopped at a move to the fallback, on Opus, Vorbis and FLAC in Ogg** (found and fixed 2026-12-29). When the encoder of a
    mount stopped, its listeners went to the fallback without the end of the old stream (its last page, with the EOS flag). Firefox 161 then goes
    silent for good, with no error event. VLC logs `Broken Ogg stream (serialno) mismatch`, and on Vorbis dropped 140 to 260 buffers. mpv, ffmpeg and
    Chromium play on, and MP3 isn't affected. Three changes:
    - listeners get the last audio of the mount, and then the fallback (in every codec);
    - the server ends a stream that its source left open (an encoder that crashed, a takeover, the listeners' return to the live mount), with a
      page that repeats the last packet at the same position. An empty last page isn't enough for Firefox;
    - a mount that listeners left while it went on starts a new Ogg chain, with the same title. Else they find the same serial number when they come
      back, as when an encoder drops out twice, and Firefox stops there too. This needs `ogg_chain_on_metadata` (on by default).

    Tried with an encoder that stops, returns, crashes and returns: Firefox, Chromium, mpv, ffmpeg and VLC play through all four switches in every
    codec, over HTTP and HTTPS. What was left is VLC's: about 2 s of Opus lost at a move to a fallback that has been on air for a while (101 buffers
    of 20 ms; since the shorter pages of note 15 about 10). In the same test through Icecast 2.4.4 it lost 250 of them on Opus and logged two broken streams.

## Private mounts (v0.3, on `main`)

Run on 2027-01-01 by `scripts/compat-private.py` on one PC: an MP3 mount with `access = "private"` and a user name and password, over HTTPS.
A wrong password got `401` from every program.

| Program | The login in the address (`https://ana:…@…`) |
| --- | --- |
| curl, ffmpeg 6.1, mpv 0.37, VLC 3.0.20 | ✓ |
| Chromium 159, Firefox 161 | ✓ in the address bar |
| Castomatrix as a relay (`username`, `password_env`) | ✓ (`cargo test`, over HTTP on one machine) |

| In a web page on another origin, listed in `cors_origins` | Chromium 159 | Firefox 161 |
| --- | --- | --- |
| `<audio>` with the login in `src` | ✗ | ✓ |
| `<audio>`, once the browser has the login | ✓ | ✓ |
| `<audio crossorigin="use-credentials">` | ✗ | ✗ |
| `EventSource` with `withCredentials`, once the browser has the login | ✓ | ✓ |
| `fetch` with an `Authorization` header: titles | ✓ | ✓ |
| `fetch`: sound | ✗ | ✗ |

The ✗ on `crossorigin` and on `fetch` of sound: streams send no CORS headers, on public mounts either. Only the JSON channels do.

Signed links and the cookie (`docs/DEPLOY.md`, section 2), in the same run. A forged token got `401` from every program.

| Program | Link with `?token=` |
| --- | --- |
| curl, ffmpeg 6.1, mpv 0.37, VLC 3.0.20 | ✓ |

| In a web page | Chromium 159 | Firefox 161 |
| --- | --- | --- |
| Link in `<audio>` or `EventSource`, page on the same site or another | ✓ | ✓ |
| Cookie from `POST /auth/session`, page on the same site (another origin) | ✓ | ✓ |
| Cookie, page on another site | ✗ | ✗ |

The last ✗ is meant to be: the cookie is `SameSite=Lax`, and browsers block cookies of other sites more and more.

Listen keys (`docs/DEPLOY.md`, section 2), in the same run. A wrong key got `401` from every program. Plain HTTP is a mount with `require_tls = false`; without that, curl got `403`.

| Program | `?key=`, HTTPS | `?key=`, plain HTTP | As the password (`https://radio:cmxk_…@…`) | The same, plain HTTP |
| --- | --- | --- | --- | --- |
| curl, ffmpeg 6.1, mpv 0.37, VLC 3.0.20 | ✓ | ✓ | ✓ | ✓ |
| Castomatrix as a relay | – | – | – | ✓ (`cargo test`, on one machine) |
| Chromium 159, Firefox 161: `<audio>` in a page | ✓ | ✓ | ✗ | – |
| Chromium 159, Firefox 161: `EventSource` in a page | ✓ | ✓ | – | – |

VLC opens a stream with an `icy-name` header a second time over plain HTTP, as `icyx://`, and leaves the login out (also from Icecast, if the station has a name). So this server leaves that header out
for a request with a login that doesn't ask for ICY titles; VLC then plays, without titles. The browsers' ✗: they don't send a login from the
address of a sound by themselves, and this server doesn't make them ask for one where only keys are taken. No hardware radio was tried.

The station's own backend (`[mount.callback]`, `docs/DEPLOY.md`, section 2), in the same run. A wrong login got `401` from every program.

| Program | JSON, HTTPS: login in the address | JSON, HTTPS: `?ticket=` | Icecast's format, plain HTTP: login in the address | The same: `?ticket=` |
| --- | --- | --- | --- | --- |
| curl, ffmpeg 6.1, mpv 0.37, VLC 3.0.20 | ✓ | ✓ | ✓ | ✓ |
| Chromium 159, Firefox 161: `<audio>` and `EventSource` in a page | – | ✓ | – | – |

The backend in Icecast's format was told about everybody who left. `scripts/check-import.py` runs one such backend behind Icecast 2.4.4 and behind the imported config: it got the same questions in the same order.
Behind Icecast 2.5.0 the order and the answers were the same too; its form has one field more (`server-instance`), and no `user` and `pass` without a login.

One stream for each user (`max_streams = 1`, `docs/DEPLOY.md`, section 2), in the same run. The program plays; after 4 s a second device of the same user starts. It has to play on for 25 s, whatever the first one does.

| The first device | The second one played on | The first one tried again, and got `429` |
| --- | --- | --- |
| curl, mpv 0.37 | ✓ | no |
| ffmpeg 6.1, told to reconnect | ✓ | 4 times |
| VLC 3.0.20 with `--loop`, HTTPS | ✓ | 16 times |
| The same over plain HTTP | ✓ | 33 times |
| Chromium 159, Firefox 161: `<audio>` in a page | ✓ | no |

Each of them plays alone without throwing itself out, also VLC over plain HTTP, which opens its stream twice.

Previews and messages for refused listeners (`preview`, `on_denied`, `docs/DEPLOY.md`, section 2), in the same run, as MP3 and as Opus (2027-01-01). A preview of 8 s ends, and the message follows on the same connection. And a listen key that is not good.

| Program | Plays on into the message, and 10 s later still | A key that is not good: hears the message |
| --- | --- | --- |
| curl, ffmpeg 6.1, mpv 0.37 | ✓ | ✓ |
| VLC 3.0.20, HTTPS and plain HTTP | ✓ | ✓ |
| Chromium 159, Firefox 161: `<audio>` in a page | ✓ | ✓ |

None of them connected again in between. In Chromium `currentTime` jumps ahead when an Opus message begins; the sound goes on. So a page should not measure the preview by it.

## Network

| Path | Result |
| --- | --- |
| Cloudflare proxy (Free plan) | ✓ listeners, ICY titles, SSE, real client IPs; sources must not go through it (observed 2026-11-20, `tests/fixtures/observed/cloudflare/`) |
| nginx 1.24 | ✓ the `docs/DEPLOY.md` example as written (2026-11-26): MP3 and Opus start at once and keep full rate for 75 s, ICY titles and `icy-metaint` pass, SSE as fast as direct, the status page, the real client IP logged, a forged `X-Forwarded-For` from the client ignored. HTTP/1.1 clients get the stream chunked |
| Caddy 2.6 | ✓ the same, with the `docs/DEPLOY.md` example on a plain-HTTP port (`:19082`, `auto_https off`) instead of a host name |

## How to run the rest

On this PC: `scripts/compat-server.sh`. It prints the LAN addresses and the encoder password. The
firewall must allow ports 8080 and 8000 from your LAN.

- **Players:** open `http://<this PC>:8080/test.mp3` (and `test.aac`, `test.opus`, `test.ogg`,
  `test.flac`, `test-native.flac`, `test-legacy.mp3`) and watch for about 40 s. Does it play? Does the
  title change every 15 s, and does `ăîșț ü` show correctly? In a browser, the status page
  `http://<this PC>:8080/` shows now-playing as well.
- **Encoders:** Icecast 2 settings, server `<this PC>`, port 8000, mount `/ext`, user `source` and
  the printed password. Send a title from the encoder, then check it in mpv
  (`mpv http://<this PC>:8080/ext`) and on the status page. Do this for each codec the encoder
  offers.
- `scripts/compat-auto.sh` reruns the mpv and VLC rows, `scripts/compat-https.py` everything over HTTPS.

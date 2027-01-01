# Observed behaviour: Icecast 2.4.4

Clean-room provenance record. Everything in this folder was captured **over the network** from
a running Icecast 2.4.4 (Ubuntu `icecast2` package binary, `Server: Icecast 2.4.4`). No Icecast
source code, XSL files or documentation text was read.

- Date: 2026-11-18
- Server: `scripts/reference-icecast.sh` (throwaway config, `127.0.0.1:8010`, burst-on-connect on,
  `/live.mp3` with `fallback-mount=/fb.mp3` and `fallback-override=1`)
- Sources: `scripts/publish-all-codecs.sh` (ffmpeg 440 Hz tone: MP3 128k, AAC-LC 96k ADTS,
  Ogg Opus 64k, Ogg Vorbis 96k, Ogg FLAC, and MP3 64k via legacy `SOURCE`), plus a Python
  socket client imitating the ESP32 mic streamer's handshake
- Tools: curl, ffmpeg, Python

Files:

| File | What it shows |
| --- | --- |
| `get-<mount>-icy{0,1}.headers` | Listener response headers per codec, without/with `Icy-MetaData: 1` |
| `head-live.mp3.headers` | Response to `HEAD /live.mp3` |
| `get-unknown.{headers,body}` | Response for an unknown mount |
| `icy-mp3-first-block.bin` | First 16000 audio bytes + first metadata block + next 16000 bytes + empty block (metaint 16000) |
| `status-json-{0-sources,1-source,6-sources,after-updinfo}.json`, `status-json.headers` | `/status-json.xsl` shapes |
| `updinfo-responses.txt` | `/admin/metadata?mode=updinfo` replies per codec and auth case |
| `source-handshakes.txt` | Replies to `PUT` / `SOURCE` handshakes (Expect, chunked, busy mount, bad password, bad path) |
| `relay-view.txt` | What a relay sees (2026-12-29, `scripts/observe-relay.py`); findings below |

## Findings

### Listener side
1. Status line is always `HTTP/1.0 200 OK` (even for HTTP/1.1 requests). Headers include
   `Server`, `Connection: Close`, `Date`, `Content-Type`, `Cache-Control: no-cache, no-store`,
   `Expires: Mon, 26 Jul 1997 05:00:00 GMT`, `Pragma: no-cache`, then lowercase `icy-*` headers
   with **no space after the colon** (`icy-name:Obs MP3`).
2. `icy-*` headers come from the source's `ice-*` headers: `icy-name`, `icy-description`,
   `icy-genre`, `icy-url`, `icy-pub`. `icy-br` is only present when the source sent bitrate info.
   `icy-metadata:1` is sent on every mount, whatever the codec.
3. **`icy-metaint:16000` is sent only for MP3 and AAC mounts**, and only when the request has
   `Icy-MetaData: 1`. Ogg mounts (Opus, Vorbis, FLAC) never get it: no ICY blocks are
   interleaved into Ogg.
4. The first metadata block a new listener receives carries the current title. Later blocks
   are a single `0x00` byte until the title changes.
5. **`HEAD` on a mount returns `400 Bad Request`.** Castomatrix should answer `HEAD` with the
   same headers as `GET` and no body.
6. Unknown mount: `404 File Not Found`, HTML body.

### Metadata (`/admin/metadata?mode=updinfo`)
1. Source credentials and admin credentials are both accepted. A wrong password gets
   `401 Authentication Required` with `WWW-Authenticate: Basic realm="Icecast2 Server"`.
   An unknown mount gets `400`, "Source does not exist".
2. Success body: `<?xml version="1.0"?>\n<iceresponse><message>Metadata update successful</message><return>1</return></iceresponse>`.
3. **Opus and FLAC mounts refuse the update.** The message is "Mountpoint will not accept URL
   updates", but the status is still `200` and the body still says `<return>1</return>`, so
   encoders think it worked. This is the main Icecast limitation Castomatrix removes.
4. **Vorbis mounts accept it, and Icecast starts a new Ogg chain:** a new BOS page with a new
   serial and a fresh comment header holding the title (it also adds a `server=…` comment).
5. **ICY `StreamTitle` is sent with apostrophes unescaped:** `StreamTitle='Guns N' Roses - Don't Cry';`.
   Players evidently parse up to the closing `';`.
6. **Charset handling is broken for UTF-8.** Without a `charset` parameter, the `song` value is
   treated as Latin-1. The ICY bytes are passed through unchanged (raw UTF-8), but
   status-json shows mojibake (`ăîș` → `Ä\u0083Ã®È\u0099`). With `charset=UTF-8`,
   status-json shows HTML numeric entities (`&#259;î&#537;`) instead of UTF-8.
7. status-json shows a change about one request later than the update (asynchronous stats).

### `status-json.xsl`
1. `icestats` keys: `admin`, `host`, `location`, `server_id`, `server_start`,
   `server_start_iso8601`, and `source` when at least one source is connected.
2. **`source` is absent with 0 sources, a JSON object with 1, and an array with 2 or more**,
   sorted by mount path.
3. Per-source keys seen: `genre` (default `"various"`), `listener_peak`, `listeners`,
   `listenurl`, `server_description` (default `"Unspecified description"`), `server_name`,
   `server_type`, `server_url` (only when set), `stream_start` (RFC 2822 local time),
   `stream_start_iso8601`, `title` (after a metadata update), and a trailing `"dummy": null`.
   Codec-specific: Vorbis adds `audio_bitrate`, `audio_channels`, `audio_samplerate`,
   `ice-bitrate`, `subtype: "Vorbis"`; Opus adds `subtype: "Opus"`; FLAC adds `FLAC_version: 1.0`.
4. Response: `Content-Type: application/json; charset=UTF-8` with `Content-Length`.
5. An in-band Ogg `OpusTags` title from the source did not appear as `title`.

### Source side
1. **`PUT` + `Expect: 100-continue`, with no `Transfer-Encoding` and no `Content-Length`**
   (exactly what the ESP32 mic streamer sends): Icecast replies `HTTP/1.1 100 Continue` +
   `Content-Length: 0`. After the first body bytes arrive it sends `HTTP/1.0 200 OK` with no
   headers. The body is raw audio until the connection closes.
2. `PUT` without `Expect`: `HTTP/1.0 200 OK` with no headers, then raw audio.
3. `PUT` with `Transfer-Encoding: chunked` + `Expect`: `100 Continue`, and the chunked body
   is accepted.
4. Legacy `SOURCE /mount HTTP/1.0`: `HTTP/1.0 200 OK` with no headers, then raw audio until
   close.
5. A second source on a busy mount: `403 Forbidden`, body "Mountpoint in use".
6. Wrong password: `401` with `WWW-Authenticate`.
7. Going over the configured `<sources>` limit: `403 Forbidden` (seen from ffmpeg).
8. Mount path `/../etc`: the connection is closed with no response.

### What a relay sees (2026-12-29)
Same server, `scripts/observe-relay.py`: a listener and a source of known bytes (MP3, 128 kbit/s, so 16,000 bytes are a second).
1. **Requests:** HTTP/1.0 or 1.1, with a query, `Range` or a lower-case `icy-metadata` all get the same `HTTP/1.0 200`. No chunked bodies.
2. **The audio is the source's, byte for byte,** without the ICY blocks. The burst (65,535 bytes here) starts anywhere, not on an MP3 frame.
3. **A relay that reconnects gets audio it has had:** 43,400 bytes (2.7 s) after a pause of 1 s.
4. **Titles** arrive in the next block, within a second at this bitrate. An empty title is sent as `StreamTitle='';`. A connection's first block
   can be empty although the title follows in the second one, still inside the burst.
5. **A title may contain anything:** `StreamTitle='a';b'; c';`, a line break, raw Latin-1. 3,000 letters arrive whole.
6. **A title sent with `charset=UTF-8` reaches listeners as Latin-1, with numeric character references for what that lacks:** `é` as the byte `E9`, `ș` as
   `&#537;`. `&`, `<` and `"` are not escaped. Without the parameter the title's bytes pass unchanged.
7. **The source leaves:** the connection closes at once; `GET` then answers `404`. A stalled source is dropped after `source-timeout`, with the same result.
   With a fallback the connection goes on, the audio changes mid-frame, and the fallback's title comes in a block; on the way back, an empty one.
   A new `GET` meanwhile gets the fallback, with its `icy-*` headers, under the mount's own path.
8. **Login** (`htpasswd`): `401` without or with a wrong one. **The same user gets only one connection at a time,** and the server notices
   late that the last one is gone: a right login right after a break was answered `401`, for up to about 4 s here (the repeated tries may have made that longer).
9. **Mount full:** `403 Forbidden`, "max listeners reached".
10. `/mount.m3u` and `/mount.xspf` are playlists (`audio/x-mpegurl`, `application/xspf+xml`), not audio.
11. **Ogg** connections start with the stream's header pages, then jump to the burst. On Vorbis a title starts a new chain in the running connection.

## What settings of `icecast.xml` do (2026-12-29)

`scripts/observe-config.py` runs the server with config files written for it; its output is `config-behaviour.txt`. For the import.

1. **Any mount may be opened** with the global source password; it needn't be in the file.
2. **A mount's own password replaces the global one.** So does its `username`, also without a password: `source` is then refused. The admin
   login can't publish.
3. **`fallback-override` is off when missing.** Only `1` turns it on: `yes` and `true` don't.
4. **With the override, a mount that comes back takes every listener of its fallback mount,** also those who asked for the fallback itself or for
   another mount with the same fallback.
5. **`<mount type="default">` applies to listed mounts too,** for each setting they don't have, password included.
6. **A name in the file wins** over what the encoder sends (name, genre, description, URL, bitrate).
7. A mount listed twice: the first counts. A `mount-name` with spaces around it, or without the first `/`, matches nothing.
8. `max-listeners`: `-1` is no limit, `0` lets nobody in.
9. A hidden mount is not in `/status-json.xsl` and plays as usual.
10. Every socket serves everything. One with `shoutcast-mount` also takes the next port, and the server doesn't start if that is in use.
11. **Relays** are not on demand unless they say so. Without `local-mount` the name is that of the upstream. `enable` does nothing. `relays-on-demand` is the
    default for relays that don't say.
12. **A setting given twice: the last one counts** (password, location, a mount's name). Spaces around a password belong to it.
13. **TLS on a socket: only `<ssl>1</ssl>`,** and with `<ssl-certificate>`. With `yes`, `<tls>` or `<tls-certificate>` the port is unencrypted,
    without a word to the client.

## `deny-ip` and `allow-ip` (2026-12-30)

Requests with `curl --interface 127.x.y.z` to servers with files written for it.

1. **One address per line, exactly as written.** Networks (`127.0.2.0/24`), wildcards (`127.0.1.*`) and beginnings of addresses have no effect, nor has a
   line with spaces or a comment after the address, or spaces before it. Lines that end in CR LF work. A line that starts with `#` does nothing.
2. **Who is refused gets no answer:** the connection is closed. That goes for sources too, also with the right password.
3. **With both files,** only addresses in `allow-ip` that are not in `deny-ip` get in.
4. **A changed file counts by itself** after about 10 s.

## Admin endpoints (2026-12-31)

`scripts/observe-admin.py` connects sources and listeners and asks; its output is `admin.txt`. The HTML pages (`/admin/`, `*.xsl`) were not looked at.

1. **`stats`, `listmounts`, `listclients`** are one line of XML after the declaration. `stats` has the server's values, then a `<source mount="…">` for each mount on air, sorted by
   mount; with `mount=` only that one. The values are in alphabetical order.
2. **Numbers come late:** `total_bytes_read` and `total_bytes_sent` were `0` for the first seconds.
3. **Who may:** the admin login. The source login may also use everything that has a `mount=` (list and end listeners, end the source), but not `stats`. Else `401`.
4. **Only `GET`:** `POST` and `HEAD` get `400`. So changes go by `GET` too.
5. **IDs are small numbers.** Text instead of one is taken as `0`. An unknown one, or one on another mount, is `200` with `<return>0</return>`, "Client 6 not found".
6. **Unknown mount:** `400`, "Source does not exist"; no `mount=`: `400`. Errors are HTML.
7. **`moveclients`** without `destination` lists the other mounts. To the same mount or an unknown one: `400`.
   - **To a mount of another format it reports success and moves nobody.**
   - A listener that was moved is listed on the new mount, and its connection ends when that one's source leaves.
8. **A listener that hears a fallback is listed on the fallback,** no longer on the mount it asked for.
9. **`killsource`** closes the encoder's connection; the fallback goes on as when it leaves by itself.

## URL authentication (2027-01-01)

What a server asks the backend of `<authentication type="url">` (`listener_add`, `listener_remove`), and what it makes of the answer. `scripts/observe-url-auth.py`, which has a backend of its own and prints
what that gets; output in `url-auth.txt`.

1. **The question** is a `POST` with `application/x-www-form-urlencoded`: `action=listener_add`, `server`, `port`, `client` (a number), `mount`, `user`, `pass`, `ip`, `agent`, in this order. `user` and `pass` are
   there, empty, without a login too. In values everything but letters and digits is escaped, in lower case (`%2fu%2emp3`).
2. **`mount` has the query of the address** (`/u.mp3?token=…`).
3. **`Authorization: Basic`** has the listener's login; without one, an empty one (`Og==`).
4. **A listener without a login** is asked about like the others.
5. **`listener_remove`** has the same fields and the same `client`, and `duration` in whole seconds before `ip`.
6. **Let in:** if the configured header is in the answer, also with status 403. Without it, or with another value: `401`. So too if the backend isn't there.
7. **`icecast-auth-timelimit: 3`** ended the session after 2.3 s, and `listener_remove` came with `duration=3`.
8. A backend that took 6 s was waited for.
9. `HEAD`: `400`, and the backend isn't asked.
10. **The header's value** only has to begin with the configured one (`1x` is taken for `1`).
11. **A time limit of 0** ends the session at once (`404`, then `listener_remove`). One below 0, or that is no number: no limit.
12. **`client` is the number in the admin list** (`/admin/listclients`, `ID`), so a backend can end a session with it.
13. An `<authentication>` in the defaults of all mounts counts for mounts without a block of their own.

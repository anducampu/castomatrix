# Observed behaviour: Icecast 2.5.0

Clean-room provenance record. Everything here was captured **over the network** from a running Icecast 2.5.0. No Icecast
source code, XSL files or documentation text was read.

- Date: 2026-12-29
- Server: Debian's `icecast2_2.5.0-2_amd64.deb` (SHA-256 `e9f0c3c83caa874a4d8003f8376c9e92d18b1e16ace3303be28204b03fccf227`), unpacked with
  `dpkg -x`, not installed, with the libraries it needs from the same Debian release (libigloo0t64, librhash1, libxml2-16, libxslt1.1,
  libtheora1) on `LD_LIBRARY_PATH`. Run by `scripts/reference-icecast.sh`.
- Client: `scripts/observe-relay.py`, which writes `relay-view.txt`

## Findings: what a relay sees

As 2.4.4 (`../icecast-2.4.4/README.md`, "What a relay sees"), titles, bursts, fallback and Ogg included, except:

1. **Answers are `HTTP/1.1`,** to HTTP/1.0 requests too. Streams have `Connection: Close`, no length and no chunks: they end with the connection.
2. **Errors are XML** (`text/xml`) with a `Content-Length` and `Connection: Keep-Alive`: a client must not wait for the connection to close.
3. **Mount full:** `503 Service Unavailable` (2.4.4: `403`).
4. **The same user may connect more than once,** and a right login after a break is accepted at once.
5. A title sent with `url` has `StreamUrl='…';` after `StreamTitle` in its block, and in the later ones (2.4.4 sent none).
6. More headers: `Accept-Encoding`, `Allow`.

## What settings of `icecast.xml` do (2026-12-29)

As 2.4.4 (`../icecast-2.4.4/README.md`; output in `config-behaviour.txt`), except:

1. **A mount's `username` is ignored:** the user is always `source`.
2. **`fallback-override`:** `yes` and `true` turn it on too.
3. **`max-listeners` 0** lets listeners in.
4. **A relay may have its address in `<upstream><uri>`.**
5. A `PUT` without `Expect` gets no answer before the first audio.
6. **TLS on a socket:** `<ssl>` or `<tls>`, `1`, `yes` or `true`, with `<ssl-certificate>` or `<tls-certificate>`. A socket with `0` or `no` takes both
   plain and TLS connections if there is a certificate.

## Admin endpoints (2026-12-31)

As 2.4.4 (`../icecast-2.4.4/README.md`; output in `admin.txt`), except:

1. **`listclients` has its names in lower case** (`<ip>`, `<useragent>`, `<connected>`, `<id>`, `<listeners>`) and `<listener id="5">`, with more values: `host`, `role`, `acl`, `tls`, `protocol`, `history`.
2. More values in `stats` and `listmounts` (`display-title`, `content-type`, `health`, `geoip`, …), and an empty `<modules/>` in every answer.
3. **Unknown mount: `404`.** Errors are XML in a format of their own (`<report>`).
4. `POST` works like `GET`; `HEAD` gets `405`.
5. A listener that was moved from a fallback to a third mount was still connected 1.5 s after that one's source left.

## URL authentication (2027-01-01)

As 2.4.4 (`../icecast-2.4.4/README.md`; output in `url-auth.txt`), except:

1. **One more field,** `server-instance` (a UUID), after `port`.
2. **`user` and `pass` only with a login.** `Authorization: Basic Og==` is still in `listener_add` without one, but not in `listener_remove`.
3. In `listener_remove`, `duration` comes right after `action`. The underscore is escaped (`listener%5fadd`).
4. The time limit of 3 s ended the session after 3.0 s.
5. `HEAD`: `405`, but the backend is asked, and told of the end (`duration=0`).
6. With an `<authentication>` in the defaults of all mounts, the backend is also asked about the admin pages, and encoders without a block of their own could not log in.

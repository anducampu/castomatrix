# REST API

Everything is under `/api/v1`, in JSON. The full description of every request and answer is OpenAPI 3.1: the server has it at
`/api/v1/openapi.json`, and it is in this repository as
[`crates/cmx-api/openapi.json`](../crates/cmx-api/openapi.json). Client generators and API browsers read it.

## Who may ask

Make an access token on the server's own machine, and send it as a `Bearer` token:

```console
$ sudo castomatrix token create --name "Control room" --role operator --mount /live
cmxt_7KQ2M9XA_…
$ curl -H "Authorization: Bearer cmxt_7KQ2M9XA_…" https://stream.example.com/api/v1/mounts/live
```

| Role | May |
| --- | --- |
| `viewer` | see the server and its mounts |
| `operator` | that, and on its mounts: see the source and the listeners, end them, set titles |
| `admin` | everything, on every mount: also certificates, tokens and reloads |

- **HTTPS only.** Over plain HTTP the answer is `403 https_required`, and that token should be revoked if it was a real one: it
  has travelled readable. Exceptions: a request on the machine itself to `localhost` or `127.0.0.1`, and one through a proxy in
  `trusted_proxies` that sends `X-Forwarded-Proto: https`. A proxy on the same machine belongs in `trusted_proxies`: if it adds
  no header and asks for `localhost`, the server can't tell it from a local client. `[api] require_tls = false` turns the
  rule off, for a network where nobody else listens.
- **Passwords from the config** are not good for the API, only for titles, as before.
- **A listener with the `api` role** answers (`[[listen]] roles`); without `roles`, all do.
- **Wrong tokens** count towards the lockout. A valid token that isn't allowed something gets `403 forbidden`, which doesn't.
- **A mount that a token isn't for** looks like one that doesn't exist: `404 unknown_mount`.
- **On the server's own machine**, root needs no token:
  `curl --unix-socket /run/castomatrix/control.sock http://localhost/api/v1/server`.

## Endpoints

| Request | What it does | Role |
| --- | --- | --- |
| `GET /openapi.json` | the description | none |
| `GET /server` | version, uptime, connections, listeners | `viewer` |
| `GET /mounts`, `GET /mounts/{mount}` | on air or not, format, title, listeners, what is played instead | `viewer` |
| `GET /mounts/{mount}/source` | who is on air, from where, since when | `operator` |
| `DELETE /mounts/{mount}/source` | ends the source; listeners move to the fallback | `operator` |
| `GET /mounts/{mount}/listeners` | who listens: address, player, since when | `operator` |
| `DELETE /listeners/{id}` | disconnects a listener | `operator` |
| `GET /mounts/{mount}/history` | the last titles | none |
| `POST /mounts/{mount}/metadata` | sets the title | a token or password for titles, also over HTTP |
| `PATCH`, `DELETE /mounts/{mount}/metadata` | changes some fields of the title, clears it | the same |
| `GET /certificates` | names, expiry, what is wrong with the files | `admin` |
| `GET /audit` | who was on air, who changed what, refused logins | `admin` |
| `GET`, `POST /tokens`; `PATCH`, `DELETE /tokens/{id}` | lists, makes, changes and revokes tokens | `admin` |
| `POST /reload` | reads the config file again | `admin` |

Mounts and settings are made in the config file only. The API shows them, and reloads the file.

**Errors** have the same form everywhere: `{"error": "unknown_mount", "detail": "no such mount"}`. `error` is for programs and stays;
`detail` is for people and may change.

**Mount names** are written as they are: `/radio/hi` is `/api/v1/mounts/radio/hi`. A mount whose name ends in `/source`,
`/listeners` or `/history` needs `/-` after it: `/api/v1/mounts/radio/source/-`. `castomatrix check-config` tells you about those.

## Titles

```console
$ curl -H "$AUTH" -H 'Content-Type: application/json' -d '{"artist":"Artist","title":"Song"}' \
    https://stream.example.com/api/v1/mounts/live/metadata
{"seq":1767090000042,"media_time_ms":8123400}
$ curl -H "$AUTH" -H 'Content-Type: application/json' -H 'If-Match: "1767090000042"' -X PATCH \
    -d '{"artwork_url":"https://cdn.example.com/cover.jpg"}' https://stream.example.com/api/v1/mounts/live/metadata
{"seq":1767090000043,"media_time_ms":8125000}
$ curl -H "$AUTH" -X DELETE https://stream.example.com/api/v1/mounts/live/metadata
```

- **`POST` replaces everything.** If you have the title and the cover at the same time, send them together.
- **`PATCH` changes only the fields it has,** whoever set the title: the encoder, the stream or the API. `null` removes a field, and `tags` are changed one by one
  ([rules](schema/metadata-patch-v1.json)). The titles in the stream go on as before, and a title scheduled with `delay_ms` still comes.
- **`DELETE` clears the title,** and drops a scheduled one. The next title from anywhere shows as usual. If the encoder sends the same one again, it is back. Some players keep showing the old title.
- **`If-Match` makes sure it is still the same song.** Looking for a cover takes a while. Send the `seq` of the title you mean, in quotes: from the answer to `POST`, or the `ETag` of `/live/metadata.json`. If
  another title is there by now, the answer is `412 changed` and nothing happens.
- **How often:** once a second (`metadata_rate_limit`). Sooner is `429`, with `Retry-After`. `PATCH` and `DELETE` also wait that long after a title from the encoder.
- **Each change is a new event** with the whole title, so in the history a song whose cover came later is there twice.

## Listeners

```console
$ curl -H "$AUTH" "https://stream.example.com/api/v1/mounts/live/listeners?limit=2"
{"mount":"/live","total":412,"listeners":[
  {"id":"00c1…","address":"192.0.2.7","player":"VLC/3.0.20 LibVLC/3.0.20","since":"2026-12-30T09:12:44Z","https":true,"connections":1},
  {"id":"01f4…","address":"2001:db8::7","player":null,"since":"2026-12-30T08:01:02Z","https":false,"connections":1}],
 "next":"01f4…"}
$ curl -H "$AUTH" "https://stream.example.com/api/v1/mounts/live/listeners?limit=2&after=01f4…"
$ curl -H "$AUTH" -X DELETE https://stream.example.com/api/v1/listeners/00c1…
```

- **Pages:** 100 at a time, at most 1000. While `next` isn't `null` there are more.
- **Disconnecting** takes less than a second or so, also for a player that has stopped reading. It may connect again at once: this is no ban.
- **One ID, several connections:** a client may use its ID more than once. `connections` says how often on this mount, and `DELETE` ends all of them, on
  every mount that your token is for. The answer names those mounts.
- **Addresses are personal data.** Only `operator` and `admin` see them, and the server's log has who asked for a list, not what
  was in it. Nothing is kept: the list is of those connected now.
- **Player names** are what players say about themselves, cut to 128 characters. The server keeps up to 4,096 different ones; the
  rest show as `other`.

## Ending a source

`DELETE /mounts/{mount}/source` disconnects whoever is on air. Most encoders connect again by themselves within seconds. To keep one out,
revoke its token, which also ends it. A relay can't be ended (`409 is_relay`): take it out of the config file.

## Audit log

```console
$ curl -H "$AUTH" "https://stream.example.com/api/v1/audit?mount=/live&since=2027-01-04&limit=2"
{"events":[
  {"v":1,"at":"2027-01-04T21:40:17.020Z","event":"source_disconnected","mount":"/live","by":{"kind":"token","id":"7KQ2M9XA","name":"DJ Ana"},
   "address":"203.0.113.7","reason":"ended","duration_ms":6135000,"bytes":98160000,"codec":"mp3"},
  {"v":1,"at":"2027-01-04T21:40:17.010Z","event":"source_ended","mount":"/live","by":{"kind":"token","id":"77XY0P3B","name":"Studio"},
   "address":"198.51.100.4","source":{"kind":"token","id":"7KQ2M9XA","name":"DJ Ana"}}],
 "next":"2027-01-04_52113","unreadable":0}
```

- **Newest first.** `since` and `until` take a day or a time in UTC (`2027-01-04T19:58:02Z`). `mount`, `token` (an ID) and `event` narrow it down.
- **Pages:** 100 at a time, at most 1000. While `next` isn't `null` there may be more: send it as `cursor`, with the other parameters as before. A page can have fewer events than
  `limit`, or none, and still a `next`: the server stops looking after two seconds.
- **Every event and field** is in [`schema/audit-v1.json`](schema/audit-v1.json). There will be more, so ignore those you don't know.
- **Refused logins and plain uses of a token are counted.** Their line comes at the end of the minute or hour, not at once ([DEPLOY.md](DEPLOY.md#audit-log-who-did-what)).
- **One request at a time:** a second one meanwhile gets `503 busy`. Nothing can be deleted through the API.

## Reloading

`POST /reload` reads the config file as `systemctl reload` does, with two differences:

- **It asks first.** If somebody would be disconnected, because their mount is no longer in the file, it answers `409 would_disconnect` with the
  list and changes nothing. Send `{"allow_drops": true}` to go on.
- **It can only look.** `{"dry_run": true}` answers with what would change. It doesn't try new listen addresses.

A file with a mistake changes nothing: `400 invalid_config` says what is wrong.

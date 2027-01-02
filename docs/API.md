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
| `viewer` | see the server and its mounts, listening hours and songs |
| `operator` | that, but of its own mounts only (all, if the token names none), and there: see the source, the listeners and the records of those who left, end them, set titles |
| `keys` | on its mounts: manage the listen keys, and end all streams of a user. Nothing else |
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
| `GET /mounts`, `GET /mounts/{mount}` | on air or not, format, title, listeners, what is played instead. A token for some mounts sees only those | `viewer` |
| `GET /mounts/{mount}/source` | who is on air, from where, since when | `operator` |
| `DELETE /mounts/{mount}/source` | ends the source; listeners move to the fallback | `operator` |
| `GET /mounts/{mount}/listeners` | who listens: address, player, user, since when | `operator` |
| `PATCH /mounts/{mount}/listeners` | moves them to another mount, without a new connection | `operator` of both |
| `DELETE /listeners/{id}` | disconnects a listener | `operator` |
| `GET /mounts/{mount}/history` | the last titles | none |
| `POST /mounts/{mount}/metadata` | sets the title | a token or password for titles, also over HTTP |
| `PATCH`, `DELETE /mounts/{mount}/metadata` | changes some fields of the title, clears it | the same |
| `GET /certificates` | names, expiry, what is wrong with the files | `admin` |
| `GET /audit` | who was on air, who changed what, refused logins | `admin` |
| `GET`, `POST /tokens`; `PATCH`, `DELETE /tokens/{id}` | lists, makes, changes and revokes tokens | `admin` |
| `GET`, `POST /listen-keys` | lists and makes [listen keys](#listen-keys) | `keys` or `admin` |
| `GET`, `PATCH`, `DELETE /listen-keys/{id}` | shows, changes or renews, and revokes one | `keys` or `admin` |
| `POST /sessions/revoke` | ends [all streams of a user](#ending-all-streams-of-a-user), a signed token or a listen key | `keys` or `admin` |
| `GET /stats/hours` | [how long people listened](#listening-hours-and-songs), by hour, day or month | `viewer` |
| `GET /stats/songs` | the songs, and how many heard them | `viewer` |
| `GET /sessions` | [who listened](#session-records) to what, and for how long | `operator` |
| `POST /webhooks/{name}/test` | sends a [webhook](DEPLOY.md#webhooks-the-server-tells-your-website) a test event and says what it answered | `admin` |
| `POST /reload` | reads the config file again | `admin` |

Mounts and settings are made in the config file only. The API shows them, and reloads the file.

**Errors** have the same form everywhere: `{"error": "unknown_mount", "detail": "no such mount"}`. `error` is for programs and stays;
`detail` is for people and may change.

**Mount names** are written as they are: `/radio/hi` is `/api/v1/mounts/radio/hi`. A mount whose name ends in `/source`,
`/listeners` or `/history` needs `/-` after it: `/api/v1/mounts/radio/source/-`. `castomatrix check-config` tells you about those.

## Moving listeners

```console
$ curl -H "$AUTH" -H 'Content-Type: application/json' -X PATCH -d '{"mount":"/backup"}' \
    https://stream.example.com/api/v1/mounts/live/listeners
{"mount":"/live","to":"/backup","moved":412,"stayed":3}
```

From then on they are listeners of `/backup`, as if they had asked for it: they don't come back by themselves. `stayed` counts those that this can't be done with:
the other mount has another format, no room, or isn't for them (`allow_cidrs`, `transport`), or they took no audio for two seconds.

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
  {"id":"00c1…","address":"192.0.2.7","player":"VLC/3.0.20 LibVLC/3.0.20","user":null,"listen_key":null,"preview":false,"since":"2026-12-30T09:12:44Z","https":true,"connections":1},
  {"id":"01f4…","address":"2001:db8::7","player":null,"user":"u123","listen_key":"7KQ2M9XA","preview":false,"since":"2026-12-30T08:01:02Z","https":false,"connections":1}],
 "next":"01f4…"}
$ curl -H "$AUTH" "https://stream.example.com/api/v1/mounts/live/listeners?limit=2&after=01f4…"
$ curl -H "$AUTH" -X DELETE https://stream.example.com/api/v1/listeners/00c1…
```

- **Pages:** 100 at a time, at most 1000. While `next` isn't `null` there are more.
- **Disconnecting** takes less than a second or so, also for a player that has stopped reading. It may connect again at once: this is no ban.
- **One ID, several connections:** a client may use its ID more than once. `connections` says how often on this mount, and `DELETE` ends all of them, on
  every mount that your token is for. The answer names those mounts.
- **Addresses are personal data.** Only `operator` and `admin` see them, and the server's log has who asked for a list, not what
  was in it. The list is of those connected now. Those who left are only kept with [session records](#session-records).
- **`user`** is who logged in, on a private mount: the user name, or the `sub` of a signed token or a listen key. `listen_key` is the ID of that key.
- **`preview`** is `true` for somebody without a login, who has to go when the preview is over (`docs/DEPLOY.md`, section 2).
- **Player names** are what players say about themselves, cut to 128 characters. The server keeps up to 4,096 different ones; the
  rest show as `other`.

## Listen keys

Permanent logins for radios and apps, one for each device ([DEPLOY.md](DEPLOY.md#private-mounts-listen-keys-for-radios-and-apps)). For your website make a token with the role `keys`,
which is good for nothing else:

```console
$ sudo castomatrix token create --name "Website" --role keys --mount "/premium/*"
$ curl -H "$AUTH" -H 'Content-Type: application/json' https://stream.example.com/api/v1/listen-keys \
    -d '{"name":"Kitchen radio","sub":"u123","mounts":["/premium/*"],"expires_in":31536000}'
{"id":"7KQ2M9XA","name":"Kitchen radio","sub":"u123","mounts":["/premium/*"],"created":"2027-01-04T10:00:00Z",
 "expires":"2028-01-04T10:00:00Z","expired":false,"max_streams":null,"last_used":null,"key":"cmxk_7KQ2M9XA_…"}
$ curl -H "$AUTH" "https://stream.example.com/api/v1/listen-keys?sub=u123"
$ curl -H "$AUTH" -H 'Content-Type: application/json' -X PATCH -d '{"expires_in":31536000}' \
    https://stream.example.com/api/v1/listen-keys/7KQ2M9XA
$ curl -H "$AUTH" -X DELETE https://stream.example.com/api/v1/listen-keys/7KQ2M9XA
{"id":"7KQ2M9XA","disconnected":1}
```

- **`key` is in that one answer only.** The server keeps a hash. Show the user the finished address, `https://stream.example.com/premium/live?key=cmxk_…`.
- **Renewing:** `PATCH` with `expires_in`, in seconds from now, or `null` for never. The key stays the same, so the device needs no new address. `name` and `mounts` can be changed too, `sub` can't.
- **`max_streams`**, when you make a key or with `PATCH`: how many streams may play with it at once, 1 to 1000; `null` for no limit of its own. What its user may play on all devices is a matter of the mount
  ([DEPLOY.md](DEPLOY.md#private-mounts-limits-and-plans)). A new limit ends nobody: it counts when the next stream starts.
- **`disconnected`** says how many connections ended, sound and titles: all of the key's with `DELETE`, and with `PATCH` those on mounts that it no longer opens.
- **Pages:** the oldest first, 100 at a time, at most 1000. While `next` isn't `null` there are more: send it as `after`, with the same `sub`.
- **Only your own.** A `keys` token sees, makes and changes only keys whose mounts are all its own. Any other ID is `404 unknown_listen_key`.
- **How many:** 100,000 on one server, and [several stations share them](DEPLOY.md#several-stations-on-one-server). Beyond that, `409 too_many_listen_keys`: revoke those not needed.
- **`sub` and `name`** are kept as you send them: an ID and a device, please, no names or e-mail addresses.
- **Who made or revoked a key** is in the audit log, with the key's ID.

## Ending all streams of a user

An account was shared, cancelled or stolen: one request ends everything the user hears, on every device, within a second. It takes the same `keys` token as above.

```console
$ curl -H "$AUTH" -H 'Content-Type: application/json' https://stream.example.com/api/v1/sessions/revoke -d '{"sub":"u123"}'
{"disconnected":2,"remembered_until":"2027-01-11T10:03:00Z","listen_keys_revoked":0,"listen_keys_left":1}
```

- **Send one of** `sub` (the user), `jti` (one signed token) or `listen_key` (its ID; the same as `DELETE /listen-keys/{id}`).
- **Links signed before are refused** from then on, also after a restart. Links signed later work, so the user can come back after paying again. Stop signing for them if they shall not.
- **Put `iat` into your tokens,** the time of signing; most JWT libraries do. A token without one can't show that it is new, so for a `sub` that was revoked it is refused for `max_ttl` and two minutes. (If you lower `max_ttl` within that time, an old one without `iat` may be good again at the end of its life.) An `iat` in the same second as the
  revocation counts as before it. The clock that signs should be right: if it is ahead, a link signed just before the revocation looks newer than it.
- **Listen keys** are left unless you add `"listen_keys": true`, which revokes them for good. `listen_keys_left` says how many still work; their radios are disconnected, and may come again at once.
- **With your own backend** the user is disconnected and its last answer about them forgotten. The player comes again and the backend is asked, so it has to say no by then.
- **Users with a password** (`basic`) aren't meant: take them out of the config and reload.
- **`disconnected`** counts streams, not titles. For a `jti` it is `null`: they end, but aren't counted. A user who isn't there is no error: `0`.
- **Only on your mounts.** A `keys` token ends and refuses on its own mounts; an `admin` everywhere.
- **Errors:** `400 invalid_field`; `503 too_many_revoked` if 100,000 are remembered already (each for a week), or your [share](DEPLOY.md#several-stations-on-one-server) of them; `500 not_saved` if the disk refused: it holds, but only until the server restarts, so repeat it.

On the server: `sudo castomatrix sessions revoke --sub u123`, with `--listen-keys` for those too.

## Ending a source

`DELETE /mounts/{mount}/source` disconnects whoever is on air. Most encoders connect again by themselves within seconds. To keep one out,
revoke its token, which also ends it. A relay can't be ended (`409 is_relay`): take it out of the config file.

## Listening hours and songs

```console
$ curl -H "$AUTH" "https://stream.example.com/api/v1/stats/hours?by=day&mount=/live&since=2027-01-04"
{"by":"day","since":"2027-01-04T00:00:00.000Z","until":"2027-01-04T21:40:17.000Z","periods":[
  {"start":"2027-01-04T00:00:00Z","mount":"/live","listened_ms":15057000000,"starts":9310,"short":3190,"peak":402,"bytes":240912000000}]}
$ curl -H "$AUTH" "https://stream.example.com/api/v1/stats/songs?mount=/live&limit=1"
{"songs":[
  {"start":"2027-01-04T21:36:58.000Z","end":"2027-01-04T21:40:17.000Z","mount":"/live","display_title":"Ana - First","artist":"Ana","title":"First",
   "album":null,"isrc":"ROX012700001","listeners":431,"listened_ms":80134000}],
 "next":"1799098618000_/live"}
```

How the numbers are counted:

- **`listened_ms`** is the time of all listeners together: two people for an hour are two hours. It counts from the first sound sent to the end of the connection, as the server sees it. A player that vanishes
  without a word is noticed some seconds later.
- **`starts`** are connections, not people: who connects again counts again. `short` is how many of them ended within a minute.
- **`peak`** is the most at once. For a day or month it is that of the highest hour.
- **The mount** is the one that was asked for, also while its fallback is heard. A song is the one that was heard: the fallback's, then.
- **Hours, days and months** are those of UTC. `by` is `day` if you don't say. Without `since` you get the last 30 days. Times without a listener are not there.
- **A song** begins when its title reaches the server; listeners hear it some seconds later, and its time is exact to a second. `listeners` is how many heard some of it: who connects again within the song counts twice. The same title twice in a row is one song, a corrected title stays
  the same one. `isrc` is the tag `ISRC`, if you send it with the title. Ads and jingles are songs too, if they have a title.
- **Several servers:** hours, starts, bytes and listeners can be added up. Peaks can't.
- **It is no finished royalty report.** Societies ask for different things; compare what yours wants with the list above.

A token for some mounts sees only theirs. `mount`, `since` and `until` narrow both down. Songs come in pages as in the audit log, the newest first. More than 50,000 rows of hours are refused with `too_many`.

## Session records

Only if the station switched them on (`[sessions] enabled = true`, [DEPLOY.md](DEPLOY.md#listening-hours-songs-and-session-records)).

```console
$ curl -H "$AUTH" "https://stream.example.com/api/v1/sessions?sub=u123&since=2027-01-04&limit=1"
{"enabled":true,"sessions":[
  {"v":1,"at":"2027-01-04T11:12:40.020Z","event":"session_ended","id":"991a5b3c69b5ccd0aa73513e1fb56ea3","session":"9d7d1669694790af2183eed2fffb8021",
   "mount":"/premium","start":"2027-01-04T10:00:38.020Z","duration_ms":4322000,"bytes":69152000,"sub":"u123","login":"token","player":"VLC/3.0.20",
   "address_hash":"c76e9378b5972c3b","https":true,"preview":false,"reason":"closed"}],
 "next":"2027-01-04_88120","unreadable":0}
```

- **One for each connection and mount,** when it ends. On a fallback it goes on under the mount that was asked for. Moved by an operator, or after a preview, a new one begins (`moved`).
- **Pages** and times as in the audit log; `mount` and `sub` narrow it down. A token for some mounts sees only theirs. A `keys` token sees none.
- **Every field and reason** is in [`schema/session-v1.json`](schema/session-v1.json). There will be more, so ignore those you don't know.
- **Count by `id`,** not by `session`: a player can choose its session ID and use it again.
- **For your own billing,** ask with `since` from time to time, and leave out the IDs that you have already.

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

- **Newest first.** `since` and `until` take a day or a time in UTC (`2027-01-04T19:58:02Z`). `mount`, `token` (the ID of a token or a listen key) and `event` narrow it down.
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

## Icecast's admin endpoints

For tools that were made for Icecast, in the format of Icecast 2.4.4 (XML). For anything new, use the API above.

| Address | What it does | Role |
| --- | --- | --- |
| `/admin/stats`, `/admin/stats?mount=/live` | numbers of the server and of each mount on air that the token is for | `viewer` |
| `/admin/listmounts` | the mounts on air, likewise | `viewer` |
| `/admin/listclients?mount=/live` | who listens, with IDs | `operator` |
| `/admin/killclient?mount=/live&id=…` | disconnects a listener | `operator` |
| `/admin/killsource?mount=/live` | ends the source | `operator` |
| `/admin/moveclients?mount=/live&destination=/backup` | moves the listeners | `operator` of both |
| `/admin/metadata?mode=updinfo&mount=/live&song=…` | sets the title | see [Titles](#titles) |

They ask for a user name and password: `admin` with the admin password, or any name with an access token as the password. A token must come over HTTPS, as in the API.
Without the `admin` role on a `[[listen]]` block they aren't there.

What differs from Icecast:

- **A source password doesn't open them.** On Icecast every DJ can list and disconnect listeners. Use a token with the role `operator` for the mount.
- **`moveclients` says how many were moved.** `return` is `1` only if nobody stayed; Icecast reports success also when it moved nobody.
- **Who hears a fallback is listed on the mount they asked for,** not on the fallback.
- **Errors are XML too,** with the same status as on Icecast (`400` for an unknown mount). An unknown address is `404`.
- **IDs are large numbers,** up to 2^53, and new ones after a restart.
- **A request from a page on another web site is refused** (`403`) if it would change something, even if your browser knows the password.
- Times are UTC, and the server's name in `server_id` is Castomatrix.

# Deploying Castomatrix

How to run Castomatrix on a Linux server, from a 1-vCPU server to a large multi-core machine.
Everything here was measured or observed, unless it is marked otherwise. The numbers are in
`docs/BENCHMARKS.md`.

## 1. Install

**Debian, Ubuntu (amd64, arm64):** the `.deb` from a release contains the static binary, the
hardened systemd units and an example config:

```sh
sudo apt install ./castomatrix_<version>_amd64.deb
```

It installs:

- `/usr/bin/castomatrix`
- `/etc/castomatrix/castomatrix.toml`, the example config. It's a conffile, so upgrades keep
  your edits.
- `/etc/castomatrix/secrets.env`, empty, mode 0600.
- `castomatrix.service` and `castomatrix.socket`, under `/usr/lib/systemd/system/`.
- `/usr/lib/castomatrix/update-cloudflare-ips.sh`.

Nothing starts on install.

**Any other distribution:** each release has a tarball per architecture
(`castomatrix-<version>-x86_64-unknown-linux-musl.tar.gz` and the `aarch64` one). It holds one
static binary that needs no libraries, plus the units and the example config. Then follow
`systemd/README.md` from the tarball. Check the download against `SHA256SUMS`.

**From source:** `cargo build --release` gives the binary at `target/release/castomatrix`.
`scripts/build-release.sh` builds the release files.

Kernel 5.10 or newer, x86_64 or aarch64. Other platforms are not supported.

## 2. A first configuration

Start from `/etc/castomatrix/castomatrix.toml`. A minimal station needs these parts:

```toml
[server]
name = "My Station"
admin_password_env = "CMX_ADMIN_PASSWORD"

[[listen]]                      # listeners: audio, status page, now-playing JSON
address = "0.0.0.0:8080"
roles = ["listeners", "api"]

[[listen]]                      # encoders and admin, on Icecast's usual port
address = "0.0.0.0:8000"
roles = ["sources", "admin"]

[[mount]]
path = "/live"
source_password_env = "CMX_SOURCE_LIVE"
```

**Passwords never go in the config.** The config names environment variables, and the values go
in `/etc/castomatrix/secrets.env`:

```sh
CMX_ADMIN_PASSWORD=a-long-random-password
CMX_SOURCE_LIVE=another-long-random-password
```

The server refuses to start with a weak password (shorter than 12 characters, or a well-known
default such as `hackme`) unless `allow_weak_passwords = true`. Use 16 or more random characters,
for example `openssl rand -base64 18`.

Check the config, then start:

```sh
sudo castomatrix check-config --config /etc/castomatrix/castomatrix.toml
sudo systemctl enable --now castomatrix
```

`check-config --print-effective` shows every setting with its default filled in. Encoders connect
as usual: `icecast://source:<password>@host:8000/live` (ffmpeg), or Icecast 2 in BUTT, Mixxx or
Liquidsoap. Listeners use `http://host:8080/live`.

**Changes:** `sudo systemctl reload castomatrix` applies a changed config without dropping
listeners. The journal lists each change, and anything that needs a restart (`server.workers`,
`server.state_dir`, `server.control_socket`). A
config that doesn't load is refused, and the running one stays.

**A changed password in `secrets.env` needs a restart:** `sudo systemctl restart castomatrix`.
systemd reads that file only when the service starts, so after a reload the old password still
works, and the journal doesn't say so. A file of hashes doesn't have this problem:

### Passwords as hashes

With `secrets_file` the server keeps only Argon2id hashes, so a copy of the file doesn't give the
passwords away, and a changed one applies on reload.

The service runs as a throw-away user, so give the file a group of its own (not named
`castomatrix`, which is the name of that user):

```sh
sudo groupadd --system castomatrix-secrets
sudo install -g castomatrix-secrets -m 0640 /dev/null /etc/castomatrix/secrets.toml
sudo systemctl edit castomatrix     # add the two lines below
```

```ini
[Service]
SupplementaryGroups=castomatrix-secrets
```

(One `SupplementaryGroups=` line can name several groups, if you also use one for certificates.)

Name the file in the config. The `*_password_env` settings stay as they are:

```toml
[server]
secrets_file = "/etc/castomatrix/secrets.toml"
```

Then add each password. The command asks for it twice; `--generate` makes one and shows it once:

```sh
castomatrix hash-password CMX_SOURCE_LIVE | sudo tee -a /etc/castomatrix/secrets.toml
castomatrix hash-password --generate CMX_ADMIN_PASSWORD | sudo tee -a /etc/castomatrix/secrets.toml
```

Delete the same names from `secrets.env` (a name in both places is an error) and restart once, for the
group. From then on `sudo systemctl reload castomatrix` is enough. The server refuses a file that every user
can read, and one with a password that isn't hashed.

Checking a hash takes 19 MiB and some CPU time, one login at a time. Under a flood of guesses, logins
beyond the 16 waiting get `503`; an encoder that has logged in since the last reload isn't held up.
`castomatrix_password_hashes_total` and `castomatrix_logins_refused_busy_total` count both.

### Access tokens: a login for each DJ

A token is a login of its own for one person or program. It has a role, works only on the mounts you name, can
expire, and can be revoked without changing anybody else's. Passwords go on working beside tokens.

```console
$ sudo castomatrix token create --name "Ana, Friday show" --role source --mount /live --expires 90d
cmxt_7KQ2M9XA_…
$ sudo castomatrix token list
ID        NAME              ROLE    MOUNTS  PRIORITY  EXPIRES     LAST USED
7KQ2M9XA  Ana, Friday show  source  /live   50        2027-03-29  2026-12-29
$ sudo castomatrix token revoke 7KQ2M9XA
```

The token is shown only once. In an encoder it is the password, with the user name `source`; for the metadata API
it is the `Bearer` token. The changes apply at once, without a reload.

| Role | May |
| --- | --- |
| `source` | publish to the named mounts and set their titles |
| `metadata` | set the titles of the named mounts, nothing else: for playout software |
| `viewer` | see the server and its mounts through the [REST API](API.md) |
| `keys` | make, list, change and revoke [listen keys](#private-mounts-listen-keys-for-radios-and-apps) for the named mounts, nothing else: for your website. Here a mount can be `/premium/*` |
| `operator` | see the server and the named mounts, as `viewer` does, and there: see and end the source and listeners, set titles |
| `admin` | everything, on every mount, also publish |

- **Revoked:** a source that uses the token is cut off at once, and listeners move to the fallback.
- **Expired:** the token starts nothing new. A show that is on air goes on until its encoder disconnects.
- **Refused tokens** count towards the lockout, like wrong passwords. An encoder that keeps trying with an expired or
  revoked token locks its address out for a while, so change it there too.
- **A mount without a password** takes sources with a token.
- **Where they are:** in `/var/lib/castomatrix/state.redb` (`state_dir`), with the listen keys, only as hashes. If that file can't be used, the
  server stays on air with the passwords, answers tokens with `503`, and `/readyz` fails; the journal says why. Solve
  it, then reload.
- **Backup:** `sudo castomatrix token backup /root/castomatrix-tokens.redb` writes a copy while the server runs. To use one, stop
  the server and put it in place of `state.redb`, with the same owner. Don't copy the file itself while the server runs: that copy may be
  damaged, and the server would refuse it. An upgrade that changes the file keeps a copy beside it
  (`state.redb.v1`, `.v2`, `.v3`, `.v4`). An older version of the server refuses the changed file, and needs that copy. What was made after the upgrade
  isn't in it.
- **The command** talks to the running server through `/run/castomatrix/control.sock` (`control_socket`), which answers
  only root and the service's own user. Two servers on one machine each need a `state_dir` and a `control_socket`.

### Several stations on one server

Give each station's website a `keys` token of its own, for its mounts only, such as `/radio-a/*`. It sees and changes nothing of the others.

- **What they share:** one server keeps at most 100,000 listen keys, and remembers 100,000 revocations for a week each. Each station may use an equal part, so that none takes the room of the others: with four stations 25,000 of each. One station alone has
  everything.
- **A station** is the mounts of a valid `keys` token. Two tokens for the same mounts count as one station, so you can replace a token at any time.
- **What counts:** the revocations that the station made, and every listen key for its own mounts only, also those that you made for it, and expired ones until they are revoked. If two stations have a mount in common, both see and can revoke its listen keys, and these
  count for both: better give each its own mounts. Your own commands and `admin` tokens have only the limit of the whole server.
- **Used up:** new listen keys get `409 too_many_listen_keys`, new revocations `503 too_many_revoked`. What is there goes on working.
- **Another station comes:** the parts get smaller. Nothing is deleted, but a station that has more than its part makes no new ones until it is below it. If the server is full already, the new one has to wait for room too.

### Audit log: who did what

Who was on air on Monday evening, who ended the show, from where was this token used? The server writes that down in files of its own, apart from the
journal:

```console
$ sudo castomatrix audit --since 7d --mount /live
TIME (UTC)           EVENT                MOUNT  BY                       ADDRESS       DETAILS
2027-01-04 19:58:02  source connected     /live  token 7KQ2M9XA "DJ Ana"  203.0.113.7   priority 60
2027-01-04 21:40:17  source ended         /live  token 77XY0P3B "Studio"  198.51.100.4  token 7KQ2M9XA "DJ Ana"
2027-01-04 21:40:17  source disconnected  /live  token 7KQ2M9XA "DJ Ana"  203.0.113.7   ended, after 1h 42m, 98160000 bytes, mp3
2027-01-04 22:03:51  login refused        /live                           192.0.2.50    wrong password, 14 times since 22:03:02
```

`--token`, `--event` and `--until` narrow it down, `--limit` shows more than 100 lines, `--json` is for programs. An `admin` token gets the same through the
[REST API](API.md#audit-log).

- **What is in it:** sources that connect, disconnect, replace another one or find the mount in use; relays that start or stop; tokens and listen keys made, changed and revoked; users whose streams were ended, by the ID that your platform gave them (`sub`); copies of
  the state file; sources and listeners that somebody ended; reloads with each changed setting; new certificates; the server's start and stop; refused logins and lockouts.
- **What is not:** passwords, tokens and listen keys (only their public ID and name), the user names sent with a login, listeners who come and go, and titles.
- **Counted, not listed one by one:** refused logins, in one line per address, mount and reason each minute, at most 100 a minute and 2,000 a day, and one for all the others; and uses of a token
  that change nothing, such as a dashboard's, in one line per token, address and kind each hour. An encoder that keeps trying while the mount is in use is one line at once, and a count each hour.
- **Nobody can push out older lines** by making many: a source that connects more than 30 times in an hour is only counted for the rest of it, except for sessions of a minute or longer. The
  same goes for sources and listeners that a token ends. Only admins have no such limit.
- **Where:** `/var/lib/castomatrix/audit/2027-01-04.jsonl` (in `state_dir`), one file per day in UTC, one JSON object per line
  ([format](schema/audit-v1.json)), only for the service's own user. A large day has several files.
- **How long:** 90 days, at most 100 MB; the oldest go first. `[audit] keep_days` and `max_size` change that, on a reload too.
- **Addresses are personal data** in the EU and elsewhere. Say in your privacy notice that you keep them and for how long, or keep less: `addresses = "short"` writes only the network
  (`203.0.113.0/24`), `"off"` none. What is already written stays as it is. `enabled = false` turns the log off; that it was turned off is its last line.
- **A full or slow disk** never stops the stream or a change: the lines are lost, the next one says how many (`lines_lost`), and so do the journal and
  `castomatrix_audit_lost_total`. If the server is killed or the power fails, what was being counted is lost: up to a minute of refused logins and an hour of token uses. The other lines are on the disk almost at once.
- **It is no proof:** whoever is root here can change the files. If you need that, let a log collector send the lines to another machine as they come.

### Listening hours, songs and session records

How many hours did people listen last month, and who heard which song? The server adds that up by itself:

```console
$ sudo castomatrix hours --since 2027-01-01 --mount /live
FROM (UTC)  MOUNT  HOURS    STARTS  UNDER 1 MIN  PEAK  BYTES
2027-01-01  /live  4182.50  9310    3190         402   240912000000
$ sudo castomatrix songs --since 1h --mount /live
FROM (UTC)           UNTIL     MOUNT  LISTENERS  HOURS  TITLE
2027-01-04 19:58:02  20:01:02  /live  431        20.31  Ana - First
```

`--by hour` or `month`, `--until`, `--csv` for a spreadsheet and `--json` for programs. [API.md](API.md#listening-hours-and-songs) says exactly how each number is counted, and how
to get them over the network.

- **Nothing in them is about a person,** so they are on wherever there is a `state_dir`. `[statistics] enabled = false` turns them off.
- **Where:** in `/var/lib/castomatrix/stats.redb`, written once a minute and when the server stops. If it is killed or the power fails, up to a minute is lost.
- **How long:** hours 2 years, songs 90 days (`hours_keep_days`, `songs_keep_days`).
- **Backup:** `castomatrix token backup` doesn't have them. Stop the server and copy the file; or keep the CSV.
- **A file that can't be used** stops nothing: the journal says so, `castomatrix_statistics_failures_total` counts, the hours wait in memory, and a reload tries the file again.

**Session records** are a line for each listener who left: who, which mount, from when to when, which player, why it ended. They are for stations with paying users, and **off until you want them**:

```toml
[sessions]
enabled = true
keep_days = 30
max_size = "1GB"
addresses = "hashed"
```

```console
$ sudo castomatrix sessions list --since 7d --sub u123
ENDED (UTC)          MOUNT     LISTENED  USER  ADDRESS           PLAYER      ENDED BY
2027-01-04 11:12:40  /premium  1h 12m    u123  c76e9378b5972c3b  VLC/3.0.20  closed
```

- **This is personal data** in the EU and elsewhere: who listened to what, and when. Before you switch it on, know what you need it for, say in your privacy notice what you keep and for how long, and keep it no longer than you need it.
- **Addresses** are hashed by default. The hash is the same for one address on one day (an IPv6 household is one address), so you can see whether two records are of the same listener. Its key is another one every day (UTC) and the old one is deleted, so nobody can find out the
  address later. `"short"` writes only the network, `"full"` all of it, `"off"` nothing. What is already written stays as it is.
- **What is not in it:** passwords, tokens, the text of listen keys, and the names of users with a password in the config: those only as `password`. `sub`, your platform's ID of a user, is in it.
- **When somebody wants to be forgotten:** records are deleted by their age only. Or stop the server and take that user's lines out of the files.
- **Where:** `/var/lib/castomatrix/sessions/2027-01-04.jsonl`, one file per day in UTC, one JSON object per line ([format](schema/session-v1.json)), only for the service's own user. A record takes about 350 bytes: 1 GB is some 2.9 million. The oldest go first.
- **Nobody waits for the disk.** Lines that can't be written are lost, the next one says how many (`records_lost`), and so does `castomatrix_session_records_lost_total`. The listening hours are right all the same: they don't come from the records.
- **Against floods:** after 60 records in a minute the others of one address on one mount are only counted, in one line (`sessions_counted`). Listeners of a mobile network can share an address; they still count in the hours.

### Webhooks: the server tells your website

A new title, on air, off air, somebody began to listen, somebody left: the server sends it to an address of yours at once, signed, so that nobody else can tell your website something:

```toml
[[webhook]]
name = "website"
url = "https://www.example.com/castomatrix"
secret_env = "CMX_WEBHOOK_WEBSITE"
events = ["metadata", "on_air", "off_air"]     # and "session_started", "session_ended"
mounts = ["/live", "/premium/*"]
```

Make the secret with `openssl rand -hex 32`, put it into the service's environment (`secrets.env`, [section 2](#2-a-first-configuration); not into `secrets_file`, which has only hashes), and give the same one to your website. After a change of `secrets.env` the server has to be restarted. Then try it:

```console
$ sudo castomatrix webhook test website
website took the event: status 204, after 38 ms
```

A request looks like this:

```
POST /castomatrix HTTP/1.1
Content-Type: application/json
Castomatrix-Signature: t=1799096400,v1=5257a869e7…

{"v":1,"webhook":"website","events":[
  {"id":"0c9e…","event":"metadata","at":"2027-01-04T21:00:00.120Z","data":{"v":1,"mount":"/live","seq":5121,"stream_title":"Ana - First",…}}]}
```

[Complete receivers](../examples/webhooks/README.md) for Node, Python, PHP and Go check the signature. [`webhook-v1.json`](schema/webhook-v1.json) describes every event.

- **Your website answers** with any status from 200 to 299, within 10 seconds. What it says doesn't matter.
- **If it doesn't answer,** the same request comes again after 1, 5, 30 and 120 seconds, and then every 5 minutes, for a day. `408`, `429` and `5xx` count as no answer, and `Retry-After` is respected up to 5 minutes. Any other status is a no: after 5 tries those events are thrown
  away. Redirects aren't followed.
- **An event can come twice,** when your answer got lost. It has the same `id` then.
- **In order, one request at a time.** What happens meanwhile goes together into the next one, up to 500 events. Listeners have requests of their own, so a title doesn't wait for them.
- **What waits is in memory:** up to 1,000 titles and mounts on or off air, and 20,000 events of listeners (more if `max_listeners` is higher). Then the oldest go, and the next request says how many (`events_lost`). When the server stops, it sends what it can for 5 seconds; the
  rest is lost. For accounting that must be complete, use the [session records](#listening-hours-songs-and-session-records).
- **Nobody else waits for your website:** neither sources nor listeners.
- **Listeners** come with the ID of the session record, `sub`, how they logged in, and the player; at the end also with duration, bytes and the reason. Never with an address or a password. It is still personal data: tell your listeners. Who was there before the webhook was set up is not reported.
- **Against floods:** of one address on one mount 60 stays a minute are told. Of the others there is only the number (`sessions_counted`).
- **`https://` only,** except to this machine or a private network.
- **After a reload** what waits goes to the new address. Without the `[[webhook]]`, it is thrown away.
- **Watch it:** `castomatrix_webhook_events_total{webhook,result="sent"|"lost"}` and `castomatrix_webhook_waiting{webhook}`. The journal says when a webhook doesn't answer, at most once a minute, and when it does again.

### Who may take over a mount

By default a mount takes one source, and the next one is refused until the first leaves. With `takeover` a new source
replaces the one on air, and listeners stay connected:

| `takeover` | A new source replaces the one on air if its priority is |
| --- | --- |
| `false` (default) | never |
| `"higher"` | higher |
| `true` | the same or higher |

The priority is a number from 1 to 100 that belongs to the token. Without one it is 50, and a source password counts as 50.
A station with an AutoDJ, some DJs and a manager:

```console
$ sudo castomatrix token create --name "AutoDJ" --role source --mount /live --priority 10
$ sudo castomatrix token create --name "Ana" --role source --mount /live
$ sudo castomatrix token create --name "Manager" --role source --mount /live --priority 90
$ sudo castomatrix token set 7KQ2M9XA --priority 60      # Ana, from now on
```

```toml
[[mount]]
path = "/live"
takeover = "higher"
```

- **Prefer `"higher"`.** Most encoders reconnect by themselves. With `true`, two of the same priority replace each other
  every few seconds, for as long as both run.
- **The one that was replaced** is refused (`403`, "Mountpoint in use") while the other is on air. If its encoder keeps
  trying, it is back by itself afterwards; until then listeners get the fallback. Trying doesn't lock it out.
- **After a lost connection** the same token gets back in once nothing has arrived on the old connection for 3 seconds,
  whatever `takeover` says. With a password it takes until `source_idle_timeout` (10 s).
- **A relay** gives way to every source.

### Private mounts: listeners log in

(On `main`, for v0.3.) For a studio feed, the staff or the family: only the users of a mount can hear it, see its titles or read their
history.

```toml
[[mount]]
path = "/studio"
source_password_env = "CMX_SOURCE_STUDIO"
access = "private"
auth = ["basic"]

[mount.basic.users]
ana = "CMX_LISTEN_ANA"            # user name = the name of the secret with the password
"front desk" = "CMX_LISTEN_DESK"
```

```sh
castomatrix hash-password --generate CMX_LISTEN_ANA | sudo tee -a /etc/castomatrix/secrets.toml
sudo systemctl reload castomatrix
```

Players ask for the login, or take it in the address: `https://ana:PASSWORD@stream.example.com/studio`. Which ones do is in
`docs/COMPATIBILITY.md`. A relay uses `username` and `password_env` (section 10).

- **HTTPS is needed,** the server's own (section 9) or that of a proxy in `trusted_proxies` that sends `X-Forwarded-Proto`. Over plain HTTP
  listeners get `403`, or are sent to HTTPS if the mount has `redirect_to_https`, and the login is not looked at. Only programs on the server
  itself can use HTTP. `check-config` warns if nobody can come over HTTPS.
- **Everybody else gets the same `401`,** whatever was wrong. That the mount exists can be seen: a browser needs that to ask for the login.
- **It is not listed** on the status page or in `/status-json.xsl`. The REST API, `/admin/` and `/metrics` show it, and the API says who listens.
- **Wrong logins** lock the address out as elsewhere (`[limits]`, `auth_*`), but are counted apart from those of encoders and admins: a radio with an
  old password can't lock the studio next to it out.
- **A reload disconnects** those who would not get in any more: the user was removed, the password changed (also if the same one was hashed again), or
  the mount became private. A reload through the API says how many before it does, and needs `allow_drops`.
- **Fallbacks:** a public mount can't fall back to a private one. A private one can fall back to a public one, or to a private one that all its
  users may hear: the same names with the same secrets.
- **Web pages** from `cors_origins` can read the titles with the login (`fetch` with an `Authorization` header). The default there is `[]`, and
  `["*"]` is refused. Sound in a page plays only if the browser already has the login, or in Firefox from the address. For a web
  player use signed links, and for a radio a listen key, both below.
- **To let listeners in by address instead,** without a login: `allow_cidrs`.

### Private mounts: signed links for your website or app

(On `main`, for v0.3.) Your website knows who may listen. It signs a token for each listener, good for some minutes, and the player opens
`https://stream.example.com/premium/live?token=…`. The server has only the public key: it can check tokens and make none, and asks nobody.

```sh
castomatrix keygen listener.pem     # the private key: for the website. Prints the block for the config.
```

```toml
[listener_tokens]
audience = "stream.example.com"     # the "aud" of every token: your choice, the same on both sides
max_ttl = "15m"                     # a token can't be good for longer (at most 7d)

[[listener_tokens.key]]             # several are possible: to change keys without a gap, or one per website
id = "k_04986295"
algorithm = "EdDSA"
public_key = "MCowBQYDK2VwAyEA…"
mounts = ["/premium/*"]             # the most its tokens can open; left out: every mount with "token"

[[mount]]
path = "/premium/live"
source_password_env = "CMX_SOURCE_PREMIUM"
access = "private"
auth = ["token"]                    # or ["token", "basic"]
cors_origins = ["https://www.example.com"]
```

To try it without a website:

```sh
castomatrix token issue --key listener.pem --audience stream.example.com --mounts /premium/live --sub u123
```

**The token** is a JSON Web Token, signed with `EdDSA` (Ed25519) or `ES256` (`keygen --algorithm ES256`), with the key's `id` as `kid` in its header.
**Ready-made examples** for Node, Python, PHP and Go are in [`examples/signing`](../examples/signing/README.md). For PHP make an `ES256` key: its usual library can't read the other file.

| Claim | |
| --- | --- |
| `aud`, `exp` | needed: the audience, and until when it can be used to connect |
| `mounts` | needed, unless there is a `tier`: `"/premium/live"`, `"/premium/*"` for all below, or a list |
| `sub` | your ID of the user, as text: shown in the API's list of listeners and in the debug log. No names or addresses, please |
| `jti` | an ID of the token, for the debug log and to revoke that one |
| `iat` | when it was signed. Most libraries set it. Needed to let a user in again at once after [all their streams were ended](API.md#ending-all-streams-of-a-user). `exp` can be no more than `max_ttl` (and a minute) after it |
| `nbf` | not before this time |
| `ip`, `cidr` | only from this address or network. Not if your pages come over IPv4 and the stream over IPv6, or the other way round |
| `session_ttl` | the longest one connection may last, in seconds; the player can connect again while the token is good |
| `tier` | the user's plan: a `[[tier]]` of the config says which mounts that is, [below](#private-mounts-limits-and-plans) |
| `max_streams` | how many streams the user may play at once, 1 to 1000; needs a `sub`. [Below](#private-mounts-limits-and-plans) too |

Clocks may differ by a minute.

- **It is checked when the player connects.** Who listens goes on after `exp` (unless the mount has `enforce_expiry`, below). To connect again, also after a dropped connection, takes a good token. So a
  link saved in VLC or in a radio works for `max_ttl` and no longer.
- **The player shows it** as `?token=` in the address, as `Authorization: Bearer …`, or as a cookie. The first of these that is there counts.
- **Web players on the same site** (`www.example.com` and `stream.example.com`) can use the cookie, so that the token is in no address:

  ```js
  await fetch("https://stream.example.com/auth/session", {
    method: "POST", credentials: "include", headers: { Authorization: "Bearer " + token },
  });
  audio.src = "https://stream.example.com/premium/live";
  new EventSource("https://stream.example.com/premium/live/metadata", { withCredentials: true });
  ```

  The page has to be in `cors_origins`. The cookie ends with the token: send a fresh one before that, and the titles go on after a dropped
  connection too. `DELETE` on the same address removes it. Tokens over 3,800 bytes don't fit.
- **On another site** browsers don't send the cookie. There the link works, for sound and titles. An `EventSource` that lost its connection tries the old link
  again: open a new one with a fresh token.
- **A link can be passed on** while it is good. Keep `max_ttl` short.
- **To stop a user now,** on every device: `sudo castomatrix sessions revoke --sub u123`, or one request from your website ([API.md](API.md#ending-all-streams-of-a-user)). Their links are refused from then on, until you sign a new one.
  This is remembered in the state file. If that can't be used when the server starts, signed links go on working and nobody knows who was revoked; the journal says so.
- **Logs:** this server never writes a token into its log. A proxy in front of it writes addresses, with the token, unless told otherwise.
- **Refused tokens** all get the same `401`; the reason is in the debug log and in the audit log. Only forged or unreadable ones count towards the lockout: one
  player with an old link doesn't lock out its neighbours.
- **A reload** disconnects the listeners of a key that was removed, replaced, or may not open their mount any more. To change keys: add the new one,
  let the website sign with it, and remove the old one when its listeners may go.
- **A fallback** to another private mount needs `"token"` there too, and every key that may open the first has to be allowed to open the second.
- HTTPS, lists and refusals are as for logins, above.

### Private mounts: listen keys for radios and apps

(On `main`, for v0.3.) A radio in the kitchen keeps one address for years, so a link that ends after some minutes is no use to it. It gets a key of its own:
a permanent login for one device, which can be revoked without touching the others.

```toml
[[mount]]
path = "/premium/live"
source_password_env = "CMX_SOURCE_PREMIUM"
access = "private"
auth = ["key"]                      # or ["token", "key"]: web players with links, radios with keys
```

```console
$ sudo castomatrix listen-key create --name "Kitchen radio" --sub u123 --mount "/premium/*" --expires 52w
cmxk_7KQ2M9XA_…
$ sudo castomatrix listen-key list --sub u123
ID        NAME           SUB   MOUNTS      STREAMS  EXPIRES     LAST USED
7KQ2M9XA  Kitchen radio  u123  /premium/*  -        2027-12-31  never
$ sudo castomatrix listen-key revoke 7KQ2M9XA
7KQ2M9XA revoked; connections ended: 1
```

The radio's address is `https://stream.example.com/premium/live?key=cmxk_7KQ2M9XA_…`. Players and relays that have fields for a login take the key as the password, with any user name. Apps
can send `Authorization: Bearer cmxk_…`.

**From your website:** give it an access token that can manage listen keys for your mounts and nothing else, and use the [REST API](API.md#listen-keys):

```sh
sudo castomatrix token create --name "Website" --role keys --mount "/premium/*"
```

- **A key in an address is a password.** Whoever has the link can listen. Make one key for each device, so that you can revoke one alone.
- **Revoked, or a mount taken away from it:** whoever listens with it is disconnected at once. The others play on.
- **Renewing** a subscription changes only when the key expires (`PATCH` in the API), so the radio keeps its address.
- **Expired:** the key starts nothing new. Who listens goes on until the player disconnects, unless the mount has `enforce_expiry` (below). To stop somebody now, revoke it.
- **No personal data, please.** `--sub` is your own ID of the user, the same as in signed links, and `--name` says which device. Both are kept as you send them, and
  the API and the log show them.
- **Logs:** this server never writes a key into its log, only its ID. A proxy in front of it writes addresses, with the key, unless told otherwise.
- **A refused key never locks an address out.** A radio with a revoked key tries again all day, and would lock out the whole household. It can't be guessed anyway. The
  reason for a refusal is in the debug log and in the audit log; the radio gets the same `401` as everybody.
- **Without a usable state file** keys are answered `503`: nobody gets in with one. Logins and signed links go on working.
- **At most 100,000 keys** on one server. That many take about 50 MB of memory. Several stations [share them](#several-stations-on-one-server).
- **A fallback** to another private mount needs `"key"` there too. An operator can move a listener only to a mount that its key names.

**Radios that can't do HTTPS:** `require_tls = false` on the mount lets listen keys in over plain HTTP as well. Logins and signed links are still refused there (but for a backend written for Icecast, below). Anybody on the way
can read such a key, so make one for that radio alone and for that mount alone, with `--max-streams 1`. `check-config` warns about it. With `redirect_to_https = "browsers"` browsers go to HTTPS
and radios play. VLC shows no titles there if the key is the password; with the key in the address it does.

### Private mounts: your own backend decides

(On `main`, for v0.3.) The server asks your website about each listener who connects, and lets in whom it allows. It is for stations that decide by things only they know, and for
those who have such a backend for Icecast already (below). For a large audience signed links are better: there nobody is asked, and nobody waits.

```toml
[[mount]]
path = "/premium/live"
source_password_env = "CMX_SOURCE_PREMIUM"
access = "private"
auth = ["callback"]                 # or together with "token" and "key", which are decided here and never sent there

[mount.callback]
url = "https://www.example.com/listener"
secret_env = "CMX_CALLBACK"         # sent as "Authorization: Bearer …", so that your site knows who asks
# timeout = "2s"                    # 100ms to 10s, for the whole answer
# callback_fail = "deny"            # "allow": while it can't be reached, everybody gets in
```

The secret is a variable in the environment (`/etc/castomatrix/secrets.env`), not in `secrets.toml`, which has only hashes. The question is a `POST` with JSON:

```json
{"version":1,"mount":"/premium/live","channel":"audio","session":"…","ip":"203.0.113.7","user_agent":"VLC/3.0.20",
 "credential":{"type":"basic","user":"ana","password":"…"},"query":"ticket=…"}
```

`credential` can also be `{"type":"bearer","token":"…"}`, or `null`. `query` is that of the address, as sent, or `null`. `channel` is `metadata` for titles and their history. Answer with status 200:

```json
{"allow":true,"sub":"u123","cache_seconds":60,"session_ttl":3600}
```

| Field | |
| --- | --- |
| `allow` | needed: `true` or `false` |
| `sub` | your ID of the user, shown in the API's list of listeners. At most 128 bytes |
| `cache_seconds` | how long the same login from the same address isn't asked about again. 30 if left out, at most 3600, 0 for never. A "no" is kept for 10 s |
| `session_ttl` | the longest this connection may last, in seconds |
| `mounts` | other mounts that an operator may move them to, like `["/premium/*"]` |
| `max_streams` | how many streams this user may play at once, 1 to 1000; needs a `sub`. [Below](#private-mounts-limits-and-plans) |
| `tier` | the user's plan, a `[[tier]]` of the config. If that doesn't open the mount (nor do `mounts`), the answer is a "no" that doesn't count towards the lockout |

- **Everybody is asked about,** also who shows no login: you may decide by the address. And only once, when they connect.
- **No answer is not a "no".** If your site is down, slow, or sends something else (any status but 200, too), listeners get `503` and players try again. Who listens already isn't
  touched. The journal says so once a minute.
- **With `callback_fail = "allow"`** everybody gets in while the site can't be reached, doesn't answer in time, or a proxy says `502` to `504`. Not after an answer that can't be used.
- **`https://` is needed,** as passwords go there; `http://` works to this machine and to private networks. Redirects are not followed.
- **At most 32 questions at once** for a mount, 4 for one address; 256 more wait. With a site that takes 100 ms that is 300 new listeners a second, with 1 ms some thousands.
- **Wrong logins lock an address out** as for passwords. The same wrong one again and again counts once.
- **A reload** that removes the callback or changes its `url` disconnects those whom it let in. **A fallback** to another private mount needs the same callback there.
- **`/metrics`:** `castomatrix_callback_answers_total` by result, `castomatrix_callback_seconds_total`, `castomatrix_callback_waiting`.
- HTTPS for listeners, lists and refusals are as for logins, above. Together with `"basic"` it is refused: both want the user name and password.

**A backend written for Icecast** (`<authentication type="url">`) needs no change, and `castomatrix import` sets it up:

```toml
[[mount]]
path = "/members"
source_password_env = "CMX_SOURCE_MEMBERS"
access = "private"
auth = ["callback"]
require_tls = false                 # its listeners also over plain HTTP, as before; see below

[mount.callback]
format = "icecast"
url = "https://www.example.com/auth.php"            # listener_add
remove_url = "https://www.example.com/auth.php"     # listener_remove
# allow_header = "icecast-auth-user: 1"
# time_limit_header = "icecast-auth-timelimit"
```

It gets the same form with the same fields, and the listener's login in `Authorization`. What is different from Icecast:

- **A backend that is down** is `503`, not `401`: players try again, and nobody thinks their password is wrong.
- **`server` and `port`** are those the listener connected to, not those of the config.
- **The fields are those of Icecast 2.4.4.** 2.5.0 adds `server-instance`, which isn't sent here, and leaves `user` and `pass` out when there is no login; here they are empty then, as in 2.4.4.
- **The header has to have exactly the value** of `allow_header`; Icecast 2.4.4 also takes one that begins with it.
- **Each listener is asked about,** nothing is remembered. Whoever was let in is reported to `remove_url` once, also if the mount was full or off air (`duration=0`), and for titles too. That is tried
  three times, and up to 5 s when the server stops. After a crash the reports are missing, so your count can be too high. `castomatrix_callback_removes_total` counts them.
- **`client`** is the number in `/admin/listclients`, as in Icecast: `/admin/killclient` ends that one.
- **`secret_env` can't be used:** `Authorization` has the listener's login. Put a secret into the address (`?key=…`), and let only the server read the config then.
- **Plain HTTP:** with `require_tls = false` names and passwords come in readable, which no other way to log in allows. It is there so that old radios go on working after a move; `check-config` warns. Give everybody
  else `https://` links.

### Private mounts: limits and plans

(On `main`, for v0.3.) So that one subscription isn't shared by twenty people, and so that your website only has to say "gold":

```toml
[[tier]]
name = "gold"                       # what a token's or an answer's "tier" says
mounts = ["/premium/*", "/flac"]

[[mount]]
path = "/premium/live"
source_password_env = "CMX_SOURCE_PREMIUM"
access = "private"
auth = ["token", "key"]
max_streams = 2                     # for each user; the token's or the backend's own number comes first
# on_limit = "kick_oldest"          # "reject_new": the new device is refused, and the others play on
# user_group = "radio-a"            # count together with the other mounts of this group only
# enforce_expiry = false            # true: a stream ends when its token or listen key expires
```

**How many streams at once**

- **A user** is the `sub`, the same in tokens, listen keys and your backend's answers: a phone with a link and a radio with a key are two streams of one user. Users with a password (`basic`) are counted by their name, apart from the others.
- **All their streams count,** on whatever mount. Titles don't. With two stations on one server, give the mounts of each a `user_group` of its own, or user 17 of one counts as user 17 of the other. `check-config` warns when it looks like that.
- **The number** is the one in the token or the answer, else the mount's `max_streams`, else none. That of the device that starts decides.
- **`kick_oldest`:** the new device plays, and the one that started first stops. But an older stream from the same address and the same player goes before that: it is most likely the same device, whose lost connection isn't noticed yet.
- **The device that had to stop** gets `429` when it tries again, for as long as there is no room, until it was quiet for 30 seconds. Most players come back by themselves, and two of them would cut each other off for ever. For the same reason a player that takes its own place more than four times in a row has to wait.
- **`reject_new`:** the new device gets `429`. A player can still take the place of its own older stream.
- **`429` is no wrong login:** nobody is locked out by it, and no browser asks for the password again.
- **A listen key** can have a limit of its own besides (`castomatrix listen-key create --max-streams 1`, or the API). Both have to hold. With `1`, a key that was passed on is good for one device at a time.
- **Without a `sub`** nobody can say whose streams to count. So on a mount with `max_streams` a token without one is refused, and an answer without one can't be used (`503`). A listen key without one gets in, as you made it that way; only its own limit holds.
- **With a backend for Icecast** (`format = "icecast"`) `max_streams` is refused by `check-config`: that backend counts by itself. And who gets in because of `callback_fail = "allow"` isn't counted.
- **`/metrics`:** `castomatrix_stream_limit_total`, by mount: streams that ended for a new one (`replaced`), and those that were `refused`.

**Plans.** With `"tier": "gold"` a token needs no `mounts`; if it has both, it opens both. What the signing key may open stays the most. A tier that isn't in the config opens nothing: such a token is refused, and a
backend's answer is `503`, with a line in the journal. To try it: `castomatrix token issue … --sub u123 --tier gold --max-streams 2`.

**`enforce_expiry = true`** ends sound and titles a minute after the token's `exp` (clocks may differ by that much), and when a listen key expires. A key that is renewed meanwhile plays on. It is for events that are paid by time; web
players then need a fresh token every `max_ttl`. `session_ttl` always ends a connection, with or without it.

**A reload** disconnects nobody for a new limit: that counts from the next stream on. If a tier loses a mount, those who came with that tier are disconnected there.

### Private mounts: what a refused listener hears, and previews

(On `main`, for v0.3.) A kitchen radio can't show "401". With an expired subscription it is just silent, and the listener calls you. It can play a message instead. And whoever has no login can hear the first minute:

```toml
[[mount]]
path = "/premium/live"
source_password_env = "CMX_SOURCE_PREMIUM"
access = "private"
auth = ["token", "key"]
on_denied = "/subscribe"            # default "401"
on_too_many = "/too-many-devices"   # default "429": for whoever has too many streams (max_streams)
preview = "60s"                     # default: none; 5s to 1h
# preview_every = "24h"             # after this the same player at the same address gets another one; 1m to 30d

[[mount]]
path = "/subscribe"
source_password_env = "CMX_SOURCE_LOOP"
[[mount]]
path = "/too-many-devices"
source_password_env = "CMX_SOURCE_LOOP"
```

**The message** is a mount like any other, and public: everybody can open it. Play a file in a loop, or send a small free stream. Use the format of the private mount, with the same sample rate and number of channels, so that a player can go on with it after a preview:

```bash
ffmpeg -re -stream_loop -1 -i subscribe.wav -ar 44100 -ac 2 -c:a libmp3lame -b:a 128k -content_type audio/mpeg -f mp3 \
  "icecast://source:$PASSWORD@stream.example.com:8000/subscribe"
```

**Who hears the message**

- **Everybody who would get `401` for the sound,** whatever the reason: no login, a wrong, expired or revoked one, a "no" from your backend. The player gets it under the same address, without a redirect.
- **Not** who is locked out (`429`), has the wrong address (`403`) or comes while your backend is down (`503`). Your mistake must not sound like a missing subscription.
- **Titles and history stay `401`.** So a page can tell what its player is playing.
- **If the message is off air or full,** or not for this client, the answer is `401` or `429` as without the option.
- **Who loses access while listening** is cut, and hears the message when the player connects again.
- **A hardware radio plays the message until somebody presses play again.** It doesn't notice that the subscription was renewed.
- **`200` doesn't mean "got in" any more.** Monitoring and your own programs look for the header `Castomatrix-Denied`, with `login`, `too_many` or `preview`.
- **Relays:** a Castomatrix that relays such a mount with a wrong login, or none, notices the header and plays nothing. An Icecast can't, and would send your message, or a preview and then the message, to all its listeners. Check its login.

**Previews**

- **For requests without any login.** An old link hears the message. If you have a backend, it is asked first, and only its "no" leads to a preview.
- **At the end** the listener goes on with the `on_denied` mount, on the same connection if that sends the same format. Otherwise, and without `on_denied`, the connection ends. It can be two seconds late, and players have some seconds in advance.
- **One for each player, address and mount in `preview_every`.** The time runs from the first connection: who comes again gets the rest. One address gets at most 20 in that time (IPv6: a /64), so a whole office or mobile network may run out. Behind a proxy, set
  `trusted_proxies`, or all your visitors share those 20.
- **It stops people, not programmers:** who has many addresses gets many previews.
- **Nothing is stored.** The server remembers hashes, in memory, for the last 100,000 previews. After a restart everybody has a new one.
- **Subscribers come first:** previews take at most half of `max_listeners`, of the mount and of the server. When those are taken, there is the message.
- **A fallback** to another private mount needs `preview` there too. An operator can move such a listener to public mounts only.
- **A reload** that takes `preview` away disconnects who hears one. Every other change counts for new connections.

**Not together with `basic`.** ffmpeg, mpv, Firefox and Chromium send a name and password from the address only after a `401`. If they get a message instead, they never log in, so `check-config` refuses it. For the same reason a listen key as the *password*, and a backend that wants a name
and password, work there only with players that send them at once (curl, VLC). Links (`?key=`, `?token=`, your own `?ticket=`) and `Authorization: Bearer` work with all.

**`/metrics`:** `castomatrix_previews_total` by mount, and `castomatrix_denied_played_total` by mount and reason (`login`, `too_many`; the end of a preview counts as `login`). In the API's list of listeners a preview has `"preview": true`.

## 3. Sizing: from 1 vCPU to many cores

The defaults follow the machine. Nothing needs tuning to start.

- **CPU:** one listener thread per core, at most two (`[server] workers` changes it), plus one
  thread for everything else (accepting, sources, the API).
  - **Measured over a real network:** a server with 1 vCPU served 400 MP3 listeners (53 Mbit/s) for 5.2% of its vCPU. Network bandwidth runs out long before CPU does.
  - **Measured on loopback:** one listener thread carried 15,000 listeners at 62% of a fast core.
  - **On small machines,** `workers = 1` costs the least.
  - **Raise `workers`** only if the server's CPU sits near the number of workers × 100%. Two
    threads cost about a tenth more CPU than one for the same listeners, four or eight about 1.8
    times as much.
- **Memory:** about 6 MB at start, plus about 1 KB per listener, plus each mount's buffer
  (`buffer` × bitrate, for example 10 s × 128 kbit/s = 160 KB). On top of that, the kernel's send
  buffers hold at most `send_buffer` (64 KiB) per listener, and only while a listener falls
  behind. 10,000 listeners fit in well under 1 GB.
- **Connections:** each one is a file descriptor. The unit sets `LimitNOFILE=65536`; keep it above
  `limits.max_connections` (the server warns if it isn't).
- **Bandwidth:** listeners × bitrate. 1,000 listeners at 128 kbit/s are 128 Mbit/s. Check your
  provider's transfer allowance.

## 4. Kernel and network

The server sets what it needs per socket: send buffer size, `TCP_NOTSENT_LOWAT`, `TCP_NODELAY` and
`TCP_USER_TIMEOUT`. Don't raise `net.ipv4.tcp_wmem` for it.

- **Connection bursts:** it asks for a listen backlog of 4096, the kernel's default
  `net.core.somaxconn` since 5.4, for when many listeners reconnect at once. Check that
  `sysctl net.core.somaxconn` isn't lower.
- **Open files:** `LimitNOFILE` in the unit can't go above `fs.nr_open` (1,048,576 by default).

**BBR is optional.** On a clean 37 ms link, BBR with `fq` showed no clear gain over the default
`cubic` and `fq_codel` (network benchmark, 2026-11-22). It may help listeners on lossy mobile
networks, but that has not been measured. If you try it:

```sh
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
```

### Floods and unwanted listeners

One address may have **500 connections open**, and once it has opened that many, **50 new ones a second**. So a single computer can't take all places, and
500 people behind one address still get in, also when all come back at once after a network failure. IPv6 counts per `/64`, and a `/48` gets four times as much.

- **Behind a proxy on another machine or in a container, set `trusted_proxies`** (sections 6 and 7). Otherwise all listeners come from the proxy's address and
  the 501st is refused. The log then says: "this address sends X-Forwarded-For". A proxy on the same machine that connects through `127.0.0.1` isn't counted.
- **More than 500 listeners behind one address** (a large company, a venue, a whole mobile network): put it into `limits.no_ip_limits`, or raise
  `max_connections_per_ip`. Your own relays and monitoring belong into `no_ip_limits` too.
- **Encoders have a count of their own** if they have a `[[listen]]` block without the role `listeners`, as in section 2.
- **Who is refused gets no answer,** which costs the server next to nothing: 8,600 connections a second from one address took 18% of a core. A client of a trusted proxy gets `429`.
- **To see it:** `castomatrix_connections_refused_total` by reason, and at most one line a minute in the journal with the address that was refused most.

During an attack:

1. The journal names the address: `sudo journalctl -u castomatrix | grep 'connections refused'`.
2. Put it, or its network, into `limits.deny_cidrs` or into the file of `deny_cidrs_file` (one per line, `#` for comments), and `sudo systemctl reload castomatrix`.
   This is for new connections; `DELETE /api/v1/listeners/{id}` ends one that is open ([API.md](API.md)).
3. If many addresses connect at once, `max_new_connections = 500` keeps the server usable: whatever comes faster waits in the kernel's queue. After a restart real listeners wait too, so
   take it out again.
4. A flood that fills the line itself can only be stopped before the server: by the provider, or by Cloudflare (section 6).

**A mount for some networks only,** or for all but some:

```toml
[[mount]]
path = "/studio"
allow_cidrs = ["192.0.2.0/24", "2001:db8:1::/48"]   # deny_cidrs: these may not, also if allow_cidrs has them
```

This is about listening, now-playing data and the title history; anybody else gets `403`. Encoders have their logins, and `allow_cidrs` of the `[[listen]]` block.
What counts is the mount a listener asked for: `/live` with `/studio` as its fallback plays `/studio` to everybody. The status page and `/status-json.xsl` leave
the mount out for those who may not listen, so put your monitoring into `allow_cidrs` too (`127.0.0.1` if it runs on the server). An address is
no login: everybody in that network gets in.

## 5. Monitoring

- **Health:** `/healthz` (the process is alive) and `/readyz` (`503` while starting and from the
  start of shutdown) on every listener. Use them for load balancers and probes.
- **Prometheus:** `/metrics` on a `[[listen]]` block with `roles = ["metrics"]`, ideally bound to
  `127.0.0.1` (the example config does this). It covers listeners, egress, distance from live,
  slow-client skips, the time listened, source state, relays, webhooks, bytes received per mount, refused connections, auth failures, TLS handshakes and when each certificate expires.
- **Status:** `/status-json.xsl` in Icecast's JSON shape for existing dashboards, plus the status
  page at `/`.
- **Logs:** to the journal (`journalctl -u castomatrix`). `--log-format json` gives one JSON object
  per line, and `RUST_LOG=debug` adds detail. Passwords and `Authorization` headers are never
  logged.

## 6. Behind Cloudflare

Observed with a Free plan on 2026-11-20 (`tests/fixtures/observed/cloudflare/`).

- **Listeners work through a proxied record.** ICY titles and SSE pass intact, and the server sees
  the real client IPs once `trusted_proxies` includes `"cloudflare"`.
- **Sources must not go through Cloudflare.** Bodies without framing (ffmpeg's `icecast://`,
  legacy `SOURCE` encoders) arrive empty. Chunked ones start after about 1 MiB, about 65 s at
  128 kbit/s. Every source is cut at 100 MiB (about 1 h 49 min at 128 kbit/s).
- **Ports:** Cloudflare proxies 80, 443, 8080, 8443, 2052, 2053, 2082, 2083, 2086, 2087, 2095,
  2096 and 8880, but not Icecast's 8000.
- **Idle connections:** Cloudflare closes one that sends nothing for 125 s. The server never lets
  a listener go silent; with no source and no fallback, it closes the connection itself.
- **Terms of service:** Cloudflare's terms let it limit sites that serve a "disproportionate"
  amount of audio on Free, Pro and Business plans. A busy ICY stream through Cloudflare is a risk
  to your account. For a large audience, serve ICY directly. The status page, now-playing JSON and
  SSE are the natural Cloudflare traffic.

**Topology:**

- `stream.example.com`, proxied: listeners on 8080 (or 80 with the Flexible rule below).
- `ingest.example.com`, DNS-only: sources and admin on 8000, limited to your encoders' addresses if
  you can (`allow_cidrs`).

**SSL mode:** without TLS on the origin, use a Configuration Rule that
sets **Flexible** for the stream host name. HTTPS on 443 then reaches the origin's port 80 as plain
HTTP. Other HTTPS ports reach the origin over TLS even with Flexible.

**Config:**

```toml
[server]
trusted_proxies = ["cloudflare"]
cloudflare_ips_file = "/etc/castomatrix/cloudflare-ips.txt"

[[listen]]
address = "0.0.0.0:8080"
roles = ["listeners", "api"]
require_trusted_proxy = true    # refuse direct connections around Cloudflare
```

Fetch the ranges with `/usr/lib/castomatrix/update-cloudflare-ips.sh /etc/castomatrix/cloudflare-ips.txt`
and refresh them weekly from a timer, followed by `systemctl reload castomatrix`. The script refuses
to replace a good file with an empty or odd one.

## 7. Behind nginx or Caddy

Both examples were tried with nginx 1.24 and Caddy 2.6 (`docs/COMPATIBILITY.md`), Caddy on a plain HTTP port. What matters: no response
buffering, HTTP/1.1 to the origin, the real `Host`, the forwarding headers, and long timeouts.
Castomatrix reads `X-Forwarded-For` from right to left and skips trusted hops, so the usual
"append" form is safe. Set `trusted_proxies = ["127.0.0.1"]`, or `["unix"]` for a Unix socket.

nginx:

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_buffering off;            # stream and SSE bytes go out as they arrive
    proxy_read_timeout 1h;
}
```

Caddy:

```caddy
stream.example.com {
    reverse_proxy 127.0.0.1:8080 {
        flush_interval -1
    }
}
```

Keep sources off the proxy, as with Cloudflare: send them straight to the `sources` listener.

### Behind a layer-4 load balancer (HAProxy, cloud)

A load balancer that passes TCP through can't add `X-Forwarded-For`. It names the client in a PROXY
protocol header instead, before the first byte of the request:

```toml
[[listen]]
address = "0.0.0.0:8080"
proxy_protocol = "v2"                 # or "v1": what the balancer sends
trusted_proxies = ["192.0.2.10"]      # the balancer; others are refused
```

```haproxy
listen radio
    mode tcp
    bind :80
    timeout client 1h
    timeout server 1h
    server cmx 192.0.2.20:8080 send-proxy-v2 check
```

nginx's `stream` module sends version 1 (`proxy_protocol on;`). Sources can use such a listener too.

- **Every connection needs the header,** the balancer's health checks included. HAProxy adds it to its checks; where
  a balancer can't, let it check another `[[listen]]` block. A check that only connects and leaves is fine.
- **`allow_cidrs` checks the client,** not the balancer. With version 2 the balancer's own checks are always let in;
  a client that the balancer can't name counts as the balancer's address.
- **Nothing answers?** The log says so if the header is missing or of the other version, and
  `castomatrix_proxy_header_errors_total` counts it. A peer missing from `trusted_proxies` shows only with
  `RUST_LOG=debug`.
- A `proxy_protocol` listener should not be reachable around the balancer; `trusted_proxies` refuses others, but a
  firewall is better still.

## 8. Upgrades and restarts

- **A reload never drops listeners.**
- **A restart does,** for now: players reconnect, and most do so on their own.
- **With `castomatrix.socket`,** systemd keeps the listening sockets open across the restart, so
  new connections wait instead of being refused.
- **The `.deb` restarts a running service** when it is upgraded.

## 9. HTTPS

Castomatrix serves HTTPS itself, with a certificate it gets and renews on its own or with your files. An HTTPS page can't play an
HTTP stream, and old radios can't do HTTPS, so most stations want both: one `[[listen]]` block each.

### Automatic certificates (Let's Encrypt)

```toml
[[listen]]
address = "0.0.0.0:80"
roles = ["listeners"]

[[listen]]
address = "0.0.0.0:443"
roles = ["listeners", "api"]
tls = "on"

[tls.acme]
domains = ["stream.example.com"]
accept_terms = true               # Let's Encrypt's terms of service: letsencrypt.org/repository
directory = "https://acme-staging-v02.api.letsencrypt.org/directory"   # to try it
```

1. Point the names at this server in DNS (IPv6 too, if they have an `AAAA` record) and open ports 80
   and 443. Let's Encrypt connects to port 80 of each name to check that it is yours.
2. Start with the `directory` line above: the staging service, whose certificates no client trusts.
   The journal says `certificate received`, or why not.
3. Remove the line and reload. The real certificate follows within a minute. (Let's Encrypt limits how
   often you can ask, so find mistakes on staging.)

- It is renewed in time, without a restart, and nobody is dropped (so far seen with a test authority; Let's Encrypt has issued
  certificates to this server, but none has been due for renewal yet). If that fails, the old one stays and the next
  try comes after 5 minutes, then 10, up to a day. Set an alert on
  `castomatrix_tls_acme_orders_total{result="failed"}` and on the expiry time below.
- Port 80 can't be used? `challenge = "tls-alpn-01"` checks on port 443 instead, on a listener with TLS.
- Listeners with `allow_cidrs` or `require_trusted_proxy` don't let the check in. Behind a CDN that ends TLS
  use its origin certificates as files, or the check by DNS below. Wildcard names need that too.
- The account and the key are kept in `/var/lib/castomatrix/acme`, readable by the service only. With your own
  unit file, add `StateDirectory=castomatrix`, or set `storage`.
- Another authority: `directory`, and `ca_file` if its own HTTPS uses a private root.

### By DNS (wildcards, or no port 80)

With `challenge = "dns-01"` the server sets a `TXT` record at `_acme-challenge.<name>`, waits until all name servers of the
zone have it, and removes it after the check. Nothing has to reach this server from the internet, and `*.example.com` works.
It needs a secret that can change your DNS, so use the check on port 80 if that is enough for you.

At Cloudflare:

```toml
[tls.acme]
domains = ["example.com", "*.example.com"]
accept_terms = true
challenge = "dns-01"

[tls.acme.dns]
provider = "cloudflare"
token_env = "CMX_CLOUDFLARE_TOKEN"
# zone_id = "…"                     # from the zone's overview page; then the token needs no Zone Read
```

Make an API token (not the global key) for this zone only, with the permissions `DNS: Edit` and `Zone: Read`.

On your own name server (BIND, Knot, PowerDNS and others that take signed updates, RFC 2136):

```toml
[tls.acme.dns]
provider = "rfc2136"
server = "ns1.example.com"          # the primary; add :port if it isn't 53 (TCP)
key_name = "castomatrix"
key_secret_env = "CMX_DNS_KEY"      # in base64, as in the name server's key file
# key_algorithm = "hmac-sha256"     # or "hmac-sha384", "hmac-sha512"
```

For BIND: `tsig-keygen castomatrix` makes the key, and in the zone
`update-policy { grant castomatrix name _acme-challenge.stream.example.com. TXT; };` lets it change this one name only.

- **The secret goes into the environment,** with the packaged service into `/etc/castomatrix/secrets.env`; a change of it needs a
  restart. `server.secrets_file` holds only hashes and can't be used. It is never logged.
- **Safer: give the server a small zone of its own.** Point `_acme-challenge.stream.example.com` with a `CNAME` to a name in another
  zone, such as `stream.acme.example.net`; we follow it and change only that zone. Somebody who steals the secret can't touch the
  rest of your DNS. It also helps if your DNS is with a provider that isn't listed here.
- **Outgoing port 53** (UDP and TCP) must be open, to ask the name servers. If none can be asked, the server waits a minute instead.
- **Your network shows these names differently inside?** Set `resolver = "1.1.1.1:53"`, or another resolver that sees the internet's view.
- Records that couldn't be removed are named in the journal. They do no harm.

### Your own files

```toml
[[listen]]
address = "0.0.0.0:443"
roles = ["listeners", "api"]
tls = "on"

[[tls.certificate]]
cert = "/etc/castomatrix/tls/stream.example.com.pem"
key = "/etc/castomatrix/tls/stream.example.com.key"
```

- `cert` holds the certificate and then its chain (certbot's `fullchain.pem`). ECDSA keys are much
  cheaper than RSA when many listeners connect at once.
- Several `[[tls.certificate]]` blocks: the client's name chooses; an unknown name gets the first.
- **One port for both:** with `tls = "auto"` a port takes HTTP and HTTPS, so `http://host:8000` and
  `https://host:8000` both work and old links keep working.
- Sources can use HTTPS too: add `tls = "on"` to a block with the `sources` role.
- **Per mount** (or in `[defaults.mount]`): `transport = "https_only"` or `"http_only"` limits how it is
  served, and `redirect_to_https = "always"` sends clients from HTTP to HTTPS. Old radios can't follow
  that and fall silent; `"browsers"` leaves them on HTTP and redirects only clients that look like a
  web browser. If HTTPS is reached on another port than the listener's own (a router, a
  proxy), set `public_port` in `[tls]`.
- `castomatrix check-config` reads the files and says what is wrong or about to expire.
- **VLC shows no MP3 and AAC titles over HTTPS:** it doesn't ask for them there. Give VLC listeners the HTTP link if titles matter.

**Renewed files are picked up within 30 seconds,** without a restart or reload, and nobody is
dropped. If they can't be used, the old certificate stays, the journal has a warning and
`castomatrix_tls_certificate_failures_total` goes up. Set an alert on
`castomatrix_tls_certificate_expiry_timestamp_seconds`.

### HSTS: only if everything on the host name has HTTPS

```toml
[tls.hsts]
"stream.example.com" = "1d"     # raise it when all works; "0s" takes it back
```

A browser that has seen this over HTTPS uses HTTPS only for that host name, **on every port**, until
the time is over: `http://stream.example.com:8000/live` becomes `https://stream.example.com:8000/live`
and fails if port 8000 has only plain HTTP. Use `tls = "auto"` there, or give the old HTTP streams a host
name of their own. Radios and most players ignore HSTS.

### Files that the service can read

The service runs as a throw-away user (`DynamicUser`) and can't read `/etc/letsencrypt`. Give the
keys a group of their own, not named `castomatrix`, which is the name of that user
(tried on Ubuntu with a certificate made by hand, not with certbot itself):

```sh
sudo groupadd --system castomatrix-tls
sudo install -d -g castomatrix-tls -m 0750 /etc/castomatrix/tls
sudo systemctl edit castomatrix     # add the two lines below, then restart the service
```

```ini
[Service]
SupplementaryGroups=castomatrix-tls
```

With certbot, this deploy hook copies each renewed certificate. Save it as
`/etc/letsencrypt/renewal-hooks/deploy/castomatrix`, owned by root, mode 0755:

```sh
#!/bin/sh
# certbot sets RENEWED_LINEAGE to /etc/letsencrypt/live/<name>.
set -eu
name=${RENEWED_LINEAGE##*/}
[ "$name" = stream.example.com ] || exit 0
cd /etc/castomatrix/tls
install -g castomatrix-tls -m 0640 "$RENEWED_LINEAGE/privkey.pem" "$name.key.new"
install -g castomatrix-tls -m 0640 "$RENEWED_LINEAGE/fullchain.pem" "$name.pem.new"
mv "$name.key.new" "$name.key"
mv "$name.pem.new" "$name.pem"
```

For the certificate that exists already, run it once by hand:

```sh
sudo RENEWED_LINEAGE=/etc/letsencrypt/live/stream.example.com \
  /etc/letsencrypt/renewal-hooks/deploy/castomatrix
```

## 10. Relays: a stream from another server

A mount can take its stream from another Icecast, Castomatrix or ICY server, as if that were its encoder:

```toml
[[mount]]
path = "/live"
fallback = "/autodj"
source_password_env = "CMX_SOURCE_LIVE"     # optional: lets an encoder take over

[mount.relay]
url = "https://old.example.com:8443/live"
```

Codec detection, titles, history, fallback, HTTPS and the status page work as for any mount. Station name, genre and so on come from the
other server, unless the mount sets `icy_name` and the others.

- **When the connection breaks,** listeners stay for `reconnect_grace` (10 s), and hear nothing meanwhile. Then the mount goes off air and they get
  the fallback. The relay never gives up: it tries after 1 s, and more and more rarely, up to every 30 s. After a reconnect a few seconds may repeat,
  as servers start each listener with a bit of older audio.
- **An encoder always wins.** If one publishes to the mount, the relay makes room and comes back when the encoder leaves. Listeners notice neither, if
  both send the same codec. Moving a whole station this way: `docs/MIGRATION.md`.
- **`on_demand = true`** connects when the first listener comes, who waits a moment, and disconnects 30 s after the last one left. Such a mount can't be
  the `fallback` of another.
- **A login** needs `username` and `password_env`, and the password goes into the service's environment (`secrets.env`), not into `secrets_file`: it has
  to be sent, so a hash is no use. Over `http://` anyone on the way can read it; `check-config` warns.
- **`https://`** servers are checked against the system's certificate authorities (package `ca-certificates`). A self-signed certificate is refused.
- **Don't point a relay at itself,** or two servers' relays at each other: they would play their own echo.
- **Relay only from servers you trust not to flood you.** One that sends valid audio as fast as it can uses up to a CPU core, as an encoder
  doing that would. Memory stays bounded, and other mounts go on.
- **A title** set here through the API or `updinfo` holds until the relay reconnects. The upstream's `StreamUrl` is not passed on.

**If there is no stream,** the journal says why once (`relay has no stream`), and again when it is back. With `RUST_LOG=debug` it shows every try. In
`/metrics`: `castomatrix_relay_on_air`, `castomatrix_relay_streams_total` and `castomatrix_relay_failures_total`, by reason. An alert on
`castomatrix_relay_on_air == 0` makes no sense for mounts with `on_demand`.

## 11. Coming from Icecast

`castomatrix import` turns an `icecast.xml` into a config, with the passwords as hashes, and lists what needs a look. It only reads the file, starts
nothing, and never overwrites:

```sh
curl -s http://localhost:8000/status-json.xsl |
  sudo castomatrix import /etc/icecast2/icecast.xml --out ./new --status -
```

- **Mounts must be named here.** Icecast opens any mount an encoder asks for, so many files list none. `--status` adds those on air at the moment,
  `--mount /live` (as often as needed) any other.
- **`deny-ip`** becomes `limits.deny_cidrs_file`, with the same file. It has to be there, or the server doesn't start, and a change in it counts after a reload, not by itself. `allow-ip` isn't converted.
- **Mounts with a listener login are left out,** as this version can't ask for it: they would be open to everybody.
- **Encoders keep their settings** (user `source`, same password), unless the report names them. A well-known default such as `hackme` isn't
  kept: a new password is made and shown once.
- **`--relay-from http://127.0.0.1:8000`** lets every mount play what the old server has (section 10), to try both side by side.

`docs/MIGRATION.md` goes through the whole move, step by step, with the way back.

## 12. Security checklist

- Long random passwords, as hashes in `secrets_file` (section 2). If you use `secrets.env` instead
  (root-owned, 0600), restart the service after changing a leaked one: a reload keeps the old one.
- HTTPS for encoders and admin too (`tls = "on"`, section 9): over plain HTTP anyone on the way can read their passwords.
- Sources and admin on their own `[[listen]]` block, limited to known addresses (`allow_cidrs`) if
  you can, and never through a CDN.
- `/metrics` bound to `127.0.0.1`.
- Behind a proxy: `trusted_proxies`, so that the limits per address are about listeners (section 4).
- Every mount is open to all listeners, unless it has `access = "private"` (listeners log in, over HTTPS; with `require_tls = false`, listen keys also over plain HTTP) or `allow_cidrs`.
- Relays with a login: `https://` only (section 10).
- Wrong logins lock the client IP out: 5 within 10 minutes, by default (`[limits]`).
- `systemd-analyze security castomatrix.service` shows what the hardened unit restricts.
- Install new releases: only the latest gets security fixes. Found a hole? See `SECURITY.md`.

# Castomatrix

**A modern, fast, secure audio streaming server for online radio, written in Rust.**

Castomatrix speaks the Icecast protocol, so existing encoders and players work unchanged, but it
is not limited by Icecast. It adds what Icecast never had: real now-playing metadata on every
codec (MP3, AAC, Opus, Vorbis, FLAC), built-in transcoding, adaptive HLS, low-latency WebRTC,
origin/edge scaling, deep per-mount configuration, and a modern security and operations model.

> **Status: v0.2 is being tested; there is no release to download yet, so build it from source.** What's below is
> tested end to end with ffmpeg as encoder and decoder; other encoders and players are in
> [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md). What comes next: [`docs/ROADMAP.md`](docs/ROADMAP.md).

## What works

- **Icecast-compatible ingest:** `PUT` (chunked, raw, `Expect: 100-continue`) and legacy `SOURCE`,
  the requests ffmpeg, Liquidsoap, BUTT, Mixxx, libshout and embedded encoders send; MP3, AAC, Opus, Vorbis, FLAC (Ogg and native), detected from
  the stream.
- **Now-playing on every codec:** ICY titles for MP3/AAC, a new Ogg chain for Opus/Vorbis/FLAC,
  JSON over SSE for browsers, a history endpoint and a `POST` API for playout software;
  `/admin/metadata?mode=updinfo` works on every codec (Icecast refuses it on Opus and FLAC).
- **Listeners:** burst-on-connect (first audio within 2 ms for 95% of 5,000 listeners on loopback), fallback chains and DJ
  takeover without dropping anyone, slow clients skipped forward instead of blocking the mount.
- **HTTPS:** certificates from Let's Encrypt, renewed on their own (wildcards too, by DNS), or your own files; HTTP and HTTPS on one
  port if you like.
- **Relays:** a mount can pull its stream from another Icecast or Castomatrix, so a station can move over
  step by step.
- **Import:** `castomatrix import icecast.xml` writes the config, hashes the passwords and lists what needs a look;
  [`docs/MIGRATION.md`](docs/MIGRATION.md) goes through the move.
- **Operations:** a REST API ([`docs/API.md`](docs/API.md)), Icecast's `/admin/` endpoints for existing tools, `/status-json.xsl` in Icecast's shape, a status page, `/healthz` and `/readyz`,
  Prometheus `/metrics`, config reload without dropping listeners, a hardened systemd unit with
  socket activation, real client IPs behind Cloudflare and reverse proxies.
- **Security:** memory-safe Rust without `unsafe`, passwords as Argon2id hashes or from the environment, weak ones
  refused, wrong logins lock the client out. New on `main`: an access token for each DJ or program, limited to mounts, with an
  expiry, revocable while on air.
- **From a 1-vCPU server to many cores** with the same config: 400 listeners over a real network
  took 5% of its vCPU; one core carried 15,000 on loopback. Measurements, including a
  comparison with Icecast 2.4.4 (also where Icecast is ahead): [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).

New on `main`: private mounts, whose listeners log in with a user name and password, come with a link that your website signed ([examples](examples/signing/README.md)), have a key of their
own for a radio or an app, or are let in by your own backend, also one written for Icecast. Each user can play so many streams at once and no more.
Who has no login can hear the first minute, and a radio with an expired subscription plays your message instead of nothing.
The server counts the hours listened and who heard which song, and can keep a record of each listener.
Your website is told of titles, of going on and off air, and of listeners who come and leave, with signed requests ([examples](examples/webhooks/README.md)).

Planned: transcoding, YP, file fallbacks (v0.4); HLS, WebRTC and scale-out (v0.5+).
See [`docs/SPEC.md`](docs/SPEC.md).

## Install

Each release will come with static binaries for x86_64 and aarch64 Linux and Debian packages. Until the first one,
`scripts/build-release.sh` makes them (its first lines say what it needs), or run it from the source as under "Development".
Setup, sizing, systemd, Cloudflare and reverse proxies: [`docs/DEPLOY.md`](docs/DEPLOY.md). The REST API: [`docs/API.md`](docs/API.md).

```sh
sudo apt install ./castomatrix_<version>_amd64.deb
sudoedit /etc/castomatrix/castomatrix.toml /etc/castomatrix/secrets.env
sudo castomatrix check-config --config /etc/castomatrix/castomatrix.toml
sudo systemctl enable --now castomatrix
```

Then point an encoder at `icecast://source:<password>@your-server:8000/live` and listen on
`http://your-server:8080/live`.

## Development (Linux)

```bash
# Requires Rust (https://rustup.rs); ffmpeg for the end-to-end tests
cargo build
cargo test --workspace
cp castomatrix.example.toml castomatrix.toml
cargo run -p cmx-cli -- check-config
cargo run -p cmx-cli -- run
```

Send a test stream (needs ffmpeg): `scripts/send-test-stream.sh`. Supported platform: Linux servers
(x86_64, aarch64); other platforms are not built or tested.

## Contributing

Read [`CONTRIBUTING.md`](CONTRIBUTING.md) first — especially the clean-room rule:
no Icecast (GPL) code may enter this repository.

## How it is made

Castomatrix is built by its maintainer with a lot of help from [Claude](https://claude.com/claude-code), Anthropic's AI model: code, tests and
documentation. Every change goes through the same tests, fuzzing and clean-room rule, whoever writes it.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option. Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed
as above, without any additional terms or conditions.

"Icecast" is a trademark of its respective owner and is used here only to describe
compatibility. Castomatrix is not affiliated with the Icecast project or Xiph.Org.

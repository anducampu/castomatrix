# Roadmap

What each version is for. The details are in [`SPEC.md`](SPEC.md); dates are not promised.

- **v0.1, Icecast-compatible core (done).** Sources and listeners for MP3, AAC, Opus, Vorbis and FLAC, titles on every codec, fallback mounts,
  reload without dropping listeners, metrics.
- **v0.2, leave Icecast (being tested).** HTTPS with automatic certificates, relays, the PROXY protocol, hashed passwords, the import of an
  `icecast.xml`, listeners spread over several cores. Left: tests with more encoders and devices, and a long run of the release build.
- **v0.3, private and paid streams (next).** Access tokens with roles, a REST API, an audit log, limits per address, listener logins, signed links, listen keys and your own backend, limits per user, webhooks,
  Icecast's admin endpoints, wildcard certificates by DNS.
- **v0.4, dashboard and transcoding.** An admin dashboard, transcoding through ffmpeg, files as fallback, directory listings.
- **v0.5, scale out.** Origin and edge servers, HLS and low-latency HLS, HTTP/2 and HTTP/3.
- **v0.6, live and interactive.** WebRTC, SRT.
- **v1.0, hardened.** A stable API and config, packages for all targets.

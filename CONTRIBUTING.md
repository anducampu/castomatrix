# Contributing to Castomatrix

Thanks for helping build a better streaming server.

## The clean-room rule (most important)

Icecast is licensed GPL-2.0-only. Castomatrix is `MIT OR Apache-2.0`. To keep it that way:

- Do **not** copy, translate, paraphrase or port code, XSL files or documentation text from
  Icecast (or any other GPL project) into this repository.
- Implement compatibility from **public protocol descriptions** and from **observing a running
  server over the network** (curl, ffmpeg, Wireshark). Note the source of a protocol detail
  in a code comment.
- What was observed is recorded in `tests/fixtures/observed/`. `scripts/reference-icecast.sh` runs a reference server; its web
  and doc files are not to be opened.
- This holds for AI assistants too: don't let them read Icecast's source for this project.
- If you have studied Icecast's source in depth recently, say so in your PR so a reviewer
  can check that the change is an independent implementation.

PRs that look like a port of Icecast internals will be closed.

## Developer Certificate of Origin

Every commit must be signed off (`git commit -s`), certifying the
[DCO](https://developercertificate.org/): you wrote the change or have the right to submit it
under the project's licenses.

## Before you open a PR

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
```

- New dependencies must pass `cargo deny check` (no GPL/AGPL).
- No `unsafe` code.
- Parsers need tests with malformed input.
- Use Conventional Commits: `feat(icy): …`, `fix(core): …`, `docs: …`.

## Reporting security issues

Do not open public issues for vulnerabilities — see [SECURITY.md](SECURITY.md).

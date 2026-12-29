# Security policy

## Reporting a vulnerability

Please report it privately, with **"Report a vulnerability"** in the Security tab of this repository on GitHub. Don't open a public
issue. If the button isn't there, open an issue that only asks for a private contact, without any details.

Helpful to include: the version (`castomatrix --version`), the config without passwords, the steps, and what an attacker gains.

We aim to answer within 3 working days, and agree with you on the date when the details become public. Please wait for the fix until
then. We name you in the release notes, if you like.

## Supported versions

Castomatrix is before 1.0. Fixes go into a new release of the latest version, not into older ones. Previews (`-alpha`) are fixed in the next preview.

## What counts

The server is meant to face the Internet, so all of this is a vulnerability:

- publishing, changing titles or using the admin address without the right password, or getting around the lockout, `allow_cidrs`,
  `require_trusted_proxy` or `trusted_proxies`;
- passwords, `Authorization` headers or private keys in logs, status pages, metrics or error messages;
- a listener, encoder, upstream server or file that crashes the server, makes its memory grow without limit, or stops other listeners;
- text from an encoder or title that runs as script on the status page, or adds headers to a response;
- `castomatrix import` writing a config that is more open than the `icecast.xml` it came from, without saying so.

Known, and not a vulnerability by itself:

- **Plain HTTP** shows passwords and audio to anyone on the way, as with Icecast. Use HTTPS (`docs/DEPLOY.md`, section 9).
- **Every mount is open to all listeners.** Listener logins come with v0.3.
- **An encoder or relay you trust** can use up to a CPU core by sending as fast as it can. Memory stays bounded.
- **More traffic than your network carries.** The limits in `[limits]` don't replace protection by your provider.
- What you allow yourself, such as `allow_weak_passwords = true` or `/metrics` on a public address.

## Running it safely

The checklist is in `docs/DEPLOY.md`, section 12.

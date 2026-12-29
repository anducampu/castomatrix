# Running Castomatrix under systemd

`castomatrix.service` is a hardened unit; `castomatrix.socket` is optional socket activation.

## Install

```sh
sudo install -m 0755 target/release/castomatrix /usr/bin/castomatrix
sudo install -d -m 0755 /etc/castomatrix
sudo install -m 0644 castomatrix.example.toml /etc/castomatrix/castomatrix.toml   # then edit
sudo install -m 0600 /dev/null /etc/castomatrix/secrets.env                       # then add secrets
sudo install -m 0644 packaging/systemd/castomatrix.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo castomatrix check-config --config /etc/castomatrix/castomatrix.toml
sudo systemctl enable --now castomatrix
```

`secrets.env` holds the variables the config names, one per line:

```sh
CMX_SOURCE_LIVE=a-long-random-password
CMX_ADMIN_PASSWORD=another-long-random-password
```

Or keep only hashes, in a file that a reload reads again: `docs/DEPLOY.md`, "Passwords as hashes".

## What the unit does

- **Readiness:** `Type=notify`. The server sends `READY=1` once every listening socket accepts
  connections (the moment `/readyz` turns `200`), and `STOPPING=1` when shutdown begins.
- **Watchdog:** `WatchdogSec=30`. The server pings at half that interval while all its accept
  loops run; a wedged server is restarted (`Restart=on-failure`).
- **Reload:** `systemctl reload castomatrix` sends `SIGHUP`. The server logs its plan (every
  changed setting, and what needs a restart), then applies it without dropping listeners. A
  config that doesn't load is refused and the running one stays.
- **File descriptors:** each connection uses one; `LimitNOFILE=65536` must stay above
  `limits.max_connections`. The server warns at startup when the limit is too low.
- **Hardening:** a throw-away user (`DynamicUser`), read-only system, no new privileges, only
  IPv4/IPv6/Unix sockets, a system-call allow-list. Check it with
  `systemd-analyze security castomatrix.service`.
- **Ports below 1024:** `CAP_NET_BIND_SERVICE` only. Delete those two lines if you listen on
  8000/8080 only, or use socket activation.

## Socket activation (optional)

```sh
sudo install -m 0644 packaging/systemd/castomatrix.socket /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now castomatrix.socket
```

systemd then binds the sockets; connections wait in the queue while the server (re)starts, and
no capability is needed for low ports. Each `ListenStream=` must equal a `[[listen]] address`
(`0.0.0.0:8080` is not `[::]:8080`). The server logs `using the socket passed by systemd` for
each one it adopts, and warns about any it doesn't use.

A Unix socket for a local reverse proxy works the same way (`ListenStream=/run/castomatrix-http.sock`
with `SocketGroup=` and `SocketMode=0660`). Keep it out of `/run/castomatrix`: that directory
belongs to the service, which deletes it when it stops and lets no other user in. For the same
reason a Unix socket the server binds itself under this unit is only for processes of the same
user; use socket activation for a proxy. Set `trusted_proxies = ["unix"]` on that
`[[listen]]` block so the proxy's `X-Forwarded-For` is believed.

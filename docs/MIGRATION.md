# Moving a station from Icecast to Castomatrix

Castomatrix first runs next to Icecast and plays what Icecast has. You compare the two, and then switch. Until the last step Icecast stays as it is,
and there is a way back. `scripts/check-migration.py` walks through both routes with these commands, on Icecast 2.4.4 and
2.5.0; the times below are from there. The `systemctl` and `groupadd` lines are not part of that.

**Before you start:**
- **Mounts whose listeners log in** need Castomatrix v0.3; until then keep Icecast for them.
  - **With a backend of your own** (`<authentication type="url">`, `listener_add`): the import takes it over, and the backend needs no change. What is different is in `docs/DEPLOY.md`, section 2, "Your own backend decides".
    An `http://` address works only to this machine or a private network. While both servers run side by side, the backend counts the listeners of both. If its address has a secret in it, the config has it too: install
    that with `-g castomatrix-secrets -m 0640` in step 2.
  - **With a password file** (`htpasswd`): the import leaves them out, as those passwords are hashed in another way. Make the users anew (the same section, "Private mounts").
- **Not there yet:** the directory listing (YP), intro files, a file as fallback, Shoutcast encoders. The import tells you which of these you use.

**Two routes.** They differ only in the switch, step 4:
- **Same machine:** Castomatrix takes over Icecast's port. Encoders and players need no change. There is a break of a few seconds.
- **New server:** you change the DNS name, or the reverse proxy. Listeners move as they reconnect, and nobody is cut off if the encoders move last.

## 1. Convert the config

Install the package (`docs/DEPLOY.md`, section 1); it starts nothing. Do this while your encoders are connected, so that every mount is seen:

```sh
curl -s http://localhost:8000/status-json.xsl > status.json
sudo castomatrix import /etc/icecast2/icecast.xml --status status.json --out trial --relay-from http://127.0.0.1:8000
sudo castomatrix import /etc/icecast2/icecast.xml --status status.json --out final
```

`trial` plays what Icecast has, `final` is for after the switch. Read what the first command says: anything under "Look at these" needs a decision.
Add a mount that isn't on air now with `--mount /name`, to both commands.
If the commands show a new password, because the old one was a well-known default, note the one of the **first** command.

**On a new server,** copy `icecast.xml`, the file of its `deny-ip` if it has one, and `status.json` there, and give `--relay-from` the old server's **IP address**, not its name: the name will
point to the new server later, and the relay would then play itself.

## 2. Run both side by side

On the same machine the trial needs another port (if your `icecast.xml` has a `<bind-address>` or other ports, change those `[[listen]]` blocks by
hand). On a new server leave this line out:

```sh
sudo sed -i 's/^address = "0.0.0.0:8000"/address = "0.0.0.0:8080"/' trial/castomatrix.toml
```

Put the files where the service reads them. The passwords of the trial are used for both configs:

```sh
sudo sed -i 's#^secrets_file = .*#secrets_file = "/etc/castomatrix/secrets.toml"#' trial/castomatrix.toml final/castomatrix.toml
sudo groupadd --system castomatrix-secrets
sudo install -g castomatrix-secrets -m 0640 trial/secrets.toml /etc/castomatrix/secrets.toml
sudo install -m 0644 trial/castomatrix.toml /etc/castomatrix/castomatrix.toml
sudo systemctl edit castomatrix        # add: [Service] and SupplementaryGroups=castomatrix-secrets
```

If there is a `trial/secrets.env`, append it to `/etc/castomatrix/secrets.env`. Then:

```sh
sudo castomatrix check-config --config /etc/castomatrix/castomatrix.toml
sudo systemctl start castomatrix
```

`check-config` may refuse a certificate, for example an old self-signed one without a host name in it: get a new one (`docs/DEPLOY.md`, section 9).

## 3. Compare

- **Listen** to each mount on both: `http://server:8000/live` and `http://server:8080/live`.
- **Mounts and titles:** `curl -s http://localhost:8080/status-json.xsl` has the same mounts as Icecast's, and a new title shows on both. Icecast counts
  Castomatrix as one listener on each mount.
- **If a mount is missing,** `journalctl -u castomatrix` says why (`relay has no stream`).
- **Try one encoder,** a spare one if you have it: set only its port to 8080 (on a new server: only its address), with the same user and password. It
  replaces the relay of that mount on Castomatrix, and Icecast's listeners notice nothing. When it stops, the relay comes back.

Leave it running for some days if you can.

**Don't move the real encoder of a mount yet.** Relays go one way, from Icecast to Castomatrix: whoever still listens on Icecast would lose the stream, or
get the fallback.

## 4a. Switch on the same machine

```sh
sudo install -m 0644 final/castomatrix.toml /etc/castomatrix/castomatrix.toml
sudo castomatrix check-config --config /etc/castomatrix/castomatrix.toml
sudo systemctl stop icecast2 && sudo systemctl reload castomatrix
```

Castomatrix now has Icecast's port and no relays. Encoders and players come back by themselves, if they are set to reconnect. In the trial run, with an
encoder that tries again after 2 s, a player was without audio for 2.5 s.

Then keep Icecast from starting at the next boot, and Castomatrix from not starting:

```sh
sudo systemctl disable icecast2 && sudo systemctl enable castomatrix
```

If some players already use port 8080, add a second `[[listen]]` block with it to the final config.

**The relays must be gone in this step,** as they are in `final`: port 8000 is now Castomatrix itself.

## 4b. Switch to a new server

1. **A day before,** lower the DNS time to live, for example to 300 seconds.
2. **Point the name,** or the reverse proxy, at the new server. Listeners who connect from now on are there, and hear the same through the relay. The others
   stay on Icecast until they reconnect.
3. **When few are left on Icecast,** move the encoders one by one: restart them if they use the name, or change their address. In the trial run the
   listeners of the new server stayed connected and missed 0.4 s. Those still on Icecast get its fallback, or are disconnected and reconnect.
4. **When all encoders have moved,** take the relays out. Nobody is disconnected by this:

   ```sh
   sudo install -m 0644 final/castomatrix.toml /etc/castomatrix/castomatrix.toml
   sudo castomatrix check-config --config /etc/castomatrix/castomatrix.toml
   sudo systemctl reload castomatrix
   ```

5. Stop Icecast on the old server, and `sudo systemctl enable castomatrix` on the new one.

## The way back

- **Same machine:** `sudo systemctl stop castomatrix && sudo systemctl start icecast2`. Everybody reconnects to Icecast, as before (2.8 s without audio in the
  trial run).
- **New server:** point the name back and restart the encoders. Leave Icecast running until you are sure.

## Afterwards

- Give weak passwords a new value (`castomatrix hash-password`); the import has listed them.
- Turn on HTTPS (`docs/DEPLOY.md`, section 9), and separate the encoders' port from the listeners' (section 2).
- Tools that read or use `/admin/stats`, `listclients` and the like go on working with the admin password; [API.md](API.md#icecasts-admin-endpoints) lists what differs.
- Watch `/metrics` and the journal for the first days (section 5).
- Uninstall Icecast when you no longer need the way back.

# Signing listener links

Your website knows who may listen to a private mount. It signs a link for each listener, and the server checks it. These
are complete examples, one file each. How private mounts are set up, and everything a token can say, is in
[DEPLOY.md](../../docs/DEPLOY.md#private-mounts-signed-links-for-your-website-or-app).

| | File | Library | Needs | Key |
| --- | --- | --- | --- | --- |
| Node | [`node/sign.mjs`](node/sign.mjs) | `jose` | Node 22 (tested) | `castomatrix keygen listener.pem` |
| Python | [`python/sign.py`](python/sign.py) | `PyJWT` with `cryptography` | Python 3.12 (tested) | `castomatrix keygen listener.pem` |
| PHP | [`php/sign.php`](php/sign.php) | `firebase/php-jwt` | PHP 8, `openssl` | `castomatrix keygen --algorithm ES256 listener.pem` |
| Go | [`go/main.go`](go/main.go) | `golang-jwt/jwt` | Go 1.21 | `castomatrix keygen listener.pem` |

PHP takes another kind of key because its library can't read the file of the first kind.

## Trying one

`keygen` writes the private key into the file and prints the lines for the server's config, with the key's `id`. Then:

```sh
export CMX_KEY_FILE=/etc/my-website/listener.pem   # the private key
export CMX_KEY_ID=k_04986295                       # its id
export CMX_AUDIENCE=stream.example.com             # [listener_tokens] audience
export CMX_SERVER=https://stream.example.com
export CMX_MOUNT=/premium/live
```

| | |
| --- | --- |
| Node | `npm ci`, then `node sign.mjs u123` |
| Python | `python3 -m venv venv && venv/bin/pip install --require-hashes -r requirements.txt`, then `venv/bin/python sign.py u123` |
| PHP | `composer install`, then `php sign.php u123` |
| Go | `go run . u123` |

Each prints a link that can be opened for 10 minutes. Who listens by then goes on.

## In your website

Take the function, and leave out the last lines, which are only for the command line.

- **The user ID comes from your login,** never from the request: whoever can choose it listens as somebody else.
- **The private key stays on the web server,** in a file that only your website can read, outside of the folder that it serves. Who has it can make links for everybody. It belongs neither in the page nor in an app.
- **Sign when the link is needed,** not in advance, and don't let a cache keep the page or the answer with the link in it.
- **Both clocks have to be right,** to within a minute.

The project runs these files with each change to the server (`scripts/check-examples.py`): sound comes with the link, and with another mount or an unknown key it doesn't.

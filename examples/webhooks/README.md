# Receiving webhooks

The server tells your website what happens on its mounts: a new title, on and off air, who began to listen and who left. These
are complete examples, one file each and without libraries. How webhooks are set up is in
[DEPLOY.md](../../docs/DEPLOY.md#webhooks-the-server-tells-your-website); every event is in
[`webhook-v1.json`](../../docs/schema/webhook-v1.json).

| | File | Needs | Start it |
| --- | --- | --- | --- |
| Node | [`node/receive.mjs`](node/receive.mjs) | Node 22 (tested) | `node receive.mjs` |
| Python | [`python/receive.py`](python/receive.py) | Python 3.12 (tested) | `python3 receive.py` |
| PHP | [`php/receive.php`](php/receive.php) | PHP 8 | `php -S 127.0.0.1:9000 receive.php` |
| Go | [`go/main.go`](go/main.go) | Go 1.21 | `go run .` |

## Trying one

```sh
export CMX_WEBHOOK_SECRET=$(openssl rand -hex 32)   # the same on the server and here
```

```toml
[[webhook]]
name = "website"
url = "http://127.0.0.1:9000/"
secret_env = "CMX_WEBHOOK_SECRET"
events = ["metadata", "on_air", "off_air"]
mounts = ["/live"]
```

`sudo castomatrix webhook test website` sends an event at once and shows the answer. The receiver prints `test`.

## In your website

- **Check the signature first,** over the bytes as they came. Many frameworks read the JSON for you; written again it has other bytes.
- **Look at the time too.** Older than 5 minutes is refused, so nobody can send again what they have seen. Your clock has to be right.
- **The same event can come twice,** if your answer got lost. It has the same `id` then.
- **Answer fast,** with any status from 200 to 299 and within 10 seconds. Leave slow work for afterwards. Until you have answered, the next events wait.
- **Ignore events and fields that you don't know.** There will be more.
- **Keep the secret out of pages and apps.** Who has it can tell your website anything.

The project runs these files with each change to the server (`scripts/check-examples.py`): signed events are taken once, and a wrong or old signature is refused.

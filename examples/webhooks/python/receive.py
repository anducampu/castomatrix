"""Takes the webhooks of Castomatrix, and checks that they come from your server. Needs no library.

    CMX_WEBHOOK_SECRET=… PORT=9000 python3 receive.py
"""
import collections
import hashlib
import hmac
import json
import os
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SECRET = os.environ.get("CMX_WEBHOOK_SECRET", "").encode()
if len(SECRET) < 32:
    raise SystemExit("CMX_WEBHOOK_SECRET: the same secret as on the server, 32 characters or more")


def is_signed(header, body):
    """body: the bytes as they came, not JSON that was read and written again."""
    parts = re.fullmatch(r"t=([0-9]{1,12}),v1=([0-9a-f]{64})", header or "")
    # Older than 5 minutes: somebody may be sending again what they have seen.
    if not parts or abs(time.time() - int(parts[1])) > 300:
        return False
    expected = hmac.new(SECRET, parts[1].encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, parts[2])


# The same event can come twice, with the same id. In your website, a unique column in the database does this.
seen = collections.OrderedDict()
lock = threading.Lock()


def handle(event):
    with lock:
        if event["id"] in seen:
            return
        seen[event["id"]] = True
        if len(seen) > 10_000:
            seen.popitem(last=False)
    # Yours: keep the title, write to the database, … Ignore events that you don't know.
    data = event["data"]
    print(event["event"], data.get("mount", ""), data.get("title", ""), flush=True)


class Receiver(BaseHTTPRequestHandler):
    timeout = 10

    def do_POST(self):
        size = int(self.headers.get("Content-Length") or 0)
        if not 0 <= size <= 2_000_000:
            return self.answer(413)
        body = self.rfile.read(size)
        if not is_signed(self.headers.get("Castomatrix-Signature"), body):
            return self.answer(401)
        for event in json.loads(body)["events"]:
            handle(event)
        self.answer(204)  # Within 10 seconds. Anything but 2xx, and they come again.

    def answer(self, status):
        self.send_response(status)
        self.end_headers()

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(os.environ.get("PORT", 9000))), Receiver).serve_forever()

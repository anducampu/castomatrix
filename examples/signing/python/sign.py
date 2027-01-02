"""A link for one listener of a private mount. Prints it: python sign.py u123"""
import os, pathlib, sys, time

import jwt

ENV = os.environ
# The private key from `castomatrix keygen`. Keep it out of the folder that your website serves.
KEY = jwt.Key.load(pathlib.Path(ENV["CMX_KEY_FILE"]).read_text(), "EdDSA")


# user_id: who is logged in on your website. Never take it from the request.
# Call this when the page or the player asks for a link, not in advance: it can be opened for 10 minutes.
def stream_url(user_id: str) -> str:
    now = int(time.time())
    claims = {
        "aud": ENV["CMX_AUDIENCE"],  # [listener_tokens] audience
        "sub": user_id,  # your ID of the user, as text; no name or email address
        "mounts": ENV["CMX_MOUNT"],
        "iat": now,
        "exp": now + 600,  # at most [listener_tokens] max_ttl
    }
    token = jwt.encode(claims, KEY, algorithm="EdDSA", headers={"kid": ENV["CMX_KEY_ID"]})
    return f"{ENV['CMX_SERVER']}{ENV['CMX_MOUNT']}?token={token}"


if __name__ == "__main__":
    print(stream_url(sys.argv[1]))

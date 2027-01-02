// A link for one listener of a private mount. Prints it: node sign.mjs u123
import { createPrivateKey } from "node:crypto";
import { readFileSync } from "node:fs";
import { SignJWT } from "jose";

const { CMX_KEY_FILE, CMX_KEY_ID, CMX_AUDIENCE, CMX_SERVER, CMX_MOUNT } = process.env;
// The private key from `castomatrix keygen`. Keep it out of the folder that your website serves.
const key = createPrivateKey(readFileSync(CMX_KEY_FILE));

// userId: who is logged in on your website. Never take it from the request.
// Call this when the page or the player asks for a link, not in advance: it can be opened for 10 minutes.
export async function streamUrl(userId) {
  const token = await new SignJWT({ mounts: CMX_MOUNT })
    .setProtectedHeader({ alg: "EdDSA", kid: CMX_KEY_ID })
    .setAudience(CMX_AUDIENCE) // [listener_tokens] audience
    .setSubject(userId) // your ID of the user; no name or email address
    .setIssuedAt()
    .setExpirationTime("10m") // at most [listener_tokens] max_ttl
    .sign(key);
  return `${CMX_SERVER}${CMX_MOUNT}?token=${token}`;
}

console.log(await streamUrl(process.argv[2]));

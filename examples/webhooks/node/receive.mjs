// Takes the webhooks of Castomatrix, and checks that they come from your server. Needs no library.
//
//   CMX_WEBHOOK_SECRET=… PORT=9000 node receive.mjs
import { createHmac, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";

const secret = process.env.CMX_WEBHOOK_SECRET ?? "";
if (secret.length < 32) throw new Error("CMX_WEBHOOK_SECRET: the same secret as on the server, 32 characters or more");

// body: the bytes as they came, not JSON that was read and written again.
export function isSigned(header, body, now = Date.now() / 1000) {
  const [, time, signature] = /^t=(\d{1,12}),v1=([0-9a-f]{64})$/.exec(header ?? "") ?? [];
  // Older than 5 minutes: somebody may be sending again what they have seen.
  if (!time || Math.abs(now - Number(time)) > 300) return false;
  const expected = createHmac("sha256", secret).update(`${time}.`).update(body).digest();
  return timingSafeEqual(expected, Buffer.from(signature, "hex"));
}

// The same event can come twice, with the same id. In your website, a unique column in the database does this.
const seen = new Set();

function handle(event) {
  if (seen.has(event.id)) return;
  seen.add(event.id);
  if (seen.size > 10_000) seen.delete(seen.values().next().value);
  // Yours: keep the title, write to the database, … Ignore events that you don't know.
  console.log(event.event, event.data.mount ?? "", event.data.title ?? "");
}

createServer(async (request, response) => {
  const answer = (status) => response.writeHead(status).end();
  if (request.method !== "POST") return answer(405);
  const parts = [];
  let size = 0;
  try {
    for await (const part of request) {
      size += part.length;
      if (size > 2_000_000) return answer(413);
      parts.push(part);
    }
    const body = Buffer.concat(parts);
    if (!isSigned(request.headers["castomatrix-signature"], body)) return answer(401);
    JSON.parse(body).events.forEach(handle);
    answer(204); // Within 10 seconds. Anything but 2xx, and they come again.
  } catch (error) {
    console.error(error);
    answer(500);
  }
}).listen(Number(process.env.PORT ?? 9000), "127.0.0.1");

export type Target = { token: string; environment: "sandbox" | "production" };
export type Operation =
  | { kind: "register"; hash: ArrayBuffer; target: Target }
  | { kind: "unregister"; hash: ArrayBuffer }
  | { kind: "wake"; expires: number };

const hex32 = /^[a-f0-9]{64}$/;
const encoder = new TextEncoder();

export async function smallJson(body: ReadableStream<Uint8Array> | null): Promise<Record<string, unknown> | null> {
  if (!body) return null;
  const reader = body.getReader();
  const buffer = new Uint8Array(2048);
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (size + value.length > buffer.length) {
        await reader.cancel();
        return null;
      }
      buffer.set(value, size);
      size += value.length;
    }
    const json = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(buffer.subarray(0, size)));
    return json !== null && typeof json === "object" && !Array.isArray(json) ? json : null;
  } catch {
    return null;
  } finally {
    reader.releaseLock();
  }
}

// Capabilities travel in the body/header, never in a request URL.
export async function handle(request: Request, run: (id: string, op: Operation) => Promise<number>): Promise<Response> {
  const url = new URL(request.url);
  if (!["/v1/register", "/v1/unregister", "/v1/wake"].includes(url.pathname) || url.search) {
    return new Response(null, { status: 404 });
  }
  if (request.method !== "POST") return new Response(null, { status: 405, headers: { Allow: "POST" } });
  if (!request.headers.get("Content-Type")?.match(/^application\/json(?:\s*;|$)/i)) {
    return new Response(null, { status: 400 });
  }
  const body = await smallJson(request.body);
  if (!body || typeof body.routing_id !== "string" || !hex32.test(body.routing_id)) {
    return new Response(null, { status: 400 });
  }
  const fields = Object.keys(body).length;
  let op: Operation;
  if (url.pathname === "/v1/wake") {
    if (fields !== 2 || typeof body.expires_unix !== "number" || !Number.isSafeInteger(body.expires_unix)) {
      return new Response(null, { status: 400 });
    }
    op = { kind: "wake", expires: body.expires_unix };
  } else {
    const auth = request.headers.get("Authorization")?.match(/^Bearer ([a-f0-9]{64})$/);
    if (!auth) return new Response(null, { status: 401 });
    const hash = await crypto.subtle.digest("SHA-256", encoder.encode(auth[1]));
    if (url.pathname === "/v1/register") {
      const { token, environment } = body;
      if (fields !== 3 || typeof token !== "string" || !/^(?:[0-9a-f]{2}){1,256}$/.test(token)
          || (environment !== "sandbox" && environment !== "production")) {
        return new Response(null, { status: 400 });
      }
      op = { kind: "register", hash, target: { token, environment } };
    } else {
      if (fields !== 1) return new Response(null, { status: 400 });
      op = { kind: "unregister", hash };
    }
  }
  try {
    return new Response(null, { status: await run(body.routing_id, op) });
  } catch {
    return new Response(null, { status: 503 });
  }
}

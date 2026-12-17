/// Cloudflare Worker entrypoint for the optional Deadbolt relay and blind node.
/// Routes strict 64-char lowercase hex route IDs to per-route Durable Objects.

interface DurableObjectStubLike {
  fetch(request: Request): Promise<Response>;
}

interface DurableObjectNamespaceLike {
  idFromName(name: string): unknown;
  get(id: unknown): DurableObjectStubLike;
}

export interface Env {
  RELAY_DO: DurableObjectNamespaceLike;
  BLIND_DO: DurableObjectNamespaceLike;
  BLIND_R2?: unknown;
}

const ROUTE_ID_RE = /^[0-9a-f]{64}$/;
const PATH_RE = /^\/(relay|blind)\/([0-9a-f]{64})$/;

export default {
  async fetch(request: Request, env: Env, _ctx: unknown): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/health") {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return new Response("method not allowed", { status: 405 });
      }
      return new Response("ok", {
        status: 200,
        headers: { "content-type": "text/plain; charset=utf-8" },
      });
    }

    const match = PATH_RE.exec(url.pathname);
    if (!match) {
      return new Response("not found", { status: 404 });
    }
    if (request.method !== "GET") {
      return new Response("method not allowed", { status: 405 });
    }

    const routeId = match[2]!;
    if (!ROUTE_ID_RE.test(routeId)) {
      return new Response("invalid route id", { status: 400 });
    }

    const upgrade = request.headers.get("Upgrade");
    if (!upgrade || upgrade.toLowerCase() !== "websocket") {
      return new Response("expected websocket upgrade", { status: 426 });
    }

    const kind = match[1]!;
    const namespace = kind === "relay" ? env.RELAY_DO : env.BLIND_DO;
    if (!namespace) {
      return new Response("durable object binding missing", { status: 500 });
    }
    const id = namespace.idFromName(routeId);
    const stub = namespace.get(id);
    return stub.fetch(request);
  },
};

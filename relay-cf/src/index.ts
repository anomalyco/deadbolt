/// Cloudflare Worker entrypoint for the optional Deadbolt relay and blind node.
/// Routes `/ws` and strict 64-char lowercase hex route IDs to Durable Objects.

import type { WorkerEnv } from "./shared";
import { ROUTE_ID_RE } from "./shared";

export { RelayRoomDO } from "./relay_do";
export { BlindRouteDO } from "./blind_do";
export type { WorkerEnv as Env } from "./shared";

const ROUTE_PATH_RE = /^\/(relay|blind)\/([0-9a-f]{64})$/;
const SHARED_WS_ROOM = "ws";

export default {
  async fetch(request: Request, env: WorkerEnv, _ctx: unknown): Promise<Response> {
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

    const isSharedWs = url.pathname === "/ws";
    const match = isSharedWs ? null : ROUTE_PATH_RE.exec(url.pathname);
    if (!isSharedWs && !match) {
      return new Response("not found", { status: 404 });
    }
    if (request.method !== "GET") {
      return new Response("method not allowed", { status: 405 });
    }

    const upgrade = request.headers.get("Upgrade");
    if (!upgrade || upgrade.toLowerCase() !== "websocket") {
      return new Response("expected websocket upgrade", { status: 426 });
    }

    if (isSharedWs) {
      if (!env.RELAY_DO) {
        return new Response("durable object binding missing", { status: 500 });
      }
      return env.RELAY_DO.get(env.RELAY_DO.idFromName(SHARED_WS_ROOM)).fetch(request);
    }

    const kind = match![1]!;
    const routeId = match![2]!;
    if (!ROUTE_ID_RE.test(routeId)) {
      return new Response("invalid route id", { status: 400 });
    }
    const namespace = kind === "relay" ? env.RELAY_DO : env.BLIND_DO;
    if (!namespace) {
      return new Response("durable object binding missing", { status: 500 });
    }
    return namespace.get(namespace.idFromName(routeId)).fetch(request);
  },
};

/// Cloudflare Worker entrypoint for the optional Deadbolt relay, blind node, and `/send`.
/// Routes `/ws`, strict 64-char hex route IDs, and 32-char hex `/send` IDs to Durable Objects.

import { SEND_ID_RE, SEND_ITEM_RE, SEND_OPEN_RE, readBoundedBody } from "./send_do";
import { SEND_VIEW_HEADERS, SEND_VIEW_RE, renderSendViewerHtml } from "./send_viewer";
import type { TokenBucket, WorkerEnv } from "./shared";
import { ROUTE_ID_RE } from "./shared";

const SEND_RL_MAX_IPS = 4096;
const sendCreateIp = new Map<string, TokenBucket>();
const sendMutateIp = new Map<string, TokenBucket>();
const sendCreateGlobal: TokenBucket = { tokens: 300, lastMs: 0 };
const sendMutateGlobal: TokenBucket = { tokens: 1200, lastMs: 0 };

function refillBucket(b: TokenBucket, nowMs: number, burst: number): void {
  const dt = Math.max(0, nowMs - b.lastMs) / 1000;
  b.tokens = Math.min(burst, b.tokens + dt * (burst / 60));
  b.lastMs = nowMs;
}

function allowSendBucket(map: Map<string, TokenBucket>, global: TokenBucket, ip: string, ipBurst: number, gBurst: number, nowMs: number): boolean {
  if (global.lastMs === 0) { global.tokens = gBurst; global.lastMs = nowMs; }
  refillBucket(global, nowMs, gBurst);
  let b = map.get(ip);
  if (!b) {
    if (map.size >= SEND_RL_MAX_IPS) {
      const oldest = map.keys().next().value;
      if (oldest !== undefined) map.delete(oldest);
    }
    b = { tokens: ipBurst, lastMs: nowMs };
    map.set(ip, b);
  } else {
    refillBucket(b, nowMs, ipBurst);
  }
  // Check both before consuming so one abusive IP cannot drain the global bucket.
  if (b.tokens < 1 || global.tokens < 1) return false;
  b.tokens -= 1;
  global.tokens -= 1;
  return true;
}

export function resetSendRateLimiters(): void {
  sendCreateIp.clear();
  sendMutateIp.clear();
  sendCreateGlobal.tokens = 300; sendCreateGlobal.lastMs = 0;
  sendMutateGlobal.tokens = 1200; sendMutateGlobal.lastMs = 0;
}

export { RelayRoomDO } from "./relay_do";
export { BlindRouteDO } from "./blind_do";
export { SendDO } from "./send_do";
export type { WorkerEnv as Env } from "./shared";

const ROUTE_PATH_RE = /^\/(relay|blind)\/([0-9a-f]{64})$/;
const SHARED_WS_ROOM = "ws";

async function routeSend(request: Request, url: URL, env: WorkerEnv): Promise<Response> {
  if (!env.SEND_DO) return new Response("durable object binding missing", { status: 500 });
  const ip = (request.headers.get("cf-connecting-ip") ?? "unknown").slice(0, 64);
  const nowMs = Date.now();
  if (url.pathname === "/send") {
    if (request.method !== "POST") return new Response("method not allowed", { status: 405 });
    if (!allowSendBucket(sendCreateIp, sendCreateGlobal, ip, 30, 300, nowMs)) {
      return new Response(JSON.stringify({ error: "rate limit exceeded" }), {
        status: 429, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
      });
    }
    const bodyRead = await readBoundedBody(request);
    if (!bodyRead.ok) return bodyRead.res;
    let id: unknown;
    try {
      const parsed = JSON.parse(bodyRead.raw) as Record<string, unknown> | null;
      id = parsed && typeof parsed === "object" ? parsed.id : undefined;
    } catch {
      return new Response("invalid json", { status: 400 });
    }
    if (typeof id !== "string" || !SEND_ID_RE.test(id)) {
      return new Response("invalid send id", { status: 400 });
    }
    return env.SEND_DO.get(env.SEND_DO.idFromName(id)).fetch(
      new Request(request.url, { method: "POST", headers: { "content-type": "application/json" }, body: bodyRead.raw }),
    );
  }
  const openMatch = SEND_OPEN_RE.exec(url.pathname);
  if (openMatch) {
    if (request.method !== "POST") return new Response("method not allowed", { status: 405 });
    if (!allowSendBucket(sendMutateIp, sendMutateGlobal, ip, 120, 1200, nowMs)) {
      return new Response(JSON.stringify({ error: "rate limit exceeded" }), {
        status: 429, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
      });
    }
    return env.SEND_DO.get(env.SEND_DO.idFromName(openMatch[1]!)).fetch(request);
  }
  const itemMatch = SEND_ITEM_RE.exec(url.pathname);
  if (itemMatch) {
    if (request.method !== "DELETE") return new Response("method not allowed", { status: 405 });
    if (!allowSendBucket(sendMutateIp, sendMutateGlobal, ip, 120, 1200, nowMs)) {
      return new Response(JSON.stringify({ error: "rate limit exceeded" }), {
        status: 429, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
      });
    }
    return env.SEND_DO.get(env.SEND_DO.idFromName(itemMatch[1]!)).fetch(request);
  }
  return new Response("not found", { status: 404 });
}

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

    if (url.pathname === "/send" || url.pathname.startsWith("/send/")) {
      return routeSend(request, url, env);
    }

    if (url.pathname === "/s/deadbolt.wasm") {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return new Response("method not allowed", { status: 405 });
      }
      if (!env.ASSETS) return new Response("not found", { status: 404 });
      const assetResp = await env.ASSETS.fetch(new Request(new URL("/deadbolt.wasm", url), request));
      if (!assetResp.ok && assetResp.status !== 304) return assetResp;
      const headers = new Headers(assetResp.headers);
      headers.set("content-type", "application/wasm");
      headers.set("cache-control", "public, max-age=3600");
      headers.set("x-content-type-options", "nosniff");
      return new Response(request.method === "HEAD" ? null : assetResp.body, {
        status: assetResp.status,
        headers,
      });
    }

    const viewMatch = SEND_VIEW_RE.exec(url.pathname);
    if (viewMatch) {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return new Response("method not allowed", { status: 405 });
      }
      return new Response(request.method === "HEAD" ? null : renderSendViewerHtml(viewMatch[1]!), {
        status: 200,
        headers: SEND_VIEW_HEADERS,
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

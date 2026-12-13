import { DurableObject } from "cloudflare:workers";

import { send, type APNs } from "./apns";
import { handle, type Operation } from "./protocol";
import { apply, type Registration } from "./route";

interface Env extends APNs {
  REGISTER_LIMIT?: RateLimit;
  ROUTES: DurableObjectNamespace<PushRoute>;
}

export class PushRoute extends DurableObject<Env> {
  async process(op: Operation): Promise<number> {
    const kv = this.ctx.storage.kv;
    return apply(() => kv.get<Registration>("route"), (next, expiresAt) => {
      kv.put("route", next);
      if (expiresAt !== undefined) return this.ctx.storage.setAlarm(expiresAt * 1000);
    }, op, Math.floor(Date.now() / 1000), (target, expires) => send(this.env, target, expires));
  }

  async alarm(): Promise<void> {
    await this.ctx.storage.deleteAll();
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    // Before production, enable per-IP registration limiting here or via an edge WAF rule.
    if (env.REGISTER_LIMIT && request.method === "POST" && new URL(request.url).pathname === "/v1/register") {
      const key = request.headers.get("CF-Connecting-IP") ?? "unknown";
      if (!(await env.REGISTER_LIMIT.limit({ key })).success) return new Response(null, { status: 429 });
    }
    return handle(request, (id, op) => env.ROUTES.getByName(id).process(op));
  },
} satisfies ExportedHandler<Env>;

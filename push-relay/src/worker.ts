import { DurableObject } from "cloudflare:workers";

import { send, type APNs } from "./apns";
import { handle, type Operation } from "./protocol";
import { apply, type Registration } from "./route";

interface Env extends APNs {
  ROUTES: DurableObjectNamespace<PushRoute>;
}

export class PushRoute extends DurableObject<Env> {
  async process(op: Operation): Promise<number> {
    const kv = this.ctx.storage.kv;
    return apply(kv.get<Registration>("route"), next => kv.put("route", next), op,
      Math.floor(Date.now() / 1000), (target, expires) => send(this.env, target, expires));
  }
}

export default {
  fetch(request: Request, env: Env): Promise<Response> {
    return handle(request, (id, op) => env.ROUTES.getByName(id).process(op));
  },
} satisfies ExportedHandler<Env>;

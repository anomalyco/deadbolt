import { timingSafeEqual } from "node:crypto";
import type { Operation, Target } from "./protocol";

// The approval protocol allows 300 seconds plus 30 seconds of clock skew.
const MAX_REMAINING_SECONDS = 330;
const WAKE_INTERVAL_SECONDS = 10;

export type Registration = { hash: ArrayBuffer; target?: Target; nextWake: number };

// A single DO owns each route. All reads and writes here are synchronous and
// there is no await before the rate-limit reservation is persisted.
export function apply(
  record: Registration | undefined, save: (next: Registration) => void,
  op: Operation, now: number, deliver: (target: Target, expires: number) => Promise<number>,
): number | Promise<number> {
  if (op.kind !== "wake") {
    if (record && !timingSafeEqual(new Uint8Array(record.hash), new Uint8Array(op.hash))) return 403;
    if (op.kind === "register") {
      save({ hash: op.hash, target: op.target, nextWake: record?.nextWake ?? 0 });
    } else if (record) {
      // Erase the token but retain ownership: a peer with a stale routing ID
      // must never be able to reclaim it with a different registration secret.
      save({ hash: record.hash, nextWake: record.nextWake });
    }
    return 204;
  }
  if (op.expires <= now || op.expires > now + MAX_REMAINING_SECONDS) return 400;
  if (!record?.target) return 404;
  if (now < record.nextWake) return 429;
  save({ ...record, nextWake: now + WAKE_INTERVAL_SECONDS });
  return deliver(record.target, op.expires);
}

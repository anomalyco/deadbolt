import { timingSafeEqual } from "node:crypto";
import type { Operation, Target } from "./protocol";

// The approval protocol allows 300 seconds plus 30 seconds of clock skew.
const MAX_REMAINING_SECONDS = 330;
const WAKE_INTERVAL_SECONDS = 10;

const DAY_SECONDS = 86_400;
const DAILY_WAKE_LIMIT = 200;

export type Registration = {
  hash: ArrayBuffer; target?: Target; nextWake: number;
  revision?: string;
  usage?: { day: number; count: number };
};

// A single DO owns each route. All reads and writes here are synchronous and
// there is no await before the rate-limit reservation is persisted.
export async function apply(
  load: () => Registration | undefined, save: (next: Registration, expiresAt?: number) => void | Promise<void>,
  op: Operation, now: number, deliver: (target: Target, expires: number) => Promise<number>,
): Promise<number> {
  const record = load();
  if (op.kind !== "wake") {
    if (record && !timingSafeEqual(new Uint8Array(record.hash), new Uint8Array(op.hash))) return 403;
    if (op.kind === "register") {
      await save({ ...record, hash: op.hash, target: op.target, revision: crypto.randomUUID(), nextWake: record?.nextWake ?? 0 },
        now + 90 * DAY_SECONDS);
    } else if (record) {
      // Keep the hash briefly so an old wake capability cannot immediately reclaim the route.
      await save({ ...record, target: undefined }, now + 30 * DAY_SECONDS);
    }
    return 204;
  }
  if (op.expires <= now || op.expires > now + MAX_REMAINING_SECONDS) return 400;
  if (!record?.target) return 404;
  const day = Math.floor(now / DAY_SECONDS);
  const count = record.usage?.day === day ? record.usage.count : 0;
  if (now < record.nextWake || count >= DAILY_WAKE_LIMIT) return 429;
  await save({ ...record, nextWake: now + WAKE_INTERVAL_SECONDS, usage: { day, count: count + 1 } });
  const status = await deliver(record.target, op.expires);
  if (status === 410) {
    // APNs may reply after a fresh registration, even for the same token.
    const current = load();
    if (current?.target && current.revision === record.revision) {
      await save({ ...current, target: undefined }, now + 30 * DAY_SECONDS);
    }
  }
  return status;
}

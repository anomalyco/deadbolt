/// Zero-knowledge burn-after-read Send Durable Object.
/// Stores opaque sealed blobs (server never sees the URL fragment key),
/// offloading payloads > 64 KiB to the optional `SEND_R2` bucket.

import {
  base64ToBytes, bytesEqual, bytesToBase64, randomHex, runInTx, textDecoder, textEncoder,
  toArrayBuffer, toBytes, utf8Exceeds, type R2BucketLike, type StorageLike, type TokenBucket,
} from "./shared";

export const SEND_ID_RE = /^[0-9a-f]{32}$/;
export const SEND_OPEN_RE = /^\/send\/([0-9a-f]{32})\/open$/;
export const SEND_ITEM_RE = /^\/send\/([0-9a-f]{32})$/;
export const MAX_SEND_BYTES = 1_048_576 + 16_384;
export const MAX_SEND_B64_LEN = Math.ceil(MAX_SEND_BYTES / 3) * 4;
export const MAX_SEND_BODY_BYTES = MAX_SEND_B64_LEN + 8192;
export const MAX_SEND_VIEWS = 1000;
export const MAX_SEND_TTL_SECS = 30 * 24 * 60 * 60;

const CREATE_BURST = 60;
const OPEN_BURST = 120;

export interface SendStateLike { storage: StorageLike; }
export interface SendEnv { SEND_R2?: R2BucketLike; }

const INLINE_LIMIT = 64 * 1024;

interface SendRow {
  max_views: number;
  views: number;
  expires_at: number;
  token_hash: ArrayBuffer | Uint8Array;
  r2_key: string | null;
  data: ArrayBuffer | Uint8Array | null;
}

function jsonResp(status: number, body: Record<string, unknown>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
}

async function sha256(text: string): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", toArrayBuffer(textEncoder.encode(text))));
}

export async function readBoundedBody(request: Request): Promise<{ ok: true; raw: string } | { ok: false; res: Response }> {
  const cl = request.headers.get("content-length");
  if (cl !== null && /^\d+$/.test(cl.trim()) && Number(cl.trim()) > MAX_SEND_BODY_BYTES) {
    return { ok: false, res: jsonResp(413, { error: "payload too large" }) };
  }
  if (request.body) {
    const reader = request.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        total += value.byteLength;
        if (total > MAX_SEND_BODY_BYTES) {
          await reader.cancel().catch(() => {});
          return { ok: false, res: jsonResp(413, { error: "payload too large" }) };
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }
    const merged = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) { merged.set(c, off); off += c.byteLength; }
    return { ok: true, raw: textDecoder.decode(merged) };
  }
  const raw = await request.text();
  if (utf8Exceeds(raw, MAX_SEND_BODY_BYTES)) return { ok: false, res: jsonResp(413, { error: "payload too large" }) };
  return { ok: true, raw };
}

export class SendDO {
  private readonly storage: StorageLike;
  private readonly env: SendEnv;
  private readonly now: () => number;
  private createBucket: TokenBucket | null = null;
  private openBucket: TokenBucket | null = null;

  constructor(state: SendStateLike, env: SendEnv = {}, now: () => number = () => Date.now()) {
    this.storage = state.storage;
    this.env = env;
    this.now = now;
    this.storage.sql.exec(
      "CREATE TABLE IF NOT EXISTS sends (id TEXT PRIMARY KEY, max_views INTEGER NOT NULL, views INTEGER NOT NULL DEFAULT 0, expires_at INTEGER NOT NULL, token_hash BLOB NOT NULL, r2_key TEXT, data BLOB)",
    );
  }

  private take(kind: "create" | "open", burst: number): boolean {
    const nowMs = this.now();
    let b = kind === "create" ? this.createBucket : this.openBucket;
    if (!b) {
      b = { tokens: burst, lastMs: nowMs };
      if (kind === "create") this.createBucket = b; else this.openBucket = b;
    }
    b.tokens = Math.min(burst, b.tokens + (Math.max(0, nowMs - b.lastMs) / 1000) * (burst / 60));
    b.lastMs = nowMs;
    if (b.tokens < 1) return false;
    b.tokens -= 1;
    return true;
  }

  private async deleteR2(key: string | null): Promise<void> {
    if (!key || !this.env.SEND_R2) return;
    try { await this.env.SEND_R2.delete(key); } catch { /* Best-effort cleanup after SQLite commit. */ }
  }

  async fetch(request: Request): Promise<Response> {
    const { pathname } = new URL(request.url);
    if (pathname === "/send") {
      return request.method === "POST" ? this.handleCreate(request) : jsonResp(405, { error: "method not allowed" });
    }
    const openMatch = SEND_OPEN_RE.exec(pathname);
    if (openMatch) {
      return request.method === "POST" ? this.handleOpen(openMatch[1]!) : jsonResp(405, { error: "method not allowed" });
    }
    const itemMatch = SEND_ITEM_RE.exec(pathname);
    if (itemMatch) {
      return request.method === "DELETE" ? this.handleDelete(itemMatch[1]!, request) : jsonResp(405, { error: "method not allowed" });
    }
    return jsonResp(404, { error: "not found" });
  }

  private async handleCreate(request: Request): Promise<Response> {
    if (!this.take("create", CREATE_BURST)) return jsonResp(429, { error: "rate limit exceeded" });
    const bodyRead = await readBoundedBody(request);
    if (!bodyRead.ok) return bodyRead.res;
    let parsed: unknown;
    try { parsed = JSON.parse(bodyRead.raw); } catch { return jsonResp(400, { error: "invalid json" }); }
    if (!parsed || typeof parsed !== "object") return jsonResp(400, { error: "invalid body" });
    const { id, max_views, expires_at, blob_b64 } = parsed as Record<string, unknown>;
    if (typeof id !== "string" || !SEND_ID_RE.test(id)) return jsonResp(400, { error: "invalid id" });
    if (typeof max_views !== "number" || !Number.isSafeInteger(max_views) || max_views < 1 || max_views > MAX_SEND_VIEWS) {
      return jsonResp(400, { error: "invalid max_views" });
    }
    const nowSec = Math.floor(this.now() / 1000);
    if (typeof expires_at !== "number" || !Number.isSafeInteger(expires_at) || expires_at < nowSec || expires_at > nowSec + MAX_SEND_TTL_SECS) {
      return jsonResp(400, { error: "invalid expires_at" });
    }
    if (typeof blob_b64 !== "string") return jsonResp(400, { error: "invalid blob_b64" });
    if (blob_b64.length > MAX_SEND_B64_LEN) return jsonResp(413, { error: "blob too large" });
    const bytes = base64ToBytes(blob_b64);
    if (!bytes) return jsonResp(400, { error: "invalid blob_b64" });
    if (bytes.length > MAX_SEND_BYTES) return jsonResp(413, { error: "blob too large" });
    if (bytes.length > INLINE_LIMIT && !this.env.SEND_R2) {
      return jsonResp(413, { error: "blob >64 KiB requires SEND_R2 binding" });
    }
    const staleR2 = runInTx(this.storage, () => {
      const existing = this.storage.sql
        .exec<Pick<SendRow, "expires_at" | "r2_key">>("SELECT expires_at, r2_key FROM sends WHERE id = ?", id)
        .toArray();
      if (existing.length === 0) return { dup: false, r2Key: null as string | null };
      if (nowSec >= Number(existing[0]!.expires_at)) {
        this.storage.sql.exec("DELETE FROM sends WHERE id = ?", id);
        return { dup: false, r2Key: existing[0]!.r2_key ? String(existing[0]!.r2_key) : null };
      }
      return { dup: true, r2Key: null as string | null };
    });
    if (staleR2.r2Key) await this.deleteR2(staleR2.r2Key);
    if (staleR2.dup) return jsonResp(409, { error: "send already exists" });
    const deleteToken = randomHex(32);
    const tokenHash = await sha256(deleteToken);
    const r2Key = bytes.length > INLINE_LIMIT ? `send/${id}/${randomHex(16)}` : null;
    if (r2Key) await this.env.SEND_R2!.put(r2Key, toArrayBuffer(bytes));
    let dup = false;
    try {
      dup = runInTx(this.storage, () => {
        if (this.storage.sql.exec("SELECT 1 FROM sends WHERE id = ?", id).toArray().length > 0) return true;
        this.storage.sql.exec(
          "INSERT INTO sends(id, max_views, views, expires_at, token_hash, r2_key, data) VALUES (?, ?, 0, ?, ?, ?, ?)",
          id, max_views, expires_at, toArrayBuffer(tokenHash), r2Key, r2Key ? null : toArrayBuffer(bytes),
        );
        return false;
      });
    } catch (err) {
      await this.deleteR2(r2Key);
      throw err;
    }
    if (dup) {
      await this.deleteR2(r2Key);
      return jsonResp(409, { error: "send already exists" });
    }
    if (this.storage.setAlarm) {
      try { await this.storage.setAlarm((expires_at + 1) * 1000); } catch { /* best-effort expiry cleanup */ }
    }
    return jsonResp(201, { id, delete_token: deleteToken });
  }

  private async handleOpen(id: string): Promise<Response> {
    if (!this.take("open", OPEN_BURST)) return jsonResp(429, { error: "rate limit exceeded" });
    const nowSec = Math.floor(this.now() / 1000);
    const outcome = runInTx(this.storage, () => {
      const rows = this.storage.sql
        .exec<SendRow>("SELECT max_views, views, expires_at, token_hash, r2_key, data FROM sends WHERE id = ?", id)
        .toArray();
      if (rows.length === 0) return { kind: "missing" as const, r2Key: null };
      const row = rows[0]!;
      const r2Key = row.r2_key ? String(row.r2_key) : null;
      if (nowSec >= Number(row.expires_at)) {
        this.storage.sql.exec("DELETE FROM sends WHERE id = ?", id);
        return { kind: "expired" as const, r2Key };
      }
      const views = Number(row.views);
      const maxViews = Number(row.max_views);
      if (views >= maxViews) {
        this.storage.sql.exec("DELETE FROM sends WHERE id = ?", id);
        return { kind: "missing" as const, r2Key };
      }
      if (r2Key) return { kind: "r2" as const, r2Key };
      const nextViews = views + 1;
      if (nextViews >= maxViews) this.storage.sql.exec("DELETE FROM sends WHERE id = ?", id);
      else this.storage.sql.exec("UPDATE sends SET views = ? WHERE id = ?", nextViews, id);
      return {
        kind: "inline" as const,
        remaining: Math.max(0, maxViews - nextViews),
        data: row.data ? toBytes(row.data).slice() : new Uint8Array(0),
      };
    });
    if (outcome.kind === "missing") {
      await this.deleteR2(outcome.r2Key);
      return jsonResp(404, { error: "not found" });
    }
    if (outcome.kind === "expired") {
      await this.deleteR2(outcome.r2Key);
      return jsonResp(410, { error: "expired" });
    }
    if (outcome.kind === "inline") {
      return jsonResp(200, { blob_b64: bytesToBase64(outcome.data), views_remaining: outcome.remaining });
    }
    let bytes: Uint8Array;
    try {
      const obj = await this.env.SEND_R2?.get(outcome.r2Key);
      if (!obj) return jsonResp(404, { error: "not found" });
      bytes = new Uint8Array(await obj.arrayBuffer());
    } catch {
      return jsonResp(502, { error: "storage error" });
    }
    const commitSec = Math.floor(this.now() / 1000);
    const commit = runInTx(this.storage, () => {
      this.storage.sql.exec(
        "UPDATE sends SET views = views + 1 WHERE id = ? AND r2_key = ? AND views < max_views AND expires_at > ?",
        id, outcome.r2Key, commitSec,
      );
      const changed = Number(this.storage.sql.exec<{ n: number }>("SELECT changes() AS n").one().n);
      if (changed === 0) {
        const cur = this.storage.sql
          .exec<Pick<SendRow, "expires_at" | "r2_key">>("SELECT expires_at, r2_key FROM sends WHERE id = ?", id)
          .toArray();
        if (cur.length > 0 && cur[0]!.r2_key === outcome.r2Key && commitSec >= Number(cur[0]!.expires_at)) {
          this.storage.sql.exec("DELETE FROM sends WHERE id = ? AND r2_key = ?", id, outcome.r2Key);
          return { kind: "expired" as const };
        }
        return { kind: "missing" as const };
      }
      const cur = this.storage.sql
        .exec<Pick<SendRow, "views" | "max_views">>("SELECT views, max_views FROM sends WHERE id = ? AND r2_key = ?", id, outcome.r2Key)
        .one();
      const views = Number(cur.views);
      const maxViews = Number(cur.max_views);
      const burned = views >= maxViews;
      if (burned) this.storage.sql.exec("DELETE FROM sends WHERE id = ? AND r2_key = ?", id, outcome.r2Key);
      return { kind: "ok" as const, remaining: Math.max(0, maxViews - views), burned };
    });
    if (commit.kind === "expired") {
      await this.deleteR2(outcome.r2Key);
      return jsonResp(410, { error: "expired" });
    }
    if (commit.kind === "missing") return jsonResp(404, { error: "not found" });
    if (commit.burned) await this.deleteR2(outcome.r2Key);
    return jsonResp(200, { blob_b64: bytesToBase64(bytes), views_remaining: commit.remaining });
  }

  async alarm(): Promise<void> {
    const nowSec = Math.floor(this.now() / 1000);
    const expired = runInTx(this.storage, () => {
      const rows = this.storage.sql
        .exec<{ id: string; r2_key: string | null }>("SELECT id, r2_key FROM sends WHERE expires_at <= ?", nowSec)
        .toArray();
      if (rows.length > 0) this.storage.sql.exec("DELETE FROM sends WHERE expires_at <= ?", nowSec);
      return rows;
    });
    for (const row of expired) {
      if (row.r2_key) await this.deleteR2(String(row.r2_key));
    }
  }

  private async handleDelete(id: string, request: Request): Promise<Response> {
    if (!this.take("open", OPEN_BURST)) return jsonResp(429, { error: "rate limit exceeded" });
    const auth = request.headers.get("authorization") ?? "";
    const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
    const rows = this.storage.sql
      .exec<Pick<SendRow, "token_hash" | "r2_key">>("SELECT token_hash, r2_key FROM sends WHERE id = ?", id)
      .toArray();
    if (rows.length === 0) return jsonResp(404, { error: "not found" });
    if (!token || !bytesEqual(await sha256(token), toBytes(rows[0]!.token_hash))) {
      return jsonResp(403, { error: "forbidden" });
    }
    const r2Key = runInTx(this.storage, () => {
      const cur = this.storage.sql.exec<Pick<SendRow, "r2_key">>("SELECT r2_key FROM sends WHERE id = ?", id).toArray();
      if (cur.length === 0) return undefined;
      this.storage.sql.exec("DELETE FROM sends WHERE id = ?", id);
      return cur[0]!.r2_key ? String(cur[0]!.r2_key) : null;
    });
    if (r2Key === undefined) return jsonResp(404, { error: "not found" });
    await this.deleteR2(r2Key);
    return new Response(null, { status: 204 });
  }
}

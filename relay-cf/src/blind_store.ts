/// SQLite + optional R2 persistence, inflight chunk staging, and dry-run atomic
/// quota eviction for `BlindRouteDO`.

import { blake3Hash } from "./blake3";
import {
  U64_MAX,
  bytesEqual,
  parseU64,
  runInTx,
  textEncoder,
  toArrayBuffer,
  toBytes,
  writeU64LE,
  type BlindEnv,
  type SqlStorageLike,
  type StorageLike,
} from "./shared";

export const MAX_OBJECT = 18 * 1024 * 1024;
export const DEFAULT_QUOTA_BYTES = 32 * 1024 * 1024;
export const BLOB_OVERHEAD = 64;
export const MAX_BLOBS_PER_ROUTE = 16384;
export const MAX_CHUNKS_PER_UPLOAD = 16384;
export const MAX_PINS = 64;
export const MAX_INFLIGHT_PER_ROUTE = 2;
export const INFLIGHT_TTL_SECS = 300;
export const INLINE_LIMIT = 64 * 1024;
export const MAX_CHUNK = 64512;

export const OP_PUSH = 1;
export const OP_PIN_SET = 2;
export const ZERO_DATA_HASH = new Uint8Array(32);

const REG_DOMAIN = textEncoder.encode("deadbolt.v1.node-register");
const SIG_DOMAIN = textEncoder.encode("deadbolt.v1.sync-write-sig");

export interface BlobRow {
  hash: string;
  size: number;
  created_at: number;
  pinned: number;
  r2_key: string | null;
  data: ArrayBuffer | Uint8Array | null;
}

export interface PinRow {
  kind: number;
  hash: string;
  seq: string | number;
  size: number;
}

export interface EvictRow {
  hash: string;
  size: number;
  r2_key: string | null;
}

export interface ChunkSpan {
  offset: number;
  len: number;
}

export interface InflightSlot {
  hash: string;
  totalLen: number;
  received: number;
  lastActivitySec: number;
  spans: ChunkSpan[];
}

export class BlindError extends Error {
  readonly code: string;
  readonly msgSeq: bigint | undefined;

  constructor(code: string, message?: string, msgSeq?: bigint) {
    super(message ?? code);
    this.name = "BlindError";
    this.code = code;
    this.msgSeq = msgSeq;
  }
}

export function buildRegisterPopInput(
  connNonce: Uint8Array,
  routeId: Uint8Array,
  writePk: Uint8Array,
  adminPinPk: Uint8Array,
): Uint8Array {
  const out = new Uint8Array(REG_DOMAIN.length + 16 + 32 + 32 + 32);
  let pos = 0;
  out.set(REG_DOMAIN, pos);
  pos += REG_DOMAIN.length;
  out.set(connNonce.subarray(0, 16), pos);
  pos += 16;
  out.set(routeId.subarray(0, 32), pos);
  pos += 32;
  out.set(writePk.subarray(0, 32), pos);
  pos += 32;
  out.set(adminPinPk.subarray(0, 32), pos);
  return out;
}

export function buildSigInput(
  op: number,
  routeId: Uint8Array,
  connNonce: Uint8Array,
  msgSeq: bigint,
  hash: Uint8Array,
  extraU64: bigint,
  totalLen: bigint,
  dataHash: Uint8Array,
): Uint8Array {
  const out = new Uint8Array(SIG_DOMAIN.length + 1 + 32 + 16 + 8 + 32 + 8 + 8 + 32);
  let pos = 0;
  out.set(SIG_DOMAIN, pos);
  pos += SIG_DOMAIN.length;
  out[pos++] = op & 0xff;
  out.set(routeId.subarray(0, 32), pos);
  pos += 32;
  out.set(connNonce.subarray(0, 16), pos);
  pos += 16;
  writeU64LE(out, pos, msgSeq);
  pos += 8;
  out.set(hash.subarray(0, 32), pos);
  pos += 32;
  writeU64LE(out, pos, extraU64);
  pos += 8;
  writeU64LE(out, pos, totalLen);
  pos += 8;
  out.set(dataHash.subarray(0, 32), pos);
  return out;
}

export function checkSortedChunkOverlap(
  chunks: ReadonlyArray<ChunkSpan>,
  offset: number,
  len: number,
): { kind: "ok"; insertAt: number } | { kind: "duplicate"; index: number } | { kind: "overlap" } {
  let lo = 0;
  let hi = chunks.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (chunks[mid]!.offset < offset) lo = mid + 1;
    else hi = mid;
  }
  if (lo > 0 && chunks[lo - 1]!.offset + chunks[lo - 1]!.len > offset) {
    return { kind: "overlap" };
  }
  if (lo < chunks.length) {
    const cur = chunks[lo]!;
    if (cur.offset === offset && cur.len === len) return { kind: "duplicate", index: lo };
    if (cur.offset < offset + len) return { kind: "overlap" };
  }
  return { kind: "ok", insertAt: lo };
}

export class BlindStore {
  private readonly storage: StorageLike;
  private readonly sql: SqlStorageLike;
  private readonly env: BlindEnv;
  readonly quotaBytes: number;
  private readonly inflightCache = new Map<string, InflightSlot>();

  constructor(storage: StorageLike, env: BlindEnv, quotaBytes: number) {
    this.storage = storage;
    this.sql = storage.sql;
    this.env = env;
    this.quotaBytes = quotaBytes;
    this.initSchema();
  }

  private initSchema(): void {
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS blobs (hash TEXT PRIMARY KEY, size INTEGER NOT NULL, created_at INTEGER NOT NULL, pinned INTEGER NOT NULL DEFAULT 0, r2_key TEXT, data BLOB)",
    );
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS pins (kind INTEGER PRIMARY KEY, hash TEXT NOT NULL, seq TEXT NOT NULL, size INTEGER NOT NULL)",
    );
    this.sql.exec("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)");
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS inflight (hash TEXT PRIMARY KEY, total_len INTEGER NOT NULL, received INTEGER NOT NULL, last_activity_sec INTEGER NOT NULL)",
    );
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS inflight_chunks (hash TEXT NOT NULL, offset INTEGER NOT NULL, len INTEGER NOT NULL, data BLOB NOT NULL, PRIMARY KEY (hash, offset))",
    );
  }

  getMeta(key: string): string | null {
    const rows = this.sql.exec<{ v: string }>("SELECT v FROM meta WHERE k = ?", key).toArray();
    return rows.length === 0 ? null : String(rows[0]!.v);
  }

  private setMeta(key: string, value: string): void {
    this.sql.exec(
      "INSERT INTO meta(k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
      key,
      value,
    );
  }

  evictionGen(): bigint {
    const raw = this.getMeta("eviction_gen");
    return (raw === null ? null : parseU64(raw)) ?? 0n;
  }

  private bumpEvictionGen(): bigint {
    const cur = this.evictionGen();
    const next = cur >= U64_MAX ? U64_MAX : cur + 1n;
    this.setMeta("eviction_gen", next.toString());
    return next;
  }

  registerRoute(routeId: string, writeHex: string, adminHex: string): void {
    runInTx(this.storage, () => {
      const existingRoute = this.getMeta("route_id");
      const existingWrite = this.getMeta("write_pk");
      const existingAdmin = this.getMeta("admin_pin_pk");
      if (existingRoute !== null || existingWrite !== null || existingAdmin !== null) {
        if (existingRoute !== routeId || existingWrite !== writeHex || existingAdmin !== adminHex) {
          throw new BlindError("Unauthorized", "route public keys already registered");
        }
        return;
      }
      this.setMeta("route_id", routeId);
      this.setMeta("write_pk", writeHex);
      this.setMeta("admin_pin_pk", adminHex);
    });
  }

  hasBlob(hashHex: string): boolean {
    return this.sql.exec<{ hash: string }>("SELECT hash FROM blobs WHERE hash = ?", hashHex).toArray().length > 0;
  }

  getBlobMeta(hashHex: string): { hash: string; size: number; r2_key: string | null } | null {
    const rows = this.sql
      .exec<{ hash: string; size: number; r2_key: string | null }>(
        "SELECT hash, size, r2_key FROM blobs WHERE hash = ?",
        hashHex,
      )
      .toArray();
    return rows.length === 0 ? null : rows[0]!;
  }

  getBlobRow(hashHex: string): BlobRow | null {
    const rows = this.sql
      .exec<BlobRow>("SELECT hash, size, created_at, pinned, r2_key, data FROM blobs WHERE hash = ?", hashHex)
      .toArray();
    return rows.length === 0 ? null : rows[0]!;
  }

  async readBlobSlice(
    meta: { hash: string; size: number; r2_key: string | null },
    offset: number,
    length: number,
  ): Promise<Uint8Array> {
    if (length === 0) return new Uint8Array(0);
    if (meta.r2_key) {
      const r2 = this.env.BLIND_R2;
      if (!r2) throw new BlindError("NotFound", "R2 binding missing");
      const obj = await r2.get(String(meta.r2_key), { range: { offset, length } });
      if (!obj) throw new BlindError("NotFound", "offloaded blob missing");
      const buf = new Uint8Array(await obj.arrayBuffer());
      if (buf.length === length) return buf;
      // Defensive fallback if an R2 shim ignores the range option and returns the full object.
      if (buf.length === Number(meta.size) && offset + length <= buf.length) {
        return buf.subarray(offset, offset + length);
      }
      throw new BlindError("NotFound", "blob length mismatch");
    }
    const rows = this.sql
      .exec<{ chunk: unknown }>("SELECT substr(data, ?, ?) AS chunk FROM blobs WHERE hash = ?", offset + 1, length, meta.hash)
      .toArray();
    if (rows.length === 0 || rows[0]!.chunk === null || rows[0]!.chunk === undefined) {
      throw new BlindError("NotFound", "blob data missing");
    }
    const chunk = toBytes(rows[0]!.chunk);
    if (chunk.length !== length) throw new BlindError("NotFound", "blob length mismatch");
    return chunk;
  }

  listHashes(): string[] {
    return this.sql
      .exec<{ hash: string }>("SELECT hash FROM blobs ORDER BY hash ASC")
      .toArray()
      .map((row) => String(row.hash));
  }

  listPins(): PinRow[] {
    return this.sql.exec<PinRow>("SELECT kind, hash, seq, size FROM pins ORDER BY kind ASC").toArray();
  }

  async readBlobBytes(row: BlobRow): Promise<Uint8Array> {
    if (row.r2_key) {
      const r2 = this.env.BLIND_R2;
      if (!r2) throw new BlindError("NotFound", "R2 binding missing");
      const obj = await r2.get(String(row.r2_key));
      if (!obj) throw new BlindError("NotFound", "offloaded blob missing");
      return new Uint8Array(await obj.arrayBuffer());
    }
    if (row.data !== null && row.data !== undefined) return toBytes(row.data);
    throw new BlindError("NotFound", "blob data missing");
  }

  setPin(kind: number, hashHex: string, entrySeq: bigint, entrySize: number, msgSeq: bigint): void {
    const blobRows = this.sql.exec<{ size: number }>("SELECT size FROM blobs WHERE hash = ?", hashHex).toArray();
    if (blobRows.length === 0) throw new BlindError("NotFound", "pinned blob not found", msgSeq);
    if (Number(blobRows[0]!.size) !== entrySize) {
      throw new BlindError("InvalidParam", "pin size does not match blob size", msgSeq);
    }
    runInTx(this.storage, () => {
      const existing = this.sql
        .exec<PinRow>("SELECT kind, hash, seq, size FROM pins WHERE kind = ?", kind)
        .toArray();
      if (existing.length > 0) {
        const prev = existing[0]!;
        const prevSeq = parseU64(prev.seq) ?? 0n;
        if (entrySeq < prevSeq) throw new BlindError("Replay", "pin seq regressed", msgSeq);
        if (entrySeq === prevSeq) {
          if (String(prev.hash) !== hashHex) {
            throw new BlindError("Replay", "conflicting hash at same pin seq", msgSeq);
          }
          return;
        }
        this.sql.exec("UPDATE pins SET hash = ?, seq = ?, size = ? WHERE kind = ?", hashHex, entrySeq.toString(), entrySize, kind);
      } else {
        if (this.querySum("SELECT COUNT(*) AS v FROM pins") >= MAX_PINS) {
          throw new BlindError("QuotaExceeded", "pin slots exhausted", msgSeq);
        }
        this.sql.exec("INSERT INTO pins(kind, hash, seq, size) VALUES (?, ?, ?, ?)", kind, hashHex, entrySeq.toString(), entrySize);
      }
      this.sql.exec("UPDATE blobs SET pinned = 0 WHERE pinned = 1 AND hash NOT IN (SELECT hash FROM pins)");
      this.sql.exec("UPDATE blobs SET pinned = 1 WHERE hash = ?", hashHex);
    });
  }

  evictStaleInflight(nowSec: number): void {
    const cutoff = nowSec - INFLIGHT_TTL_SECS;
    const stale = this.sql
      .exec<{ hash: string }>("SELECT hash FROM inflight WHERE last_activity_sec <= ?", cutoff)
      .toArray();
    if (stale.length === 0) return;
    runInTx(this.storage, () => {
      for (const row of stale) {
        const h = String(row.hash);
        this.sql.exec("DELETE FROM inflight_chunks WHERE hash = ?", h);
        this.sql.exec("DELETE FROM inflight WHERE hash = ?", h);
        this.inflightCache.delete(h);
      }
    });
  }

  async stageChunk(
    hashHex: string,
    offset: number,
    totalLen: number,
    data: Uint8Array,
    nowSec: number,
    msgSeq: bigint,
  ): Promise<{ complete: boolean; received: number; assembled?: Uint8Array }> {
    if (totalLen > INLINE_LIMIT && !this.env.BLIND_R2) {
      throw new BlindError("QuotaExceeded", "object >64 KiB requires BLIND_R2 binding", msgSeq);
    }
    if (totalLen + BLOB_OVERHEAD > this.quotaBytes) {
      throw new BlindError("QuotaExceeded", "blob exceeds route quota", msgSeq);
    }

    const slot = this.loadInflight(hashHex);
    if (!slot && this.inflightCount() >= MAX_INFLIGHT_PER_ROUTE) {
      throw new BlindError("QuotaExceeded", "too many inflight uploads", msgSeq);
    }
    if (slot && slot.totalLen !== totalLen) {
      throw new BlindError("InvalidFormat", "inflight total_len mismatch", msgSeq);
    }

    const spans = slot ? slot.spans : [];
    const check = checkSortedChunkOverlap(spans, offset, data.length);
    if (check.kind === "overlap") throw new BlindError("InvalidFormat", "overlapping chunk", msgSeq);
    if (check.kind === "duplicate") {
      const rows = this.sql
        .exec<{ data: ArrayBuffer | Uint8Array }>(
          "SELECT data FROM inflight_chunks WHERE hash = ? AND offset = ?",
          hashHex,
          offset,
        )
        .toArray();
      if (rows.length === 0 || !bytesEqual(toBytes(rows[0]!.data), data)) {
        throw new BlindError("InvalidFormat", "overlapping chunk", msgSeq);
      }
      this.sql.exec("UPDATE inflight SET last_activity_sec = ? WHERE hash = ?", nowSec, hashHex);
      slot!.lastActivitySec = nowSec;
      return { complete: false, received: slot!.received };
    }

    if (spans.length >= MAX_CHUNKS_PER_UPLOAD) {
      throw new BlindError("QuotaExceeded", "too many chunks in upload", msgSeq);
    }
    const newReceived = (slot ? slot.received : 0) + data.length;
    if (newReceived > totalLen) throw new BlindError("InvalidFormat", "received exceeds total_len", msgSeq);

    const otherInflight = this.inflightBytes(hashHex);
    if (this.pinnedBytes() + otherInflight + totalLen + BLOB_OVERHEAD > this.quotaBytes) {
      throw new BlindError("QuotaExceeded", "quota exhausted by pinned and inflight blobs", msgSeq);
    }
    const curSlotBytes = slot ? slot.received + BLOB_OVERHEAD : 0;
    const addBytes = data.length + (slot ? 0 : BLOB_OVERHEAD);
    const victims = this.planEviction(this.quotaBytes - (otherInflight + curSlotBytes + addBytes), 0, msgSeq);

    runInTx(this.storage, () => {
      this.applyEvictionSql(victims);
      if (!slot) {
        this.sql.exec(
          "INSERT INTO inflight(hash, total_len, received, last_activity_sec) VALUES (?, ?, ?, ?)",
          hashHex,
          totalLen,
          newReceived,
          nowSec,
        );
      } else {
        this.sql.exec("UPDATE inflight SET received = ?, last_activity_sec = ? WHERE hash = ?", newReceived, nowSec, hashHex);
      }
      this.sql.exec(
        "INSERT INTO inflight_chunks(hash, offset, len, data) VALUES (?, ?, ?, ?)",
        hashHex,
        offset,
        data.length,
        toArrayBuffer(data),
      );
    });
    await this.deleteVictimR2Keys(victims);

    const nextSlot: InflightSlot = slot ?? { hash: hashHex, totalLen, received: 0, lastActivitySec: nowSec, spans: [] };
    nextSlot.spans.splice(check.insertAt, 0, { offset, len: data.length });
    nextSlot.received = newReceived;
    nextSlot.lastActivitySec = nowSec;
    this.inflightCache.set(hashHex, nextSlot);

    if (newReceived < totalLen) return { complete: false, received: newReceived };
    return { complete: true, received: newReceived, assembled: this.assembleAndDrop(hashHex, totalLen, msgSeq) };
  }

  private assembleAndDrop(hashHex: string, totalLen: number, msgSeq: bigint): Uint8Array {
    const assembled = new Uint8Array(totalLen);
    const rows = this.sql
      .exec<{ offset: number; data: ArrayBuffer | Uint8Array }>(
        "SELECT offset, data FROM inflight_chunks WHERE hash = ? ORDER BY offset ASC",
        hashHex,
      )
      .toArray();
    let cursor = 0;
    for (const row of rows) {
      const chunk = toBytes(row.data);
      if (Number(row.offset) !== cursor || cursor + chunk.length > totalLen) {
        this.deleteInflight(hashHex);
        throw new BlindError("InvalidFormat", "non-contiguous chunks", msgSeq);
      }
      assembled.set(chunk, cursor);
      cursor += chunk.length;
    }
    this.deleteInflight(hashHex);
    if (cursor !== totalLen) throw new BlindError("InvalidFormat", "incomplete upload", msgSeq);
    return assembled;
  }

  async commitBlob(
    routeId: string,
    hashHex: string,
    hashBytes: Uint8Array,
    data: Uint8Array,
    msgSeq?: bigint,
  ): Promise<bigint> {
    if (!bytesEqual(blake3Hash(data), hashBytes)) {
      throw new BlindError("HashMismatch", "blob digest mismatch", msgSeq);
    }
    const size = data.length;
    if (size > MAX_OBJECT) throw new BlindError("TooLarge", "blob exceeds max object size", msgSeq);
    if (size > INLINE_LIMIT && !this.env.BLIND_R2) {
      throw new BlindError("QuotaExceeded", "object >64 KiB requires BLIND_R2 binding", msgSeq);
    }
    const need = size + BLOB_OVERHEAD;
    if (need > this.quotaBytes) throw new BlindError("QuotaExceeded", "blob exceeds route quota", msgSeq);

    const victims = this.planEviction(this.quotaBytes - this.inflightBytes() - need, 1, msgSeq);
    const key = size > INLINE_LIMIT ? `${routeId}/blobs/${hashHex}` : null;
    if (key !== null) {
      await this.env.BLIND_R2!.put(key, toArrayBuffer(data));
    }

    let gen: bigint;
    try {
      gen = runInTx(this.storage, () => {
        const nextGen = this.applyEvictionSql(victims);
        this.sql.exec(
          "INSERT INTO blobs(hash, size, created_at, pinned, r2_key, data) VALUES (?, ?, ?, 0, ?, ?)",
          hashHex,
          size,
          Date.now(),
          key,
          key === null ? toArrayBuffer(data) : null,
        );
        return nextGen;
      });
    } catch (err) {
      if (key !== null) await this.deleteR2Key(key);
      throw err;
    }

    await this.deleteVictimR2Keys(victims);
    return gen;
  }

  private loadInflight(hashHex: string): InflightSlot | null {
    const cached = this.inflightCache.get(hashHex);
    if (cached) return cached;
    const rows = this.sql
      .exec<{ total_len: number; received: number; last_activity_sec: number }>(
        "SELECT total_len, received, last_activity_sec FROM inflight WHERE hash = ?",
        hashHex,
      )
      .toArray();
    if (rows.length === 0) return null;
    const spans = this.sql
      .exec<{ offset: number; len: number }>(
        "SELECT offset, len FROM inflight_chunks WHERE hash = ? ORDER BY offset ASC",
        hashHex,
      )
      .toArray()
      .map((r) => ({ offset: Number(r.offset), len: Number(r.len) }));
    const slot: InflightSlot = {
      hash: hashHex,
      totalLen: Number(rows[0]!.total_len),
      received: Number(rows[0]!.received),
      lastActivitySec: Number(rows[0]!.last_activity_sec),
      spans,
    };
    this.inflightCache.set(hashHex, slot);
    return slot;
  }

  private deleteInflight(hashHex: string): void {
    this.inflightCache.delete(hashHex);
    runInTx(this.storage, () => {
      this.sql.exec("DELETE FROM inflight_chunks WHERE hash = ?", hashHex);
      this.sql.exec("DELETE FROM inflight WHERE hash = ?", hashHex);
    });
  }

  private querySum(query: string, ...bindings: unknown[]): number {
    const rows = this.sql.exec<{ v: number | null }>(query, ...bindings).toArray();
    const n = rows.length > 0 ? Number(rows[0]!.v ?? 0) : 0;
    return Number.isFinite(n) && n > 0 ? n : 0;
  }

  private usedBytes(): number {
    return this.querySum("SELECT COALESCE(SUM(size + ?), 0) AS v FROM blobs", BLOB_OVERHEAD);
  }

  private pinnedBytes(): number {
    return this.querySum("SELECT COALESCE(SUM(size + ?), 0) AS v FROM blobs WHERE pinned = 1", BLOB_OVERHEAD);
  }

  private blobCount(): number {
    return this.querySum("SELECT COUNT(*) AS v FROM blobs");
  }

  private inflightCount(): number {
    return this.querySum("SELECT COUNT(*) AS v FROM inflight");
  }

  private inflightBytes(excludeHash?: string): number {
    return excludeHash !== undefined
      ? this.querySum("SELECT COALESCE(SUM(received + ?), 0) AS v FROM inflight WHERE hash != ?", BLOB_OVERHEAD, excludeHash)
      : this.querySum("SELECT COALESCE(SUM(received + ?), 0) AS v FROM inflight", BLOB_OVERHEAD);
  }

  private planEviction(avail: number, extraCount: number, msgSeq?: bigint): EvictRow[] {
    if (avail < 0) throw new BlindError("QuotaExceeded", "quota exhausted", msgSeq);
    const used = this.usedBytes();
    const count = this.blobCount();
    if (used <= avail && count + extraCount <= MAX_BLOBS_PER_ROUTE) return [];

    const candidates = this.sql
      .exec<EvictRow>(
        "SELECT hash, size, r2_key FROM blobs WHERE pinned = 0 ORDER BY created_at ASC, rowid ASC",
      )
      .toArray();
    const victims: EvictRow[] = [];
    let reclaimable = 0;
    for (const row of candidates) {
      if (used - reclaimable <= avail && count - victims.length + extraCount <= MAX_BLOBS_PER_ROUTE) {
        break;
      }
      victims.push({ hash: String(row.hash), size: Number(row.size), r2_key: row.r2_key ? String(row.r2_key) : null });
      reclaimable += Number(row.size) + BLOB_OVERHEAD;
    }
    if (used - reclaimable > avail || count - victims.length + extraCount > MAX_BLOBS_PER_ROUTE) {
      throw new BlindError("QuotaExceeded", "quota exhausted by pinned blobs", msgSeq);
    }
    return victims;
  }

  private applyEvictionSql(victims: ReadonlyArray<EvictRow>): bigint {
    if (victims.length === 0) return this.evictionGen();
    for (const victim of victims) {
      this.sql.exec("DELETE FROM blobs WHERE hash = ?", victim.hash);
    }
    return this.bumpEvictionGen();
  }

  private async deleteR2Key(key: string): Promise<void> {
    const r2 = this.env.BLIND_R2;
    if (!r2) return;
    try {
      await r2.delete(key);
    } catch {
      // Best effort cleanup after SQLite commit.
    }
  }

  private async deleteVictimR2Keys(victims: ReadonlyArray<EvictRow>): Promise<void> {
    for (const victim of victims) {
      if (victim.r2_key) await this.deleteR2Key(victim.r2_key);
    }
  }
}

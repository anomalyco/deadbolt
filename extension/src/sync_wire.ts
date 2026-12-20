/// Binary wire codecs, monotonic nonce builder, and CMT-4 frame helpers for relay sync.

import { bytesToHex, hexToBytes, type WasmResponse } from "./wasm";
import { SYNC_ID_BYTES, TAG_CRED_ACK, type SyncRecord, type WasmCore } from "./types";

export const MAX_SYNC_ROUNDS = 128;
export const MAX_FETCH_HASHES = 256;
export const MAX_PUSH_CHUNK_BYTES = 48 * 1024;
export const MAX_INIT_NONCES = 256;
export const SYNC_HDR_LEN = 1 + SYNC_ID_BYTES + 24;

export const DIR_INIT = 0x01;
export const DIR_RESP = 0x02;

export const STEP_DONE = 0x01;
export const STEP_WILL_PUSH = 0x02;
export const STEP_WILL_FETCH = 0x04;
export const STEP_HAS_MORE = 0x08;

export const FETCH_FINAL = 0x01;

export const PUSH_FINAL = 0x01;
export const PUSH_ACK = 0x04;
export const PUSH_STREAM_REPLY = 0x08;

export function toError(err: unknown): Error {
  return err instanceof Error ? err : new Error(String(err));
}

export function ctHexEq(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export function packSealed(tag: number, enc: Uint8Array, ct: Uint8Array): Uint8Array {
  const out = new Uint8Array(3 + enc.length + ct.length);
  out[0] = tag;
  new DataView(out.buffer).setUint16(1, enc.length, true);
  out.set(enc, 3);
  out.set(ct, 3 + enc.length);
  return out;
}

export const GRANT_CHUNK_HDR_LEN = 23;
export const GRANT_CHUNK_DATA_MAX = 1077;
export const MAX_GRANT_CHUNKS = 256;
export const MAX_GRANT_BYTES = MAX_GRANT_CHUNKS * GRANT_CHUNK_DATA_MAX;

/// Encodes a CLI `NC_TAG_CRED_ACK` frame: `0x64 || req_id(16) || u16_le(idx)` (19 bytes).
export function packGrantAck(reqIdHex: string, idx: number): Uint8Array {
  const out = new Uint8Array(19);
  out[0] = TAG_CRED_ACK;
  out.set(hexToBytes(reqIdHex), 1);
  new DataView(out.buffer).setUint16(17, idx, true);
  return out;
}

/// Decodes a single CLI `NC_TAG_CRED_GRANT` chunk:
/// `tag(1) || req_id(16) || idx(u16_le) || total(u16_le) || enc_len(u16_le) || data`.
export function unpackGrantChunk(inner: Uint8Array):
  | { ok: true; reqIdHex: string; idx: number; total: number; encLen: number; data: Uint8Array }
  | { ok: false; reqIdHex?: string; reason: string } {
  if (inner.length <= GRANT_CHUNK_HDR_LEN) return { ok: false, reason: "grant chunk truncated" };
  const reqIdHex = bytesToHex(inner.subarray(1, 17));
  const dv = new DataView(inner.buffer, inner.byteOffset, inner.byteLength);
  const idx = dv.getUint16(17, true);
  const total = dv.getUint16(19, true);
  const encLen = dv.getUint16(21, true);
  const data = inner.subarray(GRANT_CHUNK_HDR_LEN);
  if (total === 0 || total > MAX_GRANT_CHUNKS || idx >= total || encLen === 0 || data.byteLength > GRANT_CHUNK_DATA_MAX) {
    return { ok: false, reqIdHex, reason: "grant chunk header out of range" };
  }
  return { ok: true, reqIdHex, idx, total, encLen, data };
}

/// Decodes a CLI `aks_pack_sealed` frame (`NC_TAG_CRED_DENY`):
/// `tag(1) || enc_len(u16_le) || enc || ct`.
export function unpackSealed(inner: Uint8Array): { encHex: string; ctHex: string } | null {
  if (inner.length < 3) return null;
  const encLen = new DataView(inner.buffer, inner.byteOffset, inner.byteLength).getUint16(1, true);
  if (inner.length < 3 + encLen) return null;
  return {
    encHex: bytesToHex(inner.subarray(3, 3 + encLen)),
    ctHex: bytesToHex(inner.subarray(3 + encLen)),
  };
}

/// Builds a 24-byte nonce: `dir_byte || u64_be(seq) || random_15B`.
export function buildSyncNonce(dir: number, seq: bigint): Uint8Array {
  const out = new Uint8Array(24);
  out[0] = dir & 0xff;
  new DataView(out.buffer).setBigUint64(1, seq, false);
  crypto.getRandomValues(out.subarray(9, 24));
  return out;
}

export function parseSyncNonce(nonce: Uint8Array): { dir: number; seq: bigint } {
  const dv = new DataView(nonce.buffer, nonce.byteOffset, nonce.byteLength);
  return { dir: nonce[0]!, seq: dv.getBigUint64(1, false) };
}

export function generateSyncId(): string {
  const buf = new Uint8Array(SYNC_ID_BYTES);
  crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

export function parseSyncHeader(
  inner: Uint8Array,
): { tag: number; syncIdHex: string; dir: number; seq: bigint } | null {
  if (inner.length < SYNC_HDR_LEN + 1) return null;
  const syncIdHex = bytesToHex(inner.subarray(1, 1 + SYNC_ID_BYTES));
  const { dir, seq } = parseSyncNonce(inner.subarray(1 + SYNC_ID_BYTES, SYNC_HDR_LEN));
  return { tag: inner[0]!, syncIdHex, dir, seq };
}

/// Domain-separated AAD: `"dbsync" || route_id || sync_id || tag`.
export function syncAadHex(tag: number, routeIdHex: string, syncIdHex: string): string {
  return `646273796e63${routeIdHex}${syncIdHex}${tag.toString(16).padStart(2, "0")}`;
}

export function sealSyncFrame(
  core: WasmCore, tag: number, keyHex: string, routeId: string, syncIdHex: string,
  dir: number, seq: bigint, pt: Uint8Array,
): Uint8Array {
  const syncId = hexToBytes(syncIdHex);
  if (syncId.length !== SYNC_ID_BYTES) throw new Error("invalid sync ID length");
  const nonce = buildSyncNonce(dir, seq);
  const sealed = core.call<WasmResponse & { ct_hex: string }>({
    op: "sync_seal_frame",
    key_hex: keyHex,
    nonce_hex: bytesToHex(nonce),
    aad_hex: syncAadHex(tag, routeId, syncIdHex),
    plaintext_hex: bytesToHex(pt),
  });
  if (!sealed.ok) throw new Error(sealed.error ?? "sync seal failed");
  const ct = hexToBytes(sealed.ct_hex);
  const out = new Uint8Array(SYNC_HDR_LEN + ct.length);
  out[0] = tag;
  out.set(syncId, 1);
  out.set(nonce, 1 + SYNC_ID_BYTES);
  out.set(ct, SYNC_HDR_LEN);
  return out;
}

export function openSyncFrame(
  core: WasmCore, tag: number, keyHex: string, routeId: string, inner: Uint8Array,
): { plaintext: Uint8Array; syncIdHex: string; dir: number; seq: bigint; nonceHex: string } | null {
  if (inner.length < SYNC_HDR_LEN + 1) return null;
  const syncIdHex = bytesToHex(inner.subarray(1, 1 + SYNC_ID_BYTES));
  const nonce = inner.subarray(1 + SYNC_ID_BYTES, SYNC_HDR_LEN);
  const nonceHex = bytesToHex(nonce);
  const res = core.call<WasmResponse & { plaintext_hex: string }>({
    op: "sync_open_frame",
    key_hex: keyHex,
    nonce_hex: nonceHex,
    aad_hex: syncAadHex(tag, routeId, syncIdHex),
    ct_hex: bytesToHex(inner.subarray(SYNC_HDR_LEN)),
  });
  if (!res.ok) return null;
  const { dir, seq } = parseSyncNonce(nonce);
  return { plaintext: hexToBytes(res.plaintext_hex), syncIdHex, dir, seq, nonceHex };
}

export function encodeStep(flags: number, rbsrHex: string): Uint8Array {
  const body = rbsrHex ? hexToBytes(rbsrHex) : new Uint8Array(0);
  const out = new Uint8Array(1 + body.length);
  out[0] = flags & 0xff;
  out.set(body, 1);
  return out;
}

export function decodeStep(pt: Uint8Array): { flags: number; rbsrHex: string } | null {
  if (pt.length < 1) return null;
  return { flags: pt[0]!, rbsrHex: pt.length > 1 ? bytesToHex(pt.subarray(1)) : "" };
}

export function encodeFetch(flags: number, hashes: string[]): Uint8Array {
  if (hashes.length > MAX_FETCH_HASHES) throw new Error("fetch batch exceeds cap");
  const out = new Uint8Array(3 + hashes.length * 32);
  out[0] = flags & 0xff;
  new DataView(out.buffer).setUint16(1, hashes.length, true);
  for (let i = 0; i < hashes.length; i += 1) {
    const h = hexToBytes(hashes[i]!);
    if (h.length !== 32) throw new Error("invalid fetch hash length");
    out.set(h, 3 + i * 32);
  }
  return out;
}

export function decodeFetch(pt: Uint8Array): { flags: number; hashes: string[] } | null {
  if (pt.length < 3) return null;
  const count = new DataView(pt.buffer, pt.byteOffset, pt.byteLength).getUint16(1, true);
  if (count > MAX_FETCH_HASHES || pt.length !== 3 + count * 32) return null;
  const hashes: string[] = [];
  for (let i = 0; i < count; i += 1) {
    hashes.push(bytesToHex(pt.subarray(3 + i * 32, 35 + i * 32)));
  }
  return { flags: pt[0]!, hashes };
}

export function encodePushAck(streamReply: boolean): Uint8Array {
  return new Uint8Array([PUSH_ACK | (streamReply ? PUSH_STREAM_REPLY : 0), 0, 0]);
}

function encodePushChunk(flags: number, items: Array<{ hash: Uint8Array; body: Uint8Array }>, total: number): Uint8Array {
  const out = new Uint8Array(total);
  out[0] = flags & 0xff;
  const dv = new DataView(out.buffer);
  dv.setUint16(1, items.length, true);
  let pos = 3;
  for (const it of items) {
    out.set(it.hash, pos);
    pos += 32;
    dv.setUint32(pos, it.body.length, true);
    pos += 4;
    out.set(it.body, pos);
    pos += it.body.length;
    it.body.fill(0);
  }
  return out;
}

export function packPushChunks(records: SyncRecord[], streamReply: boolean, isFinalBatch: boolean): Uint8Array[] {
  const baseFlags = streamReply ? PUSH_STREAM_REPLY : 0;
  const decoded: Array<{ hash: Uint8Array; body: Uint8Array }> = [];
  try {
    for (const r of records) {
      const hash = hexToBytes(r.hash_hex);
      if (hash.length !== 32) throw new Error("invalid record hash length");
      const body = hexToBytes(r.record_hex);
      if (3 + 36 + body.length > MAX_PUSH_CHUNK_BYTES) {
        body.fill(0);
        throw new Error("sync record exceeds 48 KB chunk limit");
      }
      decoded.push({ hash, body });
    }
  } catch (err) {
    for (const item of decoded) item.body.fill(0);
    throw err;
  }
  if (decoded.length === 0) {
    return isFinalBatch ? [new Uint8Array([baseFlags | PUSH_FINAL, 0, 0])] : [];
  }
  const chunks: Uint8Array[] = [];
  let cur: Array<{ hash: Uint8Array; body: Uint8Array }> = [];
  let curBytes = 3;
  for (const item of decoded) {
    const need = 36 + item.body.length;
    if (cur.length > 0 && curBytes + need > MAX_PUSH_CHUNK_BYTES) {
      chunks.push(encodePushChunk(baseFlags, cur, curBytes));
      cur = [];
      curBytes = 3;
    }
    cur.push(item);
    curBytes += need;
  }
  chunks.push(encodePushChunk(baseFlags | (isFinalBatch ? PUSH_FINAL : 0), cur, curBytes));
  return chunks;
}

export function decodePush(pt: Uint8Array): { flags: number; records: SyncRecord[] } | null {
  if (pt.length < 3 || pt.length > MAX_PUSH_CHUNK_BYTES) return null;
  const dv = new DataView(pt.buffer, pt.byteOffset, pt.byteLength);
  const flags = pt[0]!;
  const count = dv.getUint16(1, true);
  if ((flags & PUSH_ACK) !== 0) {
    return count === 0 && pt.length === 3 ? { flags, records: [] } : null;
  }
  let pos = 3;
  const records: SyncRecord[] = [];
  for (let i = 0; i < count; i += 1) {
    if (pt.length - pos < 36) return null;
    const hashHex = bytesToHex(pt.subarray(pos, pos + 32));
    pos += 32;
    const len = dv.getUint32(pos, true);
    pos += 4;
    if (pt.length - pos < len) return null;
    records.push({ hash_hex: hashHex, record_hex: bytesToHex(pt.subarray(pos, pos + len)) });
    pos += len;
  }
  return pos === pt.length ? { flags, records } : null;
}
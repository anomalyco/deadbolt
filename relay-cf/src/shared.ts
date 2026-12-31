/// Shared constants, ambient Cloudflare Workers types, wire codecs, and crypto helpers.

export { blake3Hash } from "./blake3";

export const WS_MAX_FRAME_PAYLOAD = 65536;
export const WS_CLOSE_NORMAL = 1000;
export const WS_CLOSE_UNSUPPORTED = 1003;
export const WS_CLOSE_POLICY = 1008;
export const WS_CLOSE_TOO_BIG = 1009;
export const WS_CLOSE_THROTTLE = 4029;
export const WS_THROTTLE_PREFIX = 0x54;
export const WS_MAX_CTRL_PAYLOAD = 125;
export const WS_THROTTLE_HDR_LEN = 9;

export const TAG_RELAY_FWD = 0x30;
export const TAG_RELAY_REG = 0x31;
export const TAG_RELAY_PEERS = 0x32;

export const U64_MAX = 0xffff_ffff_ffff_ffffn;
export const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);
export const ROUTE_ID_RE = /^[0-9a-f]{64}$/;
const HEX_RE = /^[0-9a-fA-F]*$/;
const DEC_UINT_RE = /^(0|[1-9][0-9]*)$/;

export const textEncoder = new TextEncoder();
export const textDecoder = new TextDecoder();

export interface DurableObjectStubLike {
  fetch(request: Request): Promise<Response>;
}

export interface DurableObjectNamespaceLike {
  idFromName(name: string): unknown;
  get(id: unknown): DurableObjectStubLike;
}

export interface HibernatingSocket extends WebSocket {
  serializeAttachment(value: unknown): void;
  deserializeAttachment(): unknown | null;
}

export interface SqlCursor<T> {
  toArray(): T[];
  one(): T;
}

export interface SqlStorageLike {
  exec<T = Record<string, unknown>>(query: string, ...bindings: unknown[]): SqlCursor<T>;
}

export interface StorageLike {
  sql: SqlStorageLike;
  transactionSync?<T>(closure: () => T): T;
  setAlarm?(scheduledTime: number): Promise<void>;
}

export interface RelayStateLike {
  acceptWebSocket(ws: WebSocket): void;
  getWebSockets(): WebSocket[];
}

export interface BlindStateLike extends RelayStateLike {
  storage: StorageLike;
}

export interface R2ObjectLike {
  arrayBuffer(): Promise<ArrayBuffer>;
}

export interface R2BucketLike {
  put(key: string, value: Uint8Array | ArrayBuffer): Promise<unknown>;
  get(key: string, options?: { range?: { offset: number; length: number } }): Promise<R2ObjectLike | null>;
  delete(key: string): Promise<void>;
}

export interface BlindEnv {
  BLIND_R2?: R2BucketLike;
  BLIND_QUOTA_BYTES?: string;
}

export interface WorkerEnv extends BlindEnv {
  RELAY_DO: DurableObjectNamespaceLike;
  BLIND_DO: DurableObjectNamespaceLike;
  SEND_DO?: DurableObjectNamespaceLike;
  ASSETS?: { fetch(req: Request): Promise<Response> };
}

export interface TokenBucket {
  tokens: number;
  lastMs: number;
}

interface WebSocketPairCtor {
  new (): [WebSocket, WebSocket];
}

export function createWebSocketPair(): [WebSocket, WebSocket] {
  const ctor = (globalThis as unknown as { WebSocketPair: WebSocketPairCtor }).WebSocketPair;
  const pair = new ctor();
  return [pair[0], pair[1]];
}

export function upgradeResponse(client: WebSocket): Response {
  return new Response(null, { status: 101, webSocket: client } as unknown as ResponseInit);
}

export function runInTx<T>(storage: StorageLike, fn: () => T): T {
  return typeof storage.transactionSync === "function" ? storage.transactionSync(fn) : fn();
}

export function utf8Exceeds(text: string, maxBytes: number): boolean {
  if (text.length > maxBytes) return true;
  let bytes = 0;
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code <= 0x7f) {
      bytes += 1;
    } else if (code <= 0x7ff) {
      bytes += 2;
    } else if (code >= 0xd800 && code <= 0xdbff && i + 1 < text.length) {
      const next = text.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        bytes += 4;
        i += 1;
      } else {
        bytes += 3;
      }
    } else {
      bytes += 3;
    }
    if (bytes > maxBytes) return true;
  }
  return false;
}

export function clipUtf8(bytes: Uint8Array, maxBytes: number): Uint8Array {
  if (bytes.length <= maxBytes) return bytes;
  let keep = maxBytes;
  while (keep > 0 && (bytes[keep]! & 0xc0) === 0x80) {
    keep -= 1;
  }
  return bytes.subarray(0, keep);
}

export function randomBytes(len: number): Uint8Array {
  const buf = new Uint8Array(len);
  crypto.getRandomValues(buf);
  return buf;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

export function randomHex(len: number): string {
  return bytesToHex(randomBytes(len));
}

export function hexToBytes(value: unknown, expectedLength?: number): Uint8Array | null {
  if (typeof value !== "string" || value.length % 2 !== 0 || !HEX_RE.test(value)) return null;
  if (expectedLength !== undefined && value.length !== expectedLength * 2) return null;
  const out = new Uint8Array(value.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(value.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

export function toBytes(value: ArrayBuffer | ArrayBufferView): Uint8Array {
  if (value instanceof Uint8Array) return value;
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  return new Uint8Array(value);
}

export function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.length);
  copy.set(bytes);
  return copy.buffer;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    binary += String.fromCharCode(...bytes.subarray(i, Math.min(bytes.length, i + step)));
  }
  return btoa(binary);
}

export function base64ToBytes(value: unknown): Uint8Array | null {
  if (typeof value !== "string") return null;
  try {
    const binary = atob(value);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

export function validateRouteId(value: unknown): string | null {
  return typeof value === "string" && ROUTE_ID_RE.test(value) ? value : null;
}

export function readU32LE(src: Uint8Array, offset: number): number {
  return (
    (src[offset]! |
      (src[offset + 1]! << 8) |
      (src[offset + 2]! << 16) |
      (src[offset + 3]! << 24)) >>>
    0
  );
}

export function writeU32LE(dst: Uint8Array, offset: number, value: number): void {
  const v = value >>> 0;
  dst[offset] = v & 0xff;
  dst[offset + 1] = (v >>> 8) & 0xff;
  dst[offset + 2] = (v >>> 16) & 0xff;
  dst[offset + 3] = (v >>> 24) & 0xff;
}

export function writeU64LE(dst: Uint8Array, offset: number, value: bigint): void {
  let v = value;
  for (let i = 0; i < 8; i += 1) {
    dst[offset + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

export function parseU64(value: unknown): bigint | null {
  if (typeof value === "bigint") {
    return value >= 0n && value <= U64_MAX ? value : null;
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) return null;
    return BigInt(value);
  }
  if (typeof value === "string") {
    if (!DEC_UINT_RE.test(value) || value.length > 20) return null;
    const v = BigInt(value);
    return v <= U64_MAX ? v : null;
  }
  return null;
}

export function formatU64(value: bigint): number | string {
  return value <= MAX_SAFE_BIGINT ? Number(value) : value.toString();
}

export function parseJsonBigInt(raw: string): unknown {
  const reviver = (_key: string, value: unknown, ctx?: { source?: string }): unknown => {
    if (
      typeof value === "number" &&
      !Number.isSafeInteger(value) &&
      typeof ctx?.source === "string" &&
      DEC_UINT_RE.test(ctx.source) &&
      ctx.source.length <= 20
    ) {
      const parsed = BigInt(ctx.source);
      if (parsed <= U64_MAX) return parsed;
    }
    return value;
  };
  return JSON.parse(raw, reviver as (this: unknown, key: string, value: unknown) => unknown);
}

/// Encodes `'T' (0x54) || u64_le(retry_after_ms) || utf8(reason)` <= 125 bytes,
/// matching `pkg/db_mesh/ws.blood::ws_encode_throttle`.
export function encodeThrottle(retryAfterMs: bigint | number, reason: string): Uint8Array {
  const ms =
    typeof retryAfterMs === "bigint"
      ? retryAfterMs < 0n
        ? 0n
        : retryAfterMs > U64_MAX
          ? U64_MAX
          : retryAfterMs
      : BigInt(Math.max(0, Math.floor(retryAfterMs)));
  const reasonBytes = clipUtf8(textEncoder.encode(reason), WS_MAX_CTRL_PAYLOAD - WS_THROTTLE_HDR_LEN);
  const out = new Uint8Array(WS_THROTTLE_HDR_LEN + reasonBytes.length);
  out[0] = WS_THROTTLE_PREFIX;
  writeU64LE(out, 1, ms);
  out.set(reasonBytes, WS_THROTTLE_HDR_LEN);
  return out;
}

export function closeQuiet(ws: WebSocket, code: number, reason: string): void {
  try {
    ws.close(code, reason);
  } catch {
    // Already closed.
  }
}

export function sendThrottleClose(ws: WebSocket, retryAfterMs: bigint | number, reason: string): void {
  try {
    ws.send(encodeThrottle(retryAfterMs, reason));
  } catch {
    // Throttle frame is best effort before closing.
  }
  const clipped = textDecoder.decode(clipUtf8(textEncoder.encode(reason), WS_MAX_CTRL_PAYLOAD - 2));
  closeQuiet(ws, WS_CLOSE_THROTTLE, clipped);
}

export function sendJson(ws: WebSocket, value: unknown): void {
  try {
    ws.send(JSON.stringify(value));
  } catch {
    // Socket already closed.
  }
}

export async function verifyEd25519(
  pk: Uint8Array,
  sig: Uint8Array,
  message: Uint8Array,
): Promise<boolean> {
  if (pk.length !== 32 || sig.length !== 64) return false;
  try {
    const key = await crypto.subtle.importKey("raw", toArrayBuffer(pk), "Ed25519", false, ["verify"]);
    return await crypto.subtle.verify("Ed25519", key, toArrayBuffer(sig), toArrayBuffer(message));
  } catch {
    return false;
  }
}

export function allowToken(
  buckets: Map<WebSocket, TokenBucket>,
  ws: WebSocket,
  burst: number,
  ratePerSec: number,
): boolean {
  const now = Date.now();
  let bucket = buckets.get(ws);
  if (!bucket) {
    bucket = { tokens: burst, lastMs: now };
    buckets.set(ws, bucket);
  }
  const dt = Math.max(0, now - bucket.lastMs) / 1000;
  bucket.tokens = Math.min(burst, bucket.tokens + dt * ratePerSec);
  bucket.lastMs = now;
  if (bucket.tokens < 1) return false;
  bucket.tokens -= 1;
  return true;
}

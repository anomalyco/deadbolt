/// Opt-in Blind Node Durable Object with WebSocket Hibernation, SQLite metadata,
/// and an optional R2 bucket for objects larger than 64 KiB.
/// Stores ONLY opaque ciphertext blobs and public verifying keys (write_pk,
/// admin_pin_pk); zero vault secrets and zero plaintext are persisted.

declare const WebSocketPair: { new (): [WebSocket, WebSocket] };

interface BlindSocket extends WebSocket {
  serializeAttachment(value: unknown): void;
  deserializeAttachment(): unknown | null;
}

interface SqlCursor<T> {
  toArray(): T[];
  one(): T;
}

interface SqlStorageLike {
  exec<T = Record<string, unknown>>(query: string, ...bindings: unknown[]): SqlCursor<T>;
}

interface BlindState {
  acceptWebSocket(ws: WebSocket): void;
  getWebSockets(): WebSocket[];
  storage: {
    sql: SqlStorageLike;
  };
}

interface R2ObjectLike {
  arrayBuffer(): Promise<ArrayBuffer>;
}

interface R2BucketLike {
  put(key: string, value: Uint8Array | ArrayBuffer): Promise<unknown>;
  get(key: string): Promise<R2ObjectLike | null>;
  delete(key: string): Promise<void>;
}

interface BlindEnv {
  BLIND_R2?: R2BucketLike;
  BLIND_QUOTA_BYTES?: string;
}

interface BlindAttachment {
  routeId: string;
  connNonce: string;
  lastSeq: number;
}

interface BlobRow {
  hash: string;
  size: number;
  created_at: number;
  pinned: number;
  r2_key: string | null;
  data: ArrayBuffer | Uint8Array | null;
}

interface PinRow {
  kind: number;
  hash: string;
  seq: number;
  size: number;
}

interface EvictRow {
  hash: string;
  size: number;
  r2_key: string | null;
}

type HashAlgo = "blake3" | "sha256" | undefined;

const MAX_OBJECT = 18 * 1024 * 1024;
const DEFAULT_QUOTA_BYTES = 32 * 1024 * 1024;
const BLOB_OVERHEAD = 64;
const MAX_BLOBS_PER_ROUTE = 16384;
const MAX_PINS = 64;
const MAX_INFLIGHT_PER_ROUTE = 2;
const INFLIGHT_TTL_SECS = 300;
const INLINE_LIMIT = 64 * 1024;
const MAX_CHUNK = 64512;
const THROTTLE_PREFIX = 0x54;
const WS_CLOSE_THROTTLE = 4029;
const RL_BURST = 120;
const RL_RATE_PER_SEC = 60;
const MAX_BLIND_CONNECTIONS = 16;
const ROUTE_ID_RE = /^[0-9a-f]{64}$/;
const HEX_RE = /^[0-9a-fA-F]*$/;
const SIG_DOMAIN = new TextEncoder().encode("deadbolt.v1.sync-write-sig");
const OP_PUSH = 1;
const OP_PIN_SET = 2;
const ZERO_DATA_HASH = new Uint8Array(32);

const textEncoder = new TextEncoder();

function randomHex(bytes: number): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

function hexToBytes(value: unknown, expectedLength?: number): Uint8Array | null {
  if (typeof value !== "string" || value.length % 2 !== 0 || !HEX_RE.test(value)) return null;
  if (expectedLength !== undefined && value.length !== expectedLength * 2) return null;
  const out = new Uint8Array(value.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(value.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

function toBytes(value: ArrayBuffer | Uint8Array): Uint8Array {
  if (value instanceof Uint8Array) return value;
  return new Uint8Array(value);
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.length);
  copy.set(bytes);
  return copy.buffer;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    binary += String.fromCharCode(...bytes.subarray(i, Math.min(bytes.length, i + step)));
  }
  return btoa(binary);
}

function base64ToBytes(value: unknown): Uint8Array | null {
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

function validateRouteId(value: unknown): string | null {
  if (typeof value !== "string" || !ROUTE_ID_RE.test(value)) return null;
  return value;
}

function routeIdFromPath(pathname: string): string | null {
  const match = /^\/blind\/([0-9a-f]{64})$/.exec(pathname);
  return match ? match[1]! : null;
}

function sendJson(ws: WebSocket, value: unknown): void {
  try {
    ws.send(JSON.stringify(value));
  } catch {
    // Socket is already closed.
  }
}

function sendThrottleClose(ws: WebSocket, retryAfterMs: number, reason: string): void {
  const body = textEncoder.encode(
    JSON.stringify({ type: "THROTTLE", retry_after_ms: retryAfterMs, reason }),
  );
  const frame = new Uint8Array(1 + body.length);
  frame[0] = THROTTLE_PREFIX;
  frame.set(body, 1);
  try {
    ws.send(frame);
  } catch {
    // Best effort.
  }
  try {
    ws.close(WS_CLOSE_THROTTLE, "THROTTLE");
  } catch {
    // Already closed.
  }
}

class BlindError extends Error {
  readonly code: string;
  readonly msgSeq: number | undefined;

  constructor(code: string, message?: string, msgSeq?: number) {
    super(message ?? code);
    this.name = "BlindError";
    this.code = code;
    this.msgSeq = msgSeq;
  }
}

// ---------------------------------------------------------------------------
// Pure TypeScript BLAKE3 (single 32-byte digest output), matching Blood BlobHash.
// ---------------------------------------------------------------------------

const B3_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);
const B3_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const B3_CHUNK_START = 1;
const B3_CHUNK_END = 2;
const B3_PARENT = 4;
const B3_ROOT = 8;

function rotr32(x: number, n: number): number {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

function b3g(s: Uint32Array, a: number, b: number, c: number, d: number, mx: number, my: number): void {
  s[a] = (s[a]! + s[b]! + mx) >>> 0;
  s[d] = rotr32(s[d]! ^ s[a]!, 16);
  s[c] = (s[c]! + s[d]!) >>> 0;
  s[b] = rotr32(s[b]! ^ s[c]!, 12);
  s[a] = (s[a]! + s[b]! + my) >>> 0;
  s[d] = rotr32(s[d]! ^ s[a]!, 8);
  s[c] = (s[c]! + s[d]!) >>> 0;
  s[b] = rotr32(s[b]! ^ s[c]!, 7);
}

function b3Round(s: Uint32Array, m: Uint32Array): void {
  b3g(s, 0, 4, 8, 12, m[0]!, m[1]!);
  b3g(s, 1, 5, 9, 13, m[2]!, m[3]!);
  b3g(s, 2, 6, 10, 14, m[4]!, m[5]!);
  b3g(s, 3, 7, 11, 15, m[6]!, m[7]!);
  b3g(s, 0, 5, 10, 15, m[8]!, m[9]!);
  b3g(s, 1, 6, 11, 12, m[10]!, m[11]!);
  b3g(s, 2, 7, 8, 13, m[12]!, m[13]!);
  b3g(s, 3, 4, 9, 14, m[14]!, m[15]!);
}

function b3Compress(cv: Uint32Array, block: Uint32Array, counter: number, blockLen: number, flags: number): Uint32Array {
  const s = new Uint32Array(16);
  s.set(cv.subarray(0, 8), 0);
  s[8] = B3_IV[0]!;
  s[9] = B3_IV[1]!;
  s[10] = B3_IV[2]!;
  s[11] = B3_IV[3]!;
  s[12] = counter >>> 0;
  s[13] = Math.floor(counter / 0x100000000) >>> 0;
  s[14] = blockLen >>> 0;
  s[15] = flags >>> 0;

  let msg = new Uint32Array(block);
  for (let round = 0; round < 7; round += 1) {
    b3Round(s, msg);
    if (round < 6) {
      const next = new Uint32Array(16);
      for (let i = 0; i < 16; i += 1) {
        next[i] = msg[B3_PERM[i]!]!;
      }
      msg = next;
    }
  }
  const out = new Uint32Array(8);
  for (let i = 0; i < 8; i += 1) {
    out[i] = (s[i]! ^ s[i + 8]!) >>> 0;
  }
  return out;
}

function b3LoadBlock(chunk: Uint8Array, offset: number, len: number): Uint32Array {
  const words = new Uint32Array(16);
  for (let i = 0; i < len; i += 1) {
    const byte = chunk[offset + i]!;
    const idx = i >>> 2;
    words[idx] = (words[idx]! | (byte << ((i & 3) * 8))) >>> 0;
  }
  return words;
}

function b3ChunkCV(chunk: Uint8Array, counter: number): Uint32Array {
  let cv = new Uint32Array(B3_IV);
  const blocks = Math.max(1, Math.ceil(chunk.length / 64));
  for (let b = 0; b < blocks; b += 1) {
    const offset = b * 64;
    const len = Math.min(64, chunk.length - offset);
    let flags = 0;
    if (b === 0) flags |= B3_CHUNK_START;
    if (b === blocks - 1) flags |= B3_CHUNK_END;
    const words = b3LoadBlock(chunk, offset, len);
    cv = b3Compress(cv, words, counter, len, flags);
  }
  return cv;
}

function b3ChunkRoot(chunk: Uint8Array, counter: number): Uint32Array {
  let cv = new Uint32Array(B3_IV);
  const blocks = Math.max(1, Math.ceil(chunk.length / 64));
  for (let b = 0; b < blocks; b += 1) {
    const offset = b * 64;
    const len = Math.min(64, chunk.length - offset);
    let flags = 0;
    if (b === 0) flags |= B3_CHUNK_START;
    if (b === blocks - 1) flags |= B3_CHUNK_END;
    if (b === blocks - 1) flags |= B3_ROOT;
    const words = b3LoadBlock(chunk, offset, len);
    cv = b3Compress(cv, words, counter, len, flags);
  }
  return cv;
}

function b3ParentCV(left: Uint32Array, right: Uint32Array, root: boolean): Uint32Array {
  const words = new Uint32Array(16);
  words.set(left, 0);
  words.set(right, 8);
  return b3Compress(B3_IV, words, 0, 64, B3_PARENT | (root ? B3_ROOT : 0));
}

function u32WordsToBytes(words: Uint32Array): Uint8Array {
  const out = new Uint8Array(32);
  for (let i = 0; i < 8; i += 1) {
    const w = words[i]!;
    out[i * 4] = w & 0xff;
    out[i * 4 + 1] = (w >>> 8) & 0xff;
    out[i * 4 + 2] = (w >>> 16) & 0xff;
    out[i * 4 + 3] = (w >>> 24) & 0xff;
  }
  return out;
}

export function blake3Hash(data: Uint8Array): Uint8Array {
  if (data.length <= 1024) {
    return u32WordsToBytes(b3ChunkRoot(data, 0));
  }
  const chunkCount = Math.ceil(data.length / 1024);
  const cvs: Uint32Array[] = [];
  for (let i = 0; i < chunkCount; i += 1) {
    const start = i * 1024;
    const chunk = data.subarray(start, Math.min(data.length, start + 1024));
    cvs.push(b3ChunkCV(chunk, i));
  }
  let level = cvs;
  while (level.length > 1) {
    if (level.length === 2) {
      return u32WordsToBytes(b3ParentCV(level[0]!, level[1]!, true));
    }
    const next: Uint32Array[] = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 < level.length) {
        next.push(b3ParentCV(level[i]!, level[i + 1]!, false));
      } else {
        next.push(level[i]!);
      }
    }
    level = next;
  }
  return u32WordsToBytes(level[0]!);
}

async function sha256Hash(data: Uint8Array): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", toArrayBuffer(data));
  return new Uint8Array(digest);
}

function writeU64LE(out: Uint8Array, offset: number, value: number): void {
  let v = BigInt(Math.max(0, Math.floor(value)));
  for (let i = 0; i < 8; i += 1) {
    out[offset + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

function buildSigInput(
  op: number,
  routeId: Uint8Array,
  connNonce: Uint8Array,
  msgSeq: number,
  hash: Uint8Array,
  extraU64: number,
  totalLen: number,
  dataHash: Uint8Array,
): Uint8Array {
  const total =
    SIG_DOMAIN.length + 1 + routeId.length + connNonce.length + 8 + hash.length + 8 + 8 + dataHash.length;
  const out = new Uint8Array(total);
  let pos = 0;
  out.set(SIG_DOMAIN, pos);
  pos += SIG_DOMAIN.length;
  out[pos] = op & 0xff;
  pos += 1;
  out.set(routeId, pos);
  pos += routeId.length;
  out.set(connNonce, pos);
  pos += connNonce.length;
  writeU64LE(out, pos, msgSeq);
  pos += 8;
  out.set(hash, pos);
  pos += hash.length;
  writeU64LE(out, pos, extraU64);
  pos += 8;
  writeU64LE(out, pos, totalLen);
  pos += 8;
  out.set(dataHash, pos);
  return out;
}

async function verifyEd25519(pk: Uint8Array, sig: Uint8Array, message: Uint8Array): Promise<boolean> {
  try {
    const key = await crypto.subtle.importKey(
      "raw",
      toArrayBuffer(pk),
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    return await crypto.subtle.verify(
      { name: "Ed25519" },
      key,
      toArrayBuffer(sig),
      toArrayBuffer(message),
    );
  } catch {
    return false;
  }
}

function parseUint(value: unknown, name: string): number {
  const n = typeof value === "number" ? value : typeof value === "string" ? Number(value) : NaN;
  if (!Number.isSafeInteger(n) || n < 0) {
    throw new BlindError("InvalidParam", name + " must be a non-negative safe integer");
  }
  return n;
}

function normalizeAlgo(value: unknown): HashAlgo {
  if (value === undefined || value === null || value === "") return undefined;
  if (value === "blake3") return "blake3";
  if (value === "sha256") return "sha256";
  throw new BlindError("InvalidParam", "unsupported hash algorithm");
}

interface InflightUpload {
  hash: string;
  totalLen: number;
  received: number;
  lastActivitySec: number;
  algo: HashAlgo;
  chunks: Map<number, Uint8Array>;
}

export class BlindRouteDO {
  private readonly state: BlindState;
  private readonly env: BlindEnv;
  private readonly sql: SqlStorageLike;
  private readonly quotaBytes: number;
  private readonly buckets = new Map<WebSocket, { tokens: number; lastMs: number }>();
  private readonly inflight = new Map<string, InflightUpload>();
  private queue: Promise<void> = Promise.resolve();

  constructor(state: BlindState, env: BlindEnv) {
    this.state = state;
    this.env = env;
    this.sql = state.storage.sql;
    const configured = env.BLIND_QUOTA_BYTES ? Number(env.BLIND_QUOTA_BYTES) : NaN;
    this.quotaBytes =
      Number.isSafeInteger(configured) && configured > 0 ? configured : DEFAULT_QUOTA_BYTES;
    this.initSchema();
  }

  private initSchema(): void {
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS blobs (hash TEXT PRIMARY KEY, size INTEGER NOT NULL, created_at INTEGER NOT NULL, pinned INTEGER NOT NULL DEFAULT 0, r2_key TEXT, data BLOB)",
    );
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS pins (kind INTEGER PRIMARY KEY, hash TEXT NOT NULL, seq INTEGER NOT NULL, size INTEGER NOT NULL)",
    );
    this.sql.exec("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)");
    if (this.getMeta("eviction_gen") === null) {
      this.setMeta("eviction_gen", "0");
    }
  }

  private getMeta(key: string): string | null {
    const rows = this.sql.exec<{ v: string }>("SELECT v FROM meta WHERE k = ?", key).toArray();
    if (rows.length === 0) return null;
    return String(rows[0]!.v);
  }

  private setMeta(key: string, value: string): void {
    this.sql.exec(
      "INSERT INTO meta(k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
      key,
      value,
    );
  }

  private evictionGen(): number {
    const raw = this.getMeta("eviction_gen");
    const parsed = raw === null ? 0 : Number(raw);
    return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : 0;
  }

  private bumpEvictionGen(): number {
    const cur = this.evictionGen();
    const next = cur >= Number.MAX_SAFE_INTEGER ? cur : cur + 1;
    this.setMeta("eviction_gen", String(next));
    return next;
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const routeId = routeIdFromPath(url.pathname);
    if (!routeId) {
      return new Response("invalid route id", { status: 400 });
    }
    const upgrade = request.headers.get("Upgrade");
    if (!upgrade || upgrade.toLowerCase() !== "websocket") {
      return new Response("expected websocket upgrade", { status: 426 });
    }
    const storedRoute = this.getMeta("route_id");
    if (storedRoute !== null && storedRoute !== routeId) {
      return new Response("route mismatch", { status: 409 });
    }
    if (storedRoute === null) {
      this.setMeta("route_id", routeId);
    }

    const live = this.liveSockets();
    if (live.length >= MAX_BLIND_CONNECTIONS) {
      const pair = new WebSocketPair();
      const client = pair[0];
      const server = pair[1] as BlindSocket;
      this.state.acceptWebSocket(server);
      sendThrottleClose(server, 1000, "too many connections");
      return new Response(null, { status: 101, webSocket: client } as unknown as ResponseInit);
    }

    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1] as BlindSocket;
    this.state.acceptWebSocket(server);

    const attachment: BlindAttachment = {
      routeId,
      connNonce: randomHex(16),
      lastSeq: 0,
    };
    server.serializeAttachment(attachment);
    sendJson(server, {
      type: "WELCOME",
      version: 1,
      role: "blind",
      route_id: routeId,
      conn_nonce: attachment.connNonce,
      eviction_gen: this.evictionGen(),
    });
    return new Response(null, { status: 101, webSocket: client } as unknown as ResponseInit);
  }

  webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): void {
    if (typeof message !== "string") {
      sendJson(ws, {
        type: "ERROR",
        code: "InvalidFormat",
        message: "blind node expects JSON text frames",
      });
      return;
    }
    if (!this.allow(ws)) {
      sendThrottleClose(ws, 1000, "rate limited");
      return;
    }
    this.queue = this.queue
      .then(() => this.dispatch(ws, message))
      .catch(() => {
        sendJson(ws, { type: "ERROR", code: "InvalidFormat", message: "internal error" });
      });
  }

  webSocketClose(ws: WebSocket, code: number, reason: string, _wasClean: boolean): void {
    this.buckets.delete(ws);
    try {
      ws.close(code || 1000, reason || "closed");
    } catch {
      // Already closed.
    }
  }

  webSocketError(ws: WebSocket, _error: unknown): void {
    this.buckets.delete(ws);
    try {
      ws.close(1011, "blind node error");
    } catch {
      // Already closed.
    }
  }

  private async dispatch(ws: WebSocket, raw: string): Promise<void> {
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      sendJson(ws, { type: "ERROR", code: "InvalidFormat", message: "invalid json" });
      return;
    }
    try {
      await this.handleParsed(ws, parsed);
    } catch (err) {
      if (err instanceof BlindError) {
        sendJson(ws, {
          type: "ERROR",
          code: err.code,
          message: err.message,
          msg_seq: err.msgSeq,
        });
      } else {
        sendJson(ws, { type: "ERROR", code: "InvalidFormat", message: "internal error" });
      }
    }
  }

  private async handleParsed(ws: WebSocket, value: unknown): Promise<void> {
    if (!value || typeof value !== "object" || Array.isArray(value)) {
      throw new BlindError("InvalidFormat", "expected JSON object");
    }
    const msg = value as Record<string, unknown>;
    const typeRaw = typeof msg.type === "string" ? msg.type : typeof msg.t === "string" ? msg.t : "";
    const type = typeRaw.toUpperCase();
    if (type === "PING") {
      sendJson(ws, { type: "PONG", nonce: msg.nonce ?? msg.id ?? null });
      return;
    }
    if (type === "PONG") return;
    if (type === "HELLO") {
      this.handleHello(ws, msg);
      return;
    }
    if (type === "REGISTER") {
      this.handleRegister(ws, msg);
      return;
    }
    if (type === "PUSH" || type === "PUSH_CHUNK") {
      await this.handlePush(ws, msg);
      return;
    }
    if (type === "PIN_SET") {
      await this.handlePinSet(ws, msg);
      return;
    }
    if (type === "PIN_LIST" || type === "PIN_LIST_REQ") {
      this.handlePinList(ws);
      return;
    }
    if (type === "HAVE") {
      this.handleHave(ws);
      return;
    }
    if (type === "FETCH" || type === "FETCH_REQ") {
      await this.handleFetch(ws, msg);
      return;
    }
    throw new BlindError("InvalidFormat", "unknown message type");
  }

  private handleHello(ws: WebSocket, msg: Record<string, unknown>): void {
    const att = this.attachment(ws);
    if (!att) throw new BlindError("InvalidFormat", "missing connection state");
    if (msg.route_id !== undefined || msg.routeId !== undefined) {
      const rid = validateRouteId(msg.route_id ?? msg.routeId);
      if (!rid || rid !== att.routeId) throw new BlindError("InvalidParam", "route mismatch");
    }
    const nonceRaw = msg.conn_nonce ?? msg.connNonce;
    if (nonceRaw !== undefined) {
      const nonce = hexToBytes(nonceRaw, 16);
      if (!nonce) throw new BlindError("InvalidParam", "conn_nonce must be 16 bytes hex");
      att.connNonce = bytesToHex(nonce);
      att.lastSeq = 0;
      this.saveAttachment(ws, att);
    }
    sendJson(ws, {
      type: "HELLO",
      version: 1,
      role: "blind",
      route_id: att.routeId,
      conn_nonce: att.connNonce,
      eviction_gen: this.evictionGen(),
    });
  }

  private handleRegister(ws: WebSocket, msg: Record<string, unknown>): void {
    const att = this.attachment(ws);
    if (!att) throw new BlindError("InvalidFormat", "missing connection state");
    const writePk = hexToBytes(msg.write_pk ?? msg.writePk, 32);
    const adminPinPk = hexToBytes(msg.admin_pin_pk ?? msg.adminPinPk, 32);
    if (!writePk || !adminPinPk) {
      throw new BlindError("InvalidParam", "write_pk and admin_pin_pk must be 32-byte hex");
    }
    const existingWrite = this.getMeta("write_pk");
    const existingAdmin = this.getMeta("admin_pin_pk");
    const writeHex = bytesToHex(writePk);
    const adminHex = bytesToHex(adminPinPk);
    if (existingWrite !== null || existingAdmin !== null) {
      if (existingWrite !== writeHex || existingAdmin !== adminHex) {
        throw new BlindError("Unauthorized", "route public keys already registered");
      }
    } else {
      this.setMeta("write_pk", writeHex);
      this.setMeta("admin_pin_pk", adminHex);
    }
    sendJson(ws, {
      type: "REGISTERED",
      route_id: att.routeId,
      eviction_gen: this.evictionGen(),
    });
  }

  private async handlePush(ws: WebSocket, msg: Record<string, unknown>): Promise<void> {
    const att = this.attachment(ws);
    if (!att) throw new BlindError("InvalidFormat", "missing connection state");
    const msgSeq = parseUint(msg.msg_seq ?? msg.msgSeq, "msg_seq");
    if (msgSeq === 0) throw new BlindError("InvalidFormat", "msg_seq must be >= 1", msgSeq);
    if (msgSeq <= att.lastSeq) throw new BlindError("Replay", "msg_seq replayed", msgSeq);

    const hashBytes = hexToBytes(msg.hash, 32);
    if (!hashBytes) throw new BlindError("InvalidParam", "hash must be 32-byte hex", msgSeq);
    const hashHex = bytesToHex(hashBytes);
    const offset = parseUint(msg.offset ?? 0, "offset");
    const totalRaw = msg.total_len ?? msg.totalLen ?? msg.total;
    const totalLen = parseUint(totalRaw, "total_len");
    if (totalLen > MAX_OBJECT || totalLen > this.quotaBytes) {
      throw new BlindError("TooLarge", "object exceeds maximum size", msgSeq);
    }
    if (offset > totalLen) throw new BlindError("InvalidFormat", "offset past total_len", msgSeq);

    const data = base64ToBytes(msg.data);
    if (!data) throw new BlindError("InvalidFormat", "data must be base64", msgSeq);
    if (data.length > totalLen - offset) {
      throw new BlindError("InvalidFormat", "chunk extends past total_len", msgSeq);
    }
    if (totalLen > 0 && data.length === 0) {
      throw new BlindError("InvalidFormat", "chunk data is empty", msgSeq);
    }
    const algo = normalizeAlgo(msg.hash_algo ?? msg.hashAlgo ?? msg.algo);
    const sigBytes = hexToBytes(msg.sig ?? msg.signature, 64);
    if (!sigBytes) throw new BlindError("InvalidFormat", "sig must be 64-byte hex", msgSeq);

    const writePkHex = this.getMeta("write_pk");
    if (writePkHex === null) throw new BlindError("Unauthorized", "route is not registered", msgSeq);
    const writePk = hexToBytes(writePkHex, 32);
    const routeBytes = hexToBytes(att.routeId, 32);
    const nonceBytes = hexToBytes(att.connNonce, 16);
    if (!writePk || !routeBytes || !nonceBytes) {
      throw new BlindError("InvalidFormat", "invalid connection state", msgSeq);
    }

    const blakeDigest = blake3Hash(data);
    const shaDigest = algo === "blake3" ? undefined : await sha256Hash(data);
    const sigDataHash = algo === "sha256" ? shaDigest! : blakeDigest;
    const sigInput = buildSigInput(
      OP_PUSH,
      routeBytes,
      nonceBytes,
      msgSeq,
      hashBytes,
      offset,
      totalLen,
      sigDataHash,
    );
    let sigOk = await verifyEd25519(writePk, sigBytes, sigInput);
    if (!sigOk && algo === undefined && shaDigest) {
      // When hash_algo is omitted, accept signatures bound to either digest convention.
      const shaSigInput = buildSigInput(
        OP_PUSH,
        routeBytes,
        nonceBytes,
        msgSeq,
        hashBytes,
        offset,
        totalLen,
        shaDigest,
      );
      sigOk = await verifyEd25519(writePk, sigBytes, shaSigInput);
    }
    if (!sigOk) {
      throw new BlindError("Unauthorized", "invalid push signature", msgSeq);
    }
    att.lastSeq = msgSeq;
    this.saveAttachment(ws, att);

    const existing = this.sql
      .exec<{ hash: string }>("SELECT hash FROM blobs WHERE hash = ?", hashHex)
      .toArray();
    if (existing.length > 0) {
      sendJson(ws, {
        type: "ACK",
        msg_seq: msgSeq,
        hash: hashHex,
        eviction_gen: this.evictionGen(),
      });
      return;
    }

    const nowSec = Math.floor(Date.now() / 1000);
    this.evictStaleInflight(nowSec);

    if (offset === 0 && data.length === totalLen) {
      const evictionGen = await this.commitBlob(att.routeId, hashHex, hashBytes, data, algo);
      sendJson(ws, {
        type: "ACK",
        msg_seq: msgSeq,
        hash: hashHex,
        eviction_gen: evictionGen,
      });
      return;
    }

    let slot = this.inflight.get(hashHex);
    if (!slot) {
      if (this.inflight.size >= MAX_INFLIGHT_PER_ROUTE) {
        throw new BlindError("QuotaExceeded", "too many inflight uploads", msgSeq);
      }
      slot = {
        hash: hashHex,
        totalLen,
        received: 0,
        lastActivitySec: nowSec,
        algo,
        chunks: new Map<number, Uint8Array>(),
      };
      this.inflight.set(hashHex, slot);
    } else {
      if (slot.totalLen !== totalLen) {
        throw new BlindError("InvalidFormat", "inflight total_len mismatch", msgSeq);
      }
      if (slot.algo !== algo) {
        throw new BlindError("InvalidFormat", "inflight hash_algo mismatch", msgSeq);
      }
    }

    let overlap = false;
    for (const [oldOffset, oldData] of slot.chunks.entries()) {
      const oldEnd = oldOffset + oldData.length;
      const newEnd = offset + data.length;
      if (offset < oldEnd && newEnd > oldOffset) {
        if (oldOffset === offset && bytesEqual(oldData, data)) {
          overlap = true;
          break;
        }
        throw new BlindError("InvalidFormat", "overlapping chunk", msgSeq);
      }
    }
    if (overlap) {
      slot.lastActivitySec = nowSec;
      sendJson(ws, {
        type: "CHUNK_ACK",
        msg_seq: msgSeq,
        hash: hashHex,
        received: slot.received,
        total_len: totalLen,
      });
      return;
    }

    if (slot.received + data.length > totalLen) {
      throw new BlindError("InvalidFormat", "received exceeds total_len", msgSeq);
    }
    slot.chunks.set(offset, data.slice());
    slot.received += data.length;
    slot.lastActivitySec = nowSec;

    if (slot.received < totalLen) {
      sendJson(ws, {
        type: "CHUNK_ACK",
        msg_seq: msgSeq,
        hash: hashHex,
        received: slot.received,
        total_len: totalLen,
      });
      return;
    }

    const offsets = Array.from(slot.chunks.keys()).sort((a, b) => a - b);
    const assembled = new Uint8Array(totalLen);
    let cursor = 0;
    for (const off of offsets) {
      const chunk = slot.chunks.get(off)!;
      if (off !== cursor) {
        this.inflight.delete(hashHex);
        throw new BlindError("InvalidFormat", "non-contiguous chunks", msgSeq);
      }
      assembled.set(chunk, off);
      cursor += chunk.length;
    }
    this.inflight.delete(hashHex);
    if (cursor !== totalLen) {
      throw new BlindError("InvalidFormat", "incomplete upload", msgSeq);
    }
    const evictionGen = await this.commitBlob(att.routeId, hashHex, hashBytes, assembled, algo);
    sendJson(ws, {
      type: "ACK",
      msg_seq: msgSeq,
      hash: hashHex,
      eviction_gen: evictionGen,
    });
  }

  private evictStaleInflight(nowSec: number): void {
    for (const [hash, slot] of this.inflight.entries()) {
      if (nowSec >= slot.lastActivitySec && nowSec - slot.lastActivitySec >= INFLIGHT_TTL_SECS) {
        this.inflight.delete(hash);
      }
    }
  }

  private async verifyDigest(data: Uint8Array, expected: Uint8Array, algo: HashAlgo): Promise<boolean> {
    if (algo === "sha256") {
      return bytesEqual(await sha256Hash(data), expected);
    }
    if (algo === "blake3") {
      return bytesEqual(blake3Hash(data), expected);
    }
    if (bytesEqual(blake3Hash(data), expected)) return true;
    return bytesEqual(await sha256Hash(data), expected);
  }

  private usedBytes(): number {
    const rows = this.sql
      .exec<{ used: number | null }>("SELECT COALESCE(SUM(size + 64), 0) AS used FROM blobs")
      .toArray();
    const used = rows.length > 0 ? Number(rows[0]!.used ?? 0) : 0;
    return Number.isFinite(used) && used > 0 ? used : 0;
  }

  private blobCount(): number {
    const rows = this.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM blobs").toArray();
    return rows.length > 0 ? Number(rows[0]!.n ?? 0) : 0;
  }

  private async deleteR2Key(key: string): Promise<void> {
    const r2 = this.env.BLIND_R2;
    if (!r2) return;
    try {
      await r2.delete(key);
    } catch {
      // Eviction still drops the SQLite row and advances eviction_gen.
    }
  }

  private async commitBlob(
    routeId: string,
    hashHex: string,
    hashBytes: Uint8Array,
    data: Uint8Array,
    algo: HashAlgo,
  ): Promise<number> {
    if (!(await this.verifyDigest(data, hashBytes, algo))) {
      throw new BlindError("HashMismatch", "blob digest mismatch");
    }
    const size = data.length;
    if (size > MAX_OBJECT) throw new BlindError("TooLarge", "blob exceeds max object size");
    const need = size + BLOB_OVERHEAD;
    if (need > this.quotaBytes) {
      throw new BlindError("QuotaExceeded", "blob exceeds route quota");
    }

    let used = this.usedBytes();
    let count = this.blobCount();
    let evicted = false;
    while (used + need > this.quotaBytes || count >= MAX_BLOBS_PER_ROUTE) {
      const oldest = this.sql
        .exec<EvictRow>(
          "SELECT hash, size, r2_key FROM blobs WHERE pinned = 0 ORDER BY created_at ASC, rowid ASC LIMIT 1",
        )
        .toArray();
      if (oldest.length === 0) {
        throw new BlindError("QuotaExceeded", "quota exhausted by pinned blobs");
      }
      const victim = oldest[0]!;
      if (victim.r2_key) await this.deleteR2Key(victim.r2_key);
      this.sql.exec("DELETE FROM blobs WHERE hash = ?", victim.hash);
      used -= Number(victim.size) + BLOB_OVERHEAD;
      count -= 1;
      evicted = true;
    }
    let gen = this.evictionGen();
    if (evicted) {
      gen = this.bumpEvictionGen();
    }

    if (size > INLINE_LIMIT) {
      const r2 = this.env.BLIND_R2;
      if (!r2) {
        throw new BlindError("QuotaExceeded", "object >64 KiB requires BLIND_R2 binding");
      }
      const key = routeId + "/blobs/" + hashHex;
      await r2.put(key, toArrayBuffer(data));
      try {
        this.sql.exec(
          "INSERT INTO blobs(hash, size, created_at, pinned, r2_key, data) VALUES (?, ?, ?, 0, ?, NULL)",
          hashHex,
          size,
          Date.now(),
          key,
        );
      } catch (err) {
        await this.deleteR2Key(key);
        throw err;
      }
    } else {
      this.sql.exec(
        "INSERT INTO blobs(hash, size, created_at, pinned, r2_key, data) VALUES (?, ?, ?, 0, NULL, ?)",
        hashHex,
        size,
        Date.now(),
        toArrayBuffer(data),
      );
    }
    return gen;
  }

  private async handlePinSet(ws: WebSocket, msg: Record<string, unknown>): Promise<void> {
    const att = this.attachment(ws);
    if (!att) throw new BlindError("InvalidFormat", "missing connection state");
    const msgSeq = parseUint(msg.msg_seq ?? msg.msgSeq, "msg_seq");
    if (msgSeq === 0) throw new BlindError("InvalidFormat", "msg_seq must be >= 1", msgSeq);
    if (msgSeq <= att.lastSeq) throw new BlindError("Replay", "msg_seq replayed", msgSeq);

    const entryRaw = msg.entry;
    if (!entryRaw || typeof entryRaw !== "object" || Array.isArray(entryRaw)) {
      throw new BlindError("InvalidFormat", "entry object required", msgSeq);
    }
    const entry = entryRaw as Record<string, unknown>;
    const kind = parseUint(entry.kind, "entry.kind");
    if (kind > 3) throw new BlindError("InvalidFormat", "pin kind must be 0..3", msgSeq);
    const hashBytes = hexToBytes(entry.hash, 32);
    if (!hashBytes) throw new BlindError("InvalidParam", "pin hash must be 32-byte hex", msgSeq);
    const hashHex = bytesToHex(hashBytes);
    const entrySeq = parseUint(entry.seq, "entry.seq");
    const entrySize = parseUint(entry.size, "entry.size");
    if (entrySize > MAX_OBJECT) throw new BlindError("TooLarge", "pin size too large", msgSeq);
    const sigBytes = hexToBytes(msg.sig ?? msg.signature, 64);
    if (!sigBytes) throw new BlindError("InvalidFormat", "sig must be 64-byte hex", msgSeq);

    const pkMetaKey = kind === 2 || kind === 3 ? "admin_pin_pk" : "write_pk";
    const pkHex = this.getMeta(pkMetaKey);
    if (pkHex === null) throw new BlindError("Unauthorized", "route is not registered", msgSeq);
    const pk = hexToBytes(pkHex, 32);
    const routeBytes = hexToBytes(att.routeId, 32);
    const nonceBytes = hexToBytes(att.connNonce, 16);
    if (!pk || !routeBytes || !nonceBytes) {
      throw new BlindError("InvalidFormat", "invalid connection state", msgSeq);
    }

    const op = OP_PIN_SET + kind;
    const sigInput = buildSigInput(
      op,
      routeBytes,
      nonceBytes,
      msgSeq,
      hashBytes,
      entrySeq,
      0,
      ZERO_DATA_HASH,
    );
    if (!(await verifyEd25519(pk, sigBytes, sigInput))) {
      throw new BlindError("Unauthorized", "invalid pin signature", msgSeq);
    }
    att.lastSeq = msgSeq;
    this.saveAttachment(ws, att);

    const blobRows = this.sql
      .exec<{ size: number }>("SELECT size FROM blobs WHERE hash = ?", hashHex)
      .toArray();
    if (blobRows.length === 0) throw new BlindError("NotFound", "pinned blob not found", msgSeq);
    if (Number(blobRows[0]!.size) !== entrySize) {
      throw new BlindError("InvalidParam", "pin size does not match blob size", msgSeq);
    }

    const existing = this.sql
      .exec<PinRow>("SELECT kind, hash, seq, size FROM pins WHERE kind = ?", kind)
      .toArray();
    if (existing.length > 0) {
      const prev = existing[0]!;
      if (entrySeq < Number(prev.seq)) {
        throw new BlindError("Replay", "pin seq regressed", msgSeq);
      }
      if (entrySeq === Number(prev.seq)) {
        if (prev.hash !== hashHex) {
          throw new BlindError("Replay", "conflicting hash at same pin seq", msgSeq);
        }
        sendJson(ws, {
          type: "ACK",
          msg_seq: msgSeq,
          kind,
          hash: hashHex,
          seq: entrySeq,
          eviction_gen: this.evictionGen(),
        });
        return;
      }
      this.sql.exec(
        "UPDATE pins SET hash = ?, seq = ?, size = ? WHERE kind = ?",
        hashHex,
        entrySeq,
        entrySize,
        kind,
      );
    } else {
      if (this.pinCount() >= MAX_PINS) {
        throw new BlindError("QuotaExceeded", "pin slots exhausted", msgSeq);
      }
      this.sql.exec(
        "INSERT INTO pins(kind, hash, seq, size) VALUES (?, ?, ?, ?)",
        kind,
        hashHex,
        entrySeq,
        entrySize,
      );
    }

    this.sql.exec(
      "UPDATE blobs SET pinned = 0 WHERE pinned = 1 AND hash NOT IN (SELECT hash FROM pins)",
    );
    this.sql.exec("UPDATE blobs SET pinned = 1 WHERE hash = ?", hashHex);

    sendJson(ws, {
      type: "ACK",
      msg_seq: msgSeq,
      kind,
      hash: hashHex,
      seq: entrySeq,
      eviction_gen: this.evictionGen(),
    });
  }

  private pinCount(): number {
    const rows = this.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM pins").toArray();
    return rows.length > 0 ? Number(rows[0]!.n ?? 0) : 0;
  }

  private handlePinList(ws: WebSocket): void {
    const pins = this.sql
      .exec<PinRow>("SELECT kind, hash, seq, size FROM pins ORDER BY kind ASC")
      .toArray()
      .map((row) => ({
        kind: Number(row.kind),
        hash: String(row.hash),
        seq: Number(row.seq),
        size: Number(row.size),
      }));
    sendJson(ws, { type: "PIN_LIST_RESP", pins });
  }

  private handleHave(ws: WebSocket): void {
    const hashes = this.sql
      .exec<{ hash: string }>("SELECT hash FROM blobs ORDER BY hash ASC")
      .toArray()
      .map((row) => String(row.hash));
    sendJson(ws, { type: "HAVE", hashes });
  }

  private async handleFetch(ws: WebSocket, msg: Record<string, unknown>): Promise<void> {
    const hashBytes = hexToBytes(msg.hash, 32);
    if (!hashBytes) throw new BlindError("InvalidParam", "hash must be 32-byte hex");
    const hashHex = bytesToHex(hashBytes);
    const offset = parseUint(msg.offset ?? 0, "offset");
    const len = parseUint(msg.len ?? msg.length, "len");
    if (len === 0) throw new BlindError("InvalidParam", "len must be > 0");
    if (offset > MAX_OBJECT || len > MAX_CHUNK || len > MAX_OBJECT - offset) {
      throw new BlindError("TooLarge", "fetch range invalid");
    }
    const rows = this.sql
      .exec<BlobRow>(
        "SELECT hash, size, created_at, pinned, r2_key, data FROM blobs WHERE hash = ?",
        hashHex,
      )
      .toArray();
    if (rows.length === 0) throw new BlindError("NotFound", "blob not found");
    const row = rows[0]!;
    const totalLen = Number(row.size);
    if (offset > totalLen) throw new BlindError("InvalidParam", "offset past end of blob");

    let content: Uint8Array;
    if (row.r2_key) {
      const r2 = this.env.BLIND_R2;
      if (!r2) throw new BlindError("NotFound", "R2 binding missing");
      const obj = await r2.get(String(row.r2_key));
      if (!obj) throw new BlindError("NotFound", "offloaded blob missing");
      content = new Uint8Array(await obj.arrayBuffer());
    } else if (row.data !== null && row.data !== undefined) {
      content = toBytes(row.data);
    } else {
      throw new BlindError("NotFound", "blob data missing");
    }
    if (content.length !== totalLen) {
      throw new BlindError("NotFound", "blob length mismatch");
    }
    const take = Math.min(len, totalLen - offset);
    const slice = content.subarray(offset, offset + take);
    sendJson(ws, {
      type: "FETCH_RESP",
      hash: hashHex,
      offset,
      total_len: totalLen,
      len: take,
      data: bytesToBase64(slice),
    });
  }

  private attachment(ws: WebSocket): BlindAttachment | null {
    try {
      const value = (ws as BlindSocket).deserializeAttachment() as Partial<BlindAttachment> | null;
      if (!value) return null;
      const routeId = validateRouteId(value.routeId);
      const nonce = hexToBytes(value.connNonce, 16);
      if (!routeId || !nonce) return null;
      return {
        routeId,
        connNonce: bytesToHex(nonce),
        lastSeq: typeof value.lastSeq === "number" && Number.isSafeInteger(value.lastSeq) && value.lastSeq >= 0
          ? value.lastSeq
          : 0,
      };
    } catch {
      return null;
    }
  }

  private saveAttachment(ws: WebSocket, att: BlindAttachment): void {
    try {
      (ws as BlindSocket).serializeAttachment(att);
    } catch {
      // Socket already closed.
    }
  }

  private liveSockets(): WebSocket[] {
    return this.state.getWebSockets().filter((ws) => ws.readyState === 1);
  }

  private allow(ws: WebSocket): boolean {
    const now = Date.now();
    let bucket = this.buckets.get(ws);
    if (!bucket) {
      bucket = { tokens: RL_BURST, lastMs: now };
      this.buckets.set(ws, bucket);
    }
    const dt = Math.max(0, now - bucket.lastMs) / 1000;
    bucket.tokens = Math.min(RL_BURST, bucket.tokens + dt * RL_RATE_PER_SEC);
    bucket.lastMs = now;
    if (bucket.tokens < 1) return false;
    bucket.tokens -= 1;
    return true;
  }
}

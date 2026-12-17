/// Opt-in Blind Node Durable Object with WebSocket Hibernation, SQLite metadata,
/// and an optional R2 bucket for objects larger than 64 KiB.
/// Stores ONLY opaque BLAKE3-verified ciphertext blobs and public verifying keys
/// (`write_pk`, `admin_pin_pk`); zero vault secrets and zero plaintext are persisted.

import { blake3Hash } from "./blake3";
import {
  BlindError,
  BlindStore,
  DEFAULT_QUOTA_BYTES,
  MAX_CHUNK,
  MAX_OBJECT,
  OP_PIN_SET,
  OP_PUSH,
  ZERO_DATA_HASH,
  buildRegisterPopInput,
  buildSigInput,
} from "./blind_store";
import {
  MAX_SAFE_BIGINT,
  WS_CLOSE_NORMAL,
  WS_CLOSE_TOO_BIG,
  WS_MAX_FRAME_PAYLOAD,
  allowToken,
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  closeQuiet,
  createWebSocketPair,
  formatU64,
  hexToBytes,
  parseJsonBigInt,
  parseU64,
  randomHex,
  sendJson,
  sendThrottleClose,
  toBytes,
  upgradeResponse,
  utf8Exceeds,
  validateRouteId,
  verifyEd25519,
  type BlindEnv,
  type BlindStateLike,
  type HibernatingSocket,
  type TokenBucket,
} from "./shared";

export {
  BLOB_OVERHEAD,
  DEFAULT_QUOTA_BYTES,
  INFLIGHT_TTL_SECS,
  INLINE_LIMIT,
  MAX_BLOBS_PER_ROUTE,
  MAX_CHUNK,
  MAX_CHUNKS_PER_UPLOAD,
  MAX_INFLIGHT_PER_ROUTE,
  MAX_OBJECT,
  MAX_PINS,
  buildRegisterPopInput,
  buildSigInput,
  checkSortedChunkOverlap,
  type ChunkSpan,
} from "./blind_store";

const RL_BURST = 120;
const RL_RATE_PER_SEC = 60;
const MAX_BLIND_CONNECTIONS = 16;

interface BlindAttachment {
  routeId: string;
  connNonce: string;
  lastSeq: string;
}

function routeIdFromPath(pathname: string): string | null {
  const match = /^\/blind\/([0-9a-f]{64})$/.exec(pathname);
  return match ? match[1]! : null;
}

function requireU64(value: unknown, name: string, msgSeq?: bigint): bigint {
  const parsed = parseU64(value);
  if (parsed === null) {
    throw new BlindError("InvalidParam", `${name} must be an unsigned 64-bit integer`, msgSeq);
  }
  return parsed;
}

function requireBlake3Algo(value: unknown, msgSeq?: bigint): void {
  if (value === undefined || value === null || value === "" || value === "blake3") return;
  throw new BlindError("InvalidParam", "only blake3 hash algorithm is supported", msgSeq);
}

export class BlindRouteDO {
  private readonly state: BlindStateLike;
  private readonly store: BlindStore;
  private readonly buckets = new Map<WebSocket, TokenBucket>();
  private queue: Promise<void> = Promise.resolve();

  constructor(state: BlindStateLike, env: BlindEnv) {
    this.state = state;
    const configured = env.BLIND_QUOTA_BYTES !== undefined ? parseU64(env.BLIND_QUOTA_BYTES) : null;
    const quotaBytes =
      configured !== null && configured > 0n && configured <= MAX_SAFE_BIGINT
        ? Number(configured)
        : DEFAULT_QUOTA_BYTES;
    this.store = new BlindStore(state.storage, env, quotaBytes);
  }

  async fetch(request: Request): Promise<Response> {
    const routeId = routeIdFromPath(new URL(request.url).pathname);
    if (!routeId) return new Response("invalid route id", { status: 400 });
    const upgrade = request.headers.get("Upgrade");
    if (!upgrade || upgrade.toLowerCase() !== "websocket") {
      return new Response("expected websocket upgrade", { status: 426 });
    }
    const storedRoute = this.store.getMeta("route_id");
    if (storedRoute !== null && storedRoute !== routeId) {
      return new Response("route mismatch", { status: 409 });
    }

    if (this.liveSockets().length >= MAX_BLIND_CONNECTIONS) {
      const [client, server] = createWebSocketPair();
      this.state.acceptWebSocket(server);
      sendThrottleClose(server, 1000, "too many connections");
      return upgradeResponse(client);
    }

    const [client, server] = createWebSocketPair();
    this.state.acceptWebSocket(server);
    const attachment: BlindAttachment = { routeId, connNonce: randomHex(16), lastSeq: "0" };
    (server as HibernatingSocket).serializeAttachment(attachment);
    sendJson(server, {
      type: "WELCOME",
      version: 1,
      role: "blind",
      route_id: routeId,
      conn_nonce: attachment.connNonce,
      eviction_gen: formatU64(this.store.evictionGen()),
    });
    return upgradeResponse(client);
  }

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    if (typeof message !== "string") {
      if (toBytes(message).byteLength > WS_MAX_FRAME_PAYLOAD) {
        closeQuiet(ws, WS_CLOSE_TOO_BIG, "message too large");
        return;
      }
      sendJson(ws, { type: "ERROR", code: "InvalidFormat", message: "blind node expects JSON text frames" });
      return;
    }
    if (utf8Exceeds(message, WS_MAX_FRAME_PAYLOAD)) {
      closeQuiet(ws, WS_CLOSE_TOO_BIG, "message too large");
      return;
    }
    if (!allowToken(this.buckets, ws, RL_BURST, RL_RATE_PER_SEC)) {
      sendThrottleClose(ws, 1000, "rate limited");
      return;
    }
    const run = this.queue.then(() => this.dispatch(ws, message));
    this.queue = run.catch(() => {});
    await run;
  }

  webSocketClose(ws: WebSocket, code: number, reason: string, _wasClean: boolean): void {
    this.buckets.delete(ws);
    closeQuiet(ws, code || WS_CLOSE_NORMAL, reason || "closed");
  }

  webSocketError(ws: WebSocket, _error: unknown): void {
    this.buckets.delete(ws);
    closeQuiet(ws, 1011, "blind node error");
  }

  private async dispatch(ws: WebSocket, raw: string): Promise<void> {
    let parsed: unknown;
    try {
      parsed = parseJsonBigInt(raw);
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
          msg_seq: err.msgSeq !== undefined ? formatU64(err.msgSeq) : undefined,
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
    const type = (typeof msg.type === "string" ? msg.type : typeof msg.t === "string" ? msg.t : "").toUpperCase();
    if (type === "PING") {
      sendJson(ws, { type: "PONG", nonce: msg.nonce ?? msg.id ?? null });
    } else if (type === "PONG") {
      return;
    } else if (type === "HELLO") {
      this.handleHello(ws, msg);
    } else if (type === "REGISTER") {
      await this.handleRegister(ws, msg);
    } else if (type === "PUSH" || type === "PUSH_CHUNK") {
      await this.handlePush(ws, msg);
    } else if (type === "PIN_SET") {
      await this.handlePinSet(ws, msg);
    } else if (type === "PIN_LIST" || type === "PIN_LIST_REQ") {
      this.handlePinList(ws);
    } else if (type === "HAVE") {
      this.handleHave(ws);
    } else if (type === "FETCH" || type === "FETCH_REQ") {
      await this.handleFetch(ws, msg);
    } else {
      throw new BlindError("InvalidFormat", "unknown message type");
    }
  }

  private requireAttachment(ws: WebSocket): BlindAttachment {
    const att = this.attachment(ws);
    if (!att) throw new BlindError("InvalidFormat", "missing connection state");
    return att;
  }

  private handleHello(ws: WebSocket, msg: Record<string, unknown>): void {
    const att = this.requireAttachment(ws);
    if (msg.route_id !== undefined || msg.routeId !== undefined) {
      const rid = validateRouteId(msg.route_id ?? msg.routeId);
      if (!rid || rid !== att.routeId) throw new BlindError("InvalidParam", "route mismatch");
    }
    // Never overwrite the server's CSPRNG connNonce or reset lastSeq on client HELLO.
    sendJson(ws, {
      type: "HELLO",
      version: 1,
      role: "blind",
      route_id: att.routeId,
      conn_nonce: att.connNonce,
      eviction_gen: formatU64(this.store.evictionGen()),
    });
  }

  private async handleRegister(ws: WebSocket, msg: Record<string, unknown>): Promise<void> {
    const att = this.requireAttachment(ws);
    if (msg.route_id !== undefined || msg.routeId !== undefined) {
      const rid = validateRouteId(msg.route_id ?? msg.routeId);
      if (!rid || rid !== att.routeId) throw new BlindError("InvalidParam", "route mismatch");
    }
    const writePk = hexToBytes(msg.write_pk ?? msg.writePk, 32);
    const adminPinPk = hexToBytes(msg.admin_pin_pk ?? msg.adminPinPk, 32);
    if (!writePk || !adminPinPk) {
      throw new BlindError("InvalidParam", "write_pk and admin_pin_pk must be 32-byte hex");
    }
    const sigBytes = hexToBytes(msg.sig ?? msg.signature, 64);
    if (!sigBytes) throw new BlindError("Unauthorized", "sig must be 64-byte hex");
    const routeBytes = hexToBytes(att.routeId, 32);
    const nonceBytes = hexToBytes(att.connNonce, 16);
    if (!routeBytes || !nonceBytes) throw new BlindError("InvalidFormat", "invalid connection state");

    const pop = buildRegisterPopInput(nonceBytes, routeBytes, writePk, adminPinPk);
    if (!(await verifyEd25519(writePk, sigBytes, pop))) {
      throw new BlindError("Unauthorized", "invalid register signature");
    }

    this.store.registerRoute(att.routeId, bytesToHex(writePk), bytesToHex(adminPinPk));
    sendJson(ws, {
      type: "REGISTERED",
      route_id: att.routeId,
      eviction_gen: formatU64(this.store.evictionGen()),
    });
  }

  private checkMonotonicSeq(att: BlindAttachment, msgSeq: bigint): void {
    if (msgSeq === 0n) throw new BlindError("InvalidFormat", "msg_seq must be >= 1", msgSeq);
    if (msgSeq <= (parseU64(att.lastSeq) ?? 0n)) {
      throw new BlindError("Replay", "msg_seq replayed", msgSeq);
    }
  }

  private async verifyWriteSig(
    ws: WebSocket,
    att: BlindAttachment,
    msgSeq: bigint,
    pkMetaKey: "write_pk" | "admin_pin_pk",
    op: number,
    hashBytes: Uint8Array,
    extraU64: bigint,
    totalLen: bigint,
    dataHash: Uint8Array,
    sigRaw: unknown,
  ): Promise<void> {
    this.checkMonotonicSeq(att, msgSeq);
    const sigBytes = hexToBytes(sigRaw, 64);
    if (!sigBytes) throw new BlindError("InvalidFormat", "sig must be 64-byte hex", msgSeq);
    const pkHex = this.store.getMeta(pkMetaKey);
    if (pkHex === null) throw new BlindError("Unauthorized", "route is not registered", msgSeq);
    const pk = hexToBytes(pkHex, 32);
    const routeBytes = hexToBytes(att.routeId, 32);
    const nonceBytes = hexToBytes(att.connNonce, 16);
    if (!pk || !routeBytes || !nonceBytes) {
      throw new BlindError("InvalidFormat", "invalid connection state", msgSeq);
    }
    const sigInput = buildSigInput(op, routeBytes, nonceBytes, msgSeq, hashBytes, extraU64, totalLen, dataHash);
    if (!(await verifyEd25519(pk, sigBytes, sigInput))) {
      throw new BlindError("Unauthorized", "invalid signature", msgSeq);
    }
    att.lastSeq = msgSeq.toString();
    this.saveAttachment(ws, att);
  }

  private async handlePush(ws: WebSocket, msg: Record<string, unknown>): Promise<void> {
    const att = this.requireAttachment(ws);
    const msgSeq = requireU64(msg.msg_seq ?? msg.msgSeq, "msg_seq");
    this.checkMonotonicSeq(att, msgSeq);

    const hashBytes = hexToBytes(msg.hash, 32);
    if (!hashBytes) throw new BlindError("InvalidParam", "hash must be 32-byte hex", msgSeq);
    const hashHex = bytesToHex(hashBytes);
    const offsetU64 = requireU64(msg.offset ?? 0n, "offset", msgSeq);
    const totalU64 = requireU64(msg.total_len ?? msg.totalLen ?? msg.total, "total_len", msgSeq);
    if (totalU64 > BigInt(MAX_OBJECT) || totalU64 > BigInt(this.store.quotaBytes)) {
      throw new BlindError("TooLarge", "object exceeds maximum size", msgSeq);
    }
    if (offsetU64 > totalU64) throw new BlindError("InvalidFormat", "offset past total_len", msgSeq);
    const offset = Number(offsetU64);
    const totalLen = Number(totalU64);

    const data = base64ToBytes(msg.data);
    if (!data) throw new BlindError("InvalidFormat", "data must be base64", msgSeq);
    if (data.length > MAX_CHUNK) throw new BlindError("TooLarge", "chunk exceeds MAX_CHUNK", msgSeq);
    if (data.length > totalLen - offset) {
      throw new BlindError("InvalidFormat", "chunk extends past total_len", msgSeq);
    }
    if (totalLen > 0 && data.length === 0) {
      throw new BlindError("InvalidFormat", "chunk data is empty", msgSeq);
    }
    requireBlake3Algo(msg.hash_algo ?? msg.hashAlgo ?? msg.algo, msgSeq);

    await this.verifyWriteSig(
      ws, att, msgSeq, "write_pk", OP_PUSH, hashBytes, offsetU64, totalU64, blake3Hash(data), msg.sig ?? msg.signature,
    );

    if (this.store.hasBlob(hashHex)) {
      sendJson(ws, { type: "ACK", msg_seq: formatU64(msgSeq), hash: hashHex, eviction_gen: formatU64(this.store.evictionGen()) });
      return;
    }

    const nowSec = Math.floor(Date.now() / 1000);
    this.store.evictStaleInflight(nowSec);

    if (offset === 0 && data.length === totalLen) {
      const gen = await this.store.commitBlob(att.routeId, hashHex, hashBytes, data, msgSeq);
      sendJson(ws, { type: "ACK", msg_seq: formatU64(msgSeq), hash: hashHex, eviction_gen: formatU64(gen) });
      return;
    }

    const staged = await this.store.stageChunk(hashHex, offset, totalLen, data, nowSec, msgSeq);
    if (!staged.complete) {
      sendJson(ws, { type: "CHUNK_ACK", msg_seq: formatU64(msgSeq), hash: hashHex, received: staged.received, total_len: totalLen });
      return;
    }
    const gen = await this.store.commitBlob(att.routeId, hashHex, hashBytes, staged.assembled!, msgSeq);
    sendJson(ws, { type: "ACK", msg_seq: formatU64(msgSeq), hash: hashHex, eviction_gen: formatU64(gen) });
  }

  private async handlePinSet(ws: WebSocket, msg: Record<string, unknown>): Promise<void> {
    const att = this.requireAttachment(ws);
    const msgSeq = requireU64(msg.msg_seq ?? msg.msgSeq, "msg_seq");
    this.checkMonotonicSeq(att, msgSeq);

    const entryRaw = msg.entry;
    if (!entryRaw || typeof entryRaw !== "object" || Array.isArray(entryRaw)) {
      throw new BlindError("InvalidFormat", "entry object required", msgSeq);
    }
    const entry = entryRaw as Record<string, unknown>;
    const kindU64 = requireU64(entry.kind, "entry.kind", msgSeq);
    if (kindU64 > 3n) throw new BlindError("InvalidFormat", "pin kind must be 0..3", msgSeq);
    const kind = Number(kindU64);
    const hashBytes = hexToBytes(entry.hash, 32);
    if (!hashBytes) throw new BlindError("InvalidParam", "pin hash must be 32-byte hex", msgSeq);
    const hashHex = bytesToHex(hashBytes);
    const entrySeq = requireU64(entry.seq, "entry.seq", msgSeq);
    const entrySizeU64 = requireU64(entry.size, "entry.size", msgSeq);
    if (entrySizeU64 > BigInt(MAX_OBJECT)) throw new BlindError("TooLarge", "pin size too large", msgSeq);

    const pkMetaKey = kind === 2 || kind === 3 ? "admin_pin_pk" : "write_pk";
    await this.verifyWriteSig(
      ws, att, msgSeq, pkMetaKey, OP_PIN_SET + kind, hashBytes, entrySeq, 0n, ZERO_DATA_HASH, msg.sig ?? msg.signature,
    );

    this.store.setPin(kind, hashHex, entrySeq, Number(entrySizeU64), msgSeq);
    sendJson(ws, {
      type: "ACK",
      msg_seq: formatU64(msgSeq),
      kind,
      hash: hashHex,
      seq: formatU64(entrySeq),
      eviction_gen: formatU64(this.store.evictionGen()),
    });
  }

  private handlePinList(ws: WebSocket): void {
    const pins = this.store.listPins().map((row) => ({
      kind: Number(row.kind),
      hash: String(row.hash),
      seq: formatU64(parseU64(row.seq) ?? 0n),
      size: Number(row.size),
    }));
    sendJson(ws, { type: "PIN_LIST_RESP", pins });
  }

  private handleHave(ws: WebSocket): void {
    sendJson(ws, { type: "HAVE", hashes: this.store.listHashes() });
  }

  private async handleFetch(ws: WebSocket, msg: Record<string, unknown>): Promise<void> {
    const hashBytes = hexToBytes(msg.hash, 32);
    if (!hashBytes) throw new BlindError("InvalidParam", "hash must be 32-byte hex");
    const hashHex = bytesToHex(hashBytes);
    const offsetU64 = requireU64(msg.offset ?? 0n, "offset");
    const lenU64 = requireU64(msg.len ?? msg.length, "len");
    if (lenU64 === 0n) throw new BlindError("InvalidParam", "len must be > 0");
    if (offsetU64 > BigInt(MAX_OBJECT) || lenU64 > BigInt(MAX_CHUNK) || lenU64 > BigInt(MAX_OBJECT) - offsetU64) {
      throw new BlindError("TooLarge", "fetch range invalid");
    }
    const offset = Number(offsetU64);
    const len = Number(lenU64);

    const row = this.store.getBlobRow(hashHex);
    if (!row) throw new BlindError("NotFound", "blob not found");
    const totalLen = Number(row.size);
    if (offset > totalLen) throw new BlindError("InvalidParam", "offset past end of blob");

    const content = await this.store.readBlobBytes(row);
    if (content.length !== totalLen) throw new BlindError("NotFound", "blob length mismatch");

    const take = Math.min(len, totalLen - offset);
    sendJson(ws, {
      type: "FETCH_RESP",
      hash: hashHex,
      offset,
      total_len: totalLen,
      len: take,
      data: bytesToBase64(content.subarray(offset, offset + take)),
    });
  }

  private attachment(ws: WebSocket): BlindAttachment | null {
    try {
      const value = (ws as HibernatingSocket).deserializeAttachment() as Partial<BlindAttachment> | null;
      if (!value) return null;
      const routeId = validateRouteId(value.routeId);
      const nonce = hexToBytes(value.connNonce, 16);
      if (!routeId || !nonce) return null;
      return { routeId, connNonce: bytesToHex(nonce), lastSeq: (parseU64(value.lastSeq) ?? 0n).toString() };
    } catch {
      return null;
    }
  }

  private saveAttachment(ws: WebSocket, att: BlindAttachment): void {
    try {
      (ws as HibernatingSocket).serializeAttachment(att);
    } catch {
      // Socket already closed.
    }
  }

  private liveSockets(): WebSocket[] {
    return this.state.getWebSockets().filter((ws) => ws.readyState === 1);
  }
}

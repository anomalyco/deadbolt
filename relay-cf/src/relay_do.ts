/// Stateless-at-rest WebSocket signaling and single-destination fallback relay.
/// Zero vault ciphertext is persisted to SQLite or R2; all peer state lives in
/// WebSocket attachments / hibernatable in-memory tables only.

declare const WebSocketPair: { new (): [WebSocket, WebSocket] };

interface RelaySocket extends WebSocket {
  serializeAttachment(value: unknown): void;
  deserializeAttachment(): unknown | null;
}

interface RelayState {
  acceptWebSocket(ws: WebSocket): void;
  getWebSockets(): WebSocket[];
}

interface RelayAttachment {
  id: string;
  joinedAt: number;
}

const MAX_PEERS_PER_ROUTE = 8;
const MAX_FWD_PAYLOAD_BYTES = 65536;
const THROTTLE_PREFIX = 0x54;
const WS_CLOSE_THROTTLE = 4029;
const WS_CLOSE_TOO_BIG = 1009;
const BIN_PING = 0x01;
const BIN_PONG = 0x02;
const BIN_FWD = 0x03;
const RL_BURST = 120;
const RL_RATE_PER_SEC = 60;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function randomHex(bytes: number): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  let out = "";
  for (let i = 0; i < buf.length; i += 1) {
    out += buf[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

function toBytes(value: ArrayBuffer | ArrayBufferView): Uint8Array {
  if (value instanceof Uint8Array) return value;
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  return new Uint8Array(value);
}

function sendJson(ws: WebSocket, value: unknown): void {
  try {
    ws.send(JSON.stringify(value));
  } catch {
    // Socket already closed; cleanup happens in webSocketClose.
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
    // Throttle frame is best effort before closing.
  }
  try {
    ws.close(WS_CLOSE_THROTTLE, "THROTTLE");
  } catch {
    // Already closed.
  }
}

interface ParsedFwd {
  kind: "FWD";
  dst: string;
  payload: unknown;
  binary: boolean;
}

interface ParsedPing {
  kind: "PING";
  nonce: unknown;
}

interface ParsedPong {
  kind: "PONG";
}

interface ParsedInvalid {
  kind: "INVALID";
}

interface ParsedBinaryFwd {
  kind: "BIN_FWD";
  dst: string;
  payload: Uint8Array;
}

type ParsedMessage =
  | ParsedFwd
  | ParsedPing
  | ParsedPong
  | ParsedInvalid
  | ParsedBinaryFwd;

export class RelayRoomDO {
  private readonly state: RelayState;
  private readonly buckets = new Map<WebSocket, { tokens: number; lastMs: number }>();

  constructor(state: RelayState, _env: unknown) {
    this.state = state;
  }

  async fetch(request: Request): Promise<Response> {
    const upgrade = request.headers.get("Upgrade");
    if (!upgrade || upgrade.toLowerCase() !== "websocket") {
      return new Response("expected websocket upgrade", { status: 426 });
    }

    const live = this.livePeers();
    if (live.length >= MAX_PEERS_PER_ROUTE) {
      const pair = new WebSocketPair();
      const client = pair[0];
      const server = pair[1] as RelaySocket;
      this.state.acceptWebSocket(server);
      const rejected: RelayAttachment = { id: randomHex(8), joinedAt: Date.now() };
      server.serializeAttachment(rejected);
      sendThrottleClose(server, 1000, "route full");
      return new Response(null, { status: 101, webSocket: client } as unknown as ResponseInit);
    }

    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1] as RelaySocket;
    this.state.acceptWebSocket(server);

    const id = randomHex(8);
    const attachment: RelayAttachment = { id, joinedAt: Date.now() };
    server.serializeAttachment(attachment);

    const peers = this.peerIds();
    sendJson(server, { type: "HELLO", peer_id: id, peerId: id, peers });
    this.broadcastPeers(server);

    return new Response(null, { status: 101, webSocket: client } as unknown as ResponseInit);
  }

  webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): void {
    if (!this.allow(ws)) {
      sendThrottleClose(ws, 1000, "rate limited");
      return;
    }

    const raw = typeof message === "string" ? message : toBytes(message);
    if (typeof raw !== "string" && raw.byteLength > MAX_FWD_PAYLOAD_BYTES + 64) {
      try {
        ws.close(WS_CLOSE_TOO_BIG, "message too large");
      } catch {
        // Ignore.
      }
      return;
    }

    const parsed = typeof raw === "string" ? parseTextMessage(raw) : parseBinaryMessage(raw);
    const src = this.attachment(ws);
    if (!src) return;

    if (parsed.kind === "PING") {
      sendJson(ws, { type: "PONG", nonce: parsed.nonce });
      return;
    }
    if (parsed.kind === "PONG" || parsed.kind === "INVALID") return;

    if (parsed.kind === "FWD") {
      if (!parsed.dst || parsed.dst === src.id) return;
      const dst = this.findPeer(parsed.dst);
      if (!dst) return;
      if (parsed.binary) {
        const srcBytes = textEncoder.encode(src.id);
        if (srcBytes.length > 0xffff) return;
        const payload = parsed.payload as Uint8Array;
        const out = new Uint8Array(3 + srcBytes.length + payload.length);
        out[0] = BIN_FWD;
        out[1] = (srcBytes.length >>> 8) & 0xff;
        out[2] = srcBytes.length & 0xff;
        out.set(srcBytes, 3);
        out.set(payload, 3 + srcBytes.length);
        try {
          dst.send(out);
        } catch {
          // Destination disappeared concurrently.
        }
        return;
      }
      const payloadSize = textEncoder.encode(JSON.stringify(parsed.payload ?? null)).byteLength;
      if (payloadSize > MAX_FWD_PAYLOAD_BYTES) return;
      // Strictly unicast to the named destination; never broadcast FWD frames.
      sendJson(dst, { type: "FWD", src: src.id, src_peer_id: src.id, payload: parsed.payload });
      return;
    }

    if (parsed.kind === "BIN_FWD") {
      if (!parsed.dst || parsed.dst === src.id) return;
      if (parsed.payload.byteLength > MAX_FWD_PAYLOAD_BYTES) return;
      const dst = this.findPeer(parsed.dst);
      if (!dst) return;
      const srcBytes = textEncoder.encode(src.id);
      const out = new Uint8Array(3 + srcBytes.length + parsed.payload.length);
      out[0] = BIN_FWD;
      out[1] = (srcBytes.length >>> 8) & 0xff;
      out[2] = srcBytes.length & 0xff;
      out.set(srcBytes, 3);
      out.set(parsed.payload, 3 + srcBytes.length);
      try {
        dst.send(out);
      } catch {
        // Destination disappeared concurrently.
      }
    }
  }

  webSocketClose(ws: WebSocket, code: number, reason: string, _wasClean: boolean): void {
    this.buckets.delete(ws);
    let hasAttachment = false;
    try {
      hasAttachment = this.attachment(ws) !== null;
    } catch {
      hasAttachment = false;
    }
    if (hasAttachment) {
      this.broadcastPeers(ws);
    }
    try {
      ws.close(code || 1000, reason || "closed");
    } catch {
      // Already closed.
    }
  }

  webSocketError(ws: WebSocket, _error: unknown): void {
    this.buckets.delete(ws);
    try {
      ws.close(1011, "relay error");
    } catch {
      // Already closed.
    }
    this.broadcastPeers(ws);
  }

  private attachment(ws: WebSocket): RelayAttachment | null {
    try {
      const value = (ws as RelaySocket).deserializeAttachment() as Partial<RelayAttachment> | null;
      if (!value || typeof value.id !== "string") return null;
      return {
        id: value.id,
        joinedAt: typeof value.joinedAt === "number" ? value.joinedAt : 0,
      };
    } catch {
      return null;
    }
  }

  private livePeers(): Array<{ ws: WebSocket; id: string }> {
    const out: Array<{ ws: WebSocket; id: string }> = [];
    for (const raw of this.state.getWebSockets()) {
      if (raw.readyState !== 1) continue;
      const att = this.attachment(raw);
      if (!att) continue;
      out.push({ ws: raw, id: att.id });
    }
    return out;
  }

  private peerIds(exclude?: WebSocket): string[] {
    const out: string[] = [];
    for (const peer of this.livePeers()) {
      if (exclude && peer.ws === exclude) continue;
      out.push(peer.id);
    }
    return out;
  }

  private findPeer(dst: string): WebSocket | null {
    for (const peer of this.livePeers()) {
      if (peer.id === dst) return peer.ws;
    }
    return null;
  }

  private broadcastPeers(exclude?: WebSocket): void {
    const peers = this.peerIds(exclude);
    for (const peer of this.livePeers()) {
      if (exclude && peer.ws === exclude) continue;
      sendJson(peer.ws, { type: "PEERS", peers });
    }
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

function parseTextMessage(text: string): ParsedMessage {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return { kind: "INVALID" };
  }

  if (Array.isArray(value)) {
    const head = value[0];
    if (typeof head !== "string") return { kind: "INVALID" };
    const tag = head.toUpperCase();
    if (tag === "FWD") {
      if (value.length < 3 || typeof value[1] !== "string") return { kind: "INVALID" };
      return { kind: "FWD", dst: value[1], payload: value[2], binary: false };
    }
    if (tag === "PING") return { kind: "PING", nonce: value[1] ?? null };
    if (tag === "PONG") return { kind: "PONG" };
    if (value.length === 2 && isPeerId(head)) {
      return { kind: "FWD", dst: head, payload: value[1], binary: false };
    }
    return { kind: "INVALID" };
  }

  if (!value || typeof value !== "object") return { kind: "INVALID" };
  const obj = value as Record<string, unknown>;
  const typeRaw = typeof obj.type === "string" ? obj.type : typeof obj.t === "string" ? obj.t : "";
  const type = typeRaw.toUpperCase();
  if (type === "PING") {
    return { kind: "PING", nonce: obj.nonce ?? obj.id ?? obj.ts ?? null };
  }
  if (type === "PONG") return { kind: "PONG" };
  if (type === "FWD") {
    const dst = obj.dst_peer_id ?? obj.dst ?? obj.to ?? obj.peer;
    if (typeof dst !== "string" || dst.length === 0) return { kind: "INVALID" };
    return { kind: "FWD", dst, payload: obj.payload ?? obj.data ?? null, binary: false };
  }
  return { kind: "INVALID" };
}

function parseBinaryMessage(bytes: Uint8Array): ParsedMessage {
  if (bytes.length === 0) return { kind: "INVALID" };
  const tag = bytes[0];
  if (tag === BIN_PING) {
    return { kind: "PING", nonce: Array.from(bytes.subarray(1)) };
  }
  if (tag === BIN_PONG) return { kind: "PONG" };
  if (tag === BIN_FWD) {
    if (bytes.length < 3) return { kind: "INVALID" };
    const len = (bytes[1]! << 8) | bytes[2]!;
    if (len === 0 || 3 + len > bytes.length) return { kind: "INVALID" };
    const dst = textDecoder.decode(bytes.subarray(3, 3 + len));
    if (!isPeerId(dst)) return { kind: "INVALID" };
    return { kind: "BIN_FWD", dst, payload: bytes.slice(3 + len) };
  }
  return { kind: "INVALID" };
}

function isPeerId(value: string): boolean {
  return /^[0-9a-f]{8,64}$/.test(value);
}

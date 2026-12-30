import { Database } from "bun:sqlite";
import { beforeAll, describe, expect, test } from "bun:test";
import { blake3Hash } from "./blake3";
import {
  BlindRouteDO,
  buildRegisterPopInput,
  buildSigInput,
  checkSortedChunkOverlap,
} from "./blind_do";
import worker, { BlindRouteDO as ExportedBlind, RelayRoomDO as ExportedRelay, SendDO as ExportedSend, resetSendRateLimiters } from "./index";
import { MAX_SEND_BODY_BYTES, SendDO, readBoundedBody } from "./send_do";
import { RELAY_FWD_HDR_LEN, RELAY_REG_LEN, RelayRoomDO } from "./relay_do";
import {
  TAG_RELAY_FWD,
  TAG_RELAY_PEERS,
  TAG_RELAY_REG,
  U64_MAX,
  WS_CLOSE_POLICY,
  WS_CLOSE_THROTTLE,
  WS_CLOSE_TOO_BIG,
  WS_MAX_FRAME_PAYLOAD,
  WS_THROTTLE_PREFIX,
  bytesToBase64,
  bytesToHex,
  encodeThrottle,
  hexToBytes,
  parseJsonBigInt,
  parseU64,
  readU32LE,
  textDecoder,
  textEncoder,
  toBytes,
  writeU32LE,
  type BlindEnv,
  type BlindStateLike,
  type R2BucketLike,
  type RelayStateLike,
  type SqlStorageLike,
} from "./shared";

interface RelayPeersFrame {
  selfId: number;
  peers: number[];
}

function encodeRelayReg(routeId: Uint8Array, peerId = 0): Uint8Array {
  const out = new Uint8Array(RELAY_REG_LEN);
  out[0] = TAG_RELAY_REG;
  out.set(routeId.subarray(0, 32), 1);
  writeU32LE(out, 33, peerId >>> 0);
  return out;
}

function encodeRelayFwd(routeId: Uint8Array, dstId: number, srcId: number, inner: Uint8Array): Uint8Array {
  const out = new Uint8Array(RELAY_FWD_HDR_LEN + inner.length);
  out[0] = TAG_RELAY_FWD;
  out.set(routeId.subarray(0, 32), 1);
  writeU32LE(out, 33, dstId >>> 0);
  writeU32LE(out, 37, srcId >>> 0);
  out.set(inner, RELAY_FWD_HDR_LEN);
  return out;
}

function decodeRelayPeers(bytes: Uint8Array): RelayPeersFrame | null {
  if (bytes.length < 6 || bytes[0] !== TAG_RELAY_PEERS) return null;
  const count = bytes[5]!;
  if (bytes.length !== 6 + count * 4) return null;
  const peers: number[] = [];
  for (let i = 0; i < count; i += 1) peers.push(readU32LE(bytes, 6 + i * 4));
  return { selfId: readU32LE(bytes, 1), peers };
}

function readU64LE(src: Uint8Array, offset: number): bigint {
  let v = 0n;
  for (let i = 0; i < 8; i += 1) v |= BigInt(src[offset + i]!) << BigInt(i * 8);
  return v;
}

class MockSocket {
  readyState = 1;
  sent: Array<string | Uint8Array> = [];
  closed: Array<{ code: number; reason: string }> = [];
  private attachment: unknown | null = null;
  attachmentCalls = 0;

  send(data: string | ArrayBuffer | ArrayBufferView): void {
    if (typeof data === "string") this.sent.push(data);
    else this.sent.push(toBytes(data).slice());
  }

  close(code = 1000, reason = ""): void {
    this.closed.push({ code, reason });
    this.readyState = 3;
  }

  serializeAttachment(value: unknown): void {
    this.attachmentCalls += 1;
    this.attachment = structuredClone(value);
  }

  deserializeAttachment(): unknown | null {
    return this.attachment === null ? null : structuredClone(this.attachment);
  }

  lastJson(): Record<string, unknown> {
    for (let i = this.sent.length - 1; i >= 0; i -= 1) {
      const item = this.sent[i];
      if (typeof item === "string") return JSON.parse(item) as Record<string, unknown>;
    }
    throw new Error("no JSON frame sent");
  }

  binaryFrames(): Uint8Array[] {
    return this.sent.filter((x): x is Uint8Array => x instanceof Uint8Array);
  }
}

class MockWebSocketPair {
  0: MockSocket;
  1: MockSocket;
  constructor() {
    this[0] = new MockSocket();
    this[1] = new MockSocket();
  }
}

beforeAll(() => {
  (globalThis as unknown as { WebSocketPair: unknown }).WebSocketPair = MockWebSocketPair;
});

function makeRelayState(): { state: RelayStateLike; sockets: MockSocket[] } {
  const sockets: MockSocket[] = [];
  return {
    sockets,
    state: {
      acceptWebSocket(ws: WebSocket) {
        sockets.push(ws as unknown as MockSocket);
      },
      getWebSockets() {
        return sockets as unknown as WebSocket[];
      },
    },
  };
}

function makeBlindState(db = new Database(":memory:")): {
  db: Database;
  state: BlindStateLike;
  sockets: MockSocket[];
  setFailNextTx: (fail: boolean) => void;
} {
  const sockets: MockSocket[] = [];
  let failNextTx = false;
  const sql: SqlStorageLike = {
    exec<T = Record<string, unknown>>(query: string, ...bindings: unknown[]) {
      const norm = bindings.map((b) => (b instanceof ArrayBuffer ? new Uint8Array(b) : b));
      const stmt = db.query(query);
      const isSelect = /^\s*(SELECT|PRAGMA|WITH)\b/i.test(query);
      const rows = isSelect ? (stmt.all(...(norm as never[])) as T[]) : (stmt.run(...(norm as never[])), [] as T[]);
      return {
        toArray: () => rows,
        one: () => {
          if (rows.length === 0) throw new Error("no rows");
          return rows[0]!;
        },
      };
    },
  };
  return {
    db,
    sockets,
    setFailNextTx(v: boolean) {
      failNextTx = v;
    },
    state: {
      acceptWebSocket(ws: WebSocket) {
        sockets.push(ws as unknown as MockSocket);
      },
      getWebSockets() {
        return sockets as unknown as WebSocket[];
      },
      storage: {
        sql,
        transactionSync<T>(fn: () => T): T {
          return db.transaction(() => {
            const res = fn();
            if (failNextTx) {
              failNextTx = false;
              throw new Error("injected tx failure");
            }
            return res;
          })();
        },
      },
    },
  };
}

function makeR2(onPut?: () => void): {
  r2: R2BucketLike;
  objects: Map<string, Uint8Array>;
  deletes: string[];
  ranges: Array<{ key: string; offset: number; length: number } | { key: string; full: true }>;
} {
  const objects = new Map<string, Uint8Array>();
  const deletes: string[] = [];
  const ranges: Array<{ key: string; offset: number; length: number } | { key: string; full: true }> = [];
  return {
    objects,
    deletes,
    ranges,
    r2: {
      async put(key, value) {
        objects.set(key, toBytes(value).slice());
        onPut?.();
      },
      async get(key, options) {
        const buf = objects.get(key);
        if (!buf) return null;
        const r = options?.range;
        if (r) {
          ranges.push({ key, offset: r.offset, length: r.length });
          const sub = buf.subarray(r.offset, r.offset + r.length).slice();
          return { async arrayBuffer() { return sub.buffer; } };
        }
        ranges.push({ key, full: true });
        return { async arrayBuffer() { return buf.slice().buffer; } };
      },
      async delete(key) {
        deletes.push(key);
        objects.delete(key);
      },
    },
  };
}

async function genKeyPair(): Promise<{ priv: CryptoKey; pub: Uint8Array; pubHex: string }> {
  const kp = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
  const pub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  return { priv: kp.privateKey, pub, pubHex: bytesToHex(pub) };
}

async function sign(priv: CryptoKey, msg: Uint8Array): Promise<string> {
  const buf = new Uint8Array(msg.length);
  buf.set(msg);
  return bytesToHex(new Uint8Array(await crypto.subtle.sign("Ed25519", priv, buf.buffer)));
}

const ROUTE_HEX = "ab".repeat(32);
const ROUTE_BYTES = hexToBytes(ROUTE_HEX, 32)!;
const wsReq = (path: string) => new Request(`https://relay.example${path}`, { headers: { Upgrade: "websocket" } });

async function openBlind(
  doInst: BlindRouteDO,
  sockets: MockSocket[],
): Promise<{ ws: MockSocket; nonceHex: string; nonceBytes: Uint8Array }> {
  const res = await doInst.fetch(wsReq(`/blind/${ROUTE_HEX}`));
  expect(res.status).toBe(101);
  const ws = sockets[sockets.length - 1]!;
  const welcome = ws.lastJson();
  expect(welcome.type).toBe("WELCOME");
  const nonceHex = String(welcome.conn_nonce);
  return { ws, nonceHex, nonceBytes: hexToBytes(nonceHex, 16)! };
}

async function sendPush(
  doInst: BlindRouteDO,
  ws: MockSocket,
  nonceBytes: Uint8Array,
  priv: CryptoKey,
  msgSeq: bigint,
  hashHex: string,
  offset: number,
  totalLen: number,
  chunk: Uint8Array,
  extra: Record<string, unknown> = {},
): Promise<Record<string, unknown>> {
  const hashBytes = hexToBytes(hashHex, 32)!;
  const sig = await sign(
    priv,
    buildSigInput(1, ROUTE_BYTES, nonceBytes, msgSeq, hashBytes, BigInt(offset), BigInt(totalLen), blake3Hash(chunk)),
  );
  const payload = JSON.stringify({
    type: "PUSH",
    msg_seq: msgSeq.toString(),
    hash: hashHex,
    offset,
    total_len: totalLen,
    data: bytesToBase64(chunk),
    sig,
    ...extra,
  });
  await doInst.webSocketMessage(ws as unknown as WebSocket, payload);
  return ws.lastJson();
}

describe("shared primitives & exports", () => {
  test("exports both DO classes and routes /health, /ws, /relay, /blind", async () => {
    expect(ExportedRelay).toBe(RelayRoomDO);
    expect(ExportedBlind).toBe(BlindRouteDO);
    const seen: Array<{ ns: string; name: string }> = [];
    const makeNs = (ns: string) => ({
      idFromName: (name: string) => ({ ns, name }),
      get: (id: unknown) => ({
        fetch: async () => {
          seen.push(id as { ns: string; name: string });
          return new Response("ok", { status: 200 });
        },
      }),
    });
    const env = { RELAY_DO: makeNs("relay"), BLIND_DO: makeNs("blind") };
    expect((await worker.fetch(new Request("https://x/health"), env, {})).status).toBe(200);
    expect((await worker.fetch(wsReq("/ws"), env, {})).status).toBe(200);
    expect((await worker.fetch(wsReq(`/relay/${ROUTE_HEX}`), env, {})).status).toBe(200);
    expect((await worker.fetch(wsReq(`/blind/${ROUTE_HEX}`), env, {})).status).toBe(200);
    expect((await worker.fetch(wsReq("/relay/not-hex"), env, {})).status).toBe(404);
    expect(seen).toEqual([
      { ns: "relay", name: "ws" },
      { ns: "relay", name: ROUTE_HEX },
      { ns: "blind", name: ROUTE_HEX },
    ]);
  });

  test("encodeThrottle binary layout and UTF-8 truncation <= 125 B", () => {
    const f = encodeThrottle(12345, "rate limited");
    expect(f[0]).toBe(WS_THROTTLE_PREFIX);
    expect(readU64LE(f, 1)).toBe(12345n);
    expect(textDecoder.decode(f.subarray(9))).toBe("rate limited");

    const maxMs = encodeThrottle(U64_MAX, "€".repeat(100));
    expect(maxMs.length).toBeLessThanOrEqual(125);
    expect(readU64LE(maxMs, 1)).toBe(U64_MAX);
    expect(textDecoder.decode(maxMs.subarray(9))).toBe("€".repeat(Math.floor(116 / 3)));
  });

  test("BLAKE3 official vectors (empty, abc, multi-chunk)", () => {
    expect(bytesToHex(blake3Hash(new Uint8Array(0)))).toBe(
      "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
    );
    expect(bytesToHex(blake3Hash(textEncoder.encode("abc")))).toBe(
      "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
    );
    const seq = (n: number) => Uint8Array.from({ length: n }, (_, i) => i % 251);
    expect(bytesToHex(blake3Hash(seq(1025)))).toBe(
      "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
    );
    expect(bytesToHex(blake3Hash(seq(2049)))).toBe(
      "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030",
    );
  });

  test("BLAKE3 official vector parity (0, 1, abc, 63, 64, 65, 1024, 1025, 2048, 4096)", () => {
    const seq = (n: number) => Uint8Array.from({ length: n }, (_, i) => i % 251);
    const vectors: ReadonlyArray<[string, Uint8Array, string]> = [
      ["len=0", seq(0), "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"],
      ["len=1", seq(1), "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213"],
      ["abc", textEncoder.encode("abc"), "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"],
      ["len=63", seq(63), "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b"],
      ["len=64", seq(64), "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98"],
      ["len=65", seq(65), "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee"],
      ["len=1024", seq(1024), "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"],
      ["len=1025", seq(1025), "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"],
      ["len=2048", seq(2048), "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"],
      ["len=4096", seq(4096), "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969"],
    ];
    for (const [label, input, expected] of vectors) {
      expect([label, bytesToHex(blake3Hash(input))]).toEqual([label, expected]);
    }
  });

  test("BigInt u64 parsing up to 2^64 - 1", () => {
    expect(parseU64(0)).toBe(0n);
    expect(parseU64("18446744073709551615")).toBe(U64_MAX);
    expect(parseU64(U64_MAX)).toBe(U64_MAX);
    expect(parseU64("18446744073709551616")).toBeNull();
    expect(parseU64(-1)).toBeNull();
    expect(parseU64(9007199254740992)).toBeNull();
    const parsed = parseJsonBigInt(`{"v":${U64_MAX.toString()}}`) as { v: unknown };
    expect(parseU64(parsed.v)).toBe(U64_MAX);
  });

  test("checkSortedChunkOverlap binary search detects ok, duplicate, overlap", () => {
    const spans = [{ offset: 10, len: 5 }, { offset: 20, len: 10 }];
    expect(checkSortedChunkOverlap(spans, 0, 10)).toEqual({ kind: "ok", insertAt: 0 });
    expect(checkSortedChunkOverlap(spans, 15, 5)).toEqual({ kind: "ok", insertAt: 1 });
    expect(checkSortedChunkOverlap(spans, 10, 5)).toEqual({ kind: "duplicate", index: 0 });
    expect(checkSortedChunkOverlap(spans, 14, 2)).toEqual({ kind: "overlap" });
    expect(checkSortedChunkOverlap(spans, 18, 3)).toEqual({ kind: "overlap" });
  });
});

describe("RelayRoomDO", () => {
  test("no unsolicited HELLO, broadcastPeers exposes new joiner, duplicate rejected, unicast FWD stamps src_id", async () => {
    const { state, sockets } = makeRelayState();
    const relay = new RelayRoomDO(state, {});

    await relay.fetch(wsReq("/ws"));
    const s1 = sockets[0]!;
    expect(s1.sent.length).toBe(0);

    await relay.webSocketMessage(s1 as unknown as WebSocket, encodeRelayReg(ROUTE_BYTES, 1).buffer);
    expect(decodeRelayPeers(s1.binaryFrames()[0]!)).toEqual({ selfId: 1, peers: [1] });

    // Joiner 2 triggers updated peer list containing 2 for peer 1!
    await relay.fetch(wsReq("/ws"));
    const s2 = sockets[1]!;
    await relay.webSocketMessage(s2 as unknown as WebSocket, encodeRelayReg(ROUTE_BYTES, 2).buffer);
    expect(decodeRelayPeers(s2.binaryFrames()[0]!)).toEqual({ selfId: 2, peers: [1, 2] });
    expect(decodeRelayPeers(s1.binaryFrames()[1]!)).toEqual({ selfId: 1, peers: [1, 2] });

    // Joiner 3 gets server-assigned non-zero 4-byte peer_id
    await relay.fetch(wsReq("/ws"));
    const s3 = sockets[2]!;
    await relay.webSocketMessage(s3 as unknown as WebSocket, encodeRelayReg(ROUTE_BYTES, 0).buffer);
    const p3 = decodeRelayPeers(s3.binaryFrames()[0]!)!;
    expect(p3.selfId).toBeGreaterThan(0);
    expect(p3.peers).toContain(p3.selfId);

    // Duplicate peer_id rejected without attaching
    await relay.fetch(wsReq("/ws"));
    const dup = sockets[3]!;
    const s1CountBefore = s1.sent.length;
    await relay.webSocketMessage(dup as unknown as WebSocket, encodeRelayReg(ROUTE_BYTES, 1).buffer);
    expect(dup.closed[0]?.code).toBe(WS_CLOSE_POLICY);
    expect(dup.attachmentCalls).toBe(0);
    relay.webSocketClose(dup as unknown as WebSocket, WS_CLOSE_POLICY, "dup", true);
    expect(s1.sent.length).toBe(s1CountBefore);

    // Single-dest FWD overwrites spoofed src_id=999 with 1 and never sends to s3
    const s3CountBefore = s3.sent.length;
    const inner = textEncoder.encode("secret-noise");
    await relay.webSocketMessage(s1 as unknown as WebSocket, encodeRelayFwd(ROUTE_BYTES, 2, 999, inner).buffer);
    const fwd = s2.binaryFrames()[s2.binaryFrames().length - 1]!;
    expect(fwd[0]).toBe(TAG_RELAY_FWD);
    expect(readU32LE(fwd, 33)).toBe(2);
    expect(readU32LE(fwd, 37)).toBe(1);
    expect(textDecoder.decode(fwd.subarray(41))).toBe("secret-noise");
    expect(s3.sent.length).toBe(s3CountBefore);

    // Oversized text frame closed with 1009 before parsing
    await relay.webSocketMessage(s1 as unknown as WebSocket, "{".repeat(WS_MAX_FRAME_PAYLOAD + 1));
    expect(s1.closed[0]?.code).toBe(WS_CLOSE_TOO_BIG);
  });

  test("full-route rejection sends binary THROTTLE + 4029 without attachment or spurious leave", async () => {
    const { state, sockets } = makeRelayState();
    const relay = new RelayRoomDO(state, {});
    for (let i = 0; i < 8; i += 1) {
      await relay.fetch(wsReq(`/relay/${ROUTE_HEX}`));
      await relay.webSocketMessage(sockets[i]! as unknown as WebSocket, encodeRelayReg(ROUTE_BYTES, i + 1).buffer);
    }
    const countsBefore = sockets.slice(0, 8).map((s) => s.sent.length);

    await relay.fetch(wsReq(`/relay/${ROUTE_HEX}`));
    const rejected = sockets[8]!;
    expect(rejected.attachmentCalls).toBe(0);
    expect(rejected.binaryFrames()[0]![0]).toBe(WS_THROTTLE_PREFIX);
    expect(rejected.closed[0]?.code).toBe(WS_CLOSE_THROTTLE);

    relay.webSocketClose(rejected as unknown as WebSocket, WS_CLOSE_THROTTLE, "route full", true);
    expect(sockets.slice(0, 8).map((s) => s.sent.length)).toEqual(countsBefore);
  });
});

describe("BlindRouteDO", () => {
  test("REGISTER requires valid Ed25519 PoP before writing meta; mismatch rejected; identical idempotent", async () => {
    const { db, state, sockets } = makeBlindState();
    const blind = new BlindRouteDO(state, {});
    const { ws, nonceBytes } = await openBlind(blind, sockets);
    expect(db.query("SELECT * FROM meta").all()).toEqual([]);

    const w1 = await genKeyPair();
    const w2 = await genKeyPair();
    const a1 = await genKeyPair();

    // Missing sig
    await blind.webSocketMessage(
      ws as unknown as WebSocket,
      JSON.stringify({ type: "REGISTER", write_pk: w1.pubHex, admin_pin_pk: a1.pubHex }),
    );
    expect(ws.lastJson().code).toBe("Unauthorized");
    expect(db.query("SELECT * FROM meta").all()).toEqual([]);

    // Wrong key signing PoP
    const pop1 = buildRegisterPopInput(nonceBytes, ROUTE_BYTES, w1.pub, a1.pub);
    await blind.webSocketMessage(
      ws as unknown as WebSocket,
      JSON.stringify({ type: "REGISTER", write_pk: w1.pubHex, admin_pin_pk: a1.pubHex, sig: await sign(w2.priv, pop1) }),
    );
    expect(ws.lastJson().code).toBe("Unauthorized");
    expect(db.query("SELECT * FROM meta").all()).toEqual([]);

    // Valid PoP
    const goodSig = await sign(w1.priv, pop1);
    await blind.webSocketMessage(
      ws as unknown as WebSocket,
      JSON.stringify({ type: "REGISTER", write_pk: w1.pubHex, admin_pin_pk: a1.pubHex, sig: goodSig }),
    );
    expect(ws.lastJson().type).toBe("REGISTERED");

    // Idempotent with identical keys + valid sig
    await blind.webSocketMessage(
      ws as unknown as WebSocket,
      JSON.stringify({ type: "REGISTER", write_pk: w1.pubHex, admin_pin_pk: a1.pubHex, sig: goodSig }),
    );
    expect(ws.lastJson().type).toBe("REGISTERED");

    // Mismatched re-registration rejected even with w2's own valid PoP
    const pop2 = buildRegisterPopInput(nonceBytes, ROUTE_BYTES, w2.pub, a1.pub);
    await blind.webSocketMessage(
      ws as unknown as WebSocket,
      JSON.stringify({ type: "REGISTER", write_pk: w2.pubHex, admin_pin_pk: a1.pubHex, sig: await sign(w2.priv, pop2) }),
    );
    expect(ws.lastJson().code).toBe("Unauthorized");
  });

  test("HELLO never resets connNonce or lastSeq; sha256 rejected; oversized text closes 1009; u64 msg_seq works", async () => {
    const { state, sockets } = makeBlindState();
    const blind = new BlindRouteDO(state, {});
    const { ws, nonceHex, nonceBytes } = await openBlind(blind, sockets);
    const w = await genKeyPair();
    const a = await genKeyPair();
    await blind.webSocketMessage(
      ws as unknown as WebSocket,
      JSON.stringify({
        type: "REGISTER",
        write_pk: w.pubHex,
        admin_pin_pk: a.pubHex,
        sig: await sign(w.priv, buildRegisterPopInput(nonceBytes, ROUTE_BYTES, w.pub, a.pub)),
      }),
    );

    const data = textEncoder.encode("hello");
    const hashHex = bytesToHex(blake3Hash(data));

    // Reject msg_seq = 0
    expect((await sendPush(blind, ws, nonceBytes, w.priv, 0n, hashHex, 0, data.length, data)).code).toBe("InvalidFormat");
    // Reject sha256 agility
    expect(
      (await sendPush(blind, ws, nonceBytes, w.priv, 1n, hashHex, 0, data.length, data, { hash_algo: "sha256" })).code,
    ).toBe("InvalidParam");
    // Accept msg_seq = 1
    expect((await sendPush(blind, ws, nonceBytes, w.priv, 1n, hashHex, 0, data.length, data)).type).toBe("ACK");

    // Attempt to overwrite conn_nonce & reset lastSeq via HELLO
    await blind.webSocketMessage(
      ws as unknown as WebSocket,
      JSON.stringify({ type: "HELLO", conn_nonce: "00".repeat(16) }),
    );
    expect(ws.lastJson().conn_nonce).toBe(nonceHex);

    // Replay msg_seq = 1 must still fail with Replay
    expect((await sendPush(blind, ws, nonceBytes, w.priv, 1n, hashHex, 0, data.length, data)).code).toBe("Replay");
    // Signing against spoofed nonce also fails
    const data2 = textEncoder.encode("world");
    expect(
      (await sendPush(blind, ws, new Uint8Array(16), w.priv, 2n, bytesToHex(blake3Hash(data2)), 0, data2.length, data2)).code,
    ).toBe("Unauthorized");

    // High u64 msg_seq (2^64 - 1) works
    const hiAck = await sendPush(blind, ws, nonceBytes, w.priv, U64_MAX, bytesToHex(blake3Hash(data2)), 0, data2.length, data2);
    expect(hiAck.type).toBe("ACK");
    expect(hiAck.msg_seq).toBe(U64_MAX.toString());

    // Oversized invalid JSON closes 1009 before JSON.parse
    await blind.webSocketMessage(ws as unknown as WebSocket, "{".repeat(WS_MAX_FRAME_PAYLOAD + 1));
    expect(ws.closed[0]?.code).toBe(WS_CLOSE_TOO_BIG);
  });

  test("commitBlob dry-run eviction, missing R2 check, atomic rollback, and hibernation inflight persistence", async () => {
    const { db, state, sockets, setFailNextTx } = makeBlindState();
    // Quota = 300 B; each blob adds 64 B overhead
    const blind = new BlindRouteDO(state, { BLIND_QUOTA_BYTES: "300" });
    const { ws, nonceBytes } = await openBlind(blind, sockets);
    const w = await genKeyPair();
    const a = await genKeyPair();
    await blind.webSocketMessage(
      ws as unknown as WebSocket,
      JSON.stringify({
        type: "REGISTER",
        write_pk: w.pubHex,
        admin_pin_pk: a.pubHex,
        sig: await sign(w.priv, buildRegisterPopInput(nonceBytes, ROUTE_BYTES, w.pub, a.pub)),
      }),
    );

    const b1 = new Uint8Array(50).fill(1); // 114 B with overhead
    const b2 = new Uint8Array(50).fill(2); // 114 B with overhead (pinned)
    const h1 = bytesToHex(blake3Hash(b1));
    const h2 = bytesToHex(blake3Hash(b2));
    expect((await sendPush(blind, ws, nonceBytes, w.priv, 1n, h1, 0, b1.length, b1)).type).toBe("ACK");
    expect((await sendPush(blind, ws, nonceBytes, w.priv, 2n, h2, 0, b2.length, b2)).type).toBe("ACK");

    // Pin b2 with u64 seq = U64_MAX
    const pinSig = await sign(
      w.priv,
      buildSigInput(2, ROUTE_BYTES, nonceBytes, 3n, hexToBytes(h2, 32)!, U64_MAX, 0n, new Uint8Array(32)),
    );
    await blind.webSocketMessage(
      ws as unknown as WebSocket,
      JSON.stringify({ type: "PIN_SET", msg_seq: "3", entry: { kind: 0, hash: h2, seq: U64_MAX.toString(), size: 50 }, sig: pinSig }),
    );
    expect(ws.lastJson().type).toBe("ACK");

    // Push b3 = 150 B (214 B with overhead). Even evicting b1 leaves 114 + 214 = 328 > 300!
    // Must fail QuotaExceeded WITHOUT deleting unpinned b1!
    const b3 = new Uint8Array(150).fill(3);
    const err = await sendPush(blind, ws, nonceBytes, w.priv, 4n, bytesToHex(blake3Hash(b3)), 0, b3.length, b3);
    expect(err.code).toBe("QuotaExceeded");
    expect(db.query("SELECT hash FROM blobs ORDER BY hash").all().length).toBe(2);

    // Multi-chunk > 64 KiB without BLIND_R2 fails without touching existing blobs
    const blindBigNoR2 = new BlindRouteDO(state, { BLIND_QUOTA_BYTES: "200000" });
    const big = new Uint8Array(70000).fill(9);
    const bigH = bytesToHex(blake3Hash(big));
    const noR2 = await sendPush(blindBigNoR2, ws, nonceBytes, w.priv, 5n, bigH, 0, big.length, big.subarray(0, 35000));
    expect(noR2.code).toBe("QuotaExceeded");
    expect(db.query("SELECT hash FROM blobs").all().length).toBe(2);

    // Multi-chunk > 64 KiB WITH BLIND_R2 survives hibernation and rolls back R2 on SQLite commit failure
    let failOnPut = true;
    const { r2, objects, deletes, ranges } = makeR2(() => {
      if (failOnPut) { failOnPut = false; setFailNextTx(true); }
    });
    const envR2: BlindEnv = { BLIND_R2: r2, BLIND_QUOTA_BYTES: "200000" };
    const beforeWake = new BlindRouteDO(state, envR2);
    expect((await sendPush(beforeWake, ws, nonceBytes, w.priv, 6n, bigH, 0, big.length, big.subarray(0, 35000))).type).toBe("CHUNK_ACK");

    const afterWake = new BlindRouteDO(state, envR2);
    const txFail = await sendPush(afterWake, ws, nonceBytes, w.priv, 7n, bigH, 35000, big.length, big.subarray(35000));
    expect(txFail.type).toBe("ERROR");
    expect(objects.size).toBe(0);
    expect(deletes).toEqual([`${ROUTE_HEX}/blobs/${bigH}`]);
    expect(db.query("SELECT hash FROM blobs").all().length).toBe(2);

    // Retry succeeds and stores blob in R2
    expect((await sendPush(afterWake, ws, nonceBytes, w.priv, 8n, bigH, 0, big.length, big.subarray(0, 35000))).type).toBe("CHUNK_ACK");
    expect((await sendPush(afterWake, ws, nonceBytes, w.priv, 9n, bigH, 35000, big.length, big.subarray(35000))).type).toBe("ACK");
    expect(objects.size).toBe(1);

    // FETCH on R2-offloaded blob uses byte-range get rather than reading the entire object.
    ranges.length = 0;
    await afterWake.webSocketMessage(ws, JSON.stringify({ type: "FETCH", hash: bigH, offset: 40000, len: 1234 }));
    const fetched = ws.lastJson() as { type: string; offset: number; len: number; total_len: number; data: string };
    expect(fetched.type).toBe("FETCH_RESP");
    expect(fetched.offset).toBe(40000);
    expect(fetched.len).toBe(1234);
    expect(fetched.total_len).toBe(big.length);
    expect(fetched.data).toBe(bytesToBase64(big.subarray(40000, 41234)));
    expect(ranges).toEqual([{ key: `${ROUTE_HEX}/blobs/${bigH}`, offset: 40000, length: 1234 }]);

    // BlindRouteDO max connections (16) sends binary THROTTLE + Close 4029 without attachment
    for (let i = sockets.length; i < 16; i += 1) await openBlind(afterWake, sockets);
    await afterWake.fetch(wsReq(`/blind/${ROUTE_HEX}`));
    const extra = sockets[sockets.length - 1]!;
    expect(extra.attachmentCalls).toBe(0);
    expect(extra.binaryFrames()[0]![0]).toBe(WS_THROTTLE_PREFIX);
    expect(extra.closed[0]?.code).toBe(WS_CLOSE_THROTTLE);
  });

  test("small binary frames are rate-limited; oversized binary still closes 1009", async () => {
    const { state, sockets } = makeBlindState();
    const blind = new BlindRouteDO(state, {});
    const { ws } = await openBlind(blind, sockets);
    const tiny = new Uint8Array([1, 2, 3]).buffer;
    for (let i = 0; i < 120; i += 1) await blind.webSocketMessage(ws as unknown as WebSocket, tiny);
    expect(ws.lastJson().type).toBe("ERROR");
    expect(ws.closed.length).toBe(0);
    await blind.webSocketMessage(ws as unknown as WebSocket, tiny);
    expect(ws.binaryFrames()[0]![0]).toBe(WS_THROTTLE_PREFIX);
    expect(ws.closed[0]?.code).toBe(WS_CLOSE_THROTTLE);

    const { ws: ws2 } = await openBlind(blind, sockets);
    for (let i = 0; i < 120; i += 1) await blind.webSocketMessage(ws2 as unknown as WebSocket, tiny);
    await blind.webSocketMessage(ws2 as unknown as WebSocket, new Uint8Array(WS_MAX_FRAME_PAYLOAD + 1).buffer);
    expect(ws2.closed[0]?.code).toBe(WS_CLOSE_TOO_BIG);
  });
});

describe("SendDO zero-knowledge burn-after-read", () => {
  const SEND_ID = "0123456789abcdef0123456789abcdef";
  const postCreate = (doInst: SendDO, body: Record<string, unknown>) =>
    doInst.fetch(new Request("https://relay.example/send", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    }));
  const postOpen = (doInst: SendDO, id: string) =>
    doInst.fetch(new Request(`https://relay.example/send/${id}/open`, { method: "POST" }));
  const delSend = (doInst: SendDO, id: string, token?: string) =>
    doInst.fetch(new Request(`https://relay.example/send/${id}`, {
      method: "DELETE",
      headers: token !== undefined ? { Authorization: `Bearer ${token}` } : {},
    }));

  test("routes /send endpoints via worker and rejects invalid IDs/methods", async () => {
    expect(ExportedSend).toBe(SendDO);
    const seen: string[] = [];
    const makeNs = () => ({
      idFromName: (name: string) => name,
      get: (id: unknown) => ({
        fetch: async () => {
          seen.push(String(id));
          return new Response("ok", { status: 200 });
        },
      }),
    });
    const env = { RELAY_DO: makeNs(), BLIND_DO: makeNs(), SEND_DO: makeNs() };
    const nowSec = Math.floor(Date.now() / 1000);
    expect((await worker.fetch(new Request("https://x/send", {
      method: "POST",
      body: JSON.stringify({ id: SEND_ID, max_views: 1, expires_at: nowSec + 60, blob_b64: "AA==" }),
    }), env, {})).status).toBe(200);
    expect((await worker.fetch(new Request(`https://x/send/${SEND_ID}/open`, { method: "POST" }), env, {})).status).toBe(200);
    expect((await worker.fetch(new Request(`https://x/send/${SEND_ID}`, { method: "DELETE" }), env, {})).status).toBe(200);
    expect((await worker.fetch(new Request("https://x/send", { method: "GET" }), env, {})).status).toBe(405);
    expect((await worker.fetch(new Request("https://x/send/badid/open", { method: "POST" }), env, {})).status).toBe(404);
    expect((await worker.fetch(new Request("https://x/send", { method: "POST", body: JSON.stringify({ id: "nope" }) }), env, {})).status).toBe(400);
    expect(seen).toEqual([SEND_ID, SEND_ID, SEND_ID]);
  });

  test("create, duplicate 409, burn-after-read max_views=1, and max_views=2", async () => {
    let nowMs = 1_750_000_000_000;
    const nowSec = Math.floor(nowMs / 1000);
    const { state, db } = makeBlindState();
    const send = new SendDO(state, {}, () => nowMs);
    const payload = bytesToBase64(textEncoder.encode("opaque-ciphertext"));

    const created = await postCreate(send, { id: SEND_ID, max_views: 1, expires_at: nowSec + 120, blob_b64: payload });
    expect(created.status).toBe(201);
    const cBody = (await created.json()) as { id: string; delete_token: string };
    expect(cBody.id).toBe(SEND_ID);
    expect(cBody.delete_token).toMatch(/^[0-9a-f]{64}$/);
    // Delete token must be hashed, never stored in plaintext.
    const rawRow = db.query("SELECT token_hash FROM sends WHERE id = ?").get(SEND_ID) as { token_hash: Uint8Array };
    expect(bytesToHex(toBytes(rawRow.token_hash))).not.toBe(cBody.delete_token);

    // Duplicate rejected with 409.
    expect((await postCreate(send, { id: SEND_ID, max_views: 1, expires_at: nowSec + 120, blob_b64: payload })).status).toBe(409);

    // Burn-after-read: first open succeeds with 0 remaining, second returns 404.
    const o1 = await postOpen(send, SEND_ID);
    expect(o1.status).toBe(200);
    expect(await o1.json()).toEqual({ blob_b64: payload, views_remaining: 0 });
    expect((await postOpen(send, SEND_ID)).status).toBe(404);

    // max_views = 2 opens twice then burns.
    const id2 = "fedcba9876543210fedcba9876543210";
    expect((await postCreate(send, { id: id2, max_views: 2, expires_at: nowSec + 120, blob_b64: payload })).status).toBe(201);
    const v1 = await postOpen(send, id2);
    expect(v1.status).toBe(200);
    expect(await v1.json()).toEqual({ blob_b64: payload, views_remaining: 1 });
    const v2 = await postOpen(send, id2);
    expect(v2.status).toBe(200);
    expect(await v2.json()).toEqual({ blob_b64: payload, views_remaining: 0 });
    expect((await postOpen(send, id2)).status).toBe(404);
  });

  test("expiry returns 410 and deletes; delete validates bearer token; oversized returns 413; R2 offload works", async () => {
    let nowMs = 1_750_000_000_000;
    const nowSec = Math.floor(nowMs / 1000);
    const { state } = makeBlindState();
    const { r2, objects } = makeR2();
    const send = new SendDO(state, { BLIND_R2: r2 }, () => nowMs);
    const payload = bytesToBase64(new Uint8Array([1, 2, 3, 4]));

    // Invalid TTL / max_views rejected.
    expect((await postCreate(send, { id: SEND_ID, max_views: 0, expires_at: nowSec + 60, blob_b64: payload })).status).toBe(400);
    expect((await postCreate(send, { id: SEND_ID, max_views: 1001, expires_at: nowSec + 60, blob_b64: payload })).status).toBe(400);
    expect((await postCreate(send, { id: SEND_ID, max_views: 1, expires_at: nowSec - 1, blob_b64: payload })).status).toBe(400);
    expect((await postCreate(send, { id: SEND_ID, max_views: 1, expires_at: nowSec + 31 * 86400, blob_b64: payload })).status).toBe(400);

    // Oversized (> 1 MiB + 16 KiB) rejected with 413.
    const tooBig = bytesToBase64(new Uint8Array(1_048_576 + 16_384 + 1));
    expect((await postCreate(send, { id: SEND_ID, max_views: 1, expires_at: nowSec + 60, blob_b64: tooBig })).status).toBe(413);

    // > 64 KiB without BLIND_R2 rejected with 413.
    const sendNoR2 = new SendDO(makeBlindState().state, {}, () => nowMs);
    const bigB64 = bytesToBase64(new Uint8Array(70_000).fill(7));
    expect((await postCreate(sendNoR2, { id: SEND_ID, max_views: 1, expires_at: nowSec + 60, blob_b64: bigB64 })).status).toBe(413);

    // > 64 KiB WITH BLIND_R2 offloads and cleans up R2 on burn.
    expect((await postCreate(send, { id: SEND_ID, max_views: 1, expires_at: nowSec + 60, blob_b64: bigB64 })).status).toBe(201);
    const storedKeys = [...objects.keys()];
    expect(storedKeys.length).toBe(1);
    expect(storedKeys[0]).toMatch(new RegExp(`^send/${SEND_ID}/[0-9a-f]{32}$`));
    const openedBig = await postOpen(send, SEND_ID);
    expect(openedBig.status).toBe(200);
    expect((await openedBig.json() as { blob_b64: string }).blob_b64).toBe(bigB64);
    expect(objects.size).toBe(0);

    // Expiry -> 410 then 404.
    const expId = "aa".repeat(16);
    expect((await postCreate(send, { id: expId, max_views: 3, expires_at: nowSec + 10, blob_b64: payload })).status).toBe(201);
    nowMs += 10_000;
    expect((await postOpen(send, expId)).status).toBe(410);
    expect((await postOpen(send, expId)).status).toBe(404);

    // Delete with missing/wrong token -> 403, right token -> 204, missing id -> 404.
    const delId = "bb".repeat(16);
    const cDel = (await (await postCreate(send, { id: delId, max_views: 5, expires_at: Math.floor(nowMs / 1000) + 60, blob_b64: payload })).json()) as { delete_token: string };
    expect((await delSend(send, delId)).status).toBe(403);
    expect((await delSend(send, delId, "00".repeat(32))).status).toBe(403);
    expect((await delSend(send, delId, cDel.delete_token)).status).toBe(204);
    expect((await delSend(send, delId, cDel.delete_token)).status).toBe(404);
  });

  test("enforces per-DO create (60/min) and open (120/min) rate limits", async () => {
    const nowMs = 1_750_000_000_000;
    const nowSec = Math.floor(nowMs / 1000);
    const send = new SendDO(makeBlindState().state, {}, () => nowMs);
    for (let i = 0; i < 60; i += 1) {
      const id = i.toString(16).padStart(32, "0");
      expect((await postCreate(send, { id, max_views: 1, expires_at: nowSec + 60, blob_b64: "AA==" })).status).toBe(201);
    }
    expect((await postCreate(send, { id: "ff".repeat(16), max_views: 1, expires_at: nowSec + 60, blob_b64: "AA==" })).status).toBe(429);

    for (let i = 0; i < 120; i += 1) {
      expect((await postOpen(send, "ee".repeat(16))).status).toBe(404);
    }
    expect((await postOpen(send, "ee".repeat(16))).status).toBe(429);
  });

  test("failed R2 get does not consume a 1-view Send and retry succeeds", async () => {
    const nowMs = 1_750_000_000_000;
    const nowSec = Math.floor(nowMs / 1000);
    const { state } = makeBlindState();
    const { r2: baseR2, objects } = makeR2();
    let mode: "throw" | "null" | "ok" = "throw";
    const r2: R2BucketLike = {
      put: (k, v) => baseR2.put(k, v),
      delete: (k) => baseR2.delete(k),
      async get(k) {
        if (mode === "throw") throw new Error("transient R2 error");
        if (mode === "null") return null;
        return baseR2.get(k);
      },
    };
    const send = new SendDO(state, { BLIND_R2: r2 }, () => nowMs);
    const bigB64 = bytesToBase64(new Uint8Array(70_000).fill(5));
    expect((await postCreate(send, { id: SEND_ID, max_views: 1, expires_at: nowSec + 60, blob_b64: bigB64 })).status).toBe(201);
    expect(objects.size).toBe(1);

    expect((await postOpen(send, SEND_ID)).status).toBe(502);
    expect(objects.size).toBe(1);

    mode = "null";
    expect((await postOpen(send, SEND_ID)).status).toBe(404);
    expect(objects.size).toBe(1);

    mode = "ok";
    const ok = await postOpen(send, SEND_ID);
    expect(ok.status).toBe(200);
    expect(await ok.json()).toEqual({ blob_b64: bigB64, views_remaining: 0 });
    expect(objects.size).toBe(0);
    expect((await postOpen(send, SEND_ID)).status).toBe(404);
  });

  test("concurrent duplicate create uses unique R2 keys and never deletes the winner's key", async () => {
    const nowMs = 1_750_000_000_000;
    const nowSec = Math.floor(nowMs / 1000);
    const { state } = makeBlindState();
    const { r2: baseR2, objects, deletes } = makeR2();
    const putKeys: string[] = [];
    let releasePuts!: () => void;
    const bothPutting = new Promise<void>((resolve) => { releasePuts = resolve; });
    const r2: R2BucketLike = {
      get: (k) => baseR2.get(k),
      delete: (k) => baseR2.delete(k),
      async put(k, v) {
        await baseR2.put(k, v);
        putKeys.push(k);
        if (putKeys.length === 2) releasePuts();
        else await bothPutting;
      },
    };
    const send = new SendDO(state, { BLIND_R2: r2 }, () => nowMs);
    const big1 = bytesToBase64(new Uint8Array(70_000).fill(1));
    const big2 = bytesToBase64(new Uint8Array(70_000).fill(2));
    const [r1, r2Res] = await Promise.all([
      postCreate(send, { id: SEND_ID, max_views: 1, expires_at: nowSec + 60, blob_b64: big1 }),
      postCreate(send, { id: SEND_ID, max_views: 1, expires_at: nowSec + 60, blob_b64: big2 }),
    ]);

    expect(putKeys.length).toBe(2);
    expect(putKeys[0]).not.toBe(putKeys[1]);
    expect([r1.status, r2Res.status].sort((a, b) => a - b)).toEqual([201, 409]);
    expect(deletes.length).toBe(1);
    expect(objects.size).toBe(1);
    const winnerKey = [...objects.keys()][0]!;
    expect(deletes[0]).not.toBe(winnerKey);
    expect(putKeys).toContain(winnerKey);
    expect(putKeys).toContain(deletes[0]!);

    const expectedB64 = r1.status === 201 ? big1 : big2;
    const opened = await postOpen(send, SEND_ID);
    expect(opened.status).toBe(200);
    expect((await opened.json() as { blob_b64: string }).blob_b64).toBe(expectedB64);
    expect(objects.size).toBe(0);
  });

  test("GET /s/:id serves viewer with strict security headers and never consumes a 1-view Send", async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const { state } = makeBlindState();
    const send = new SendDO(state, {}, () => nowSec * 1000);
    const payload = bytesToBase64(textEncoder.encode("secret-envelope"));
    expect((await postCreate(send, { id: SEND_ID, max_views: 1, expires_at: nowSec + 120, blob_b64: payload })).status).toBe(201);

    let sendDoCalls = 0;
    const dummyNs = {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response("unused", { status: 500 }) }),
    };
    const sendNs = {
      idFromName: (name: string) => name,
      get: () => ({
        fetch: async (req: Request) => {
          sendDoCalls += 1;
          return send.fetch(req);
        },
      }),
    };
    const env = { RELAY_DO: dummyNs, BLIND_DO: dummyNs, SEND_DO: sendNs };

    const res = await worker.fetch(new Request(`https://relay.example/s/${SEND_ID}`), env, {});
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toBe("text/html; charset=utf-8");
    expect(res.headers.get("content-security-policy")).toBe(
      "default-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    );
    expect(res.headers.get("referrer-policy")).toBe("no-referrer");
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
    expect(res.headers.get("x-frame-options")).toBe("DENY");
    const html = await res.text();
    expect(html).toContain(SEND_ID);
    expect(html).toContain("<svg ");
    expect(html).not.toContain("innerHTML");
    expect(sendDoCalls).toBe(0);

    // HEAD works and also does not touch SEND_DO.
    const head = await worker.fetch(new Request(`https://relay.example/s/${SEND_ID}`, { method: "HEAD" }), env, {});
    expect(head.status).toBe(200);
    expect(await head.text()).toBe("");
    expect(sendDoCalls).toBe(0);

    // 1-view Send is still intact and opens once.
    const opened = await worker.fetch(new Request(`https://relay.example/send/${SEND_ID}/open`, { method: "POST" }), env, {});
    expect(opened.status).toBe(200);
    expect(await opened.json()).toEqual({ blob_b64: payload, views_remaining: 0 });
    expect((await worker.fetch(new Request(`https://relay.example/send/${SEND_ID}/open`, { method: "POST" }), env, {})).status).toBe(404);

    // Invalid IDs return 404; non-GET/HEAD returns 405.
    expect((await worker.fetch(new Request("https://relay.example/s/not-valid"), env, {})).status).toBe(404);
    expect((await worker.fetch(new Request(`https://relay.example/s/${SEND_ID.toUpperCase()}`), env, {})).status).toBe(404);
    expect((await worker.fetch(new Request(`https://relay.example/s/${SEND_ID}`, { method: "POST" }), env, {})).status).toBe(405);
  });

  test("Send viewer script parses and skips blood_free while wiping and discarding on Wasm trap", async () => {
    const dummyNs = {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response("unused", { status: 500 }) }),
    };
    const res = await worker.fetch(
      new Request(`https://relay.example/s/${SEND_ID}`),
      { RELAY_DO: dummyNs, BLIND_DO: dummyNs, SEND_DO: dummyNs },
      {},
    );
    const html = await res.text();
    const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
    expect(scriptMatch).not.toBeNull();
    const script = scriptMatch![1]!;
    // Ensure the full inline viewer script is syntactically valid JS.
    expect(() => new Function(script)).not.toThrow();

    const start = script.indexOf("  function dbwCall(");
    const end = script.indexOf("  function nextPaint(");
    expect(start).toBeGreaterThan(0);
    expect(end).toBeGreaterThan(start);
    const makeHarness = new Function(
      "enc",
      "dec",
      "MAX_RESP_BYTES",
      "initial",
      `let wasmPromise = Promise.resolve(initial); let activeWasm = initial;\n${script.slice(start, end)}\nreturn { dbwCall, state: () => ({ wasmPromise, activeWasm }) };`,
    ) as (
      enc: TextEncoder,
      dec: TextDecoder,
      maxResp: number,
      initial: unknown,
    ) => {
      dbwCall: (e: unknown, req: Record<string, unknown>) => unknown;
      state: () => { wasmPromise: unknown; activeWasm: unknown };
    };

    const makeMock = (mode: "ok" | "trap" | "status_and_free_trap") => {
      const memory = new WebAssembly.Memory({ initial: 4 });
      let bump = 64;
      const allocs: Array<{ ptr: number; size: number }> = [];
      let frees = 0;
      const e = {
        memory,
        blood_alloc: (sz: number, al: number) => {
          const mask = Math.max(1, al) - 1;
          bump = (bump + mask) & ~mask;
          const ptr = bump;
          bump += sz;
          allocs.push({ ptr, size: sz });
          return ptr;
        },
        blood_free: () => {
          frees += 1;
          if (mode !== "ok") throw new WebAssembly.RuntimeError("free trap");
        },
        dbw_call: (_rp: number, _rl: number, op: number, _ol: number, wp: number) => {
          new Uint8Array(memory.buffer, op, 16).fill(0x77);
          new DataView(memory.buffer, wp, 8).setBigUint64(0, 11n, true);
          if (mode === "trap") throw new WebAssembly.RuntimeError("call trap");
          if (mode === "status_and_free_trap") return 99;
          const body = new TextEncoder().encode('{"ok":true}');
          new Uint8Array(memory.buffer, op, body.length).set(body);
          new DataView(memory.buffer, wp, 8).setBigUint64(0, BigInt(body.length), true);
          return 0;
        },
      };
      const allZero = () =>
        allocs.every(({ ptr, size }) => new Uint8Array(memory.buffer, ptr, size).every((b) => b === 0));
      return { e, allZero, getFrees: () => frees };
    };

    const enc = new TextEncoder();
    const dec = new TextDecoder("utf-8", { fatal: true });

    const okMock = makeMock("ok");
    const okH = makeHarness(enc, dec, 16 * 1024 * 1024, okMock.e);
    expect(okH.dbwCall(okMock.e, { op: "send_open", passphrase: "pw" })).toEqual({ ok: true });
    expect(okMock.getFrees()).toBe(3);
    expect(okMock.allZero()).toBe(true);
    expect(okH.state().activeWasm).toBe(okMock.e);

    const trapMock = makeMock("trap");
    const trapH = makeHarness(enc, dec, 16 * 1024 * 1024, trapMock.e);
    expect(() => trapH.dbwCall(trapMock.e, { op: "send_open", passphrase: "pw" })).toThrow("call trap");
    expect(trapMock.getFrees()).toBe(0);
    expect(trapMock.allZero()).toBe(true);
    expect(trapH.state()).toEqual({ wasmPromise: null, activeWasm: null });

    const errMock = makeMock("status_and_free_trap");
    const errH = makeHarness(enc, dec, 16 * 1024 * 1024, errMock.e);
    expect(() => errH.dbwCall(errMock.e, { op: "send_open", passphrase: "pw" })).toThrow(
      "Decryption module returned status 99.",
    );
    expect(errMock.getFrees()).toBe(1);
    expect(errMock.allZero()).toBe(true);
    expect(errH.state()).toEqual({ wasmPromise: null, activeWasm: null });
  });

  test("GET /s/deadbolt.wasm serves from ASSETS when bound and 404 otherwise", async () => {
    const dummyNs = {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response("unused", { status: 500 }) }),
    };
    const noAssets = { RELAY_DO: dummyNs, BLIND_DO: dummyNs };
    expect((await worker.fetch(new Request("https://relay.example/s/deadbolt.wasm"), noAssets, {})).status).toBe(404);
    expect((await worker.fetch(new Request("https://relay.example/s/deadbolt.wasm", { method: "POST" }), noAssets, {})).status).toBe(405);

    const wasmBytes = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
    const requested: string[] = [];
    const withAssets = {
      ...noAssets,
      ASSETS: {
        async fetch(req: Request) {
          requested.push(new URL(req.url).pathname);
          if (new URL(req.url).pathname === "/deadbolt.wasm") {
            return new Response(wasmBytes, { status: 200 });
          }
          return new Response("not found", { status: 404 });
        },
      },
    };
    const ok = await worker.fetch(new Request("https://relay.example/s/deadbolt.wasm"), withAssets, {});
    expect(ok.status).toBe(200);
    expect(ok.headers.get("content-type")).toBe("application/wasm");
    expect(ok.headers.get("cache-control")).toBe("public, max-age=3600");
    expect(ok.headers.get("x-content-type-options")).toBe("nosniff");
    expect(new Uint8Array(await ok.arrayBuffer())).toEqual(wasmBytes);
    expect(requested).toEqual(["/deadbolt.wasm"]);
  });

  test("worker enforces per-IP /send create rate limit across distinct send IDs without draining other IPs", async () => {
    resetSendRateLimiters();
    const ns = {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(JSON.stringify({ ok: true }), { status: 201 }) }),
    };
    const env = { RELAY_DO: ns, BLIND_DO: ns, SEND_DO: ns };
    const nowSec = Math.floor(Date.now() / 1000);
    for (let i = 0; i < 30; i += 1) {
      const id = i.toString(16).padStart(32, "a");
      const res = await worker.fetch(new Request("https://relay.example/send", {
        method: "POST",
        headers: { "cf-connecting-ip": "203.0.113.10" },
        body: JSON.stringify({ id, max_views: 1, expires_at: nowSec + 60, blob_b64: "AA==" }),
      }), env, {});
      expect(res.status).toBe(201);
    }
    const blocked = await worker.fetch(new Request("https://relay.example/send", {
      method: "POST",
      headers: { "cf-connecting-ip": "203.0.113.10" },
      body: JSON.stringify({ id: "b".repeat(32), max_views: 1, expires_at: nowSec + 60, blob_b64: "AA==" }),
    }), env, {});
    expect(blocked.status).toBe(429);
    const otherIp = await worker.fetch(new Request("https://relay.example/send", {
      method: "POST",
      headers: { "cf-connecting-ip": "203.0.113.11" },
      body: JSON.stringify({ id: "c".repeat(32), max_views: 1, expires_at: nowSec + 60, blob_b64: "AA==" }),
    }), env, {});
    expect(otherIp.status).toBe(201);
    resetSendRateLimiters();
  });

  test("readBoundedBody aborts oversized streaming body without Content-Length and SendDO alarm purges expired rows", async () => {
    let pulled = 0;
    const chunk = new Uint8Array(65536);
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulled += 1;
        controller.enqueue(chunk);
        if (pulled > 100) controller.close();
      },
    });
    const out = await readBoundedBody(new Request("https://relay.example/send", { method: "POST", body: stream }));
    expect(out.ok).toBe(false);
    if (!out.ok) expect(out.res.status).toBe(413);
    expect(pulled).toBeLessThan(Math.ceil(MAX_SEND_BODY_BYTES / 65536) + 3);

    let nowMs = 1_750_000_000_000;
    let scheduledAlarm: number | null = null;
    const { state } = makeBlindState();
    state.storage.setAlarm = async (t: number) => { scheduledAlarm = t; };
    const send = new SendDO(state, {}, () => nowMs);
    const res = await postCreate(send, { id: SEND_ID, max_views: 5, expires_at: Math.floor(nowMs / 1000) + 10, blob_b64: "AA==" });
    expect(res.status).toBe(201);
    expect(scheduledAlarm).toBe((Math.floor(nowMs / 1000) + 11) * 1000);
    nowMs += 20_000;
    await send.alarm();
    expect((await postOpen(send, SEND_ID)).status).toBe(404);
  });
});

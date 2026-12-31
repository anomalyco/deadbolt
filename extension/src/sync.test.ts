import { beforeAll, describe, expect, test } from "bun:test";
import { resolve } from "node:path";
import { DeadboltWasm, bytesToHex, hexToBytes, type WasmResponse } from "./wasm";
import { MemoryStorage, VaultStorage } from "./storage";
import { ExtensionController, SyncCoordinator, encodeRelayFwd } from "./sw";
import {
  MAX_STATE_BLOB_HEX, TAG_SYNC_FETCH, TAG_SYNC_INIT, TAG_SYNC_PUSH, TAG_SYNC_STEP,
  type SyncRecord, type SyncResult, type WasmCore,
} from "./types";
import {
  DIR_INIT, DIR_RESP, MAX_PUSH_CHUNK_BYTES, SYNC_HDR_LEN, decodePush, openSyncFrame,
  packPushChunks, parseSyncHeader,
} from "./sync_wire";
import { extractTotpUri, formatSyncStatus, formatTotpCode } from "./popup_views";

const WASM_PATH = resolve(import.meta.dir, "../dist/deadbolt.wasm");
let wasm: DeadboltWasm;

beforeAll(async () => {
  wasm = await DeadboltWasm.load(await Bun.file(WASM_PATH).arrayBuffer());
});

interface WirePacket {
  src: number;
  dst: number;
  inner: Uint8Array;
}

function makeLoopbackPeer(
  peerId: number,
  route: string,
  inbox: Map<number, (data: ArrayBuffer) => void>,
  opts: {
    now?: () => number;
    onSend?: (pkt: WirePacket) => Uint8Array | null;
  } = {},
) {
  let onMsg: ((ev: { data: ArrayBuffer }) => void) | null = null;
  const sock = {
    binaryType: "arraybuffer",
    readyState: 1,
    send(data: Uint8Array) {
      if (data[0] !== 0x30) return;
      const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
      const dst = dv.getUint32(33, true);
      let inner: Uint8Array = new Uint8Array(data.subarray(41));
      if (opts.onSend) {
        const next = opts.onSend({ src: peerId, dst, inner });
        if (next === null) return;
        inner = next;
      }
      const fwd = encodeRelayFwd(route, dst, inner, peerId);
      const deliver = inbox.get(dst);
      if (deliver) queueMicrotask(() => deliver(fwd.buffer.slice(fwd.byteOffset, fwd.byteOffset + fwd.byteLength)));
    },
    close() {},
    addEventListener(type: string, cb: (ev: { data: ArrayBuffer }) => void) {
      if (type === "message") onMsg = cb;
    },
  };
  inbox.set(peerId, (buf) => onMsg?.({ data: buf }));
  return new ExtensionController({
    loadWasm: async () => wasm,
    storage: new VaultStorage(new MemoryStorage()),
    createSocket: () => sock as unknown as WebSocket,
    setInterval: () => 1 as unknown as ReturnType<typeof setInterval>,
    clearInterval: () => {},
    now: opts.now ?? (() => 1_700_000_000_000),
  });
}

describe("Wave 6B encrypted sync transfer, CRDT merge, and popup generator/TOTP", () => {
  test("2-peer loopback E2E syncs Stripe <-> Linear with monotonic nonces and converges inventories", async () => {
    const route = "aa".repeat(32);
    const routeKey = "bb".repeat(32);
    const inbox = new Map<number, (data: ArrayBuffer) => void>();
    const seen: WirePacket[] = [];
    const onSend = (pkt: WirePacket) => {
      seen.push({ src: pkt.src, dst: pkt.dst, inner: new Uint8Array(pkt.inner) });
      return pkt.inner;
    };

    const peerA = makeLoopbackPeer(1, route, inbox, { onSend });
    const peerB = makeLoopbackPeer(2, route, inbox, { onSend });
    expect((await peerA.handle({ type: "init", password: "pw-a", fastKdf: true })).ok).toBe(true);
    expect((await peerB.handle({ type: "init", password: "pw-b", fastKdf: true })).ok).toBe(true);

    expect((await peerA.handle({
      type: "add", title: "Stripe", username: "a@stripe.example", passwordVal: "sk-live-secret",
      url: "https://stripe.example", notes: "billing", tags: ["pay"],
    })).ok).toBe(true);
    expect((await peerB.handle({
      type: "add", title: "Linear", username: "b@linear.example", passwordVal: "lin-api-secret",
      url: "https://linear.example", notes: "issues", tags: ["dev"],
    })).ok).toBe(true);

    peerA.connectRelay("wss://relay.example/ws", route);
    peerB.connectRelay("wss://relay.example/ws", route);
    peerA.sync.setRouteKey("00000002", routeKey);
    peerB.sync.setRouteKey("00000001", routeKey);

    const res = await peerA.sync.syncWithPeer("00000002", routeKey, await peerA.vault.getInventoryHashes(), 5000);
    expect(res).toEqual({
      weWant: 1, peerMissing: 1, fetched: 1, pushed: 1, added: 1, updated: 0, skipped: 0, rounds: 1, transferred: true,
    });

    // Both peers now hold BOTH Stripe and Linear with identical vault_inventory hashes.
    const listA = await peerA.handle({ type: "list" }) as { items: Array<{ id: string; title: string }> };
    const listB = await peerB.handle({ type: "list" }) as { items: Array<{ id: string; title: string }> };
    expect(listA.items.map((i) => i.title).sort()).toEqual(["Linear", "Stripe"]);
    expect(listB.items.map((i) => i.title).sort()).toEqual(["Linear", "Stripe"]);
    expect(await peerA.vault.getInventoryHashes()).toEqual(await peerB.vault.getInventoryHashes());

    // Secrets survived intact on both peers.
    const linearOnA = listA.items.find((i) => i.title === "Linear")!;
    const gotLin = await peerA.handle({ type: "get", id: linearOnA.id }) as { ok: boolean; password: string };
    expect(gotLin.password).toBe("lin-api-secret");
    const stripeOnB = listB.items.find((i) => i.title === "Stripe")!;
    const gotStr = await peerB.handle({ type: "get", id: stripeOnB.id }) as { ok: boolean; password: string };
    expect(gotStr.password).toBe("sk-live-secret");

    // Verify all wire frames are encrypted (no plaintext leak), include FETCH & PUSH, and use monotonic nonces.
    const tags = new Set(seen.map((p) => p.inner[0]));
    expect(tags.has(TAG_SYNC_INIT)).toBe(true);
    expect(tags.has(TAG_SYNC_STEP)).toBe(true);
    expect(tags.has(TAG_SYNC_FETCH)).toBe(true);
    expect(tags.has(TAG_SYNC_PUSH)).toBe(true);
    const nonces = new Set<string>();
    const syncIds1 = new Set<string>();
    const lastSeq = new Map<number, bigint>();
    const dec = new TextDecoder();
    for (const pkt of seen) {
      expect(dec.decode(pkt.inner)).not.toContain("Stripe");
      expect(dec.decode(pkt.inner)).not.toContain("Linear");
      expect(dec.decode(pkt.inner)).not.toContain("sk-live-secret");
      expect(dec.decode(pkt.inner)).not.toContain("lin-api-secret");
      const hdr = parseSyncHeader(pkt.inner);
      expect(hdr).not.toBeNull();
      expect(hdr!.dir).toBe(pkt.src === 1 ? DIR_INIT : DIR_RESP);
      syncIds1.add(hdr!.syncIdHex);
      const prev = lastSeq.get(pkt.src) ?? 0n;
      expect(hdr!.seq > prev).toBe(true);
      lastSeq.set(pkt.src, hdr!.seq);
      const nHex = bytesToHex(pkt.inner.subarray(9, SYNC_HDR_LEN));
      expect(nonces.has(nHex)).toBe(false);
      nonces.add(nHex);
    }
    expect(syncIds1.size).toBe(1);
    const seenBefore2 = seen.length;

    // Second sync reports clean in-sync state and mints a fresh sync_id.
    const res2 = await peerA.sync.syncWithPeer("00000002", routeKey, await peerA.vault.getInventoryHashes(), 5000);
    expect(res2).toEqual({
      weWant: 0, peerMissing: 0, fetched: 0, pushed: 0, added: 0, updated: 0, skipped: 0, rounds: 1, transferred: true,
    });
    const hdr2 = parseSyncHeader(seen[seenBefore2]!.inner);
    expect(hdr2).not.toBeNull();
    expect(syncIds1.has(hdr2!.syncIdHex)).toBe(false);
  });

  test("rejects tampered encrypted 0x53 PUSH frame without mutating receiver vault", async () => {
    const route = "12".repeat(32);
    const routeKey = "34".repeat(32);
    const inbox = new Map<number, (data: ArrayBuffer) => void>();
    let tamperedOnce = false;
    const tamperPush = (pkt: WirePacket) => {
      if (pkt.src === 2 && pkt.inner[0] === TAG_SYNC_PUSH && !tamperedOnce) {
        tamperedOnce = true;
        const bad = new Uint8Array(pkt.inner);
        bad[bad.length - 1] = bad[bad.length - 1]! ^ 0xff;
        return bad;
      }
      return pkt.inner;
    };

    const peerA = makeLoopbackPeer(1, route, inbox);
    const peerB = makeLoopbackPeer(2, route, inbox, { onSend: tamperPush });
    await peerA.handle({ type: "init", password: "pw-a", fastKdf: true });
    await peerB.handle({ type: "init", password: "pw-b", fastKdf: true });
    await peerB.handle({ type: "add", title: "Secret", username: "u", passwordVal: "p", url: "", notes: "" });

    peerA.connectRelay("wss://relay.example/ws", route);
    peerB.connectRelay("wss://relay.example/ws", route);
    peerA.sync.setRouteKey("00000002", routeKey);
    peerB.sync.setRouteKey("00000001", routeKey);

    await expect(
      peerA.sync.syncWithPeer("00000002", routeKey, await peerA.vault.getInventoryHashes(), 3000),
    ).rejects.toThrow("sync frame authentication failed");
    expect(tamperedOnce).toBe(true);
    expect(await peerA.vault.getInventoryHashes()).toEqual([]);
  });

  test("packPushChunks enforces <= 48 KB chunks and rejects oversized single record", () => {
    const makeRec = (seed: number, bytes: number): SyncRecord => ({
      hash_hex: seed.toString(16).padStart(64, "0"),
      record_hex: "ab".repeat(bytes),
    });
    const recs = [makeRec(1, 20_000), makeRec(2, 20_000), makeRec(3, 20_000), makeRec(4, 5_000)];
    const chunks = packPushChunks(recs, false, true);
    expect(chunks.length).toBeGreaterThan(1);
    const roundtrip: SyncRecord[] = [];
    for (const ch of chunks) {
      expect(ch.length).toBeLessThanOrEqual(MAX_PUSH_CHUNK_BYTES);
      const dec = decodePush(ch);
      expect(dec).not.toBeNull();
      roundtrip.push(...dec!.records);
    }
    expect(roundtrip).toEqual(recs);
    expect(() => packPushChunks([makeRec(9, MAX_PUSH_CHUNK_BYTES)], false, true)).toThrow("48 KB");
  });

  test("vault_import_records rejects tampered record hash and handles gen_password / totp_from_uri / popup helpers", async () => {
    const ctrl = new ExtensionController({
      loadWasm: async () => wasm,
      storage: new VaultStorage(new MemoryStorage()),
      now: () => 59_000,
    });
    await ctrl.handle({ type: "init", password: "pw", fastKdf: true });
    await ctrl.handle({ type: "add", title: "One", username: "u", passwordVal: "p", url: "", notes: "" });
    const exported = await ctrl.vault.exportRecords();
    expect(exported.length).toBe(1);

    await expect(
      ctrl.vault.importRecords([{ hash_hex: "00".repeat(32), record_hex: exported[0]!.record_hex }]),
    ).rejects.toThrow("authentication failed");

    // SW gen_password handler
    const gp = (await ctrl.handle({ type: "gen_password", len: 24 })) as unknown as WasmResponse & { password: string };
    expect(gp.ok).toBe(true);
    expect(gp.password.length).toBe(24);

    // SW totp_from_uri handler uses RFC 6238 t=59 via controller clock
    const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const uri = `otpauth://totp/Example:alice?secret=${secret}&digits=6`;
    const totp = (await ctrl.handle({ type: "totp_from_uri", uri })) as unknown as WasmResponse & {
      code: string; remaining_secs: number;
    };
    expect(totp.ok).toBe(true);
    expect(totp.code.length).toBe(6);
    expect(totp.remaining_secs).toBe(1);

    // Popup helpers
    expect(extractTotpUri({ notes: `line1\n  ${uri}  \nline3` })).toBe(uri);
    expect(extractTotpUri({ totp: uri, notes: "" })).toBe(uri);
    expect(extractTotpUri({ otpauth: uri, notes: "" })).toBe(uri);
    expect(extractTotpUri({ notes: "no otp here" })).toBeNull();
    expect(formatTotpCode("123456")).toBe("123 456");
    expect(formatTotpCode("12345678")).toBe("1234 5678");

    const base: SyncResult = {
      weWant: 0, peerMissing: 0, fetched: 0, pushed: 0, added: 0, updated: 0, skipped: 0, rounds: 1, transferred: true,
    };
    expect(formatSyncStatus(base)).toBe("In sync");
    expect(formatSyncStatus({ ...base, weWant: 2, peerMissing: 1, fetched: 2, pushed: 1 }))
      .toBe("Synced: +2 fetched, 1 pushed");
  });

  test("2-peer loopback delete propagates timestamped tombstone without resurrection", async () => {
    const route = "55".repeat(32);
    const routeKey = "66".repeat(32);
    const inbox = new Map<number, (data: ArrayBuffer) => void>();
    let clock = 1_700_000_000_000;
    const peerA = makeLoopbackPeer(1, route, inbox, { now: () => clock });
    const peerB = makeLoopbackPeer(2, route, inbox, { now: () => clock });
    await peerA.handle({ type: "init", password: "pw-a", fastKdf: true });
    await peerB.handle({ type: "init", password: "pw-b", fastKdf: true });

    const added = await peerA.handle({
      type: "add", title: "Linear", username: "lin@example", passwordVal: "lin-secret-pw",
      url: "https://linear.example", notes: "private-note", tags: ["dev"],
    }) as { ok: boolean; id: string };
    expect(added.ok).toBe(true);
    expect((await peerA.handle({
      type: "add", title: "Keep", username: "k@example", passwordVal: "k-pw", url: "", notes: "",
    })).ok).toBe(true);

    peerA.connectRelay("wss://relay.example/ws", route);
    peerB.connectRelay("wss://relay.example/ws", route);
    peerA.sync.setRouteKey("00000002", routeKey);
    peerB.sync.setRouteKey("00000001", routeKey);

    await peerA.sync.syncWithPeer("00000002", routeKey, await peerA.vault.getInventoryHashes(), 5000);
    const beforeB = await peerB.handle({ type: "list" }) as { items: Array<{ title: string }> };
    expect(beforeB.items.map((i) => i.title).sort()).toEqual(["Keep", "Linear"]);

    clock += 2_000;
    expect((await peerA.handle({ type: "delete", id: added.id })).ok).toBe(true);
    expect((await peerA.handle({ type: "get", id: added.id })).ok).toBe(false);

    // Exported tombstone still appears in inventory/export with zero plaintext secrets.
    const recsA = await peerA.vault.exportRecords();
    expect(recsA.length).toBe(2);
    const allRecText = recsA.map((r) => new TextDecoder("latin1").decode(hexToBytes(r.record_hex))).join("|");
    expect(allRecText).not.toContain("Linear");
    expect(allRecText).not.toContain("lin-secret-pw");
    expect(allRecText).not.toContain("private-note");

    // Sync A -> B and reverse B -> A: neither resurrects Linear.
    await peerA.sync.syncWithPeer("00000002", routeKey, await peerA.vault.getInventoryHashes(), 5000);
    await peerB.sync.syncWithPeer("00000001", routeKey, await peerB.vault.getInventoryHashes(), 5000);
    const afterA = await peerA.handle({ type: "list" }) as { items: Array<{ title: string }> };
    const afterB = await peerB.handle({ type: "list" }) as { items: Array<{ title: string }> };
    expect(afterA.items.map((i) => i.title)).toEqual(["Keep"]);
    expect(afterB.items.map((i) => i.title)).toEqual(["Keep"]);
    expect((await peerB.handle({ type: "get", id: added.id })).ok).toBe(false);
    expect(await peerA.vault.getInventoryHashes()).toEqual(await peerB.vault.getInventoryHashes());
  });

  test("drains deferred RBSR ranges completely for 256 and 1,024 disjoint inventories", async () => {
    const route = "77".repeat(32);
    const routeKey = "88".repeat(32);
    const mkHash = (label: string) =>
      (wasm.call<WasmResponse & { hash_hex: string }>({
        op: "blake3", data_hex: bytesToHex(new TextEncoder().encode(label)),
      })).hash_hex;

    const runDisjoint = async (count: number, maxRanges?: number, maxBytes?: number) => {
      const aHashes = Array.from({ length: count }, (_, i) => mkHash(`a-${count}-${i}`)).sort();
      const bHashes = Array.from({ length: count }, (_, i) => mkHash(`b-${count}-${i}`)).sort();
      let deferredHits = 0;
      const spyCore: WasmCore = {
        call<T extends WasmResponse = WasmResponse>(req: Record<string, unknown>, opts?: { initialCap?: number }): T {
          const res = wasm.call<T>(req, opts);
          if (req.op === "rbsr_step" && res.ok && (res as unknown as { deferred_count?: number }).deferred_count! > 0) {
            deferredHits += 1;
          }
          return res;
        },
      };
      const aRecs = new Map(aHashes.map((h) => [h, { hash_hex: h, record_hex: "00" }]));
      const bRecs = new Map(bHashes.map((h) => [h, { hash_hex: h, record_hex: "00" }]));
      const aGot = new Set<string>();
      const bGot = new Set<string>();
      const peers = new Map<number, SyncCoordinator>();
      const makeCoord = (id: number, local: string[], recs: Map<string, SyncRecord>, got: Set<string>) =>
        new SyncCoordinator({
          relay: {
            forward(dst, inner) {
              const target = peers.get(dst);
              if (!target) return false;
              const copy = new Uint8Array(inner);
              queueMicrotask(() => void target.handleForward({
                routeIdHex: route, dstId: dst, srcId: id, srcPeerHex: id.toString(16).padStart(8, "0"),
                inner: copy, rawLen: 41 + copy.length,
              }));
              return true;
            },
            getSelfPeerId: () => id,
            getActiveRouteHex: () => route,
          },
          wasm: async () => spyCore,
          getLocalHashes: async () => local,
          exportRecords: async (hs) => (hs ?? []).map((h) => recs.get(h)!).filter(Boolean),
          importRecords: async (rs) => {
            for (const r of rs) got.add(r.hash_hex);
            return { added: rs.length, updated: 0, skipped: 0 };
          },
          rbsrMaxRanges: maxRanges,
          rbsrMaxBytes: maxBytes,
          timeoutMs: 15_000,
        });
      const cA = makeCoord(1, aHashes, aRecs, aGot);
      const cB = makeCoord(2, bHashes, bRecs, bGot);
      cA.setRouteKey("00000002", routeKey);
      cB.setRouteKey("00000001", routeKey);
      peers.set(1, cA);
      peers.set(2, cB);
      const res = await cA.syncWithPeer("00000002", routeKey, aHashes, 15_000);
      return { res, deferredHits, aHashes, bHashes, aGot, bGot };
    };

    const r256 = await runDisjoint(256, 8, 1200);
    expect(r256.deferredHits).toBeGreaterThan(0);
    expect(r256.res.weWant).toBe(256);
    expect(r256.res.peerMissing).toBe(256);
    expect(Array.from(r256.aGot).sort()).toEqual(r256.bHashes);
    expect(Array.from(r256.bGot).sort()).toEqual(r256.aHashes);

    const r1024 = await runDisjoint(1024);
    expect(r1024.deferredHits).toBeGreaterThan(0);
    expect(r1024.res.weWant).toBe(1024);
    expect(r1024.res.peerMissing).toBe(1024);
    expect(Array.from(r1024.aGot).sort()).toEqual(r1024.bHashes);
    expect(Array.from(r1024.bGot).sort()).toEqual(r1024.aHashes);

    // Exhausting MAX_SYNC_ROUNDS fails honestly instead of declaring success.
    await expect(runDisjoint(256, 1, 120)).rejects.toThrow("sync incomplete: round limit exceeded");
  });

  test("superseding sync #1 with sync #2 ignores delayed DONE from sync #1 and binds sync_id in AAD", async () => {
    const route = "99".repeat(32);
    const routeKey = "aa".repeat(32);
    const inbox = new Map<number, (data: ArrayBuffer) => void>();
    let heldDone1: Uint8Array | null = null;
    let initCount = 0;
    let heldInit2: Uint8Array | null = null;

    const peerA = makeLoopbackPeer(1, route, inbox, {
      onSend(pkt) {
        if (pkt.inner[0] === TAG_SYNC_INIT) {
          initCount += 1;
          if (initCount === 2) { heldInit2 = new Uint8Array(pkt.inner); return null; }
        }
        return pkt.inner;
      },
    });
    const peerB = makeLoopbackPeer(2, route, inbox, {
      onSend(pkt) {
        if (pkt.inner[0] === TAG_SYNC_STEP && !heldDone1) {
          heldDone1 = new Uint8Array(pkt.inner);
          return null;
        }
        return pkt.inner;
      },
    });
    await peerA.handle({ type: "init", password: "pw-a", fastKdf: true });
    await peerB.handle({ type: "init", password: "pw-b", fastKdf: true });
    peerA.connectRelay("wss://relay.example/ws", route);
    peerB.connectRelay("wss://relay.example/ws", route);
    peerA.sync.setRouteKey("00000002", routeKey);
    peerB.sync.setRouteKey("00000001", routeKey);

    const s1 = peerA.sync.syncWithPeer("00000002", routeKey, [], 5000);
    await new Promise((r) => setTimeout(r, 20));
    expect(heldDone1).not.toBeNull();

    const s2 = peerA.sync.syncWithPeer("00000002", routeKey, [], 5000);
    await expect(s1).rejects.toThrow("superseded by newer request");
    await new Promise((r) => setTimeout(r, 20));
    expect(heldInit2).not.toBeNull();

    let s2Settled = false;
    void s2.then(() => { s2Settled = true; }, () => { s2Settled = true; });

    // Inject delayed DONE from sync #1 -> silently dropped; sync #2 stays pending.
    await peerA.sync.handleForward({
      routeIdHex: route, dstId: 1, srcId: 2, srcPeerHex: "00000002",
      inner: new Uint8Array(heldDone1!), rawLen: 41 + heldDone1!.length,
    });
    await new Promise((r) => setTimeout(r, 20));
    expect(s2Settled).toBe(false);

    // Rewriting sync_id header of sync #1's DONE to sync #2's sync_id fails CMT-4 AAD verification.
    const forged = new Uint8Array(heldDone1!);
    forged.set(heldInit2!.subarray(1, 9), 1);
    expect(openSyncFrame(wasm, TAG_SYNC_STEP, routeKey, route, forged)).toBeNull();

    // Delivering sync #2's real INIT resolves sync #2 cleanly.
    const fwd2 = encodeRelayFwd(route, 2, heldInit2!, 1);
    inbox.get(2)!(fwd2.buffer.slice(fwd2.byteOffset, fwd2.byteOffset + fwd2.byteLength));
    await expect(s2).resolves.toMatchObject({ transferred: true, weWant: 0, peerMissing: 0 });
  });

  test("enforces 49,152-byte PUSH cap, pre-hex state_blob size cap, and v1 snapshot rejection", () => {
    // 49,153-byte PUSH plaintext (with structurally valid count=1 header) is rejected before parsing.
    const makePushOfLen = (len: number) => {
      const buf = new Uint8Array(len);
      const dv = new DataView(buf.buffer);
      buf[0] = 0x01;
      dv.setUint16(1, 1, true);
      dv.setUint32(3 + 32, len - 3 - 36, true);
      return buf;
    };
    expect(decodePush(makePushOfLen(MAX_PUSH_CHUNK_BYTES))).not.toBeNull();
    expect(decodePush(makePushOfLen(49_153))).toBeNull();

    // v1 snapshot returns explicit unsupported version error.
    const init = wasm.call<WasmResponse & { secret_key: string; state_blob: string }>({
      op: "vault_init", password: "pw", rand_hex: "42".repeat(288), fast_kdf: true,
    });
    const v1 = init.state_blob.slice(0, 8) + "01" + init.state_blob.slice(10);
    const v1Res = wasm.call({
      op: "vault_unlock_list", password: "pw", secret_key: init.secret_key, state_blob: v1,
    });
    expect(v1Res).toEqual({ ok: false, error: "unsupported snapshot version; re-initialize vault" });

    // Oversized invalid-hex state_blob fails with "input too large" before hex-decoding.
    const overRes = wasm.call({
      op: "vault_unlock_list", password: "pw", secret_key: init.secret_key,
      state_blob: "z".repeat(MAX_STATE_BLOB_HEX + 2),
    });
    expect(overRes).toEqual({ ok: false, error: "input too large" });
  });

  test("Wave 7 P1: millisecond timestamps ensure later delete (t=3000) beats earlier edit (t=2000) on both peers", async () => {
    const route = "c1".repeat(32);
    const routeKey = "c2".repeat(32);
    const inbox = new Map<number, (data: ArrayBuffer) => void>();
    let clock = 1000;
    const peerA = makeLoopbackPeer(1, route, inbox, { now: () => clock });
    const peerB = makeLoopbackPeer(2, route, inbox, { now: () => clock });
    await peerA.handle({ type: "init", password: "pw-a", fastKdf: true });
    await peerB.handle({ type: "init", password: "pw-b", fastKdf: true });

    const added = await peerA.handle({
      type: "add", title: "Deploy Key", username: "ops", passwordVal: "k-1",
      url: "https://ops.example", notes: "note", template: "ssh_key", tags: ["prod-only"],
    }) as { ok: boolean; id: string };
    expect(added.ok).toBe(true);

    peerA.connectRelay("wss://relay.example/ws", route);
    peerB.connectRelay("wss://relay.example/ws", route);
    peerA.sync.setRouteKey("00000002", routeKey);
    peerB.sync.setRouteKey("00000001", routeKey);

    await peerB.sync.syncWithPeer("00000001", routeKey, await peerB.vault.getInventoryHashes(), 5000);
    expect(((await peerB.handle({ type: "list" })) as { items: unknown[] }).items.length).toBe(1);

    clock = 2000;
    expect((await peerB.handle({ type: "edit", id: added.id, title: "Deploy Key Edited" })).ok).toBe(true);

    clock = 3000;
    expect((await peerA.handle({ type: "delete", id: added.id })).ok).toBe(true);

    // Exported tombstone must not carry template or tag metadata.
    const tombs = await peerA.vault.exportRecords();
    expect(tombs.length).toBe(1);
    const tombText = new TextDecoder("latin1").decode(hexToBytes(tombs[0]!.record_hex));
    expect(tombText).not.toContain("ssh_key");
    expect(tombText).not.toContain("prod-only");

    // Sync A <-> B in both directions: deletion wins on both peers.
    await peerA.sync.syncWithPeer("00000002", routeKey, await peerA.vault.getInventoryHashes(), 5000);
    await peerB.sync.syncWithPeer("00000001", routeKey, await peerB.vault.getInventoryHashes(), 5000);
    expect(((await peerA.handle({ type: "list" })) as { items: unknown[] }).items).toEqual([]);
    expect(((await peerB.handle({ type: "list" })) as { items: unknown[] }).items).toEqual([]);
    expect((await peerA.handle({ type: "get", id: added.id })).ok).toBe(false);
    expect((await peerB.handle({ type: "get", id: added.id })).ok).toBe(false);
    expect(await peerA.vault.getInventoryHashes()).toEqual(await peerB.vault.getInventoryHashes());
  });

  test("Wave 7 P2: sync rejects honestly when responder misses a requested FETCH hash", async () => {
    const route = "d1".repeat(32);
    const routeKey = "d2".repeat(32);
    const peerB = new ExtensionController({
      loadWasm: async () => wasm,
      storage: new VaultStorage(new MemoryStorage()),
      now: () => 10_000,
    });
    await peerB.handle({ type: "init", password: "pw-b", fastKdf: true });
    await peerB.handle({ type: "add", title: "Keep", username: "u", passwordVal: "p", url: "", notes: "" });
    const race = await peerB.handle({
      type: "add", title: "Race", username: "u", passwordVal: "p1", url: "", notes: "",
    }) as { ok: boolean; id: string };
    expect(race.ok).toBe(true);

    // > RBSR_LEAF_THRESHOLD (32) hashes on initiator triggers responder IdList + initiator FETCH (0x52).
    const initHashes = Array.from({ length: 40 }, (_, i) => (i + 1).toString(16).padStart(64, "0"));
    const peers = new Map<number, SyncCoordinator>();
    let sawFetch = false;
    let editedAfterInv = false;
    const makeRelay = (selfId: number) => ({
      forward(dst: number, inner: Uint8Array) {
        if (selfId === 1 && inner[0] === TAG_SYNC_FETCH) sawFetch = true;
        const target = peers.get(dst);
        if (!target) return false;
        const copy = new Uint8Array(inner);
        queueMicrotask(() => void target.handleForward({
          routeIdHex: route, dstId: dst, srcId: selfId, srcPeerHex: selfId.toString(16).padStart(8, "0"),
          inner: copy, rawLen: 41 + copy.length,
        }));
        return true;
      },
      getSelfPeerId: () => selfId,
      getActiveRouteHex: () => route,
    });

    const coordA = new SyncCoordinator({
      relay: makeRelay(1),
      wasm: async () => wasm,
      getLocalHashes: async () => initHashes,
      exportRecords: async () => [],
      importRecords: async (rs) => ({ added: rs.length, updated: 0, skipped: 0 }),
      timeoutMs: 3000,
    });
    const coordB = new SyncCoordinator({
      relay: makeRelay(2),
      wasm: async () => wasm,
      getLocalHashes: () => peerB.vault.getInventoryHashes(),
      exportRecords: async (hashes) => {
        if (!editedAfterInv) {
          editedAfterInv = true;
          // Mutate item after inventory capture so its requested hash disappears from export.
          await peerB.handle({ type: "edit", id: race.id, passwordVal: "p2" });
        }
        return peerB.vault.exportRecords(hashes);
      },
      timeoutMs: 3000,
    });
    coordA.setRouteKey("00000002", routeKey);
    coordB.setRouteKey("00000001", routeKey);
    peers.set(1, coordA);
    peers.set(2, coordB);

    try {
      await expect(coordA.syncWithPeer("00000002", routeKey, initHashes, 3000))
        .rejects.toThrow("sync incomplete: missing 1 requested record(s)");
      expect(sawFetch).toBe(true);
      expect(editedAfterInv).toBe(true);
    } finally {
      coordA.clearPending("done");
      coordB.clearPending("done");
    }
  });

  test("device_remove evicts route key and rejects peer; reset_vault clears keys; relay_disconnect rejects pending", async () => {
    const route = "ee".repeat(32);
    const inbox = new Map<number, (data: ArrayBuffer) => void>();
    const repliesFromB: Uint8Array[] = [];
    const peerA = makeLoopbackPeer(1, route, inbox);
    const peerB = makeLoopbackPeer(2, route, inbox, {
      onSend: (pkt) => { repliesFromB.push(new Uint8Array(pkt.inner)); return pkt.inner; },
    });
    expect((await peerA.handle({ type: "init", password: "pw-a", fastKdf: true })).ok).toBe(true);
    expect((await peerB.handle({ type: "init", password: "pw-b", fastKdf: true })).ok).toBe(true);
    peerA.connectRelay("wss://relay.example/ws", route);
    peerB.connectRelay("wss://relay.example/ws", route);

    const code = "CD45.able-acid-actor-adapt-admit";
    const [pairB, pairA] = await Promise.all([
      peerB.sync.pairByCode(code, "00000001", { role: "responder", label: "A", timeoutMs: 3000 }),
      peerA.sync.pairByCode(code, "00000002", { role: "initiator", label: "B", timeoutMs: 3000 }),
    ]);
    expect(peerB.sync.getRouteKey("00000001")).toBe(pairA.routeKeyHex);

    const rm = await peerB.handle({ type: "device_remove", id: pairB.device.id });
    expect(rm.ok).toBe(true);
    expect(peerB.sync.getRouteKey("00000001")).toBeUndefined();
    const syncNow = await peerB.handle({ type: "sync_now", peerIdHex: "00000001" });
    expect(syncNow.ok).toBe(false);
    expect(String(syncNow.error)).toContain("no derived session key");

    repliesFromB.length = 0;
    await expect(peerA.sync.syncWithPeer("00000002", pairA.routeKeyHex, [], 150)).rejects.toThrow("sync timed out");
    expect(repliesFromB.length).toBe(0);

    peerA.sync.removeRouteKey(pairA.device.roomIdHex);
    expect(peerA.sync.getRouteKey("00000002")).toBeUndefined();

    peerA.sync.setRouteKey("00000003", "12".repeat(32));
    expect((await peerA.handle({ type: "reset_vault" })).ok).toBe(true);
    expect(peerA.sync.getRouteKey("00000003")).toBeUndefined();

    const pending = peerB.sync.pairByCode(code, "", { role: "responder", timeoutMs: 5000 });
    await new Promise((r) => setTimeout(r, 10));
    expect((await peerB.handle({ type: "relay_disconnect" })).ok).toBe(true);
    await expect(pending).rejects.toThrow("disconnected");
  });
});
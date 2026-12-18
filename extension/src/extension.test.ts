import { beforeAll, describe, expect, test } from "bun:test";
import { resolve } from "node:path";
import { DeadboltWasm, bytesToHex, randomHex, type WasmResponse } from "./wasm";
import { MemoryStorage, VaultStorage, type KvBackend, type PairedDevice } from "./storage";
import {
  ExtensionController,
  HEARTBEAT_INTERVAL_MS,
  MAX_STATE_BLOB_HEX,
  PING_ALARM,
  PING_INTERVAL_MINUTES,
  RECONNECT_ALARM,
  SyncCoordinator,
  formatPeerId,
  type ExtensionStatus,
} from "./sw";
import type { RelayTransport } from "./types";
import { findAndFillLogin, type InputLike } from "./content";

const WASM_PATH = resolve(import.meta.dir, "../dist/deadbolt.wasm");
const MANIFEST_PATH = resolve(import.meta.dir, "../manifest.json");
const BLAKE3_ABC = "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85";

let wasmBytes: ArrayBuffer;
let wasm: DeadboltWasm;

beforeAll(async () => {
  wasmBytes = await Bun.file(WASM_PATH).arrayBuffer();
  wasm = await DeadboltWasm.load(wasmBytes);
});

describe("deadbolt.wasm module & manifest", () => {
  test("imports array is empty and selftest returns 0", () => {
    const mod = new WebAssembly.Module(wasmBytes);
    expect(WebAssembly.Module.imports(mod)).toEqual([]);
    expect(wasm.selftest()).toBe(0);
  });

  test("manifest is MV3 with wasm-unsafe-eval and zero nativeMessaging", async () => {
    const manifest = (await Bun.file(MANIFEST_PATH).json()) as {
      manifest_version: number;
      permissions: string[];
      host_permissions?: string[];
      content_scripts?: unknown[];
      content_security_policy: { extension_pages: string };
      background: { service_worker: string; type: string };
      action: { default_popup: string };
    };
    expect(manifest.manifest_version).toBe(3);
    expect(manifest.permissions).toEqual(["storage", "alarms", "activeTab", "scripting"]);
    expect(manifest.permissions).not.toContain("nativeMessaging");
    expect(manifest.host_permissions).toBeUndefined();
    expect(manifest.content_scripts).toBeUndefined();
    expect(manifest.content_security_policy.extension_pages).toContain("'wasm-unsafe-eval'");
    expect(manifest.background.service_worker).toBe("dist/sw.js");
    expect(manifest.background.type).toBe("module");
    expect(manifest.action.default_popup).toBe("popup.html");
  });

  test("version, selftest op, retry on small buffer, and bad-json guards", () => {
    const ver = wasm.call<WasmResponse & { version: string; core: string }>({ op: "version" });
    expect(ver).toEqual({ ok: true, version: "0.0.0-v1", core: "blood-wasm" });

    const st = wasm.call<WasmResponse & { passed: boolean }>({ op: "selftest" });
    expect(st).toEqual({ ok: true, passed: true });

    // Force BUFFER_TOO_SMALL (2) retry with tiny initial capacity.
    const tpls = wasm.call<WasmResponse & { templates: Array<{ id: string }> }>(
      { op: "templates_list" },
      { initialCap: 8 },
    );
    expect(tpls.ok).toBe(true);
    expect(tpls.templates.length).toBe(4);

    const unk = wasm.call({ op: "does_not_exist" });
    expect(unk.ok).toBe(false);
  });
});

describe("stateless crypto & protocol ops", () => {
  test("templates_list returns all 4 built-in templates", () => {
    const res = wasm.call<
      WasmResponse & { templates: Array<{ id: string; name: string; fields: unknown[] }> }
    >({ op: "templates_list" });
    expect(res.ok).toBe(true);
    expect(res.templates.map((t) => t.id)).toEqual([
      "login",
      "credit_card",
      "api_credential",
      "ssh_key",
    ]);
    for (const t of res.templates) {
      expect(t.name.length).toBeGreaterThan(0);
      expect(t.fields.length).toBeGreaterThan(0);
    }
  });

  test("blake3('abc') matches official digest", () => {
    const res = wasm.call<WasmResponse & { hash_hex: string }>({
      op: "blake3",
      data_hex: "616263",
    });
    expect(res).toEqual({ ok: true, hash_hex: BLAKE3_ABC });
  });

  test("qr_encode -> qr_parse round-trip and sas_code 6 digits", () => {
    const psk = "11".repeat(32);
    const room = "22".repeat(16);
    const hpk = "33".repeat(32);
    const enc = wasm.call<WasmResponse & { uri: string }>({
      op: "qr_encode",
      psk_hex: psk,
      room_id_hex: room,
      relay_hint: "wss://relay.example/ws",
      host_pk_hash_hex: hpk,
    });
    expect(enc.ok).toBe(true);
    expect(enc.uri.startsWith("dbpair1:")).toBe(true);

    const dec = wasm.call<
      WasmResponse & {
        version: number;
        room_id_hex: string;
        psk_hex: string;
        relay_hint: string;
        host_pk_hash_hex: string;
      }
    >({ op: "qr_parse", uri: enc.uri });
    expect(dec).toEqual({
      ok: true,
      version: 1,
      room_id_hex: room,
      psk_hex: psk,
      relay_hint: "wss://relay.example/ws",
      host_pk_hash_hex: hpk,
    });

    const sas = wasm.call<WasmResponse & { sas: string }>({
      op: "sas_code",
      handshake_hash_hex: "ab".repeat(32),
    });
    expect(sas.ok).toBe(true);
    expect(sas.sas).toMatch(/^\d{6}$/);
  });

  test("sync_derive_route, approval_match, and rbsr round-trip", () => {
    const rt = wasm.call<WasmResponse & { route_id_hex: string; write_pk_hex: string }>({
      op: "sync_derive_route",
      k_epoch_hex: "44".repeat(32),
      vault_id_hex: "55".repeat(32),
    });
    expect(rt.ok).toBe(true);
    expect(rt.route_id_hex).toMatch(/^[0-9a-f]{64}$/);
    expect(rt.write_pk_hex).toMatch(/^[0-9a-f]{64}$/);

    expect(
      wasm.call<WasmResponse & { matched: boolean }>({
        op: "approval_match",
        query: "PROD",
        title: "API Key",
        username: "svc",
        url: "https://api.example",
        tags: ["prod", "ops"],
      }),
    ).toEqual({ ok: true, matched: true });

    expect(
      wasm.call<WasmResponse & { matched: boolean }>({
        op: "approval_match",
        query: "nomatch",
        title: "API Key",
        username: "svc",
        url: "https://api.example",
        tags: ["prod"],
      }),
    ).toEqual({ ok: true, matched: false });

    const h1 = "aa".repeat(32);
    const h2 = "bb".repeat(32);
    const init = wasm.call<WasmResponse & { msg_hex: string }>({
      op: "rbsr_init",
      hashes: [h1],
    });
    expect(init.ok).toBe(true);
    const step = wasm.call<
      WasmResponse & {
        next_hex: string;
        deferred_count: number;
        we_want: string[];
        peer_missing: string[];
        done: boolean;
      }
    >({
      op: "rbsr_step",
      hashes: [h2, h1],
      incoming_hex: init.msg_hex,
    });
    expect(step.ok).toBe(true);
    expect(step.deferred_count).toBe(0);
    expect(step.peer_missing).toEqual([h2]);
    expect(step.we_want).toEqual([]);
    expect(step.done).toBe(true);
  });

  test("ws_throttle_decode parses 0x54 || u64_le(5000) || 'busy'", () => {
    const buf = new Uint8Array(1 + 8 + 4);
    buf[0] = 0x54;
    new DataView(buf.buffer).setBigUint64(1, 5000n, true);
    buf.set(new TextEncoder().encode("busy"), 9);
    const res = wasm.call<WasmResponse & { retry_after_ms: number; reason: string }>({
      op: "ws_throttle_decode",
      payload_hex: bytesToHex(buf),
    });
    expect(res).toEqual({ ok: true, retry_after_ms: 5000, reason: "busy" });
  });
});

describe("stateless CMT-4 vault snapshot & recovery", () => {
  test("full CRUD lifecycle, overview secrecy, wrong password, and RS recovery", () => {
    const init = wasm.call<
      WasmResponse & {
        vault_id: string;
        device_id: string;
        secret_key: string;
        recovery_key_id: string;
        recovery_words: string;
        state_blob: string;
      }
    >({
      op: "vault_init",
      password: "master-password-123",
      rand_hex: randomHex(288),
      fast_kdf: true,
    });
    expect(init.ok).toBe(true);
    expect(init.vault_id).toMatch(/^[0-9a-f]{64}$/);
    expect(init.device_id).toMatch(/^[0-9a-f]{64}$/);
    expect(init.secret_key).toMatch(/^[0-9a-f]{64}$/);
    expect(init.recovery_key_id).toMatch(/^[0-9a-f]{32}$/);

    // Verify RS(24,20) recovery with 2 '?' erasures.
    const tokens = init.recovery_words.split(" ");
    expect(tokens.length).toBe(24);
    tokens[3] = "?";
    tokens[17] = "?";
    const rec = wasm.call<WasmResponse & { corrected: number }>({
      op: "vault_recover_verify",
      words: tokens.join(" "),
      key_id_hex: init.recovery_key_id,
    });
    expect(rec).toEqual({ ok: true, corrected: 2 });

    const badRec = wasm.call({
      op: "vault_recover_verify",
      words: tokens.join(" "),
      key_id_hex: "00".repeat(16),
    });
    expect(badRec.ok).toBe(false);

    const itemId = randomHex(16);
    const n1 = randomHex(24);
    const add = wasm.call<WasmResponse & { id: string; state_blob: string }>({
      op: "vault_add",
      password: "master-password-123",
      secret_key: init.secret_key,
      state_blob: init.state_blob,
      item_id_hex: itemId,
      nonce_hex: n1,
      title: "Example Mail",
      username: "alice@example.com",
      password_val: "ultra-secret-pw",
      url: "https://mail.example.com",
      notes: "private-note",
      template: "login",
      tags: ["mail"],
    });
    expect(add.ok).toBe(true);
    expect(add.id).toBe(itemId);

    // Nonce reuse is rejected.
    const reuse = wasm.call({
      op: "vault_add",
      password: "master-password-123",
      secret_key: init.secret_key,
      state_blob: add.state_blob,
      item_id_hex: randomHex(16),
      nonce_hex: n1,
      title: "Other",
      username: "bob",
      password_val: "pw",
      url: "",
      notes: "",
    });
    expect(reuse.ok).toBe(false);

    // Unlock list is overview-only (no password or notes!).
    const list = wasm.call<
      WasmResponse & { vault_id: string; device_id: string; items: Array<Record<string, unknown>> }
    >({
      op: "vault_unlock_list",
      password: "master-password-123",
      secret_key: init.secret_key,
      state_blob: add.state_blob,
    });
    expect(list.ok).toBe(true);
    expect(list.items.length).toBe(1);
    const rawList = JSON.stringify(list);
    expect(rawList).not.toContain("ultra-secret-pw");
    expect(rawList).not.toContain("private-note");
    expect(list.items[0]!.password).toBeUndefined();

    // Get returns full secret item.
    const got = wasm.call<
      WasmResponse & { title: string; password: string; notes: string; template: string }
    >({
      op: "vault_get",
      password: "master-password-123",
      secret_key: init.secret_key,
      state_blob: add.state_blob,
      id: itemId,
    });
    expect(got.ok).toBe(true);
    expect(got.password).toBe("ultra-secret-pw");
    expect(got.notes).toBe("private-note");

    // Edit updates fields.
    const edit = wasm.call<WasmResponse & { id: string; state_blob: string }>({
      op: "vault_edit",
      password: "master-password-123",
      secret_key: init.secret_key,
      state_blob: add.state_blob,
      nonce_hex: randomHex(24),
      id: itemId,
      title: "Example Mail 2",
      password_val: "rotated-pw",
    });
    expect(edit.ok).toBe(true);
    const got2 = wasm.call<WasmResponse & { title: string; password: string }>({
      op: "vault_get",
      password: "master-password-123",
      secret_key: init.secret_key,
      state_blob: edit.state_blob,
      id: itemId,
    });
    expect(got2.title).toBe("Example Mail 2");
    expect(got2.password).toBe("rotated-pw");

    // Wrong password fails.
    expect(
      wasm.call({
        op: "vault_unlock_list",
        password: "wrong-password",
        secret_key: init.secret_key,
        state_blob: edit.state_blob,
      }).ok,
    ).toBe(false);

    // Delete removes item.
    const del = wasm.call<WasmResponse & { id: string; state_blob: string }>({
      op: "vault_delete",
      password: "master-password-123",
      secret_key: init.secret_key,
      state_blob: edit.state_blob,
      nonce_hex: randomHex(24),
      id: itemId,
    });
    expect(del.ok).toBe(true);
    expect(
      wasm.call({
        op: "vault_get",
        password: "master-password-123",
        secret_key: init.secret_key,
        state_blob: del.state_blob,
        id: itemId,
      }).ok,
    ).toBe(false);
  });

  test("controller never persists plaintext password or secret_key", async () => {
    const mem = new MemoryStorage();
    const ctrl = new ExtensionController({
      loadWasm: async () => wasm,
      storage: new VaultStorage(mem),
    });
    const init = await ctrl.handle({
      type: "init",
      password: "never-persist-this-password",
      vaultName: "TestVault",
      fastKdf: true,
    });
    expect(init.ok).toBe(true);
    const secretKey = String(init.secret_key);
    await ctrl.handle({
      type: "add",
      title: "SecretEntry",
      username: "alice-unique",
      passwordVal: "never-persist-item-secret",
      url: "https://example.org",
      notes: "hidden-note",
    });

    // Pair URI must never persist psk_hex in storage.
    const psk = "de".repeat(32);
    const enc = wasm.call<WasmResponse & { uri: string }>({
      op: "qr_encode",
      psk_hex: psk,
      room_id_hex: "ca".repeat(16),
      relay_hint: "",
      host_pk_hash_hex: "fe".repeat(32),
    });
    const paired = await ctrl.handle({ type: "pair_parse", uri: enc.uri, label: "Phone" });
    expect(paired.ok).toBe(true);
    expect(JSON.stringify(paired)).not.toContain(psk);

    const dumped = JSON.stringify(mem.snapshot());
    expect(dumped).not.toContain("never-persist-this-password");
    expect(dumped).not.toContain(secretKey);
    expect(dumped).not.toContain("never-persist-item-secret");
    expect(dumped).not.toContain("hidden-note");
    expect(dumped).not.toContain("SecretEntry");
    expect(dumped).not.toContain("alice-unique");
    expect(dumped).not.toContain(psk);
    const snap = mem.snapshot();
    const activity = snap.activity as Array<{ kind: string; detail: string }>;
    const itemLog = activity.find((a) => a.kind === "item");
    expect(itemLog?.detail).toMatch(/^item_added \([0-9a-f]{8}\)$/);
  });

  test("relay uses 20s heartbeat timer while OPEN and 30s alarm solely for reconnect", async () => {
    expect(HEARTBEAT_INTERVAL_MS).toBe(20_000);
    expect(PING_INTERVAL_MINUTES).toBe(0.5);
    const sent: Uint8Array[] = [];
    const listeners = new Map<string, Array<(ev: unknown) => void>>();
    const alarms: Array<{ name: string; info: { delayInMinutes?: number; periodInMinutes?: number } }> = [];
    let socketCount = 0;
    const intervals = new Map<number, { fn: () => void; ms: number }>();
    let nextTimer = 1;
    let clearedTimers = 0;
    const fakeSock = {
      binaryType: "blob",
      readyState: 1,
      send(data: Uint8Array) {
        sent.push(new Uint8Array(data));
      },
      close() {},
      addEventListener(type: string, cb: (ev: unknown) => void) {
        const arr = listeners.get(type) ?? [];
        arr.push(cb);
        listeners.set(type, arr);
      },
    };
    const emit = (type: string, ev: unknown) => {
      for (const cb of listeners.get(type) ?? []) cb(ev);
    };

    const mem = new MemoryStorage();
    let nowMs = 1_000_000;
    const ctrl = new ExtensionController({
      loadWasm: async () => wasm,
      storage: new VaultStorage(mem),
      createSocket: () => {
        socketCount += 1;
        return fakeSock as unknown as WebSocket;
      },
      scheduleAlarm: (name, info) => alarms.push({ name, info }),
      setInterval: (fn, ms) => {
        const id = nextTimer++;
        intervals.set(id, { fn, ms });
        return id as unknown as ReturnType<typeof setInterval>;
      },
      clearInterval: (id) => {
        if (intervals.delete(id as unknown as number)) clearedTimers += 1;
      },
      now: () => nowMs,
    });
    await ctrl.handle({
      type: "init",
      password: "pw",
      relayUrl: "wss://relay.example/ws",
      fastKdf: true,
    });
    emit("open", {});
    expect(sent.length).toBe(1);
    expect(sent[0]!.length).toBe(41);
    expect(sent[0]![0]).toBe(0x31);
    const pingAlarm = alarms.find((a) => a.name === PING_ALARM);
    expect(pingAlarm?.info.periodInMinutes).toBe(0.5);
    expect(intervals.size).toBe(1);
    const hb = [...intervals.values()][0]!;
    expect(hb.ms).toBe(20_000);

    // RelayPeers: selfId=7, peers=[7, 9]
    const peersFrame = new Uint8Array(6 + 8);
    peersFrame[0] = 0x32;
    const pdv = new DataView(peersFrame.buffer);
    pdv.setUint32(1, 7, true);
    peersFrame[5] = 2;
    pdv.setUint32(6, 7, true);
    pdv.setUint32(10, 9, true);
    emit("message", { data: peersFrame.buffer });

    // PING_ALARM does not send duplicate ping while OPEN; 20s interval timer does.
    await ctrl.onAlarm(PING_ALARM);
    expect(sent.length).toBe(1);
    hb.fn();
    expect(sent.length).toBe(2);

    // Socket error clears the heartbeat interval; re-open restarts it so close also clears it.
    emit("error", {});
    expect(intervals.size).toBe(0);
    expect(clearedTimers).toBe(1);
    emit("open", {});
    expect(intervals.size).toBe(1);

    // Binary THROTTLE: 0x54 || u64_le(5000) || "busy"
    const th = new Uint8Array(13);
    th[0] = 0x54;
    new DataView(th.buffer).setBigUint64(1, 5000n, true);
    th.set(new TextEncoder().encode("busy"), 9);
    emit("message", { data: th.buffer });
    await Bun.sleep(5);

    emit("close", { code: 4029, reason: "busy" });
    expect(intervals.size).toBe(0);
    expect(clearedTimers).toBe(2);
    const st = (await ctrl.handle({ type: "status" })) as unknown as ExtensionStatus;
    expect(st.relayStatus).toBe("throttled");
    expect(st.throttledUntil).toBe(nowMs + 5000);
    expect(alarms.some((a) => a.name === RECONNECT_ALARM)).toBe(true);

    // After throttle window passes, PING_ALARM reconnects when socket is closed.
    nowMs += 6_000;
    const beforeSockets = socketCount;
    await ctrl.onAlarm(PING_ALARM);
    expect(socketCount).toBe(beforeSockets + 1);
  });

  test("import_blob validates hex/size, verifies before overwrite, and stages when locked", async () => {
    expect(MAX_STATE_BLOB_HEX).toBe(3_500_000);
    const v1 = wasm.call<WasmResponse & { secret_key: string; state_blob: string }>({
      op: "vault_init",
      password: "pw1",
      rand_hex: randomHex(288),
      fast_kdf: true,
    });
    const v2 = wasm.call<WasmResponse & { secret_key: string; state_blob: string }>({
      op: "vault_init",
      password: "pw2",
      rand_hex: randomHex(288),
      fast_kdf: true,
    });
    expect(v1.ok && v2.ok).toBe(true);

    const mem = new MemoryStorage();
    const ctrl = new ExtensionController({
      loadWasm: async () => wasm,
      storage: new VaultStorage(mem),
    });
    const init = await ctrl.handle({ type: "init", password: "pw0", fastKdf: true });
    expect(init.ok).toBe(true);
    const origBlob = String(mem.snapshot().state_blob);
    const origSk = String(init.secret_key);

    // Reject odd-length, non-hex, and oversized blobs without touching storage.
    expect((await ctrl.handle({ type: "import_blob", stateBlob: "a".repeat(257) })).ok).toBe(false);
    expect((await ctrl.handle({ type: "import_blob", stateBlob: "zz".repeat(128) })).ok).toBe(false);
    expect((await ctrl.handle({ type: "import_blob", stateBlob: "ab".repeat(1_750_001) })).ok).toBe(false);
    // Reject wrong credentials while unlocked without overwriting existing snapshot.
    expect(
      (await ctrl.handle({ type: "import_blob", stateBlob: v1.state_blob, password: "wrong", secretKey: v1.secret_key })).ok,
    ).toBe(false);
    expect(mem.snapshot().state_blob).toBe(origBlob);

    // Lock, then import without credentials -> staged as pending_import, state_blob untouched.
    await ctrl.handle({ type: "lock" });
    const staged = await ctrl.handle({ type: "import_blob", stateBlob: v1.state_blob, vaultName: "Imported" });
    expect(staged.ok).toBe(true);
    expect(staged.pending).toBe(true);
    expect(mem.snapshot().state_blob).toBe(origBlob);
    expect((mem.snapshot().pending_import as { stateBlob: string }).stateBlob).toBe(v1.state_blob);

    // Wrong unlock keeps state_blob untouched.
    expect((await ctrl.handle({ type: "unlock", password: "bad", secretKey: v1.secret_key })).ok).toBe(false);
    expect(mem.snapshot().state_blob).toBe(origBlob);

    // Valid unlock commits pending_import and clears pending_import.
    const unlocked = await ctrl.handle({ type: "unlock", password: "pw1", secretKey: v1.secret_key });
    expect(unlocked.ok).toBe(true);
    expect(unlocked.imported).toBe(true);
    expect(mem.snapshot().state_blob).toBe(v1.state_blob);
    expect(mem.snapshot().pending_import).toBeUndefined();

    // Direct verified import with explicit credentials replaces snapshot immediately.
    const direct = await ctrl.handle({
      type: "import_blob",
      stateBlob: v2.state_blob,
      password: "pw2",
      secretKey: v2.secret_key,
    });
    expect(direct.ok).toBe(true);
    expect(mem.snapshot().state_blob).toBe(v2.state_blob);

    // Confirm old credentials no longer unlock v2.
    await ctrl.handle({ type: "lock" });
    expect((await ctrl.handle({ type: "unlock", password: "pw0", secretKey: origSk })).ok).toBe(false);
  });

  test("withVaultLock serializes concurrent add mutations without clobbering", async () => {
    const inner = new MemoryStorage();
    const slow: KvBackend = {
      async get(keys) {
        await Bun.sleep(2);
        return inner.get(keys);
      },
      async set(items) {
        await Bun.sleep(2);
        return inner.set(items);
      },
      async remove(keys) {
        await Bun.sleep(1);
        return inner.remove(keys);
      },
    };
    const ctrl = new ExtensionController({
      loadWasm: async () => wasm,
      storage: new VaultStorage(slow),
    });
    expect((await ctrl.handle({ type: "init", password: "pw", fastKdf: true })).ok).toBe(true);
    const results = await Promise.all([
      ctrl.handle({ type: "add", title: "One", username: "u1", passwordVal: "p1", url: "", notes: "" }),
      ctrl.handle({ type: "add", title: "Two", username: "u2", passwordVal: "p2", url: "", notes: "" }),
      ctrl.handle({ type: "add", title: "Three", username: "u3", passwordVal: "p3", url: "", notes: "" }),
    ]);
    expect(results.every((r) => r.ok)).toBe(true);
    const listed = (await ctrl.handle({ type: "list" })) as { ok: boolean; items: Array<{ title: string }> };
    expect(listed.ok).toBe(true);
    expect(listed.items.map((i) => i.title).sort()).toEqual(["One", "Three", "Two"]);
  });

  test("rejects oversized state_blob before writing to storage.local", async () => {
    const mem = new MemoryStorage();
    const fakeWasm = {
      call(req: Record<string, unknown>) {
        if (req.op === "vault_init") {
          return {
            ok: true,
            vault_id: "11".repeat(32),
            device_id: "22".repeat(32),
            secret_key: "33".repeat(32),
            recovery_key_id: "44".repeat(16),
            recovery_words: "0 ".repeat(24).trim(),
            state_blob: "aa".repeat(1_750_001),
          };
        }
        return { ok: false, error: "unexpected" };
      },
    } as unknown as DeadboltWasm;
    const ctrl = new ExtensionController({
      loadWasm: async () => fakeWasm,
      storage: new VaultStorage(mem),
    });
    const res = await ctrl.handle({ type: "init", password: "pw", fastKdf: true });
    expect(res.ok).toBe(false);
    expect(mem.snapshot().state_blob).toBeUndefined();
  });

  test("rejects wrong secret_key, tampered state_blob, and duplicate JSON keys", () => {
    const init = wasm.call<WasmResponse & { secret_key: string; state_blob: string }>({
      op: "vault_init",
      password: "pw",
      rand_hex: randomHex(288),
      fast_kdf: true,
    });
    expect(init.ok).toBe(true);
    expect(
      wasm.call({
        op: "vault_unlock_list",
        password: "pw",
        secret_key: "00".repeat(32),
        state_blob: init.state_blob,
      }).ok,
    ).toBe(false);

    const last = init.state_blob.slice(-1) === "a" ? "b" : "a";
    const tampered = init.state_blob.slice(0, -1) + last;
    expect(
      wasm.call({
        op: "vault_unlock_list",
        password: "pw",
        secret_key: init.secret_key,
        state_blob: tampered,
      }).ok,
    ).toBe(false);

    // Raw duplicate JSON key check directly against dbw_call export.
    const mod = new WebAssembly.Instance(new WebAssembly.Module(wasmBytes), {});
    const e = mod.exports as {
      memory: WebAssembly.Memory;
      blood_alloc: (s: number, a: number) => number;
      blood_free: (p: number, s: number) => void;
      dbw_call: (rp: number, rl: number, op: number, ol: number, wp: number) => number;
    };
    const raw = new TextEncoder().encode('{"op":"version","op":"selftest"}');
    const rp = e.blood_alloc(raw.length, 1);
    const op = e.blood_alloc(512, 1);
    const wp = e.blood_alloc(8, 8);
    new Uint8Array(e.memory.buffer, rp, raw.length).set(raw);
    const rc = e.dbw_call(rp, raw.length, op, 512, wp);
    const n = Number(new DataView(e.memory.buffer, wp, 8).getBigUint64(0, true));
    const resp = JSON.parse(new TextDecoder().decode(new Uint8Array(e.memory.buffer, op, n))) as WasmResponse;
    e.blood_free(rp, raw.length);
    e.blood_free(op, 512);
    e.blood_free(wp, 8);
    expect(rc).toBe(0);
    expect(resp.ok).toBe(false);
  });
});

describe("Wave 5a live protocol ops, autofill, and SyncCoordinator", () => {
  test("cpace_start <-> cpace_finish matches iskm_hex and confirm_hex with sealed state", () => {
    const sid = "ab".repeat(16);
    const skI = randomHex(32);
    const skR = randomHex(32);
    const si = wasm.call<WasmResponse & { msg_hex: string; state_hex: string }>({
      op: "cpace_start",
      password: "able-acid-actor-adapt-admit",
      sid_hex: sid,
      rand_hex: randomHex(32),
      session_key_hex: skI,
    });
    const sr = wasm.call<WasmResponse & { msg_hex: string; state_hex: string }>({
      op: "cpace_start",
      password: "able-acid-actor-adapt-admit",
      sid_hex: sid,
      rand_hex: randomHex(32),
      session_key_hex: skR,
    });
    expect(si.ok && sr.ok).toBe(true);
    expect(si.msg_hex).toMatch(/^[0-9a-f]{64}$/);
    expect(si.state_hex.startsWith("01")).toBe(true);

    expect(
      wasm.call({
        op: "cpace_finish",
        state_hex: si.state_hex,
        session_key_hex: randomHex(32),
        peer_msg_hex: sr.msg_hex,
        is_initiator: true,
      }).ok,
    ).toBe(false);

    const fi = wasm.call<WasmResponse & { iskm_hex: string; confirm_hex: string; my_confirm_hex: string; peer_confirm_hex: string }>({
      op: "cpace_finish",
      state_hex: si.state_hex,
      session_key_hex: skI,
      peer_msg_hex: sr.msg_hex,
      is_initiator: true,
    });
    const fr = wasm.call<WasmResponse & { iskm_hex: string; confirm_hex: string; my_confirm_hex: string; peer_confirm_hex: string }>({
      op: "cpace_finish",
      state_hex: sr.state_hex,
      session_key_hex: skR,
      peer_msg_hex: si.msg_hex,
      is_initiator: false,
    });
    expect(fi.ok && fr.ok).toBe(true);
    expect(fi.iskm_hex.length).toBe(128);
    expect(fi.iskm_hex).toBe(fr.iskm_hex);
    expect(fi.confirm_hex).toBe(fr.confirm_hex);
    expect(fi.my_confirm_hex).toBe(fr.peer_confirm_hex);
    expect(fi.peer_confirm_hex).toBe(fr.my_confirm_hex);
  });

  test("ask_keygen -> ask_seal_request -> ask_open_deny and ask_open_grant round-trip", () => {
    const kg = wasm.call<WasmResponse & { ask_sk_hex: string; ask_pk_hex: string; fingerprint_hex: string }>({
      op: "ask_keygen",
      rand_hex: "12".repeat(32),
    });
    expect(kg.ok).toBe(true);
    expect(kg.ask_sk_hex.length).toBe(64);
    expect(kg.ask_pk_hex.length).toBe(64);
    expect(kg.fingerprint_hex.length).toBe(32);

    const appKemPk = "3a699b1cfec4ddf8ea3b706353eb7f92684d76a52ea358ee37e62b6defbc5360";
    const appEdPk = "88df556413538b002015e9619b01bdb5cc48c7215645792563f5460f7307a763";
    const sessionKey = "bc".repeat(32);
    const sealed = wasm.call<WasmResponse & { req_id_hex: string; eph_sk_sealed_hex: string; enc_hex: string; ct_hex: string }>({
      op: "ask_seal_request",
      vault_id_hex: "78".repeat(32),
      requester_device_id_hex: "9a".repeat(32),
      ask_sk_hex: kg.ask_sk_hex,
      approver_kem_pk_hex: appKemPk,
      session_key_hex: sessionKey,
      query: "github",
      reason: "login",
      now_secs: 1700000000,
      ttl_secs: 120,
      rand_hex: "de".repeat(96),
    });
    expect(sealed.ok).toBe(true);
    expect(sealed.req_id_hex).toBe("de".repeat(16));
    expect(sealed.enc_hex.length).toBe(64);

    const denyEnc = "e62492d40ab10d0f43fdaa89e1f2107e1e2d059d23a1f00c487a7e62b5c6e67d";
    const denyCt =
      "1d1e87680f19eb227adc9124bc03906c8036f6771ffbfc92640591a8640dd70ba0e6b4796552d20fdab06c903dc2fa5def99043e766917ab63e263cb53b855fa1d131df403b1884425dfd68e7d0665d01ae62fbbe0ad08859ae6b0a2a6630cdb9adc80b91b48a2a216ee965b0a51b7bbf0cf8be6f71129432750a113db9f07917de4e2767c03dd71c6d6e86b04b52ffa5b3d78922bd25204ea2749e35660f6b922b2c7ce9d24d7d612e0825bff9cf97bfa92d3e21c6960eb";
    const deny = wasm.call<WasmResponse & { req_id_hex: string; reason: string }>({
      op: "ask_open_deny",
      eph_sk_sealed_hex: sealed.eph_sk_sealed_hex,
      session_key_hex: sessionKey,
      enc_hex: denyEnc,
      ct_hex: denyCt,
    });
    expect(deny).toEqual({ ok: true, req_id_hex: sealed.req_id_hex, reason: "user denied" });

    // Wrong session key and tampered ciphertext fail.
    expect(
      wasm.call({
        op: "ask_open_deny",
        eph_sk_sealed_hex: sealed.eph_sk_sealed_hex,
        session_key_hex: "00".repeat(32),
        enc_hex: denyEnc,
        ct_hex: denyCt,
      }).ok,
    ).toBe(false);
    const badDenyCt = denyCt.slice(0, -1) + (denyCt.endsWith("0") ? "1" : "0");
    expect(
      wasm.call({
        op: "ask_open_deny",
        eph_sk_sealed_hex: sealed.eph_sk_sealed_hex,
        session_key_hex: sessionKey,
        enc_hex: denyEnc,
        ct_hex: badDenyCt,
      }).ok,
    ).toBe(false);

    const grantEnc = "07907fcd42e3d8f77323c558a15c3a116668c45d5b10b79039482dc76b5ec862";
    const grantCt =
      "41070a400495d25ae54656e1e4e2004ba2918646d6abf01af54fcf3b4a6a2429c99ba79d3645f89c041cdcbba9fdd4a9f5ae8ac3d34fbfd67bb21bcd5823d47837383c6200d337351a0d607c8ed5bc581f7fa4d1e7babaf0d3ded7519a99a662473e62fe966b4c9d4c3424f5cf1c6836bcdcc0ae9c7c057595113d63dd4a0bbbb7100957995af8723db28a3340de3031d35799de6e55ea45789139fb191c3d224c533cbdae5f7cc7724bfc82729d37e8cd8e7017bfe3f28b6b6cf4595aa32707df51e3ecdb849fa5ab825e88471a5bec65b5c5e56f4ae6c007ff9e4bfef79995e4c0c7dce4d61d1dbf635f9fe60428faabf959823a00a3fff8ce";
    const grant = wasm.call<
      WasmResponse & { title: string; fields: Array<{ name: string; value: string; is_secret: boolean }>; issued_at: number }
    >({
      op: "ask_open_grant",
      eph_sk_sealed_hex: sealed.eph_sk_sealed_hex,
      session_key_hex: sessionKey,
      enc_hex: grantEnc,
      ct_hex: grantCt,
      expected_req_id_hex: sealed.req_id_hex,
      approver_ed_pk_hex: appEdPk,
      now_secs: 1700000020,
    });
    expect(grant.ok).toBe(true);
    expect(grant.title).toBe("GitHub");
    expect(grant.fields).toEqual([
      { name: "username", value: "octo", is_secret: false },
      { name: "password", value: "hunter2", is_secret: true },
    ]);
  });

  test("pair_code_parse accepts valid mixed-case codes and rejects malformed input", () => {
    const ok = wasm.call<WasmResponse & { room_id_hex: string; words_str: string }>({
      op: "pair_code_parse",
      code: "ab23.Able-ACID-actor-adapt-cricket",
    });
    expect(ok.ok).toBe(true);
    expect(ok.room_id_hex).toMatch(/^[0-9a-f]{32}$/);
    expect(ok.words_str).toBe("able-acid-actor-adapt-cricket");

    for (const bad of [
      "AB01.able-acid-actor-adapt-admit",
      "AB23-able-acid-actor-adapt-admit",
      "AB23.able-acid-actor-adapt",
      "AB23.able-acid-actor-adapt-admit-adult",
      "AB23.able-acid-actor-adapt-notaword",
      " AB23.able-acid-actor-adapt-admit",
      "AB2.able-acid-actor-adapt-admit",
    ]) {
      expect(wasm.call({ op: "pair_code_parse", code: bad }).ok).toBe(false);
    }
  });

  test("sync_seal_frame -> sync_open_frame round-trip and tamper rejection", () => {
    const key = randomHex(32);
    const nonce = randomHex(24);
    const aad = "646273796e63";
    const pt = bytesToHex(new TextEncoder().encode("rbsr-payload"));
    const sealed = wasm.call<WasmResponse & { ct_hex: string }>({
      op: "sync_seal_frame",
      key_hex: key,
      nonce_hex: nonce,
      aad_hex: aad,
      plaintext_hex: pt,
    });
    expect(sealed.ok).toBe(true);
    const opened = wasm.call<WasmResponse & { plaintext_hex: string }>({
      op: "sync_open_frame",
      key_hex: key,
      nonce_hex: nonce,
      aad_hex: aad,
      ct_hex: sealed.ct_hex,
    });
    expect(opened).toEqual({ ok: true, plaintext_hex: pt });

    const flipped = sealed.ct_hex.slice(0, -1) + (sealed.ct_hex.endsWith("a") ? "b" : "a");
    expect(
      wasm.call({ op: "sync_open_frame", key_hex: key, nonce_hex: nonce, aad_hex: aad, ct_hex: flipped }).ok,
    ).toBe(false);
    expect(
      wasm.call({ op: "sync_open_frame", key_hex: key, nonce_hex: nonce, aad_hex: "00", ct_hex: sealed.ct_hex }).ok,
    ).toBe(false);
  });

  test("findAndFillLogin fills visible username and password, dispatches events, skips hidden", () => {
    const makeInput = (opts: Partial<InputLike> = {}) => {
      const events: Array<{ type: string; bubbles: boolean }> = [];
      const node: InputLike & { events: typeof events } = {
        type: opts.type ?? "text",
        value: "",
        disabled: opts.disabled ?? false,
        readOnly: opts.readOnly ?? false,
        hidden: opts.hidden ?? false,
        style: opts.style ?? {},
        getAttribute: opts.getAttribute ?? (() => null),
        dispatchEvent(ev: Event) {
          events.push({ type: ev.type, bubbles: ev.bubbles });
          return true;
        },
        events,
      };
      return node;
    };

    const hiddenToken = makeInput({ type: "hidden" });
    const visibleUser = makeInput({ type: "email" });
    const displayNoneUser = makeInput({ type: "text", style: { display: "none" } });
    const hiddenPw = makeInput({ type: "password", hidden: true });
    const visiblePw = makeInput({ type: "password" });

    const doc = { querySelectorAll: () => [hiddenToken, visibleUser, displayNoneUser, hiddenPw, visiblePw] };
    const res = findAndFillLogin(doc, "alice@example.com", "s3cr3t");
    expect(res).toEqual({ filledUsername: true, filledPassword: true });
    expect(hiddenToken.value).toBe("");
    expect(displayNoneUser.value).toBe("");
    expect(hiddenPw.value).toBe("");
    expect(visibleUser.value).toBe("alice@example.com");
    expect(visiblePw.value).toBe("s3cr3t");
    expect(visibleUser.events).toEqual([
      { type: "input", bubbles: true },
      { type: "change", bubbles: true },
    ]);
    expect(visiblePw.events).toEqual([
      { type: "input", bubbles: true },
      { type: "change", bubbles: true },
    ]);
  });

  test("SyncCoordinator loopback completes CPace pairing and encrypted RBSR sync", async () => {
    const route = "ee".repeat(32);
    const peers = new Map<number, SyncCoordinator>();
    const makeRelay = (selfId: number): RelayTransport => ({
      getSelfPeerId: () => selfId,
      getActiveRouteHex: () => route,
      forward(dstId: number, inner: Uint8Array) {
        const target = peers.get(dstId);
        if (!target) return false;
        const copy = new Uint8Array(inner);
        queueMicrotask(() => {
          void target.handleForward({
            routeIdHex: route,
            dstId,
            srcId: selfId,
            srcPeerHex: formatPeerId(selfId),
            inner: copy,
            rawLen: 41 + copy.length,
          });
        });
        return true;
      },
    });

    const pairedA: PairedDevice[] = [];
    const pairedB: PairedDevice[] = [];
    const logsB: string[] = [];
    const shared = Array.from({ length: 40 }, (_, i) => i.toString(16).padStart(64, "0"));
    const extra = "ff".repeat(32);
    const coordA = new SyncCoordinator({
      relay: makeRelay(1),
      wasm: async () => wasm,
      onPaired: async (d) => { pairedA.push(d); },
      getLocalHashes: async () => shared,
      timeoutMs: 2000,
    });
    const coordB = new SyncCoordinator({
      relay: makeRelay(2),
      wasm: async () => wasm,
      onPaired: async (d) => { pairedB.push(d); },
      onLog: (_k, detail) => { logsB.push(detail); },
      getLocalHashes: async () => [...shared, extra],
      timeoutMs: 2000,
    });
    peers.set(1, coordA);
    peers.set(2, coordB);

    const code = "AB23.able-acid-actor-adapt-admit";
    const respP = coordB.pairByCode(code, "00000001", { role: "responder", label: "Alice" });
    const initP = coordA.pairByCode(code, "00000002", { role: "initiator", label: "Bob" });
    const [resA, resB] = await Promise.all([initP, respP]);

    expect(resA.confirmHex).toBe(resB.confirmHex);
    expect(resA.routeKeyHex).toBe(resB.routeKeyHex);
    expect(pairedA.length).toBe(1);
    expect(pairedB.length).toBe(1);
    expect(pairedA[0]!.confirmHex).toBe(resA.confirmHex);

    // Follow-up encrypted RBSR sync using derived routeKeyHex (fingerprint round -> initiator gets missing hash).
    const syncRes = await coordA.syncWithPeer("00000002", resA.routeKeyHex, shared);
    expect(syncRes.done).toBe(true);
    expect(syncRes.weWant).toEqual([extra]);
    expect(syncRes.peerMissing).toEqual([]);
    expect(logsB.some((l) => l.startsWith("sync_step "))).toBe(true);

    // Mismatched code fails confirmation on initiator.
    const badResp = coordB.pairByCode("AB23.able-acid-actor-adapt-adult", "00000001", { role: "responder" });
    const badInit = coordA.pairByCode("AB23.able-acid-actor-adapt-admit", "00000002", { role: "initiator" });
    await expect(badInit).rejects.toThrow("pairing confirmation mismatch");
    await badResp;
  });

  test("fill_active_tab fills explicit item and logs opaque entry; ask_device works while locked", async () => {
    const filled: Array<{ u: string; p: string }> = [];
    const mem = new MemoryStorage();
    const ctrl = new ExtensionController({
      loadWasm: async () => wasm,
      storage: new VaultStorage(mem),
      fillActiveTab: async (u, p) => {
        filled.push({ u, p });
        return { filledUsername: true, filledPassword: true };
      },
    });
    expect((await ctrl.handle({ type: "init", password: "pw", fastKdf: true })).ok).toBe(true);
    const added = await ctrl.handle({
      type: "add",
      title: "BankSecret",
      username: "user1",
      passwordVal: "pw1",
      url: "https://bank.example",
      notes: "",
    });
    expect(added.ok).toBe(true);
    const fillRes = await ctrl.handle({ type: "fill_active_tab", id: String(added.id) });
    expect(fillRes).toEqual({ ok: true, filledUsername: true, filledPassword: true });
    expect(filled).toEqual([{ u: "user1", p: "pw1" }]);
    const dumped = JSON.stringify(mem.snapshot());
    expect(dumped).not.toContain("BankSecret");
    expect(dumped).toContain(`item_filled (${String(added.id).slice(0, 8)})`);

    // Locked ask_device invokes requestApproval without requiring vault session.
    await ctrl.handle({ type: "lock" });
    const askRes = await ctrl.handle({
      type: "ask_device",
      vaultIdHex: "78".repeat(32),
      requesterDeviceIdHex: "9a".repeat(32),
      approverKemPkHex: "3a699b1cfec4ddf8ea3b706353eb7f92684d76a52ea358ee37e62b6defbc5360",
      approverEdPkHex: "88df556413538b002015e9619b01bdb5cc48c7215645792563f5460f7307a763",
      query: "github",
      reason: "login",
      peerIdHex: "00000002",
    });
    // Fails with "relay not connected" (NOT "vault is locked"), proving locked-client path runs.
    expect(askRes).toEqual({ ok: false, error: "relay not connected" });
  });

  test("gen_password and gen_passphrase via WASM", () => {
    const randHex = "42".repeat(32);
    const pw = wasm.call<WasmResponse & { password: string }>({
      op: "gen_password",
      rand_hex: randHex,
      len: 24,
      avoid_ambiguous: true,
    });
    expect(pw.ok).toBe(true);
    expect(pw.password.length).toBe(24);
    expect(/[lI1O0]/.test(pw.password)).toBe(false);
    expect(/[a-z]/.test(pw.password)).toBe(true);
    expect(/[A-Z]/.test(pw.password)).toBe(true);
    expect(/[0-9]/.test(pw.password)).toBe(true);

    const pp = wasm.call<WasmResponse & { passphrase: string }>({
      op: "gen_passphrase",
      rand_hex: randHex,
      words: 5,
      sep: ".",
    });
    expect(pp.ok).toBe(true);
    expect(pp.passphrase.split(".").length).toBe(5);

    const short = wasm.call<WasmResponse>({ op: "gen_password", rand_hex: "00".repeat(16) });
    expect(short.ok).toBe(false);
    const empty = wasm.call<WasmResponse>({
      op: "gen_password",
      rand_hex: randHex,
      lower: false,
      upper: false,
      digits: false,
      symbols: false,
    });
    expect(empty.ok).toBe(false);
  });

  test("totp_from_uri and totp_parse_uri match RFC 6238 t=59 without echoing secret", () => {
    const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const uri = `otpauth://totp/Example:alice?secret=${secret}&issuer=Example&digits=8&algorithm=SHA1&period=30`;

    const fromUri = wasm.call<
      WasmResponse & { code: string; remaining_secs: number; label: string; issuer: string; period: number }
    >({ op: "totp_from_uri", uri, unix_secs: 59 });
    expect(fromUri).toEqual({
      ok: true,
      code: "94287082",
      remaining_secs: 1,
      label: "Example:alice",
      issuer: "Example",
      period: 30,
    });

    const parsed = wasm.call<
      WasmResponse & Record<string, unknown>
    >({ op: "totp_parse_uri", uri });
    expect(parsed).toEqual({
      ok: true,
      label: "Example:alice",
      issuer: "Example",
      algo: "sha1",
      digits: 8,
      period: 30,
      secret_len: 20,
    });
    expect(JSON.stringify(parsed)).not.toContain(secret);

    const direct = wasm.call<WasmResponse & { code: string; remaining_secs: number }>({
      op: "totp_code",
      secret_base32: secret,
      unix_secs: 59,
      digits: 8,
    });
    expect(direct).toEqual({ ok: true, code: "94287082", remaining_secs: 1 });
  });
});
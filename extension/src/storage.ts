/// Persistent extension storage.
/// Stores ONLY the opaque CMT-4-encrypted `state_blob`, relay URL, vault name,
/// public paired-device metadata, and non-secret activity logs.
/// Zero plaintext passwords, secret keys, or pairing PSKs are ever written here.

export interface PairedDevice {
  id: string;
  label: string;
  roomIdHex: string;
  relayHint: string;
  hostPkHashHex: string;
  confirmHex?: string;
  peerIdHex?: string;
  pairedAt: number;
}

export interface ActivityEntry {
  ts: number;
  kind: "vault" | "item" | "relay" | "pair" | "sync" | "ask" | "throttle" | "error";
  detail: string;
}

export interface PendingImport {
  stateBlob: string;
  vaultName?: string;
}

export interface PersistedState {
  stateBlob: string | null;
  pendingImport: PendingImport | null;
  vaultName: string;
  relayUrl: string;
  pairedDevices: PairedDevice[];
  activity: ActivityEntry[];
  lastVaultId: string | null;
  lastMaxUpdatedAt: number;
}

export interface KvBackend {
  get(keys: string[]): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(keys: string[]): Promise<void>;
}

const KEY_STATE_BLOB = "state_blob";
const KEY_PENDING_IMPORT = "pending_import";
const KEY_VAULT_NAME = "vault_name";
const KEY_RELAY_URL = "relay_url";
const KEY_DEVICES = "paired_devices";
const KEY_ACTIVITY = "activity";
const KEY_LAST_VAULT_ID = "last_vault_id";
const KEY_LAST_MAX_UPDATED_AT = "last_max_updated_at";
const ALL_KEYS = [
  KEY_STATE_BLOB,
  KEY_PENDING_IMPORT,
  KEY_VAULT_NAME,
  KEY_RELAY_URL,
  KEY_DEVICES,
  KEY_ACTIVITY,
  KEY_LAST_VAULT_ID,
  KEY_LAST_MAX_UPDATED_AT,
];
const MAX_ACTIVITY = 100;

export class MemoryStorage implements KvBackend {
  private readonly map = new Map<string, unknown>();

  async get(keys: string[]): Promise<Record<string, unknown>> {
    const out: Record<string, unknown> = {};
    for (const k of keys) {
      if (this.map.has(k)) {
        out[k] = structuredClone(this.map.get(k));
      }
    }
    return out;
  }

  async set(items: Record<string, unknown>): Promise<void> {
    for (const [k, v] of Object.entries(items)) {
      this.map.set(k, structuredClone(v));
    }
  }

  async remove(keys: string[]): Promise<void> {
    for (const k of keys) {
      this.map.delete(k);
    }
  }

  snapshot(): Record<string, unknown> {
    return Object.fromEntries(this.map.entries());
  }
}

export function defaultBackend(): KvBackend {
  if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
    return chrome.storage.local;
  }
  return new MemoryStorage();
}

export class VaultStorage {
  private readonly kv: KvBackend;

  constructor(backend: KvBackend = defaultBackend()) {
    this.kv = backend;
  }

  async load(): Promise<PersistedState> {
    const raw = await this.kv.get(ALL_KEYS);
    const rawPending = raw[KEY_PENDING_IMPORT];
    let pendingImport: PendingImport | null = null;
    if (
      rawPending &&
      typeof rawPending === "object" &&
      typeof (rawPending as { stateBlob?: unknown }).stateBlob === "string"
    ) {
      const p = rawPending as { stateBlob: string; vaultName?: unknown };
      pendingImport =
        typeof p.vaultName === "string"
          ? { stateBlob: p.stateBlob, vaultName: p.vaultName }
          : { stateBlob: p.stateBlob };
    }
    return {
      stateBlob: typeof raw[KEY_STATE_BLOB] === "string" ? raw[KEY_STATE_BLOB] : null,
      pendingImport,
      vaultName: typeof raw[KEY_VAULT_NAME] === "string" ? raw[KEY_VAULT_NAME] : "Personal",
      relayUrl: typeof raw[KEY_RELAY_URL] === "string" ? raw[KEY_RELAY_URL] : "",
      pairedDevices: Array.isArray(raw[KEY_DEVICES])
        ? (raw[KEY_DEVICES] as PairedDevice[])
        : [],
      activity: Array.isArray(raw[KEY_ACTIVITY]) ? (raw[KEY_ACTIVITY] as ActivityEntry[]) : [],
      lastVaultId: typeof raw[KEY_LAST_VAULT_ID] === "string" ? raw[KEY_LAST_VAULT_ID] : null,
      lastMaxUpdatedAt: typeof raw[KEY_LAST_MAX_UPDATED_AT] === "number" && Number.isFinite(raw[KEY_LAST_MAX_UPDATED_AT])
        ? raw[KEY_LAST_MAX_UPDATED_AT] : 0,
    };
  }

  async setBlob(stateBlob: string): Promise<void> {
    await this.kv.set({ [KEY_STATE_BLOB]: stateBlob });
  }

  async setWatermark(vaultId: string, maxUpdatedAt: number): Promise<void> {
    await this.kv.set({ [KEY_LAST_VAULT_ID]: vaultId, [KEY_LAST_MAX_UPDATED_AT]: maxUpdatedAt });
  }

  async setPendingImport(pending: PendingImport | null): Promise<void> {
    if (pending === null) {
      await this.kv.remove([KEY_PENDING_IMPORT]);
    } else {
      await this.kv.set({ [KEY_PENDING_IMPORT]: pending });
    }
  }

  async setMeta(vaultName: string, relayUrl: string): Promise<void> {
    await this.kv.set({ [KEY_VAULT_NAME]: vaultName, [KEY_RELAY_URL]: relayUrl });
  }

  async setDevices(devices: PairedDevice[]): Promise<void> {
    await this.kv.set({ [KEY_DEVICES]: devices });
  }

  async appendActivity(entry: ActivityEntry): Promise<ActivityEntry[]> {
    const cur = await this.load();
    const next = [entry, ...cur.activity].slice(0, MAX_ACTIVITY);
    await this.kv.set({ [KEY_ACTIVITY]: next });
    return next;
  }

  async clearAll(): Promise<void> {
    await this.kv.remove(ALL_KEYS);
  }
}

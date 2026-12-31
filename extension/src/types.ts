/// Shared message contracts, protocol constants, and pure validators for the MV3 extension.

import type { ActivityEntry, PairedDevice, VaultStorage } from "./storage";
import type { DeadboltWasm, WasmCallOptions, WasmResponse } from "./wasm";

export const PING_ALARM = "deadbolt-relay-ping";
export const RECONNECT_ALARM = "deadbolt-relay-reconnect";
export const HEARTBEAT_INTERVAL_MS = 20_000;
export const PING_INTERVAL_MINUTES = 0.5;
export const MAX_STATE_BLOB_HEX = 3_500_000;
export const MIN_STATE_BLOB_HEX = 256;

export const TAG_RELAY_FWD = 0x30;
export const TAG_RELAY_REG = 0x31;
export const TAG_RELAY_PEERS = 0x32;
export const TAG_PAIR_INIT = 0x41;
export const TAG_PAIR_RESP = 0x42;
export const TAG_SYNC_INIT = 0x50;
export const TAG_SYNC_STEP = 0x51;
export const TAG_SYNC_FETCH = 0x52;
export const TAG_SYNC_PUSH = 0x53;
export const TAG_THROTTLE = 0x54;
export const TAG_CRED_REQ = 0x61;
export const TAG_CRED_GRANT = 0x62;
export const TAG_CRED_DENY = 0x63;
export const TAG_CRED_ACK = 0x64;

export const WS_CLOSE_THROTTLE = 4029;
export const MIN_BACKOFF_MS = 5_000;
export const MAX_BACKOFF_MS = 300_000;
export const RELAY_REG_LEN = 41;
export const RELAY_FWD_HDR_LEN = 41;
export const SYNC_ID_BYTES = 8;
export const DEFAULT_PROTOCOL_TIMEOUT_MS = 30_000;

export type RelayStatus = "disconnected" | "connecting" | "connected" | "throttled";
export type IntervalHandle = ReturnType<typeof setInterval>;

export interface WasmCore {
  call<T extends WasmResponse = WasmResponse>(req: Record<string, unknown>, opts?: WasmCallOptions): T;
}

export interface RelayTransport {
  forward(peerId: number, inner: Uint8Array): boolean;
  getSelfPeerId(): number;
  getActiveRouteHex(): string | null;
}

export interface RelayForwardEvent {
  routeIdHex: string;
  dstId: number;
  srcId: number;
  srcPeerHex: string;
  inner: Uint8Array;
  rawLen: number;
}

export interface VaultItemOverview {
  id: string;
  title: string;
  username: string;
  url: string;
  tags: string[];
  template: string;
}

export interface VolatileSession {
  unlockKeyHex: string;
  vaultId: string;
  deviceId: string;
  routeIdHex: string | null;
}

export interface GrantField {
  name: string;
  value: string;
  is_secret: boolean;
}

export interface GrantResult {
  req_id_hex: string;
  item_id_hex: string;
  title: string;
  fields: GrantField[];
  issued_at: number;
}

export type ApprovalOutcome =
  | { kind: "grant"; grant: GrantResult }
  | { kind: "deny"; reqIdHex: string; reason: string };

export interface ApprovalRequestParams {
  vaultIdHex: string;
  requesterDeviceIdHex: string;
  approverKemPkHex: string;
  approverEdPkHex: string;
  approverDeviceIdHex?: string;
  query: string;
  reason: string;
  peerIdHex: string;
  itemIdHex?: string;
  ttlSecs?: number;
  timeoutMs?: number;
}

export interface PairCodeOptions {
  role?: "initiator" | "responder";
  label?: string;
  timeoutMs?: number;
}

export interface PairCodeResult {
  device: PairedDevice;
  confirmHex: string;
  routeKeyHex: string;
}

export interface SyncRecord {
  hash_hex: string;
  record_hex: string;
}

export interface ImportRecordsResult {
  added: number;
  updated: number;
  skipped: number;
}

export interface SyncResult {
  weWant: number;
  peerMissing: number;
  fetched: number;
  pushed: number;
  added: number;
  updated: number;
  skipped: number;
  rounds: number;
  transferred: true;
}

export interface FillMessage {
  type: "deadbolt_fill";
  username: string;
  password: string;
  expectedOrigin?: string;
}

export interface FillResult {
  filledUsername: boolean;
  filledPassword: boolean;
}

export interface ExtensionStatus {
  ok: true;
  initialized: boolean;
  hasPendingImport: boolean;
  unlocked: boolean;
  vaultName: string;
  vaultId: string | null;
  deviceId: string | null;
  relayUrl: string;
  relayStatus: RelayStatus;
  routeIdHex: string | null;
  selfPeerId: number;
  peers: number[];
  throttledUntil: number;
  lastError: string | null;
  pairedDevices: PairedDevice[];
  activity: ActivityEntry[];
}

export type PopupRequest =
  | { type: "status" }
  | { type: "selftest" }
  | { type: "templates" }
  | { type: "init"; password: string; vaultName?: string; relayUrl?: string; fastKdf?: boolean }
  | { type: "unlock"; password: string; secretKey: string }
  | { type: "lock" }
  | { type: "list"; query?: string }
  | { type: "add"; title: string; username: string; passwordVal: string; url: string; notes: string; template?: string; tags?: string[] }
  | { type: "get"; id: string }
  | { type: "edit"; id: string; title?: string; username?: string; passwordVal?: string; url?: string; notes?: string; template?: string; tags?: string[] }
  | { type: "delete"; id: string }
  | { type: "fill_active_tab"; id: string }
  | { type: "get_active_tab_origin" }
  | { type: "gen_password"; len?: number; lower?: boolean; upper?: boolean; digits?: boolean; symbols?: boolean; avoidAmbiguous?: boolean }
  | { type: "totp_from_uri"; uri: string; unixSecs?: number }
  | { type: "recover_verify"; words: string; keyIdHex: string }
  | { type: "pair_parse"; uri: string; label?: string }
  | { type: "pair_code"; code: string; peerIdHex: string; label?: string; role?: "initiator" | "responder" }
  | { type: "sync_now"; peerIdHex?: string; routeKeyHex?: string; localHashes?: string[] }
  | ({ type: "ask_device" } & ApprovalRequestParams)
  | { type: "device_remove"; id: string }
  | { type: "settings_save"; vaultName: string; relayUrl: string }
  | { type: "relay_connect" }
  | { type: "relay_disconnect" }
  | { type: "export_blob" }
  | { type: "import_blob"; stateBlob: string; vaultName?: string; password?: string; secretKey?: string; allowRollback?: boolean }
  | { type: "reset_vault" };

export interface ControllerDeps {
  loadWasm: () => Promise<DeadboltWasm>;
  storage?: VaultStorage;
  createSocket?: (url: string) => WebSocket;
  scheduleAlarm?: (name: string, info: { delayInMinutes?: number; periodInMinutes?: number }) => void;
  clearAlarm?: (name: string) => void;
  setInterval?: (fn: () => void, ms: number) => IntervalHandle;
  clearInterval?: (id: IntervalHandle) => void;
  now?: () => number;
  fillActiveTab?: (username: string, password: string, expectedOrigin?: string) => Promise<FillResult>;
  getActiveTabOrigin?: () => Promise<string | null>;
}

export function isValidRelayUrl(raw: string): boolean {
  if (raw === "") return true;
  try {
    const u = new URL(raw);
    return u.protocol === "ws:" || u.protocol === "wss:";
  } catch {
    return false;
  }
}

export function isValidStateBlobHex(blob: string): boolean {
  return (
    blob.length >= MIN_STATE_BLOB_HEX &&
    blob.length <= MAX_STATE_BLOB_HEX &&
    (blob.length & 1) === 0 &&
    /^[0-9a-fA-F]+$/.test(blob)
  );
}

export function formatPeerId(peerId: number): string {
  return (peerId >>> 0).toString(16).padStart(8, "0");
}

export function parsePeerId(peerIdHex: string): number {
  const trimmed = peerIdHex.trim();
  if (!/^[0-9a-fA-F]{1,8}$/.test(trimmed)) throw new Error("invalid peer ID hex");
  const parsed = Number.parseInt(trimmed, 16) >>> 0;
  if (parsed === 0) throw new Error("peer ID must be non-zero");
  return parsed;
}
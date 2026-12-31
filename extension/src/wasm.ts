/// Typed WebAssembly bridge for `deadbolt.wasm` (`IMPORTS: []`).
/// Allocates via `blood_alloc(size, align)`, frees via `blood_free(ptr, size)`,
/// retries on `BUFFER_TOO_SMALL` (2), and wipes request/response buffers before freeing.

export const DBW_OK = 0;
export const DBW_BUFFER_TOO_SMALL = 2;
const DEFAULT_OUT_CAP = 65_536;
const MAX_RESP_BYTES = 16 * 1024 * 1024;
const MAX_RETRIES = 2;

export interface WasmResponse {
  ok: boolean;
  error?: string;
}

export interface WasmCallOptions {
  initialCap?: number;
}

interface DeadboltExports {
  memory: WebAssembly.Memory;
  blood_alloc: (size: number, align: number) => number;
  blood_free: (ptr: number, size: number) => void;
  dbw_selftest: () => number;
  dbw_call: (
    reqPtr: number,
    reqLen: number,
    outPtr: number,
    outLen: number,
    writtenPtr: number,
  ) => number;
  __wasm_call_ctors?: () => void;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  if ((hex.length & 1) !== 0) {
    throw new Error("hex string must have even length");
  }
  if (!/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("invalid hex character");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    const byte = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(byte)) {
      throw new Error("invalid hex character");
    }
    out[i] = byte;
  }
  return out;
}

export function randomHex(len: number): string {
  const buf = new Uint8Array(len);
  try {
    crypto.getRandomValues(buf);
    return bytesToHex(buf);
  } finally {
    buf.fill(0);
  }
}

function asDeadboltExports(raw: WebAssembly.Exports): DeadboltExports {
  const e = raw as Partial<DeadboltExports>;
  if (
    !(e.memory instanceof WebAssembly.Memory) ||
    typeof e.blood_alloc !== "function" ||
    typeof e.blood_free !== "function" ||
    typeof e.dbw_selftest !== "function" ||
    typeof e.dbw_call !== "function"
  ) {
    throw new Error("deadbolt.wasm is missing required exports");
  }
  return e as DeadboltExports;
}

export class DeadboltWasm {
  private readonly exports: DeadboltExports;

  private constructor(exports: DeadboltExports) {
    this.exports = exports;
    this.exports.__wasm_call_ctors?.();
  }

  static async load(source: ArrayBuffer | Uint8Array | string | URL): Promise<DeadboltWasm> {
    let bytes: BufferSource;
    if (typeof source === "string" || source instanceof URL) {
      const resp = await fetch(source);
      if (!resp.ok) {
        throw new Error(`failed to fetch deadbolt.wasm (${resp.status})`);
      }
      bytes = await resp.arrayBuffer();
    } else if (source instanceof Uint8Array) {
      bytes = new Uint8Array(source);
    } else {
      bytes = source;
    }
    const { instance } = await WebAssembly.instantiate(bytes, {});
    return new DeadboltWasm(asDeadboltExports(instance.exports));
  }

  selftest(): number {
    return this.exports.dbw_selftest();
  }

  call<T extends WasmResponse = WasmResponse>(
    req: Record<string, unknown>,
    opts?: WasmCallOptions,
  ): T {
    const reqBytes = encoder.encode(JSON.stringify(req));
    const reqLen = reqBytes.byteLength;
    const reqAlloc = Math.max(1, reqLen);

    let reqPtr = 0;
    let writtenPtr = 0;
    let outPtr = 0;
    let outCap = 0;

    try {
      reqPtr = this.alloc(reqAlloc, 1);
      writtenPtr = this.alloc(8, 8);
      if (reqLen > 0) {
        new Uint8Array(this.exports.memory.buffer, reqPtr, reqLen).set(reqBytes);
      }
      reqBytes.fill(0);

      let cap = opts?.initialCap ?? Math.max(DEFAULT_OUT_CAP, reqLen + 16_384);
      cap = Math.max(1, Math.min(cap, MAX_RESP_BYTES));

      for (let attempt = 0; attempt < MAX_RETRIES; attempt += 1) {
        outCap = cap;
        outPtr = this.alloc(outCap, 1);
        new DataView(this.exports.memory.buffer, writtenPtr, 8).setBigUint64(0, 0n, true);

        const rc = this.exports.dbw_call(reqPtr, reqLen, outPtr, outCap, writtenPtr);
        const writtenBig = new DataView(this.exports.memory.buffer, writtenPtr, 8).getBigUint64(
          0,
          true,
        );
        const written = Number(writtenBig);

        if (rc === DBW_OK) {
          if (written < 0 || written > outCap) {
            throw new Error(`invalid wasm response length: ${written}`);
          }
          const copy = new Uint8Array(written);
          copy.set(new Uint8Array(this.exports.memory.buffer, outPtr, written));
          this.wipeAndFree(outPtr, outCap);
          outPtr = 0;
          outCap = 0;
          try {
            return JSON.parse(decoder.decode(copy)) as T;
          } finally {
            copy.fill(0);
          }
        }

        if (rc === DBW_BUFFER_TOO_SMALL) {
          this.wipeAndFree(outPtr, outCap);
          outPtr = 0;
          outCap = 0;
          if (written <= cap || written > MAX_RESP_BYTES) {
            throw new Error(`wasm response size out of bounds: ${written}`);
          }
          cap = written;
          continue;
        }

        throw new Error(`dbw_call returned unexpected status ${rc}`);
      }

      throw new Error("dbw_call exceeded buffer resize retries");
    } finally {
      reqBytes.fill(0);
      if (outPtr !== 0) this.wipeAndFree(outPtr, outCap);
      if (writtenPtr !== 0) this.wipeAndFree(writtenPtr, 8);
      if (reqPtr !== 0) this.wipeAndFree(reqPtr, reqAlloc);
    }
  }

  private alloc(size: number, align: number): number {
    const ptr = this.exports.blood_alloc(size, align) >>> 0;
    if (ptr === 0) {
      throw new Error(`blood_alloc(${size}, ${align}) returned null`);
    }
    return ptr;
  }

  private wipeAndFree(ptr: number, size: number): void {
    if (ptr === 0) return;
    const view = new Uint8Array(this.exports.memory.buffer, ptr, size);
    view.fill(0);
    this.exports.blood_free(ptr, size);
  }
}

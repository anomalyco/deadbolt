/// Typed WebAssembly bridge for `deadbolt.wasm` (`IMPORTS: []`).
/// Allocates via `blood_alloc(size, align)`, frees via `blood_free(ptr, size)`,
/// retries on `BUFFER_TOO_SMALL` (2), wipes request/response buffers before freeing,
/// and discards the instance without calling `blood_free` if any Wasm export traps.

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
  private exports: DeadboltExports | null;

  private constructor(exports: DeadboltExports) {
    this.exports = exports;
    try {
      exports.__wasm_call_ctors?.();
    } catch (err) {
      this.exports = null;
      throw err;
    }
  }

  static fromExports(raw: WebAssembly.Exports): DeadboltWasm {
    return new DeadboltWasm(asDeadboltExports(raw));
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
    return DeadboltWasm.fromExports(instance.exports);
  }

  /** True once a Wasm export traps and this instance has been discarded. */
  get isRetired(): boolean {
    return this.exports === null;
  }

  selftest(): number {
    const exp = this.requireExports();
    try {
      return exp.dbw_selftest();
    } catch (err) {
      this.retire();
      throw err;
    }
  }

  call<T extends WasmResponse = WasmResponse>(
    req: Record<string, unknown>,
    opts?: WasmCallOptions,
  ): T {
    const exp = this.requireExports();
    const reqBytes = encoder.encode(JSON.stringify(req));
    const reqLen = reqBytes.byteLength;
    const reqAlloc = Math.max(1, reqLen);

    let reqPtr = 0;
    let writtenPtr = 0;
    let outPtr = 0;
    let outCap = 0;
    let failed = false;

    try {
      reqPtr = this.alloc(exp, reqAlloc, 1);
      writtenPtr = this.alloc(exp, 8, 8);
      if (reqLen > 0) {
        new Uint8Array(exp.memory.buffer, reqPtr, reqLen).set(reqBytes);
      }
      reqBytes.fill(0);

      let cap = opts?.initialCap ?? Math.max(DEFAULT_OUT_CAP, reqLen + 16_384);
      cap = Math.max(1, Math.min(cap, MAX_RESP_BYTES));

      for (let attempt = 0; attempt < MAX_RETRIES; attempt += 1) {
        outCap = cap;
        outPtr = this.alloc(exp, outCap, 1);
        new DataView(exp.memory.buffer, writtenPtr, 8).setBigUint64(0, 0n, true);

        let rc: number;
        try {
          rc = exp.dbw_call(reqPtr, reqLen, outPtr, outCap, writtenPtr);
        } catch (err) {
          this.retire();
          throw err;
        }
        const writtenBig = new DataView(exp.memory.buffer, writtenPtr, 8).getBigUint64(
          0,
          true,
        );
        const written = Number(writtenBig);

        if (rc === DBW_OK) {
          if (written < 0 || written > outCap) {
            throw new Error(`invalid wasm response length: ${written}`);
          }
          const copy = new Uint8Array(written);
          copy.set(new Uint8Array(exp.memory.buffer, outPtr, written));
          const prevPtr = outPtr;
          const prevCap = outCap;
          outPtr = 0;
          outCap = 0;
          this.wipe(exp, prevPtr, prevCap);
          try {
            this.free(exp, prevPtr, prevCap, false);
            return JSON.parse(decoder.decode(copy)) as T;
          } finally {
            copy.fill(0);
          }
        }

        if (rc === DBW_BUFFER_TOO_SMALL) {
          const prevPtr = outPtr;
          const prevCap = outCap;
          outPtr = 0;
          outCap = 0;
          this.wipe(exp, prevPtr, prevCap);
          this.free(exp, prevPtr, prevCap, false);
          if (written <= cap || written > MAX_RESP_BYTES) {
            throw new Error(`wasm response size out of bounds: ${written}`);
          }
          cap = written;
          continue;
        }

        throw new Error(`dbw_call returned unexpected status ${rc}`);
      }

      throw new Error("dbw_call exceeded buffer resize retries");
    } catch (err) {
      failed = true;
      throw err;
    } finally {
      reqBytes.fill(0);
      // Zero every live buffer before calling blood_free so a retired instance or
      // a trapping free never skips wiping remaining buffers or masks the first error.
      this.wipe(exp, outPtr, outCap);
      this.wipe(exp, writtenPtr, 8);
      this.wipe(exp, reqPtr, reqAlloc);
      this.free(exp, outPtr, outCap, failed);
      this.free(exp, writtenPtr, 8, failed);
      this.free(exp, reqPtr, reqAlloc, failed);
    }
  }

  private requireExports(): DeadboltExports {
    if (this.exports === null) {
      throw new Error("deadbolt.wasm instance is retired after a trap; reload required");
    }
    return this.exports;
  }

  private retire(): void {
    this.exports = null;
  }

  private alloc(exp: DeadboltExports, size: number, align: number): number {
    let ptr: number;
    try {
      ptr = exp.blood_alloc(size, align) >>> 0;
    } catch (err) {
      this.retire();
      throw err;
    }
    if (ptr === 0) {
      throw new Error(`blood_alloc(${size}, ${align}) returned null`);
    }
    return ptr;
  }

  private wipe(exp: DeadboltExports, ptr: number, size: number): void {
    if (ptr === 0 || ptr < 0 || size < 0) return;
    const buf = exp.memory.buffer;
    if (ptr + size > buf.byteLength) return;
    new Uint8Array(buf, ptr, size).fill(0);
  }

  private free(exp: DeadboltExports, ptr: number, size: number, suppress: boolean): void {
    if (ptr === 0 || this.exports !== exp) return;
    try {
      exp.blood_free(ptr, size);
    } catch (err) {
      this.retire();
      if (!suppress) throw err;
    }
  }
}

// Host shim for deadbolt.wasm (zero imports). Works in browsers, MV3 service workers, Bun and Node.
// The wasm never does I/O: this file hands it entropy and the clock on every call, persists
// nothing itself, and moves WebSocket bytes for sync and pairing. See API.md.

const OK = 0
const TOO_SMALL = 2

const enc = new TextEncoder()
const dec = new TextDecoder()

function hex(bytes) {
  let s = ""
  for (const b of bytes) s += b.toString(16).padStart(2, "0")
  return s
}

function entropy() {
  const b = new Uint8Array(32)
  crypto.getRandomValues(b)
  const h = hex(b)
  b.fill(0)
  return h
}

function b64(bytes) {
  let s = ""
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
  return btoa(s)
}

function unb64(s) {
  const bin = atob(s)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

export async function loadDeadbolt(source) {
  const module = source instanceof WebAssembly.Module ? source : await WebAssembly.compile(source)
  const instance = await WebAssembly.instantiate(module, {})
  const x = instance.exports
  if (x.__wasm_call_ctors) x.__wasm_call_ctors()
  return {
    exports: x,
    device: () => new Device(x),
  }
}

export class Device {
  constructor(x) {
    this.x = x
    this.h = x.dbw_device_new(0)
    if (!this.h) throw new Error("deadbolt: device_new failed")
    this.cap = 1 << 16
  }

  call(op, args = {}) {
    const x = this.x
    const req = enc.encode(JSON.stringify({ ...args, op, entropy: entropy(), now_ms: Date.now() }))
    const reqPtr = x.blood_alloc(req.length, 1)
    new Uint8Array(x.memory.buffer, reqPtr, req.length).set(req)
    req.fill(0)
    let text
    try {
      let first = true
      for (;;) {
        const cap = this.cap
        const outPtr = x.blood_alloc(cap, 1)
        const wPtr = x.blood_alloc(8, 8)
        const rc = first ? x.dbw_device_call(this.h, reqPtr, req.length, outPtr, cap, wPtr) : x.dbw_device_call(this.h, 0, 0, outPtr, cap, wPtr)
        first = false
        const written = Number(new BigUint64Array(x.memory.buffer, wPtr, 1)[0])
        if (rc === OK) text = dec.decode(new Uint8Array(x.memory.buffer, outPtr, written).slice())
        new Uint8Array(x.memory.buffer, outPtr, cap).fill(0)
        x.blood_free(outPtr, cap)
        x.blood_free(wPtr, 8)
        if (rc === OK) break
        if (rc !== TOO_SMALL) throw new Error("deadbolt: bad device handle")
        this.cap = Math.max(cap * 2, written + 1024)
      }
    } finally {
      new Uint8Array(x.memory.buffer, reqPtr, req.length).fill(0)
      x.blood_free(reqPtr, req.length)
    }
    const res = JSON.parse(text)
    if (!res.ok) {
      const err = new Error(res.error)
      err.response = res
      throw err
    }
    return res
  }

  free() {
    if (this.h) this.x.dbw_device_free(this.h)
    this.h = 0n
  }
}

// Network pump: runs the device's sync/pair state machine over one relay WebSocket.
// `opts.WebSocket` defaults to globalThis.WebSocket; `opts.onChange(status)` fires after each step.
export class Net {
  constructor(device, opts = {}) {
    this.d = device
    this.WS = opts.WebSocket ?? globalThis.WebSocket
    this.onChange = opts.onChange ?? (() => {})
    this.ws = null
    this.timer = null
    this.stopped = false
  }

  start() {
    this.stopped = false
    this.pump()
  }

  stop() {
    this.stopped = true
    clearTimeout(this.timer)
    if (this.ws) this.ws.close()
    this.ws = null
  }

  event(kind, extra = {}) {
    if (this.stopped) return
    try {
      this.d.call("net_event", { kind, ...extra })
    } catch (e) {
      this.onChange({ phase: "error", error: String(e.message ?? e) })
    }
    this.pump()
  }

  pump() {
    if (this.stopped) return
    let res
    try {
      res = this.d.call("net_poll")
    } catch (e) {
      this.onChange({ phase: "error", error: String(e.message ?? e) })
      return
    }
    for (const a of res.actions) this.act(a)
    clearTimeout(this.timer)
    if (res.next_ms >= 0) this.timer = setTimeout(() => this.event("tick"), Math.max(1, res.next_ms))
    this.onChange(res.status)
  }

  act(a) {
    if (a.t === "ws_open") {
      if (this.ws) this.ws.close()
      const ws = new this.WS(a.url)
      ws.binaryType = "arraybuffer"
      this.ws = ws
      ws.onopen = () => ws === this.ws && this.event("ws_open")
      ws.onclose = () => {
        if (ws !== this.ws) return
        this.ws = null
        this.event("ws_close")
      }
      ws.onerror = () => {}
      ws.onmessage = (m) => {
        if (ws !== this.ws) return
        if (typeof m.data === "string") this.event("ws_text", { text: m.data })
        else this.event("ws_bin", { b64: b64(new Uint8Array(m.data)) })
      }
      return
    }
    if (a.t === "ws_text") return this.ws?.send(a.text)
    if (a.t === "ws_bin") return this.ws?.send(unb64(a.b64))
    if (a.t === "ws_close") {
      const ws = this.ws
      this.ws = null
      ws?.close()
    }
  }
}

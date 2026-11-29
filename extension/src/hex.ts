/** `bytes` as lower-case hex, or only its first `limit` bytes' worth. */
export function toHex(bytes: Uint8Array, limit = bytes.length): string {
  return Array.from(bytes.slice(0, limit), (b) => b.toString(16).padStart(2, "0")).join("")
}

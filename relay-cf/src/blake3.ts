/// Pure TypeScript BLAKE3 (single 32-byte digest output), matching Blood BlobHash.

const B3_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);
const B3_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const B3_CHUNK_START = 1;
const B3_CHUNK_END = 2;
const B3_PARENT = 4;
const B3_ROOT = 8;

function rotr32(x: number, n: number): number {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

function g(s: Uint32Array, a: number, b: number, c: number, d: number, mx: number, my: number): void {
  s[a] = (s[a]! + s[b]! + mx) >>> 0;
  s[d] = rotr32(s[d]! ^ s[a]!, 16);
  s[c] = (s[c]! + s[d]!) >>> 0;
  s[b] = rotr32(s[b]! ^ s[c]!, 12);
  s[a] = (s[a]! + s[b]! + my) >>> 0;
  s[d] = rotr32(s[d]! ^ s[a]!, 8);
  s[c] = (s[c]! + s[d]!) >>> 0;
  s[b] = rotr32(s[b]! ^ s[c]!, 7);
}

function round(s: Uint32Array, m: Uint32Array): void {
  g(s, 0, 4, 8, 12, m[0]!, m[1]!);
  g(s, 1, 5, 9, 13, m[2]!, m[3]!);
  g(s, 2, 6, 10, 14, m[4]!, m[5]!);
  g(s, 3, 7, 11, 15, m[6]!, m[7]!);
  g(s, 0, 5, 10, 15, m[8]!, m[9]!);
  g(s, 1, 6, 11, 12, m[10]!, m[11]!);
  g(s, 2, 7, 8, 13, m[12]!, m[13]!);
  g(s, 3, 4, 9, 14, m[14]!, m[15]!);
}

function compress(
  cv: Uint32Array,
  block: Uint32Array,
  counter: number,
  blockLen: number,
  flags: number,
): Uint32Array {
  const s = new Uint32Array(16);
  s.set(cv.subarray(0, 8), 0);
  s[8] = B3_IV[0]!;
  s[9] = B3_IV[1]!;
  s[10] = B3_IV[2]!;
  s[11] = B3_IV[3]!;
  s[12] = counter >>> 0;
  s[13] = Math.floor(counter / 0x100000000) >>> 0;
  s[14] = blockLen >>> 0;
  s[15] = flags >>> 0;

  let msg = new Uint32Array(block);
  for (let r = 0; r < 7; r += 1) {
    round(s, msg);
    if (r < 6) {
      const next = new Uint32Array(16);
      for (let i = 0; i < 16; i += 1) {
        next[i] = msg[B3_PERM[i]!]!;
      }
      msg = next;
    }
  }
  const out = new Uint32Array(8);
  for (let i = 0; i < 8; i += 1) {
    out[i] = (s[i]! ^ s[i + 8]!) >>> 0;
  }
  return out;
}

function loadBlock(chunk: Uint8Array, offset: number, len: number): Uint32Array {
  const words = new Uint32Array(16);
  for (let i = 0; i < len; i += 1) {
    const idx = i >>> 2;
    words[idx] = (words[idx]! | (chunk[offset + i]! << ((i & 3) * 8))) >>> 0;
  }
  return words;
}

function chunkCV(chunk: Uint8Array, counter: number, isRoot: boolean): Uint32Array {
  let cv = new Uint32Array(B3_IV);
  const blocks = Math.max(1, Math.ceil(chunk.length / 64));
  for (let b = 0; b < blocks; b += 1) {
    const offset = b * 64;
    const len = Math.min(64, chunk.length - offset);
    let flags = 0;
    if (b === 0) flags |= B3_CHUNK_START;
    if (b === blocks - 1) flags |= B3_CHUNK_END | (isRoot ? B3_ROOT : 0);
    cv = compress(cv, loadBlock(chunk, offset, len), counter, len, flags);
  }
  return cv;
}

function parentCV(left: Uint32Array, right: Uint32Array, isRoot: boolean): Uint32Array {
  const words = new Uint32Array(16);
  words.set(left, 0);
  words.set(right, 8);
  return compress(B3_IV, words, 0, 64, B3_PARENT | (isRoot ? B3_ROOT : 0));
}

function wordsToBytes(words: Uint32Array): Uint8Array {
  const out = new Uint8Array(32);
  for (let i = 0; i < 8; i += 1) {
    const w = words[i]!;
    out[i * 4] = w & 0xff;
    out[i * 4 + 1] = (w >>> 8) & 0xff;
    out[i * 4 + 2] = (w >>> 16) & 0xff;
    out[i * 4 + 3] = (w >>> 24) & 0xff;
  }
  return out;
}

export function blake3Hash(data: Uint8Array): Uint8Array {
  if (data.length <= 1024) {
    return wordsToBytes(chunkCV(data, 0, true));
  }
  const chunkCount = Math.ceil(data.length / 1024);
  let level: Uint32Array[] = [];
  for (let i = 0; i < chunkCount; i += 1) {
    const start = i * 1024;
    level.push(chunkCV(data.subarray(start, Math.min(data.length, start + 1024)), i, false));
  }
  while (level.length > 1) {
    if (level.length === 2) {
      return wordsToBytes(parentCV(level[0]!, level[1]!, true));
    }
    const next: Uint32Array[] = [];
    for (let i = 0; i < level.length; i += 2) {
      next.push(i + 1 < level.length ? parentCV(level[i]!, level[i + 1]!, false) : level[i]!);
    }
    level = next;
  }
  return wordsToBytes(level[0]!);
}

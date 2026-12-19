/// Pure-TypeScript WebAuthn / passkey encoding and RP ID verification helpers.

import { isIpHost, isPublicSuffix } from "./match";
import { bytesToHex, hexToBytes } from "./wasm";

const B64URL_RE = /^[A-Za-z0-9_-]*={0,2}$/;
const HEX_RE = /^[0-9a-fA-F]*$/;
const MAX_RP_ID_LEN = 253;
const HOSTNAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;
const PORT_RE = /^[1-9][0-9]{0,4}$/;
const ALL_DIGITS_RE = /^[0-9]+$/;

function isValidHostname(host: string): boolean {
  if (!host || host.length > MAX_RP_ID_LEN || !HOSTNAME_RE.test(host)) return false;
  return !ALL_DIGITS_RE.test(host.slice(host.lastIndexOf(".") + 1));
}

function isValidPort(port: string): boolean {
  return PORT_RE.test(port) && Number(port) <= 65535;
}

export function b64urlToHex(input: string): string {
  if (!B64URL_RE.test(input)) throw new Error("invalid base64url");
  const unpadded = input.replace(/=+$/, "");
  if (unpadded.length % 4 === 1) throw new Error("invalid base64url length");
  const padLen = (4 - (unpadded.length % 4)) % 4;
  const std = unpadded.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
  let binary: string;
  try {
    binary = atob(std);
  } catch {
    throw new Error("invalid base64url");
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytesToHex(bytes);
}

export function hexToB64url(hex: string): string {
  if (!HEX_RE.test(hex)) throw new Error("invalid hex character");
  const bytes = hexToBytes(hex);
  let binary = "";
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    binary += String.fromCharCode(...bytes.subarray(i, Math.min(bytes.length, i + step)));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function rpIdMatchesOrigin(rpId: string, origin: string): boolean {
  if (!isValidHostname(rpId) || isIpHost(rpId)) return false;
  if (rpId !== "localhost" && isPublicSuffix(rpId)) return false;
  let isHttps = false;
  let rest: string;
  if (origin.startsWith("https://")) {
    isHttps = true;
    rest = origin.slice(8);
  } else if (origin.startsWith("http://")) {
    rest = origin.slice(7);
  } else {
    return false;
  }
  const colon = rest.indexOf(":");
  const host = colon === -1 ? rest : rest.slice(0, colon);
  if (colon !== -1 && !isValidPort(rest.slice(colon + 1))) return false;
  if (isHttps) {
    if (!isValidHostname(host)) return false;
  } else if (host !== "localhost" && host !== "127.0.0.1") {
    return false;
  }
  return host === rpId || host.endsWith(`.${rpId}`);
}

export function buildClientDataJson(
  type: "webauthn.create" | "webauthn.get",
  challengeB64url: string,
  origin: string,
): string {
  if (type !== "webauthn.create" && type !== "webauthn.get") {
    throw new Error("invalid WebAuthn ceremony type");
  }
  if (!challengeB64url || !B64URL_RE.test(challengeB64url)) {
    throw new Error("invalid challenge base64url");
  }
  let parsed: URL;
  try {
    parsed = new URL(origin);
  } catch {
    throw new Error("invalid origin");
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("origin must use http or https");
  }
  return JSON.stringify({
    type,
    challenge: challengeB64url,
    origin: parsed.origin,
    crossOrigin: false,
  });
}

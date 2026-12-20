/// Zero-dependency on-demand autofill content script.
/// Injected only via `chrome.scripting.executeScript` when the user explicitly clicks Fill.

import type { FillMessage, FillResult } from "./types";

const USER_INPUT_TYPES = new Set(["", "email", "text", "tel", "username"]);

export interface InputLike {
  type?: string;
  value: string;
  disabled?: boolean;
  readOnly?: boolean;
  hidden?: boolean;
  style?: { display?: string; visibility?: string; opacity?: string };
  getAttribute?: (name: string) => string | null;
  getBoundingClientRect?: () => { width: number; height: number; right: number; bottom: number };
  form?: { getAttribute?: (name: string) => string | null; action?: string } | null;
  dispatchEvent: (event: Event) => boolean;
}

export interface DocumentLike {
  querySelectorAll: (selector: string) => ArrayLike<InputLike>;
}

export function isVisibleInput(input: InputLike): boolean {
  if (input.disabled || input.readOnly || input.hidden) return false;
  if ((input.type ?? "").toLowerCase() === "hidden") return false;
  if (input.getAttribute?.("aria-hidden") === "true") return false;
  if (input.style?.display === "none" || input.style?.visibility === "hidden" || input.style?.opacity === "0") {
    return false;
  }
  if (typeof getComputedStyle === "function" && typeof Element !== "undefined" && input instanceof Element) {
    try {
      const cs = getComputedStyle(input);
      if (cs.display === "none" || cs.visibility === "hidden" || cs.opacity === "0") return false;
      if (cs.pointerEvents === "none") return false;
      if (cs.clipPath === "inset(100%)" || cs.clip === "rect(0px, 0px, 0px, 0px)") return false;
    } catch {
      // ignore detached or cross-realm elements
    }
  }
  if (typeof input.getBoundingClientRect === "function") {
    const r = input.getBoundingClientRect();
    if (r.width <= 1 || r.height <= 1 || r.right <= 0 || r.bottom <= 0) return false;
  }
  return true;
}

function hasSafeFormAction(input: InputLike, expectedOrigin?: string): boolean {
  if (!expectedOrigin || !input.form) return true;
  const rawAction = (input.form.getAttribute?.("action") ?? input.form.action ?? "").trim();
  if (!rawAction || rawAction.startsWith("#")) return true;
  try {
    const resolved = new URL(rawAction, expectedOrigin);
    if (resolved.protocol !== "http:" && resolved.protocol !== "https:") return false;
    return resolved.origin === expectedOrigin;
  } catch {
    return false;
  }
}

function setInputValue(input: InputLike, value: string): void {
  const proto = typeof HTMLInputElement !== "undefined" ? HTMLInputElement.prototype : undefined;
  const setter = proto ? Object.getOwnPropertyDescriptor(proto, "value")?.set : undefined;
  if (setter && typeof HTMLInputElement !== "undefined" && input instanceof HTMLInputElement) {
    setter.call(input, value);
  } else {
    input.value = value;
  }
  input.dispatchEvent(new Event("input", { bubbles: true }));
  input.dispatchEvent(new Event("change", { bubbles: true }));
}

export function findAndFillLogin(doc: DocumentLike, username: string, password: string, expectedOrigin?: string): FillResult {
  const inputs = Array.from(doc.querySelectorAll("input"));
  let pwIdx = -1;
  for (let i = 0; i < inputs.length; i += 1) {
    const el = inputs[i]!;
    if ((el.type ?? "").toLowerCase() === "password" && isVisibleInput(el) && hasSafeFormAction(el, expectedOrigin)) {
      pwIdx = i;
      break;
    }
  }
  if (pwIdx === -1) return { filledUsername: false, filledPassword: false };
  const pwForm = inputs[pwIdx]!.form ?? null;

  let filledUsername = false;
  if (username.length > 0) {
    for (let i = pwIdx - 1; i >= 0; i -= 1) {
      const el = inputs[i]!;
      const kind = (el.type ?? "text").toLowerCase();
      if (USER_INPUT_TYPES.has(kind) && isVisibleInput(el) && (el.form ?? null) === pwForm && hasSafeFormAction(el, expectedOrigin)) {
        setInputValue(el, username);
        filledUsername = true;
        break;
      }
    }
  }

  let filledPassword = false;
  if (password.length > 0) {
    setInputValue(inputs[pwIdx]!, password);
    filledPassword = true;
  }
  return { filledUsername, filledPassword };
}

const g = globalThis as Record<string, unknown>;
if (!g.__deadboltContentInstalled && typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.onMessage) {
  g.__deadboltContentInstalled = true;
  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (!sender || sender.id !== chrome.runtime.id || sender.tab !== undefined) return false;
    const msg = message as Partial<FillMessage> | null;
    if (!msg || msg.type !== "deadbolt_fill") return false;
    if (typeof msg.username !== "string" || typeof msg.password !== "string") {
      sendResponse({ ok: false, error: "invalid fill payload" });
      return false;
    }
    if (typeof window !== "undefined") {
      try {
        if (window.top && window.top !== window) {
          sendResponse({ ok: false, error: "subframe rejected" });
          return false;
        }
      } catch {
        sendResponse({ ok: false, error: "subframe rejected" });
        return false;
      }
      if (window.location) {
        if (typeof msg.expectedOrigin !== "string" || window.location.origin !== msg.expectedOrigin) {
          sendResponse({ ok: false, error: "origin mismatch" });
          return false;
        }
      }
    }
    const res = findAndFillLogin(document, msg.username, msg.password, msg.expectedOrigin);
    sendResponse({ ok: true, ...res });
    return false;
  });
}
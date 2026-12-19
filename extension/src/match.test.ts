import { describe, expect, test } from "bun:test";
import { extractHostname, scoreItemForOrigin, sortItemsForOrigin } from "./match";
import { b64urlToHex, buildClientDataJson, hexToB64url, rpIdMatchesOrigin } from "./passkey";
import { ExtensionController } from "./sw";
import { MemoryStorage, VaultStorage } from "./storage";
import type { DeadboltWasm } from "./wasm";

describe("match.ts domain matching", () => {
  test("extractHostname parses http/https, bare hostnames, and rejects invalid/non-web URLs", () => {
    expect(extractHostname("https://GitHub.COM:443/login")).toEqual({ protocol: "https:", host: "github.com" });
    expect(extractHostname("http://localhost:3000/app")).toEqual({ protocol: "http:", host: "localhost" });
    expect(extractHostname("https://example.com./")).toEqual({ protocol: "https:", host: "example.com" });
    expect(extractHostname("github.com/settings")).toEqual({ protocol: "https:", host: "github.com" });
    expect(extractHostname("http://[::1]:8080")).toEqual({ protocol: "http:", host: "[::1]" });
    expect(extractHostname("")).toBeNull();
    expect(extractHostname("not a url")).toBeNull();
    expect(extractHostname("singlelabel")).toBeNull();
    expect(extractHostname("chrome://extensions")).toBeNull();
    expect(extractHostname("javascript:alert(1)")).toBeNull();
    expect(extractHostname("ftp://example.com")).toBeNull();
    expect(extractHostname("mailto:user@example.com")).toBeNull();
  });

  test("scoreItemForOrigin scores exact, subdomain, suffix spoof, downgrade, IP, and localhost", () => {
    expect(scoreItemForOrigin("https://github.com/login", "https://github.com")).toBe(100);
    expect(scoreItemForOrigin("https://GITHUB.COM:8443", "https://github.com")).toBe(100);
    expect(scoreItemForOrigin("https://login.github.com", "https://github.com")).toBe(80);
    expect(scoreItemForOrigin("https://github.com", "https://gist.github.com")).toBe(80);
    expect(scoreItemForOrigin("https://a.github.com", "https://b.github.com")).toBe(80);

    // Multi-part public suffixes.
    expect(scoreItemForOrigin("https://sub.example.co.uk", "https://example.co.uk")).toBe(80);
    expect(scoreItemForOrigin("https://a.co.uk", "https://b.co.uk")).toBe(0);
    expect(scoreItemForOrigin("https://a.github.io", "https://b.github.io")).toBe(0);

    // Suffix spoofs rejected.
    expect(scoreItemForOrigin("https://evilgithub.com", "https://github.com")).toBe(0);
    expect(scoreItemForOrigin("https://github.com.evil.com", "https://github.com")).toBe(0);
    expect(scoreItemForOrigin("https://github.com", "https://notgithub.com")).toBe(0);

    // Strict http downgrade rejection (non-localhost), upgrade allowed, localhost allowed.
    expect(scoreItemForOrigin("https://bank.example", "http://bank.example")).toBe(0);
    expect(scoreItemForOrigin("https://login.bank.example", "http://bank.example")).toBe(0);
    expect(scoreItemForOrigin("http://bank.example", "https://bank.example")).toBe(100);
    expect(scoreItemForOrigin("https://localhost:3000", "http://localhost:8080")).toBe(100);
    expect(scoreItemForOrigin("http://localhost", "http://localhost")).toBe(100);
    expect(scoreItemForOrigin("https://127.0.0.1", "http://127.0.0.1:8080")).toBe(100);

    // Raw IPs match only when identical.
    expect(scoreItemForOrigin("http://192.168.1.1", "http://192.168.1.1")).toBe(100);
    expect(scoreItemForOrigin("http://192.168.1.1", "http://192.168.1.2")).toBe(0);
    expect(scoreItemForOrigin("https://192.168.1.1", "http://192.168.1.1")).toBe(0);
    expect(scoreItemForOrigin("http://127.0.0.1", "http://localhost")).toBe(0);
    expect(scoreItemForOrigin("http://[::1]:8080", "http://[::1]:3000")).toBe(100);

    // Restricted / empty / schemeless tab origin.
    expect(scoreItemForOrigin("https://github.com", "")).toBe(0);
    expect(scoreItemForOrigin("https://github.com", "chrome://extensions")).toBe(0);
    expect(scoreItemForOrigin("https://github.com", "github.com")).toBe(0);
  });

  test("sortItemsForOrigin places exact before subdomain and preserves others order", () => {
    const items = [
      { title: "Zeta", url: "https://other.example" },
      { title: "Gist", url: "https://gist.github.com" },
      { title: "GitHub Work", url: "https://github.com/org" },
      { title: "Spoof", url: "https://evilgithub.com" },
      { title: "GitHub Personal", url: "https://github.com" },
      { title: "API", url: "https://api.github.com" },
    ];
    const sorted = sortItemsForOrigin(items, "https://github.com");
    expect(sorted.suggested.map((i) => i.title)).toEqual([
      "GitHub Personal",
      "GitHub Work",
      "API",
      "Gist",
    ]);
    expect(sorted.others.map((i) => i.title)).toEqual(["Zeta", "Spoof"]);

    const emptyOrigin = sortItemsForOrigin(items, "");
    expect(emptyOrigin.suggested).toEqual([]);
    expect(emptyOrigin.others).toEqual(items);
  });
});

describe("passkey.ts WebAuthn helpers", () => {
  test("b64urlToHex and hexToB64url round-trip and reject invalid input", () => {
    expect(hexToB64url("")).toBe("");
    expect(b64urlToHex("")).toBe("");
    const samples = ["00", "ff", "fbfffe", "0102030405060708090a0b0c0d0e0f10", "deadbeefcafebabe"];
    for (const hex of samples) {
      const b64u = hexToB64url(hex);
      expect(b64u).not.toMatch(/[+/=]/);
      expect(b64urlToHex(b64u)).toBe(hex);
    }
    expect(b64urlToHex("AQID")).toBe("010203");
    expect(b64urlToHex("AQI=")).toBe("0102");
    expect(() => b64urlToHex("abc+def")).toThrow();
    expect(() => b64urlToHex("a")).toThrow();
    expect(() => hexToB64url("abc")).toThrow();
    expect(() => hexToB64url("0g")).toThrow();
  });

  test("rpIdMatchesOrigin enforces WebAuthn domain and scheme boundaries", () => {
    expect(rpIdMatchesOrigin("github.com", "https://github.com")).toBe(true);
    expect(rpIdMatchesOrigin("github.com", "https://login.github.com:8443")).toBe(true);
    expect(rpIdMatchesOrigin("example.co.uk", "https://app.example.co.uk")).toBe(true);
    expect(rpIdMatchesOrigin("localhost", "http://localhost:3000")).toBe(true);
    expect(rpIdMatchesOrigin("localhost", "https://localhost")).toBe(true);

    expect(rpIdMatchesOrigin("GitHub.com", "https://github.com")).toBe(false);
    expect(rpIdMatchesOrigin("GitHub.COM", "https://login.github.com:8443")).toBe(false);
    expect(rpIdMatchesOrigin("localhost", "http://sub.localhost")).toBe(false);
    expect(rpIdMatchesOrigin("localhost", "http://sub.localhost:3000")).toBe(false);

    expect(rpIdMatchesOrigin("sub.github.com", "https://github.com")).toBe(false);
    expect(rpIdMatchesOrigin("github.com", "https://evilgithub.com")).toBe(false);
    expect(rpIdMatchesOrigin("github.com", "http://github.com")).toBe(false);
    expect(rpIdMatchesOrigin("com", "https://github.com")).toBe(false);
    expect(rpIdMatchesOrigin("co.uk", "https://example.co.uk")).toBe(false);
    expect(rpIdMatchesOrigin("github.io", "https://user.github.io")).toBe(false);
    expect(rpIdMatchesOrigin("127.0.0.1", "http://127.0.0.1")).toBe(false);
    expect(rpIdMatchesOrigin("192.168.1.1", "https://192.168.1.1")).toBe(false);
    expect(rpIdMatchesOrigin("github.com.", "https://github.com")).toBe(false);
    expect(rpIdMatchesOrigin("", "https://github.com")).toBe(false);
    expect(rpIdMatchesOrigin("github.com", "not-a-url")).toBe(false);
    expect(rpIdMatchesOrigin("github.com", "https://user@github.com")).toBe(false);
  });

  test("buildClientDataJson produces canonical JSON and validates arguments", () => {
    const createJson = buildClientDataJson("webauthn.create", "AQID-w", "https://Example.COM:443");
    expect(createJson).toBe('{"type":"webauthn.create","challenge":"AQID-w","origin":"https://example.com","crossOrigin":false}');
    const getJson = buildClientDataJson("webauthn.get", "xyz_123", "http://localhost:8080");
    expect(JSON.parse(getJson)).toEqual({
      type: "webauthn.get",
      challenge: "xyz_123",
      origin: "http://localhost:8080",
      crossOrigin: false,
    });
    expect(() => buildClientDataJson("webauthn.get", "", "https://example.com")).toThrow();
    expect(() => buildClientDataJson("webauthn.get", "bad+char", "https://example.com")).toThrow();
    expect(() => buildClientDataJson("webauthn.get", "AQID", "chrome://settings")).toThrow();
  });
});

describe("ExtensionController get_active_tab_origin", () => {
  test("returns origin when available and null otherwise", async () => {
    let origin: string | null = "https://github.com";
    const ctrl = new ExtensionController({
      loadWasm: async () => ({}) as DeadboltWasm,
      storage: new VaultStorage(new MemoryStorage()),
      getActiveTabOrigin: async () => origin,
    });
    expect(await ctrl.handle({ type: "get_active_tab_origin" })).toEqual({ ok: true, origin: "https://github.com" });
    origin = null;
    expect(await ctrl.handle({ type: "get_active_tab_origin" })).toEqual({ ok: true, origin: null });
  });
});

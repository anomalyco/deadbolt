import { describe, expect, mock, spyOn, test } from "bun:test";
import { send } from "../src/apns";
import { handle, type Operation, type Target } from "../src/protocol";
import { apply, type Registration } from "../src/route";

const id = "01".repeat(32);
const secret = "ab".repeat(32);
const target: Target = { token: "cd".repeat(32), environment: "sandbox" };
const logEnv = { APNS_MODE: "log", APNS_TOPIC: "local.test" };
const now = 1000;
const expires = now + 90;
const payload = { aps: { alert: "A device is asking for a secret", category: "DEADBOLT_APPROVAL" } };

function local() {
  const registrations = new Map<string, Registration>();
  const alarms = new Map<string, number>();
  const delivered = mock(async (_target: Target, _expires: number) => 204);
  let time = now;
  const run = (key: string, op: Operation) => apply(() => registrations.get(key),
    (value, expiresAt) => {
      registrations.set(key, value);
      if (expiresAt !== undefined) alarms.set(key, expiresAt);
    }, op, time, delivered);
  async function post(endpoint: string, body: object, bearer?: string) {
    const request = new Request("http://local/v1/" + endpoint, {
      method: "POST", body: JSON.stringify(body),
      headers: { "Content-Type": "application/json", ...(bearer ? { Authorization: "Bearer " + bearer } : {}) },
    });
    return (await handle(request, run)).status;
  }
  return { registrations, alarms, delivered, post, advance: (seconds: number) => { time += seconds; } };
}

describe("route lifecycle", () => {
  test("owner can refresh or unregister; a stale wake capability cannot take over", async () => {
    const { registrations, delivered, post } = local();
    const reg = { routing_id: id, ...target };
    const wake = { routing_id: id, expires_unix: expires };
    expect(await post("wake", wake)).toBe(404);
    expect(await post("register", reg)).toBe(401);
    expect(await post("register", reg, secret)).toBe(204);
    const storedHash = registrations.get(id)!.hash;
    expect(Buffer.from(storedHash).toString("hex")).toBe(new Bun.CryptoHasher("sha256").update(secret).digest("hex"));
    const updated = { ...reg, environment: "production" as const, token: "cc".repeat(36) };
    expect(await post("register", updated, id)).toBe(403);
    expect(await post("unregister", { routing_id: id }, id)).toBe(403);
    expect(await post("register", updated, secret)).toBe(204);
    expect(await post("wake", wake)).toBe(204);
    expect(delivered.mock.calls).toEqual([[{ token: updated.token, environment: "production" }, expires]]);
    expect(await post("unregister", { routing_id: id }, secret)).toBe(204);
    expect(registrations.get(id)!.target).toBeUndefined();
    expect(await post("register", reg, id)).toBe(403);
    expect(await post("wake", wake)).toBe(404);
    expect(await post("unregister", { routing_id: id }, secret)).toBe(204);
  });

  test("APNs invalidation removes only the registration that was sent", async () => {
    const { registrations, alarms, delivered, post, advance } = local();
    const reg = { routing_id: id, ...target };
    const wake = { routing_id: id, expires_unix: expires };
    expect(await post("register", reg, secret)).toBe(204);
    const hash = registrations.get(id)!.hash;
    let finish!: (status: number) => void;
    const started = new Promise<void>(resolve => {
      delivered.mockImplementationOnce(() => new Promise<number>(complete => { finish = complete; resolve(); }));
    });
    const pending = post("wake", wake);
    await started;
    expect(await post("register", reg, secret)).toBe(204);
    finish(410);
    expect(await pending).toBe(410);
    expect(registrations.get(id)!.target).toEqual(target);

    advance(10);
    delivered.mockResolvedValueOnce(410);
    expect(await post("wake", wake)).toBe(410);
    expect(registrations.get(id)!.target).toBeUndefined();
    expect(registrations.get(id)!.hash).toEqual(hash);
    expect(alarms.get(id)).toBe(now + 10 + 30 * 86_400);
    expect(await post("wake", wake)).toBe(404);
    expect(await post("register", reg, id)).toBe(403);
  });

  test("only accepted registration changes refresh the route's deletion alarm", async () => {
    const { alarms, post, advance } = local();
    const reg = { routing_id: id, ...target };
    const day = 86_400;
    expect(await post("register", reg, secret)).toBe(204);
    expect(alarms.get(id)).toBe(now + 90 * day);
    advance(60);
    expect(await post("register", reg, id)).toBe(403);
    expect(await post("wake", { routing_id: id, expires_unix: expires })).toBe(204);
    expect(alarms.get(id)).toBe(now + 90 * day);
    expect(await post("register", reg, secret)).toBe(204);
    expect(alarms.get(id)).toBe(now + 60 + 90 * day);
    expect(await post("unregister", { routing_id: id }, secret)).toBe(204);
    expect(alarms.get(id)).toBe(now + 60 + 30 * day);
  });

  test("daily wake budget survives refresh and resets at UTC midnight", async () => {
    const { post, advance, delivered } = local();
    const reg = { routing_id: id, ...target };
    expect(await post("register", reg, secret)).toBe(204);
    for (let i = 0; i < 200; i++) {
      expect(await post("wake", { routing_id: id, expires_unix: expires + 10 * i })).toBe(204);
      advance(10);
    }
    expect(await post("unregister", { routing_id: id }, secret)).toBe(204);
    expect(await post("register", reg, secret)).toBe(204);
    expect(await post("wake", { routing_id: id, expires_unix: expires + 2000 })).toBe(429);
    advance(86_400 - now - 2000);
    expect(await post("wake", { routing_id: id, expires_unix: 86_401 })).toBe(204);
    expect(delivered).toHaveBeenCalledTimes(201);
  });

  test("racing wakes reserve the slot once, per route, even across token refresh", async () => {
    const { post, advance, delivered } = local();
    const other = "02".repeat(32);
    const wake = (key: string) => post("wake", { routing_id: key, expires_unix: expires });
    for (const key of [id, other]) expect(await post("register", { routing_id: key, ...target }, secret)).toBe(204);
    expect((await Promise.all([wake(id), wake(id)])).sort()).toEqual([204, 429]);
    expect(await wake(other)).toBe(204);
    expect(await post("register", { routing_id: id, ...target }, secret)).toBe(204);
    expect(await wake(id)).toBe(429);
    advance(10);
    expect(await wake(id)).toBe(204);
    expect(delivered).toHaveBeenCalledTimes(3);
  });

  test("rejects extra content, invalid routes, expired/long-lived wakes and oversized bodies", async () => {
    const { post, delivered } = local();
    expect(await post("register", { routing_id: id, ...target }, secret)).toBe(204);
    for (const diff of [{ routing_id: "short" }, { purpose: "unwanted" }, { expires_unix: now },
      { expires_unix: now + 331 }, { expires_unix: 1000.5 }, { junk: "x".repeat(2500) }]) {
      expect(await post("wake", { routing_id: id, expires_unix: expires, ...diff })).toBe(400);
    }
    expect(await post("register", { routing_id: id, ...target, token: "bad/token" }, secret)).toBe(400);
    expect(await post("register", { routing_id: id, ...target, environment: "custom" }, secret)).toBe(400);
    expect(delivered).not.toHaveBeenCalled();
  });
});

test("log mode needs no credentials or network and records only a redacted generic push", async () => {
  const log = spyOn(console, "info").mockImplementation(() => {});
  const network = mock(() => { throw Error("no network allowed"); });
  try {
    expect(await send(logEnv, target, expires, network)).toBe(204);
    expect(network).not.toHaveBeenCalled();
    const [line] = log.mock.calls[0];
    const recorded = JSON.parse(line);
    expect(recorded.payload).toBeUndefined();
    expect(line).not.toContain(payload.aps.alert);
    expect(recorded.headers["apns-expiration"]).toBe(String(expires));
    expect(recorded.headers["apns-collapse-id"]).toBe("deadbolt-approval");
    expect(recorded.host).toBe("api.sandbox.push.apple.com");
    expect(line).not.toContain(target.token);
    expect(line).not.toContain("authorization");
  } finally {
    log.mockRestore();
  }
});

test("provider fetch uses a verifiable ES256 JWT and forwards only the fixed alert", async () => {
  const algorithm = { name: "ECDSA", namedCurve: "P-256" };
  const key = await crypto.subtle.generateKey(algorithm, true, ["sign", "verify"]);
  const der = Buffer.from(await crypto.subtle.exportKey("pkcs8", key.privateKey)).toString("base64");
  const env = { APNS_MODE: "send", APNS_TOPIC: "test.bundle", APNS_KEY_ID: "test-key", APNS_TEAM_ID: "test-team",
    APNS_PRIVATE_KEY: "-----BEGIN PRIVATE KEY-----\n" + der + "\n-----END PRIVATE KEY-----" };
  const requests: Request[] = [];
  const capture = async (input: RequestInfo | URL, init?: RequestInit) => {
    requests.push(new Request(input, init));
    return requests.length === 1 ? new Response(null, { status: 200 })
      : new Response(null, { status: 302, headers: { Location: "https://unused.invalid" } });
  };
  expect(await send(env, target, expires, capture)).toBe(204);
  expect(await send(env, { ...target, environment: "production" }, expires, capture)).toBe(502);
  for (const [status, reason, expected] of [
    [410, "Unregistered", 410], [400, "BadDeviceToken", 410],
    [400, "BadTopic", 502], [410, "unknown", 502],
    [400, "x".repeat(2049), 502],
  ] as const) {
    expect(await send(env, target, expires, async () => Response.json({ reason }, { status }))).toBe(expected);
  }
  const [sandbox, production] = requests;
  expect(sandbox.url).toBe("https://api.sandbox.push.apple.com/3/device/" + target.token);
  expect(production.url).toBe("https://api.push.apple.com/3/device/" + target.token);
  expect(sandbox.redirect).toBe("manual");
  expect(sandbox.method).toBe("POST");
  expect(await sandbox.json()).toEqual(payload);
  expect(sandbox.headers.get("apns-expiration")).toBe(String(expires));
  expect(sandbox.headers.get("apns-topic")).toBe("test.bundle");
  expect(sandbox.headers.get("apns-push-type")).toBe("alert");
  const bearer = sandbox.headers.get("authorization")!;
  expect(production.headers.get("authorization")).toBe(bearer);
  const [head, claims, signature] = bearer.slice("bearer ".length).split(".");
  expect(JSON.parse(Buffer.from(head, "base64url").toString())).toEqual({ alg: "ES256", kid: "test-key" });
  const { iat, iss } = JSON.parse(Buffer.from(claims, "base64url").toString());
  expect(iss).toBe("test-team");
  expect(Math.abs(Date.now() / 1000 - iat)).toBeLessThan(5);
  expect(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key.publicKey,
    Buffer.from(signature, "base64url"), new TextEncoder().encode(head + "." + claims))).toBe(true);
});

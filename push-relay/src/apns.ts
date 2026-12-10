import { smallJson, type Target } from "./protocol";

export interface APNs {
  APNS_MODE: string;
  APNS_TOPIC: string;
  APNS_TEAM_ID?: string;
  APNS_KEY_ID?: string;
  APNS_PRIVATE_KEY?: string;
}

const encoder = new TextEncoder();
const payload = { aps: { alert: "A device is asking for a secret", category: "DEADBOLT_APPROVAL" } };

function base64url(bytes: Uint8Array) {
  return btoa(String.fromCharCode(...bytes)).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

async function sign(team: string, kid: string, pem: string, iat: number) {
  const der = atob(pem.replace("-----BEGIN PRIVATE KEY-----", "").replace("-----END PRIVATE KEY-----", "").replace(/\s/g, ""));
  const key = await crypto.subtle.importKey("pkcs8", Uint8Array.from(der, c => c.charCodeAt(0)),
    { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const part = (value: object) => base64url(encoder.encode(JSON.stringify(value)));
  const input = part({ alg: "ES256", kid }) + "." + part({ iss: team, iat });
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, encoder.encode(input));
  return input + "." + base64url(new Uint8Array(sig));
}

// APNs provider tokens last one hour and should not be regenerated for every send.
// Cache only settled strings, never share an in-flight request's I/O across Workers events.
let cached: { team: string; kid: string; issued: number; token: string } | undefined;
async function providerToken(env: APNs) {
  const { APNS_TEAM_ID: team, APNS_KEY_ID: kid, APNS_PRIVATE_KEY: key } = env;
  if (!team || !kid || !key || !env.APNS_TOPIC) throw new Error("APNs configuration missing");
  const now = Math.floor(Date.now() / 1000);
  if (cached && cached.team === team && cached.kid === kid && cached.issued <= now && now - cached.issued < 45 * 60) {
    return cached.token;
  }
  const token = await sign(team, kid, key, now);
  cached = { team, kid, issued: now, token };
  return token;
}

export async function send(env: APNs, target: Target, expires: number, transport: typeof fetch = fetch): Promise<number> {
  const host = target.environment === "production" ? "api.push.apple.com" : "api.sandbox.push.apple.com";
  const headers = {
    "apns-topic": env.APNS_TOPIC,
    "apns-push-type": "alert",
    "apns-priority": "10",
    "apns-expiration": String(expires),
    "apns-collapse-id": "deadbolt-approval",
    "content-type": "application/json",
  };
  if (env.APNS_MODE === "log") {
    console.info(JSON.stringify({ method: "POST", host, path: "/3/device/[redacted]", headers }));
    return 204;
  }
  if (env.APNS_MODE !== "send") return 503;
  const authorization = "bearer " + await providerToken(env);
  const result = await transport("https://" + host + "/3/device/" + target.token, {
    method: "POST", headers: { ...headers, authorization }, body: JSON.stringify(payload),
    redirect: "manual", signal: AbortSignal.timeout(5000),
  });
  // No APNs body, token, routable address, or provider credential enters logs or replies.
  if (result.status === 400 || result.status === 410) {
    const reason = (await smallJson(result.body))?.reason;
    if ((result.status === 410 && reason === "Unregistered")
        || (result.status === 400 && reason === "BadDeviceToken")) return 410;
    return 502;
  }
  await result.body?.cancel();
  return result.status === 200 ? 204 : 502;
}

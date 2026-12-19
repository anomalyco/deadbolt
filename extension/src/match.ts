/// Origin/domain matching and sorting helpers for popup autofill suggestions.

const SCHEME_RE = /^https?:\/\//i;
const BARE_HOST_RE = /^(localhost|[a-z0-9-]+(?:\.[a-z0-9-]+)+)(?::\d+)?(?:[/?#].*)?$/i;
const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;

const MULTI_PART_SUFFIXES = new Set([
  "co.uk", "org.uk", "ac.uk", "gov.uk", "net.uk",
  "co.jp", "ne.jp", "or.jp", "go.jp",
  "com.au", "net.au", "org.au", "gov.au",
  "co.nz", "co.kr", "com.br", "com.cn", "com.mx", "com.tw",
  "com.sg", "com.hk", "co.in", "co.za", "co.il", "com.tr", "com.ar", "com.pl",
  "github.io", "gitlab.io", "pages.dev", "workers.dev", "vercel.app", "netlify.app", "herokuapp.com",
]);

export function isLocalhost(host: string): boolean {
  return host === "localhost" || host.endsWith(".localhost") || host === "127.0.0.1" || host === "[::1]" || host === "::1";
}

export function isIpHost(host: string): boolean {
  return host.startsWith("[") || host.includes(":") || IPV4_RE.test(host);
}

export function isPublicSuffix(host: string): boolean {
  const labels = host.split(".");
  if (labels.length <= 1) return true;
  return MULTI_PART_SUFFIXES.has(host);
}

function registrableDomain(host: string): string | null {
  if (!host || isIpHost(host) || host === "localhost") return null;
  const labels = host.split(".");
  if (labels.length < 2) return null;
  const lastTwo = `${labels[labels.length - 2]!}.${labels[labels.length - 1]!}`;
  if (MULTI_PART_SUFFIXES.has(lastTwo)) {
    if (labels.length < 3) return null;
    return `${labels[labels.length - 3]!}.${lastTwo}`;
  }
  return lastTwo;
}

export function extractHostname(urlStr: string): { protocol: string; host: string } | null {
  const trimmed = urlStr.trim();
  if (!trimmed) return null;
  const candidate = !trimmed.includes("://") && BARE_HOST_RE.test(trimmed) ? `https://${trimmed}` : trimmed;
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return null;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
  const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
  if (!host) return null;
  return { protocol: parsed.protocol, host };
}

export function scoreItemForOrigin(itemUrl: string, tabOrigin: string): number {
  const trimmedTab = tabOrigin.trim();
  if (!SCHEME_RE.test(trimmedTab)) return 0;
  const item = extractHostname(itemUrl);
  const tab = extractHostname(trimmedTab);
  if (!item || !tab) return 0;
  if (item.protocol === "https:" && tab.protocol === "http:" && !isLocalhost(tab.host)) return 0;
  if (item.host === tab.host) return 100;
  if (isIpHost(item.host) || isIpHost(tab.host)) return 0;
  const itemReg = registrableDomain(item.host);
  const tabReg = registrableDomain(tab.host);
  return itemReg !== null && tabReg !== null && itemReg === tabReg ? 80 : 0;
}

export function sortItemsForOrigin<T extends { url: string; title: string }>(
  items: T[],
  tabOrigin: string,
): { suggested: T[]; others: T[] } {
  const scored: Array<{ item: T; score: number }> = [];
  const others: T[] = [];
  for (const item of items) {
    const score = scoreItemForOrigin(item.url, tabOrigin);
    if (score > 0) scored.push({ item, score });
    else others.push(item);
  }
  scored.sort((a, b) => b.score - a.score || a.item.title.localeCompare(b.item.title, undefined, { sensitivity: "base" }));
  return { suggested: scored.map((entry) => entry.item), others };
}

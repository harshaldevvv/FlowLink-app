// Fake Dodo + Google APIs and small client helpers for the tests.
import { exports } from "cloudflare:workers";
import { vi } from "vitest";

export const calls: string[] = [];
export const upstream = { dodoDown: false, googleDown: false };
/** Dodo keys that became disabled after first use (subscription cancelled). */
export const disabledKeys = new Set<string>();
/** Optional HIBP range body overrides keyed by uppercase 5-hex SHA-1 prefix. */
export const pwnedRanges = new Map<string, string>();

/** Google sign-in fakes: the test sets `idToken` (what the token endpoint returns) and `jwks` (what Google publishes). */
export const google = { idToken: "", tokenStatus: 200, jwks: [] as JsonWebKey[] };

export type TestKey = { kid: string; privateKey: CryptoKey; jwk: JsonWebKey };
export async function makeGoogleKey(kid: string): Promise<TestKey> {
  const pair = await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  );
  const jwk = { ...(await crypto.subtle.exportKey("jwk", pair.publicKey)), kid, alg: "RS256", use: "sig" } as JsonWebKey;
  return { kid, privateKey: pair.privateKey, jwk };
}

const b64 = (b: Uint8Array | string) => {
  const u = typeof b === "string" ? new TextEncoder().encode(b) : b;
  let s = "";
  for (const x of u) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};

export async function signIdToken(key: TestKey, claims: Record<string, unknown>, header: Record<string, unknown> = {}): Promise<string> {
  const h = b64(JSON.stringify({ alg: "RS256", kid: key.kid, typ: "JWT", ...header }));
  const p = b64(JSON.stringify(claims));
  const sig = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key.privateKey, new TextEncoder().encode(h + "." + p)));
  return h + "." + p + "." + b64(sig);
}

// Keys: "REMOTE-*" = monthly Remote, "YEARLY-*" = yearly Remote, "LIFE-*" = Lifetime product, "DEAD-*" = disabled key.
// Play tokens: "active-*", "expired-*", "canceled-*" (auto-renew off, still paid), "test-*" (test purchase),
// "other-*" (different product), "onhold-*".
async function fakeFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const req = new Request(input, init);
  const url = new URL(req.url);
  calls.push(req.method + " " + url.origin + url.pathname);
  const j = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { "content-type": "application/json" } });

  if (url.origin === "https://dodo.test") {
    if (upstream.dodoDown) return new Response("down", { status: 503 });
    const b: any = await req.json();
    const key: string = b.license_key;
    const dead = key.startsWith("DEAD-") || disabledKeys.has(key);
    if (url.pathname === "/licenses/activate") {
      const products: Record<string, string> = { "REMOTE-": "pdt_remote_m", "YEARLY-": "pdt_remote_y", "PASS-": "pdt_remote_pass", "LIFE-": "pdt_lifetime" };
      const product_id = Object.entries(products).find(([p]) => key.startsWith(p))?.[1];
      if (dead || !product_id) return j({ message: "invalid" }, 403);
      return j({ id: "lki_" + key, license_key_id: "lic_1", name: b.name, product: { product_id } });
    }
    if (url.pathname === "/licenses/validate") return j({ valid: !dead && b.license_key_instance_id === "lki_" + key });
    if (url.pathname === "/licenses/deactivate") return new Response(null, { status: 200 });
  }
  if (url.origin === "https://oauth2.googleapis.com") {
    if (upstream.googleDown) return new Response("down", { status: 500 });
    const form = new URLSearchParams(await req.text());
    if (form.get("grant_type") === "authorization_code") {
      return google.tokenStatus === 200 ? j({ id_token: google.idToken, access_token: "x" }) : j({ error: "invalid_grant" }, google.tokenStatus);
    }
    const jwt = form.get("assertion") ?? "";
    if (form.get("grant_type") !== "urn:ietf:params:oauth:grant-type:jwt-bearer" || jwt.split(".").length !== 3) return j({}, 400);
    return j({ access_token: "ya29.test", expires_in: 3600 });
  }
  if (url.origin === "https://www.googleapis.com" && url.pathname === "/oauth2/v3/certs") {
    return j({ keys: google.jwks });
  }
  if (url.origin === "https://androidpublisher.googleapis.com") {
    if (upstream.googleDown) return new Response("down", { status: 500 });
    if (req.headers.get("authorization") !== "Bearer ya29.test") return j({}, 401);
    const ackPrefix = "/androidpublisher/v3/applications/app.flowlink.test/purchases/subscriptions/flowlink_remote/tokens/";
    if (req.method === "POST" && url.pathname.startsWith(ackPrefix) && url.pathname.endsWith(":acknowledge")) return j({});
    if (!url.pathname.startsWith("/androidpublisher/v3/applications/app.flowlink.test/purchases/subscriptionsv2/tokens/")) return j({}, 404);
    const token = decodeURIComponent(url.pathname.split("/").pop()!);
    const future = new Date(Date.now() + 20 * 86400_000).toISOString();
    const past = new Date(Date.now() - 86400_000).toISOString();
    const item = (productId: string, expiryTime: string) => ({ lineItems: [{ productId, expiryTime }] });
    if (token.startsWith("yearly-") && disabledKeys.has(token)) return j({ subscriptionState: "SUBSCRIPTION_STATE_EXPIRED", ...item("flowlink_remote", past) });
    if (token.startsWith("yearly-")) return j({ subscriptionState: "SUBSCRIPTION_STATE_ACTIVE", acknowledgementState: "ACKNOWLEDGEMENT_STATE_ACKNOWLEDGED", lineItems: [{ productId: "flowlink_remote", expiryTime: future, offerDetails: { basePlanId: "yearly" } }] });
    if (token.startsWith("active-")) return j({ subscriptionState: "SUBSCRIPTION_STATE_ACTIVE", acknowledgementState: "ACKNOWLEDGEMENT_STATE_PENDING", ...item("flowlink_remote", future) });
    if (token.startsWith("acked-")) return j({ subscriptionState: "SUBSCRIPTION_STATE_ACTIVE", acknowledgementState: "ACKNOWLEDGEMENT_STATE_ACKNOWLEDGED", ...item("flowlink_remote", future) });
    if (token.startsWith("canceled-")) return j({ subscriptionState: "SUBSCRIPTION_STATE_CANCELED", ...item("flowlink_remote", future) });
    if (token.startsWith("expired-")) return j({ subscriptionState: "SUBSCRIPTION_STATE_EXPIRED", ...item("flowlink_remote", past) });
    if (token.startsWith("onhold-")) return j({ subscriptionState: "SUBSCRIPTION_STATE_ON_HOLD", ...item("flowlink_remote", past) });
    if (token.startsWith("test-")) return j({ subscriptionState: "SUBSCRIPTION_STATE_ACTIVE", testPurchase: {}, ...item("flowlink_remote", future) });
    if (token.startsWith("other-")) return j({ subscriptionState: "SUBSCRIPTION_STATE_ACTIVE", ...item("some_other_sub", future) });
    return j({ error: { code: 404 } }, 404);
  }
  if (url.origin === "https://api.pwnedpasswords.com" && req.method === "GET" && /^\/range\/[0-9A-Fa-f]{5}$/.test(url.pathname)) {
    const prefix = url.pathname.slice(7).toUpperCase();
    return new Response(pwnedRanges.get(prefix) ?? "", { status: 200, headers: { "content-type": "text/plain" } });
  }
  throw new Error("unexpected upstream call " + req.url);
}

export function installFakes(): void {
  vi.spyOn(globalThis, "fetch").mockImplementation(fakeFetch as typeof fetch);
}

export const rand = () => crypto.randomUUID().replace(/-/g, "");
export const newGroupSecret = () => rand() + rand();
export const newDevice = () => crypto.randomUUID();
let ipN = 0;
export const newIp = () => `10.0.${Math.floor(++ipN / 250)}.${ipN % 250}`;

export async function sha256Hex(hexIn: string): Promise<string> {
  const b = new Uint8Array(hexIn.match(/../g)!.map((h) => parseInt(h, 16)));
  return [...new Uint8Array(await crypto.subtle.digest("SHA-256", b))].map((x) => x.toString(16).padStart(2, "0")).join("");
}

export async function session(body: unknown, ip = newIp()): Promise<{ status: number; body: any }> {
  const r = await exports.default.fetch(new Request("https://relay.test/v1/session", {
    method: "POST",
    headers: { "content-type": "application/json", "cf-connecting-ip": ip },
    body: JSON.stringify(body),
  }));
  return { status: r.status, body: await r.json() };
}

/** Session that must succeed; returns the token. */
export async function tokenFor(groupSecret: string, deviceId: string, license?: unknown): Promise<string> {
  const r = await session({ deviceId, groupSecret, license });
  if (r.status !== 200) throw new Error("session failed: " + r.status + " " + JSON.stringify(r.body));
  return r.body.token;
}

export interface Client {
  ws: WebSocket;
  msgs: (string | ArrayBuffer)[];
  closed: { code?: number };
  text(): any[];
  bins(): Uint8Array[];
}

export async function connect(token: string): Promise<Client> {
  const r = await exports.default.fetch("https://relay.test/v1/ws", { headers: { upgrade: "websocket", authorization: "Bearer " + token } });
  if (r.status !== 101 || !r.webSocket) throw new Error("ws refused: " + r.status);
  const ws = r.webSocket;
  const c: Client = {
    ws,
    msgs: [],
    closed: {},
    text: () => c.msgs.filter((m) => typeof m === "string").map((m) => (m === "pong" ? m : JSON.parse(m as string))),
    bins: () => c.msgs.filter((m) => typeof m !== "string").map((m) => new Uint8Array(m as ArrayBuffer)),
  };
  ws.addEventListener("message", (e) => {
    const d = e.data as unknown;
    if (typeof d === "string") c.msgs.push(d);
    else if (d instanceof ArrayBuffer) c.msgs.push(d.slice(0));
    else if (d instanceof Blob) void d.arrayBuffer().then((b) => c.msgs.push(b));
    else throw new Error("unexpected message type " + Object.prototype.toString.call(d));
  });
  ws.addEventListener("close", (e) => { c.closed.code = e.code; });
  ws.accept();
  return c;
}

export async function until(cond: () => boolean, ms = 2000): Promise<void> {
  const end = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > end) throw new Error("timed out waiting");
    await new Promise((r) => setTimeout(r, 10));
  }
}

export function randomBytes(n: number): Uint8Array {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i += 65536) crypto.getRandomValues(out.subarray(i, Math.min(n, i + 65536)));
  return out;
}

export const settle = () => new Promise((r) => setTimeout(r, 100));

export function idBytes(id: string): Uint8Array {
  return new Uint8Array(id.replace(/-/g, "").match(/../g)!.map((h) => parseInt(h, 16)));
}

/** to/from id (16 bytes) || fake sealed payload. */
export function frame(id: string, payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(16 + payload.length);
  out.set(idBytes(id), 0);
  out.set(payload, 16);
  return out;
}

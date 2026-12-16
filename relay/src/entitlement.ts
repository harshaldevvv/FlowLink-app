// Server-side checks of a FlowLink Remote subscription with the store that sold it.
//   Dodo (website/desktop): license key of a Remote subscription product. Dodo disables the key when the
//     subscription is on hold, paused, cancelled or expired, so "key valid" == "subscription active".
//     The relay activates the key once (one of its activations) to learn its product id, then validates
//     that activation instance. Lifetime keys are refused by product id.
//   Google Play (Android): purchase token checked with purchases.subscriptionsv2 using a service account.
// Results: valid (trust until validUntil), invalid (definitive no), unavailable (store/config error: the
// caller fails closed for the relay; local sync is never affected).
import { LIMITS } from "./config";
import { b64url, csv, sha256Hex } from "./util";

export type Cred = { kind: "dodo"; key: string } | { kind: "play"; purchaseToken: string };

export type Plan = "lifetime" | "remote";

export type Verdict =
  | { status: "valid"; validUntil: number; instanceId?: string; yearly?: boolean }
  | { status: "invalid"; reason: string }
  | { status: "unavailable"; reason: string };

export type LicenseVerdict =
  | { status: "valid"; plan: Plan; validUntil: number; instanceId?: string; licenseId?: string; email?: string; yearly?: boolean; pass?: boolean }
  | { status: "invalid"; reason: string }
  | { status: "unavailable"; reason: string };

export interface StoreEnv {
  DODO_API_BASE?: string;
  DODO_REMOTE_PRODUCT_IDS?: string;
  DODO_LIFETIME_PRODUCT_IDS?: string;
  /** Remote products whose buyers keep local sync for good (the yearly plan). */
  DODO_YEARLY_PRODUCT_IDS?: string;
  /** One-time "Remote for 1 year" products: no trial. Their Dodo key expires after a year. */
  DODO_PASS_PRODUCT_IDS?: string;
  PLAY_PACKAGE_NAME?: string;
  PLAY_PRODUCT_IDS?: string;
  PLAY_ALLOW_TEST_PURCHASES?: string;
  GOOGLE_SERVICE_ACCOUNT_JSON?: string;
}

const DODO_ACTIVATION_NAME = "FlowLink Remote relay";
const UPSTREAM_TIMEOUT_MS = 10_000;

/** Stable, non-reversible id of a subscription credential (the raw key/token is never used as a name). */
export async function entitlementId(c: Cred): Promise<string> {
  return c.kind + ":" + (await sha256Hex(c.kind === "dodo" ? c.key : c.purchaseToken));
}

export function verify(env: StoreEnv, c: Cred, dodoInstanceId?: string, now = Date.now()): Promise<Verdict> {
  return c.kind === "dodo" ? verifyDodo(env, c.key, dodoInstanceId, now) : verifyPlay(env, c.purchaseToken, now);
}

/** Verifies a license for account linking and returns its plan ("lifetime" | "remote"). */
export async function verifyLicense(
  env: StoreEnv,
  c: Cred,
  dodoInstanceId?: string,
  knownPlan?: Plan,
  now = Date.now(),
): Promise<LicenseVerdict> {
  if (c.kind === "dodo") return verifyDodoLicense(env, c.key, dodoInstanceId, knownPlan, now);
  const v = await verifyPlay(env, c.purchaseToken, now);
  return v.status === "valid" ? { status: "valid", plan: "remote", validUntil: v.validUntil, yearly: v.yearly } : v;
}

async function call(url: string, init: RequestInit): Promise<Response | null> {
  try {
    return await fetch(url, { ...init, signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS) });
  } catch {
    return null; // network error / timeout
  }
}

/** 5xx, 429, timeouts and network errors are "unavailable"; other non-2xx are a definitive "no". */
function transient(r: Response | null): boolean {
  return r === null || r.status >= 500 || r.status === 429;
}

async function readJson(r: Response): Promise<any> {
  try {
    return await r.json();
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------- Dodo

/** Every product that gives Remote: subscriptions and one-time year passes. */
const remoteIds = (env: StoreEnv) => [...csv(env.DODO_REMOTE_PRODUCT_IDS), ...csv(env.DODO_PASS_PRODUCT_IDS)];

async function verifyDodo(env: StoreEnv, key: string, instanceId: string | undefined, now: number): Promise<Verdict> {
  const hadInstance = instanceId !== undefined;
  const base = (env.DODO_API_BASE ?? "").replace(/\/+$/, "");
  const products = remoteIds(env);
  if (!base.startsWith("https://") || products.length === 0) return { status: "unavailable", reason: "dodo_not_configured" };
  const post = (path: string, body: unknown) =>
    call(base + path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });

  if (!instanceId) {
    const r = await post("/licenses/activate", { license_key: key, name: DODO_ACTIVATION_NAME });
    if (transient(r)) return { status: "unavailable", reason: "dodo_unreachable" };
    if (!r!.ok) return { status: "invalid", reason: "dodo_activate_refused" }; // unknown/disabled key, activation limit
    const a = await readJson(r!);
    if (!a || typeof a.id !== "string") return { status: "unavailable", reason: "dodo_bad_response" };
    if (typeof a.product?.product_id !== "string" || !products.includes(a.product.product_id)) {
      // e.g. a Lifetime key: give the activation back, best effort.
      await post("/licenses/deactivate", { license_key: key, license_key_instance_id: a.id });
      return { status: "invalid", reason: "not_a_remote_product" };
    }
    instanceId = a.id as string;
  }

  const r = await post("/licenses/validate", { license_key: key, license_key_instance_id: instanceId });
  if (transient(r)) return { status: "unavailable", reason: "dodo_unreachable" };
  const v = r!.ok ? await readJson(r!) : null;
  if (r!.ok && v === null) return { status: "unavailable", reason: "dodo_bad_response" };
  if (v?.valid === true) return { status: "valid", validUntil: now + LIMITS.ENTITLEMENT_TTL_MS, instanceId };
  // Our activation may have been removed (customer portal) while the key is still fine: activate once more.
  // A disabled key fails the activation, so this cannot loop.
  if (hadInstance) return verifyDodo(env, key, undefined, now);
  return { status: "invalid", reason: "dodo_key_not_valid" };
}

/** Verifies a Dodo license key and resolves its plan ("lifetime" | "remote"), reusing instanceId when re-linking. */
export async function verifyDodoLicense(
  env: StoreEnv,
  key: string,
  instanceId?: string,
  knownPlan?: Plan,
  now = Date.now(),
): Promise<LicenseVerdict> {
  const hadInstance = instanceId !== undefined && knownPlan !== undefined;
  const base = (env.DODO_API_BASE ?? "").replace(/\/+$/, "");
  const remoteProducts = remoteIds(env);
  const lifetimeProducts = csv(env.DODO_LIFETIME_PRODUCT_IDS);
  if (!base.startsWith("https://") || (remoteProducts.length === 0 && lifetimeProducts.length === 0)) {
    return { status: "unavailable", reason: "dodo_not_configured" };
  }
  const post = (path: string, body: unknown) =>
    call(base + path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });

  let plan = knownPlan;
  // Only a fresh activation names these.
  let licenseId: string | undefined;
  let email: string | undefined;
  let yearly: boolean | undefined;
  let pass: boolean | undefined;
  if (!instanceId || !plan) {
    const r = await post("/licenses/activate", { license_key: key, name: DODO_ACTIVATION_NAME });
    if (transient(r)) return { status: "unavailable", reason: "dodo_unreachable" };
    if (!r!.ok) return { status: "invalid", reason: "dodo_activate_refused" };
    const a = await readJson(r!);
    if (!a || typeof a.id !== "string") return { status: "unavailable", reason: "dodo_bad_response" };
    const pid = a.product?.product_id;
    if (typeof pid === "string" && lifetimeProducts.includes(pid)) plan = "lifetime";
    else if (typeof pid === "string" && remoteProducts.includes(pid)) plan = "remote";
    else {
      await post("/licenses/deactivate", { license_key: key, license_key_instance_id: a.id });
      return { status: "invalid", reason: "unknown_product" };
    }
    if (plan === "remote" && csv(env.DODO_PASS_PRODUCT_IDS).includes(pid)) pass = true;
    if (plan === "remote" && csv(env.DODO_YEARLY_PRODUCT_IDS).includes(pid)) yearly = true;
    instanceId = a.id as string;
    if (typeof a.license_key_id === "string") licenseId = a.license_key_id;
    if (typeof a.customer?.email === "string") email = a.customer.email;
  }

  const r = await post("/licenses/validate", { license_key: key, license_key_instance_id: instanceId });
  if (transient(r)) return { status: "unavailable", reason: "dodo_unreachable" };
  const v = r!.ok ? await readJson(r!) : null;
  if (r!.ok && v === null) return { status: "unavailable", reason: "dodo_bad_response" };
  if (v?.valid === true) {
    return { status: "valid", plan, validUntil: now + LIMITS.ENTITLEMENT_TTL_MS, instanceId, licenseId, email, yearly, pass };
  }
  if (hadInstance) return verifyDodoLicense(env, key, undefined, undefined, now);
  return { status: "invalid", reason: "dodo_key_not_valid" };
}

// ---------------------------------------------------------------- Google Play

const PLAY_OK_STATES = new Set([
  "SUBSCRIPTION_STATE_ACTIVE",
  "SUBSCRIPTION_STATE_IN_GRACE_PERIOD",
  "SUBSCRIPTION_STATE_CANCELED", // auto-renew off; still paid until expiryTime
]);

async function verifyPlay(env: StoreEnv, purchaseToken: string, now: number): Promise<Verdict> {
  const pkg = env.PLAY_PACKAGE_NAME ?? "";
  const products = csv(env.PLAY_PRODUCT_IDS);
  if (!pkg || products.length === 0) return { status: "unavailable", reason: "play_not_configured" };
  const access = await googleAccessToken(env, now);
  if (!access) return { status: "unavailable", reason: "google_auth_failed" };

  const url =
    `https://androidpublisher.googleapis.com/androidpublisher/v3/applications/${encodeURIComponent(pkg)}` +
    `/purchases/subscriptionsv2/tokens/${encodeURIComponent(purchaseToken)}`;
  const r = await call(url, { headers: { authorization: "Bearer " + access } });
  if (transient(r)) return { status: "unavailable", reason: "play_unreachable" };
  if (r!.status === 401 || r!.status === 403) return { status: "unavailable", reason: "play_auth_refused" }; // our config
  if (!r!.ok) return { status: "invalid", reason: "play_token_unknown" }; // 400/404/410
  const s = await readJson(r!);
  if (!s) return { status: "unavailable", reason: "play_bad_response" };

  if (s.testPurchase && env.PLAY_ALLOW_TEST_PURCHASES !== "true") return { status: "invalid", reason: "play_test_purchase" };
  if (!PLAY_OK_STATES.has(s.subscriptionState)) return { status: "invalid", reason: "play_state_" + String(s.subscriptionState) };
  let expiry = 0;
  let yearly: boolean | undefined; // the yearly base plan includes Lifetime
  for (const li of Array.isArray(s.lineItems) ? s.lineItems : []) {
    if (!products.includes(li?.productId)) continue;
    if (li.offerDetails?.basePlanId === "yearly") yearly = true;
    const t = Date.parse(li.expiryTime);
    if (Number.isFinite(t) && t > expiry) expiry = t;
  }
  if (!(expiry > now)) return { status: "invalid", reason: "play_expired_or_wrong_product" };
  // Play refunds purchases not acknowledged within 3 days. Acknowledge only while pending (idempotent);
  // a failure here does not deny access and is retried at the next check.
  if (s.acknowledgementState === "ACKNOWLEDGEMENT_STATE_PENDING") {
    const subId = (s.lineItems as any[]).find((li) => products.includes(li?.productId))!.productId as string;
    const ack = await call(
      `https://androidpublisher.googleapis.com/androidpublisher/v3/applications/${encodeURIComponent(pkg)}` +
        `/purchases/subscriptions/${encodeURIComponent(subId)}/tokens/${encodeURIComponent(purchaseToken)}:acknowledge`,
      { method: "POST", headers: { authorization: "Bearer " + access, "content-type": "application/json" }, body: "{}" },
    );
    if (!ack?.ok) console.warn("play acknowledge failed", ack?.status ?? "network");
  }
  return { status: "valid", validUntil: Math.min(expiry, now + LIMITS.ENTITLEMENT_TTL_MS), yearly };
}

let cachedGoogle: { email: string; token: string; exp: number } | null = null;

/** OAuth2 access token for the service account (JWT bearer grant, RS256), cached per isolate. */
async function googleAccessToken(env: StoreEnv, now: number): Promise<string | null> {
  let sa: { client_email?: string; private_key?: string };
  try {
    sa = JSON.parse(env.GOOGLE_SERVICE_ACCOUNT_JSON ?? "");
  } catch {
    return null;
  }
  if (!sa.client_email || !sa.private_key) return null;
  if (cachedGoogle && cachedGoogle.email === sa.client_email && cachedGoogle.exp > now + 60_000) return cachedGoogle.token;

  const aud = "https://oauth2.googleapis.com/token";
  const iat = Math.floor(now / 1000);
  const unsigned =
    b64url(JSON.stringify({ alg: "RS256", typ: "JWT" })) + "." +
    b64url(JSON.stringify({ iss: sa.client_email, scope: "https://www.googleapis.com/auth/androidpublisher", aud, iat, exp: iat + 3600 }));
  let jwt: string;
  try {
    const der = Uint8Array.from(atob(sa.private_key.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "")), (ch) => ch.charCodeAt(0));
    const k = await crypto.subtle.importKey("pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
    jwt = unsigned + "." + b64url(new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", k, new TextEncoder().encode(unsigned))));
  } catch {
    return null;
  }
  const r = await call(aud, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: "grant_type=" + encodeURIComponent("urn:ietf:params:oauth:grant-type:jwt-bearer") + "&assertion=" + jwt,
  });
  if (!r || !r.ok) return null;
  const t = await readJson(r);
  if (typeof t?.access_token !== "string") return null;
  cachedGoogle = { email: sa.client_email, token: t.access_token, exp: now + (Number(t.expires_in) || 3600) * 1000 };
  return t.access_token;
}

/** Test hook: forget the cached Google token. */
export function _resetGoogleCache(): void {
  cachedGoogle = null;
}

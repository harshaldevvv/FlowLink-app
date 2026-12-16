// Signed license receipts (docs/LICENSING.md). The apps unlock only with a receipt signed here.
import { authenticateSession, ipKey, limited, readBody, tooMany } from "./auth";
import { LIMITS } from "./config";
import { entitlementId, type Cred, type Plan } from "./entitlement";
import type { Env } from "./env";
import { b64url, err, json } from "./util";

const DEVICE_RE = /^[0-9a-f]{64}$/;
const enc = new TextEncoder();

export type ReceiptPayload = { v: 1; plan: Plan; dev: string; lic: string; iat: number; exp: number };

async function signingKey(env: Env): Promise<CryptoKey | null> {
  try {
    const der = Uint8Array.from(atob((env.LICENSE_SIGNING_KEY ?? "").trim()), (c) => c.charCodeAt(0));
    return await crypto.subtle.importKey("pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  } catch {
    return null;
  }
}

async function signReceipt(key: CryptoKey, payload: ReceiptPayload): Promise<string> {
  const body = b64url(JSON.stringify(payload));
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, enc.encode(body));
  return body + "." + b64url(new Uint8Array(sig));
}

const licenseOwners = (env: Env, entId: string) => env.LICENSE_OWNERS.get(env.LICENSE_OWNERS.idFromName(entId));
const accounts = (env: Env, accountId: string) => env.ACCOUNTS.get(env.ACCOUNTS.idFromName(accountId));

function dodoCred(b: any): Cred | null {
  if (b?.kind !== "dodo" || typeof b.key !== "string") return null;
  const key = b.key.trim();
  return key && key.length <= 200 ? { kind: "dodo", key } : null;
}

type Issued =
  | { ok: true; receipt: string; plan: Plan; licenseId?: string; email?: string }
  | { ok: false; error: "license_invalid" | "device_limit" | "unavailable" };

/** Asks the store, takes one of the license's device slots and signs a receipt for that device. */
async function issue(env: Env, key: CryptoKey, cred: Cred, device: string): Promise<Issued> {
  const entId = await entitlementId(cred);
  const slot = await licenseOwners(env, entId).claimDevice(cred, device);
  if (!slot.ok) return slot;
  const iat = Date.now();
  const exp = Math.min(iat + LIMITS.RECEIPT_TTL_MS, slot.expiresBy ?? Infinity);
  const receipt = await signReceipt(key, { v: 1, plan: slot.plan, dev: device, lic: entId, iat, exp });
  return { ok: true, receipt, plan: slot.plan, licenseId: slot.licenseId, email: slot.email };
}

function answer(r: Issued): Response {
  if (r.ok) return json({ receipt: r.receipt, plan: r.plan, licenseId: r.licenseId, email: r.email });
  return err(r.error === "license_invalid" ? 403 : r.error === "device_limit" ? 409 : 503, r.error);
}

/** `POST /v1/license/activate { kind: "dodo", key, device }`. No account needed. */
export async function licenseActivate(req: Request, env: Env): Promise<Response> {
  if (await limited(env.AUTH_LIMITER, ipKey(req, "receipt"))) return tooMany("too many license requests");
  const parsed = await readBody(req);
  if (!parsed.ok) return parsed.res;
  const cred = dodoCred(parsed.body);
  const device = parsed.body?.device;
  if (!cred || typeof device !== "string" || !DEVICE_RE.test(device)) return err(400, "bad_request");
  if (await limited(env.AUTH_LIMITER, "rcpt:" + (await entitlementId(cred)))) return tooMany("too many checks for this license");
  const key = await signingKey(env);
  if (!key) return err(503, "unavailable", "license signing is not configured");
  return answer(await issue(env, key, cred, device));
}

/** `POST /v1/account/receipt { device }` (Bearer): a receipt from a Lifetime license linked to the account. */
export async function accountReceipt(req: Request, env: Env): Promise<Response> {
  const auth = await authenticateSession(req, env);
  if (!auth) return err(401, "unauthorized");
  if (await limited(env.AUTH_LIMITER, "rcpt:" + auth.accountId)) return tooMany("too many license requests");
  const parsed = await readBody(req);
  if (!parsed.ok) return parsed.res;
  const device = parsed.body?.device;
  if (typeof device !== "string" || !DEVICE_RE.test(device)) return err(400, "bad_request");
  const key = await signingKey(env);
  if (!key) return err(503, "unavailable", "license signing is not configured");

  // Any license that still works wins. "invalid" is answered only when every one of them is invalid.
  let worst: Issued = { ok: false, error: "license_invalid" };
  for (const cred of await accounts(env, auth.accountId).getLifetimeCreds()) {
    const r = await issue(env, key, cred, device);
    if (r.ok) return answer(r);
    if (worst.ok === false && worst.error !== "device_limit" && r.error !== "license_invalid") worst = r;
  }
  return answer(worst);
}

/** `POST /v1/license/release { device, kind, key }`, or with a Bearer token and `{ device }`: frees a device slot. */
export async function licenseRelease(req: Request, env: Env): Promise<Response> {
  if (await limited(env.AUTH_LIMITER, ipKey(req, "release"))) return tooMany("too many license requests");
  const parsed = await readBody(req);
  if (!parsed.ok) return parsed.res;
  const device = parsed.body?.device;
  if (typeof device !== "string" || !DEVICE_RE.test(device)) return err(400, "bad_request");
  let creds: Cred[];
  const cred = dodoCred(parsed.body);
  if (cred) {
    creds = [cred];
  } else {
    const auth = await authenticateSession(req, env);
    if (!auth) return err(401, "unauthorized");
    creds = await accounts(env, auth.accountId).getLifetimeCreds();
  }
  for (const c of creds) {
    const r = await licenseOwners(env, await entitlementId(c)).releaseDevice(device);
    if (!r.ok) return err(429, "too_many_releases");
  }
  return json({ ok: true });
}

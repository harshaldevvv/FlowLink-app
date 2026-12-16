// FlowLink Remote relay - HTTP entry point. See relay/DESIGN.md, docs/ACCOUNTS.md and PROTOCOL.md "Remote / relay".
import {
  authChangePassword,
  authDeleteAccount,
  authenticateSession,
  authGetActivity,
  authListSessions,
  authLogin,
  authLogout,
  authLogoutAll,
  authPasswordForgot,
  authPasswordReset,
  authRevokeSession,
  authSignup,
  authVerifyEmail,
  ipKey,
  limited,
  readBody,
  resolveSessionToken,
  tooMany,
  type Ctx,
} from "./auth";
import { LIMITS } from "./config";
import { entitlementId, verifyLicense, type Cred } from "./entitlement";
import type { Env } from "./env";
import { accountReceipt, licenseActivate, licenseRelease } from "./license";
import { signToken, verifyToken, type Claims } from "./token";
import { err, fromHex, json, sha256Hex, UUID_RE } from "./util";

import { googleCallback, googleRedeem, pairTicket, googleStart } from "./google";
export { Account, LicenseOwner } from "./account";
export { AuthFlow } from "./google";
export { Group } from "./group";
export { Subscription } from "./subscription";

const STATUS: Record<string, number> = {
  license_invalid: 401,
  no_subscription: 402,
  device_limit: 403,
  license_not_remote: 403,
  license_moved_too_often: 409,
  entitlement_unavailable: 503,
};

function withSecurityHeaders(res: Response): Response {
  if (res.status === 101) return res;
  try {
    res.headers.set("cache-control", "no-store");
    res.headers.set("x-content-type-options", "nosniff");
    res.headers.set("strict-transport-security", "max-age=31536000");
    return res;
  } catch {
    const headers = new Headers(res.headers);
    headers.set("cache-control", "no-store");
    headers.set("x-content-type-options", "nosniff");
    headers.set("strict-transport-security", "max-age=31536000");
    return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
  }
}

export default {
  async fetch(req: Request, env: Env, ctx?: ExecutionContext): Promise<Response> {
    const url = new URL(req.url);
    const p = url.pathname;
    try {
      const res = await route(req, env, url, p, ctx);
      return withSecurityHeaders(res);
    } catch (e) {
      console.error("relay error", p, (e as Error)?.message);
      return withSecurityHeaders(err(500, "internal"));
    }
  },
} satisfies ExportedHandler<Env>;

// Bearer routes: a flood of bad tokens must not wake one Account DO per guessed id, so they are rate limited per network first.
const isBearerRoute = (p: string) => p.startsWith("/v1/account") || p === "/v1/auth/logout" || p === "/v1/auth/logout-all";

async function route(req: Request, env: Env, url: URL, p: string, ctx?: Ctx): Promise<Response> {
  if (isBearerRoute(p) && (req.headers.get("authorization") ?? "").startsWith("Bearer fl1_")) {
    if (await limited(env.API_LIMITER, ipKey(req, "bearer"))) return tooMany("too many requests");
  }
  if (p === "/v1/auth/signup" && req.method === "POST") return authSignup(req, env, ctx);
  if (p === "/v1/auth/verify-email" && req.method === "POST") return authVerifyEmail(req, env);
  if (p === "/v1/auth/login" && req.method === "POST") return authLogin(req, env, ctx);
  if (p === "/v1/auth/password/forgot" && req.method === "POST") return authPasswordForgot(req, env, ctx);
  if (p === "/v1/auth/password/reset" && req.method === "POST") return authPasswordReset(req, env, ctx);
  if (p === "/v1/auth/google/start" && req.method === "POST") return googleStart(req, env);
  if (p === "/v1/auth/google/callback" && req.method === "GET") return googleCallback(req, env, ctx);
  if (p === "/v1/auth/google/redeem" && req.method === "POST") return googleRedeem(req, env);
  if (p === "/v1/auth/logout" && req.method === "POST") return authLogout(req, env);
  if (p === "/v1/auth/logout-all" && req.method === "POST") return authLogoutAll(req, env);

  if (p === "/v1/account" && req.method === "GET") return getAccount(req, env);
  if (p === "/v1/account" && req.method === "DELETE") return authDeleteAccount(req, env, ctx);
  if (p === "/v1/account/password" && req.method === "POST") return authChangePassword(req, env, ctx);
  if (p === "/v1/account/sessions" && req.method === "GET") return authListSessions(req, env);
  const sm = /^\/v1\/account\/sessions\/([^/]+)$/.exec(p);
  if (sm && req.method === "DELETE") {
    let sessionId: string;
    try {
      sessionId = decodeURIComponent(sm[1]);
    } catch {
      return err(400, "bad_request", "session id invalid");
    }
    return authRevokeSession(req, env, sessionId);
  }
  if (p === "/v1/account/activity" && req.method === "GET") return authGetActivity(req, env);
  if (p === "/v1/account/license" && req.method === "POST") return linkLicense(req, env);
  if (p === "/v1/account/pair" && req.method === "POST") {
    const auth = await authenticateSession(req, env);
    return auth ? pairTicket(req, env, auth.accountId) : err(401, "unauthorized");
  }
  if (p === "/v1/account/receipt" && req.method === "POST") return accountReceipt(req, env);
  if (p === "/v1/license/activate" && req.method === "POST") return licenseActivate(req, env);
  if (p === "/v1/license/release" && req.method === "POST") return licenseRelease(req, env);

  if (p === "/v1/session" && req.method === "POST") return session(req, env);
  if (p === "/v1/ws" && req.method === "GET") return socket(req, env);
  if (p === "/v1/blobs" && req.method === "POST") return upload(req, env, url);
  const m = /^\/v1\/blobs\/([0-9a-f-]{36})$/.exec(p);
  if (m && UUID_RE.test(m[1]) && (req.method === "GET" || req.method === "DELETE")) return blob(req, env, m[1]);
  return err(404, "not_found");
}

const groups = (env: Env, gid: string) => env.GROUPS.get(env.GROUPS.idFromName(gid));
const accounts = (env: Env, accountId: string) => env.ACCOUNTS.get(env.ACCOUNTS.idFromName(accountId));
const licenseOwners = (env: Env, entId: string) => env.LICENSE_OWNERS.get(env.LICENSE_OWNERS.idFromName(entId));

// ---------------------------------------------------------------- accounts + licenses

async function getAccount(req: Request, env: Env): Promise<Response> {
  const auth = await authenticateSession(req, env);
  if (!auth) return err(401, "unauthorized");
  return json(await accounts(env, auth.accountId).getAccount(auth.email));
}

async function linkLicense(req: Request, env: Env): Promise<Response> {
  const auth = await authenticateSession(req, env);
  if (!auth) return err(401, "unauthorized");
  if ((await limited(env.AUTH_LIMITER, ipKey(req, "license"))) || (await limited(env.AUTH_LIMITER, "email:" + auth.accountId))) {
    return tooMany("too many license requests");
  }
  const parsed = await readBody(req);
  if (!parsed.ok) return parsed.res;
  const b = parsed.body;
  let cred: Cred;
  if (b?.kind === "dodo" && typeof b.key === "string") {
    const key = b.key.trim();
    if (!key || key.length > 200) return err(400, "invalid");
    cred = { kind: "dodo", key };
  } else if (b?.kind === "play" && typeof b.purchaseToken === "string") {
    if (!b.purchaseToken || b.purchaseToken.length > 4096) return err(400, "invalid");
    cred = { kind: "play", purchaseToken: b.purchaseToken };
  } else {
    return err(400, "invalid");
  }

  const entId = await entitlementId(cred);
  if (await limited(env.AUTH_LIMITER, "ent:" + entId)) return tooMany("too many checks for this license");
  const account = accounts(env, auth.accountId);
  const existing = await account.getLicense(entId);
  const v = await verifyLicense(env, cred, existing?.instanceId, existing?.plan);
  if (v.status === "invalid") return err(400, "invalid");
  if (v.status === "unavailable") return err(503, "unavailable");

  const owner = await licenseOwners(env, entId).claim(auth.accountId);
  if (!owner.ok) return err(409, "linked_elsewhere");

  const label = cred.kind === "dodo" ? "****" + cred.key.slice(-4) : "Google Play";
  const yearly = (v.status === "valid" && v.yearly) || existing?.yearly || undefined;
  if (yearly) await licenseOwners(env, entId).markYearly();
  await account.addLicense(
    {
      yearly,
      entId,
      cred,
      plan: v.plan,
      label,
      instanceId: v.instanceId,
      validUntil: v.plan === "remote" ? v.validUntil : undefined,
    },
    auth.email,
  );
  return json(await account.getAccount(auth.email, entId));
}

// ---------------------------------------------------------------- POST /v1/session

async function session(req: Request, env: Env): Promise<Response> {
  if (await limited(env.AUTH_LIMITER, ipKey(req, "session"))) return tooMany("too many session requests");

  const parsed = await readBody(req);
  if (!parsed.ok) return parsed.res;
  const b = parsed.body;
  const deviceId = typeof b?.deviceId === "string" ? b.deviceId.toLowerCase() : "";
  const secret = typeof b?.groupSecret === "string" ? b.groupSecret.toLowerCase() : "";
  if (!UUID_RE.test(deviceId) || !/^[0-9a-f]{64}$/.test(secret)) return err(400, "bad_request", "deviceId or groupSecret invalid");
  let cred: Cred | undefined;
  if (b.license !== undefined && b.license !== null) {
    const l = b.license;
    if (l?.kind === "dodo" && typeof l.key === "string" && l.key.trim().length >= 8 && l.key.length <= 200) cred = { kind: "dodo", key: l.key.trim() };
    else if (l?.kind === "play" && typeof l.purchaseToken === "string" && l.purchaseToken.length >= 8 && l.purchaseToken.length <= 4096) cred = { kind: "play", purchaseToken: l.purchaseToken };
    else if (l?.kind === "account" && typeof l.token === "string" && l.token.trim().length > 0 && l.token.length <= 1024) {
      const acct = await resolveSessionToken(env, l.token.trim());
      if (!acct) return err(401, "license_invalid");
      const resolved = await accounts(env, acct.accountId).getRemoteCred();
      if (!resolved) return err(402, "no_subscription");
      cred = resolved;
    }
    else return err(400, "bad_request", "license invalid");
  }

  const gid = await sha256Hex(fromHex(secret));
  const group = groups(env, gid);

  if (cred) {
    const entId = await entitlementId(cred);
    if (await limited(env.AUTH_LIMITER, "ent:" + entId)) return tooMany("too many checks for this license");
    const c = await env.SUBS.get(env.SUBS.idFromName(entId)).claim(gid, cred);
    if (!c.ok) return err(STATUS[c.error], c.error);
    if (c.prevGroup) await groups(env, c.prevGroup).dropSponsor(entId);
    await group.addSponsor(gid, entId, c.validUntil);
  }

  const a = await group.admit(gid, deviceId);
  if (!a.ok) return err(STATUS[a.error], a.error);
  const expiresAt = Date.now() + LIMITS.TOKEN_TTL_MS;
  const token = await signToken(env.RELAY_TOKEN_SECRET, { g: gid, d: deviceId, exp: expiresAt });
  return json({
    token,
    expiresAt,
    limits: { inlineMax: LIMITS.INLINE_MAX, blobMax: LIMITS.BLOB_MAX, monthlyBytes: LIMITS.MONTHLY_BYTES, usedBytes: a.usedBytes },
  });
}

async function auth(req: Request, env: Env): Promise<Claims | null> {
  const h = req.headers.get("authorization") ?? "";
  if (!h.startsWith("Bearer ")) return null;
  return verifyToken(env.RELAY_TOKEN_SECRET, h.slice(7).trim());
}

// ---------------------------------------------------------------- GET /v1/ws

async function socket(req: Request, env: Env): Promise<Response> {
  if (req.headers.get("upgrade")?.toLowerCase() !== "websocket") return err(426, "upgrade_required");
  const c = await auth(req, env);
  if (!c) return err(401, "unauthorized");
  if (await limited(env.API_LIMITER, `ws:${c.g}:${c.d}`)) return tooMany("too many connections");
  // Fresh headers: nothing the client sent besides the upgrade reaches the object.
  return groups(env, c.g).fetch(new Request("https://group/ws", {
    headers: { upgrade: "websocket", "x-device": c.d, "x-exp": String(c.exp) },
  }));
}

// ---------------------------------------------------------------- blobs

async function upload(req: Request, env: Env, url: URL): Promise<Response> {
  const c = await auth(req, env);
  if (!c) return err(401, "unauthorized");
  // An aborted upload gets its bytes back, so the monthly allowance alone does not bound R2 operations.
  if (await limited(env.API_LIMITER, "up:" + c.g)) return tooMany("too many uploads");
  const to = (url.searchParams.get("to") ?? "").toLowerCase().split(",").filter(Boolean);
  if (!to.length || !to.every((d) => UUID_RE.test(d))) return err(400, "bad_request", "to");
  const size = Number(req.headers.get("content-length") ?? NaN);
  if (!Number.isSafeInteger(size) || size <= 0) return err(411, "length_required");
  if (size - 16 > LIMITS.BLOB_MAX) return err(413, "too_large");
  if (!req.body) return err(400, "bad_request", "body");

  const group = groups(env, c.g);
  const r = await group.reserveBlob(c.d, to, size);
  if (!r.ok) return err(r.status, r.error);
  try {
    // FixedLengthStream: R2 needs a known length, and it errors if the body is not exactly `size` bytes.
    const obj = await env.BLOBS.put(r.key, req.body.pipeThrough(new FixedLengthStream(size)));
    if (!obj || obj.size !== size) throw new Error("size mismatch");
  } catch (e) {
    await env.BLOBS.delete(r.key).catch(() => {});
    await group.abortBlob(r.id);
    return err(400, "upload_failed");
  }
  await group.commitBlob(r.id);
  return json({ id: r.id }, 201);
}

async function blob(req: Request, env: Env, id: string): Promise<Response> {
  const c = await auth(req, env);
  if (!c) return err(401, "unauthorized");
  const group = groups(env, c.g);
  if (req.method === "DELETE") return (await group.doneBlob(id, c.d)) ? new Response(null, { status: 204 }) : err(404, "not_found");
  const b = await group.openBlob(id, c.d);
  const obj = b ? await env.BLOBS.get(b.key) : null;
  if (!b || !obj) return err(404, "not_found");
  return new Response(obj.body, {
    headers: {
      "content-type": "application/octet-stream",
      "content-length": String(obj.size),
      "cache-control": "no-store",
      "x-flowlink-from": b.from,
    },
  });
}

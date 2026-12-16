// HTTP handlers for FlowLink accounts (contract v2: email + password, OTP verification/reset, sessions, activity).
// Never logs passwords, codes, tokens, hashes or emails.
import { LIMITS } from "./config";
import type { Env } from "./env";
import { sendMail } from "./mail";
import {
  checkPolicy,
  dummyVerifyPassword,
  hashPassword,
  needsRehash,
  normalizeEmail,
  normalizePassword,
  pwnedCount,
  verifyPassword,
} from "./password";
import { err, json, sha256Hex } from "./util";

export type AuthenticatedSession = {
  accountId: string;
  sessionId: string;
  email: string;
  createdAt: number;
};

const SESSION_TOKEN_RE = /^fl1_([0-9a-f]{64})_([A-Za-z0-9_-]{32,128})$/;
const CODE_RE = /^\d{6}$/;

const accounts = (env: Env, accountId: string) => env.ACCOUNTS.get(env.ACCOUNTS.idFromName(accountId));
const licenseOwners = (env: Env, entId: string) => env.LICENSE_OWNERS.get(env.LICENSE_OWNERS.idFromName(entId));

export async function limited(limiter: RateLimit, key: string): Promise<boolean> {
  const { success } = await limiter.limit({ key });
  return !success;
}

export const tooMany = (what: string) => err(429, "rate_limited", what, { "retry-after": "60" });

function lockedResponse(lockedUntil: number, now = Date.now()): Response {
  const retryAfter = Math.max(1, Math.ceil((lockedUntil - now) / 1000));
  return json({ error: "locked", retryAfter }, 429, { "retry-after": String(retryAfter) });
}

export function requestIp(req: Request): string {
  return req.headers.get("cf-connecting-ip") ?? "unknown";
}

/** IPv4 as is; IPv6 reduced to its /64 prefix (one subscriber owns a whole /64, so single addresses are free to rotate). */
export function ipPrefix(ip: string): string {
  const lower = ip.toLowerCase().split("%")[0];
  if (!lower.includes(":")) return lower;
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(lower);
  if (mapped) return mapped[1];
  const halves = lower.split("::");
  if (halves.length > 2) return lower;
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const groups =
    halves.length === 2 ? [...head, ...Array(Math.max(0, 8 - head.length - tail.length)).fill("0"), ...tail] : head;
  return groups.slice(0, 4).map((g) => g.padStart(4, "0")).join(":") + "::/64";
}

/** Per-route, per-network rate limit key: `ip:<route>:<addr or /64>`. */
export const ipKey = (req: Request, route: string): string => `ip:${route}:${ipPrefix(requestIp(req))}`;

export type Ctx = { waitUntil(p: Promise<unknown>): void } | undefined;

/** Runs `task` after the response (`ctx.waitUntil`) so mail latency cannot reveal whether an account exists; awaits it without a ctx (tests). */
export async function defer(ctx: Ctx, task: () => Promise<unknown>): Promise<void> {
  const p = task().catch(() => {});
  if (ctx) ctx.waitUntil(p);
  else await p;
}

export function requestCountry(req: Request): string {
  const raw = req.headers.get("cf-ipcountry") ?? (req as Request & { cf?: { country?: string } }).cf?.country ?? "";
  return typeof raw === "string" ? raw.trim().slice(0, 8) : "";
}

/** The body as text, or null once it passes `max` bytes. Content-Length can be absent (chunked), so count. */
export async function readCapped(req: Request, max: number): Promise<string | null> {
  const chunks: Uint8Array[] = [];
  let n = 0;
  for await (const c of req.body ?? []) {
    n += c.byteLength;
    if (n > max) return null;
    chunks.push(c);
  }
  return new TextDecoder().decode(await new Blob(chunks).arrayBuffer());
}

export async function readBody(req: Request): Promise<{ ok: true; body: any } | { ok: false; res: Response }> {
  if (Number(req.headers.get("content-length") ?? 0) > LIMITS.MAX_SESSION_BODY) {
    return { ok: false, res: err(400, "bad_request", "body too large") };
  }
  try {
    const text = await readCapped(req, LIMITS.MAX_SESSION_BODY);
    if (text === null) return { ok: false, res: err(400, "bad_request", "body too large") };
    return { ok: true, body: JSON.parse(text) };
  } catch {
    return { ok: false, res: err(400, "bad_request", "invalid JSON") };
  }
}

export function parseDevice(raw: unknown): { ok: true; device: string } | { ok: false; res: Response } {
  if (raw === undefined || raw === null) return { ok: true, device: "" };
  if (typeof raw !== "string") return { ok: false, res: err(400, "bad_request", "device invalid") };
  const d = raw.normalize("NFKC").trim();
  if (d.length > LIMITS.MAX_DEVICE_LABEL || /[\u0000-\u001f\u007f-\u009f]/.test(d)) {
    return { ok: false, res: err(400, "bad_request", "device invalid") };
  }
  return { ok: true, device: d };
}

/** Resolves an opaque `fl1_<accountId>_<secret>` session token against its Account Durable Object. */
export async function resolveSessionToken(env: Env, token: string): Promise<AuthenticatedSession | null> {
  if (token.length > 512) return null;
  const m = SESSION_TOKEN_RE.exec(token);
  if (!m) return null;
  const accountId = m[1];
  const tokenHash = await sha256Hex(token);
  const resolved = await accounts(env, accountId).resolveSession(tokenHash);
  if (!resolved) return null;
  return {
    accountId,
    sessionId: resolved.id,
    email: resolved.email,
    createdAt: resolved.createdAt,
  };
}

/** Authenticates `Authorization: Bearer fl1_...`. */
export async function authenticateSession(req: Request, env: Env): Promise<AuthenticatedSession | null> {
  const h = req.headers.get("authorization") ?? "";
  if (!h.startsWith("Bearer ")) return null;
  return resolveSessionToken(env, h.slice(7).trim());
}

/** `POST /v1/auth/signup { email, password }` -> `202 { ok: true }` */
export async function authSignup(req: Request, env: Env, ctx?: Ctx): Promise<Response> {
  if (await limited(env.AUTH_LIMITER, ipKey(req, "signup"))) return tooMany("too many auth requests");
  const parsed = await readBody(req);
  if (!parsed.ok) return parsed.res;
  const email = normalizeEmail(parsed.body?.email);
  if (!email) return err(400, "bad_request", "email invalid");
  const accountId = await sha256Hex(email);
  if (await limited(env.AUTH_LIMITER, `email:${accountId}:signup`)) return tooMany("too many auth requests");

  if (typeof parsed.body?.password !== "string") return err(400, "bad_request", "password required");
  const pw = normalizePassword(parsed.body.password);
  const policy = checkPolicy(pw, email);
  if (!policy.ok) return err(400, "weak_password", policy.reason);
  if ((await pwnedCount(pw)) > 0) return err(400, "weak_password", "pwned");

  const record = await hashPassword(env, pw);
  const account = accounts(env, accountId);
  const res = await account.signup(email, record, requestCountry(req));

  if (env.AUTH_DEV_ECHO === "1") {
    return res.code ? json({ ok: true, devCode: res.code }, 202) : json({ ok: true }, 202);
  }
  if (res.kind === "exists") {
    await defer(ctx, async () => {
      if (await account.claimNotice("signup_attempt")) await sendMail(env, email, "signup_attempt", {});
    });
  } else if (res.code) {
    const code = res.code;
    await defer(ctx, () => sendMail(env, email, "verify", { code }));
  }
  return json({ ok: true }, 202);
}

/** `POST /v1/auth/verify-email { email, code, device? }` -> `200 Session` | `400 { error: "bad_code" }` */
export async function authVerifyEmail(req: Request, env: Env): Promise<Response> {
  if (await limited(env.AUTH_LIMITER, ipKey(req, "verify-email"))) return tooMany("too many auth requests");
  const parsed = await readBody(req);
  if (!parsed.ok) return parsed.res;
  const email = normalizeEmail(parsed.body?.email);
  if (!email) return err(400, "bad_request", "email invalid");
  const accountId = await sha256Hex(email);
  if (await limited(env.AUTH_LIMITER, `email:${accountId}:verify-email`)) return tooMany("too many auth requests");

  if (typeof parsed.body?.code !== "string") return err(400, "bad_code");
  const code = parsed.body.code.trim();
  if (!CODE_RE.test(code)) return err(400, "bad_code");
  const dev = parseDevice(parsed.body?.device);
  if (!dev.ok) return dev.res;

  const account = accounts(env, accountId);
  const verified = await account.verifyEmail(code);
  if (!verified.ok) return err(400, "bad_code");

  const country = requestCountry(req);
  await account.addActivity("email_verified", country);
  const sess = await account.createSession(dev.device, country);
  if (!sess) return err(400, "bad_code");
  return json({ token: sess.token, email: sess.email, expiresAt: sess.expiresAt, accountId: sess.accountId });
}

/** `POST /v1/auth/login { email, password, device? }` -> `200 Session` | `401` | `403` | `429` */
export async function authLogin(req: Request, env: Env, ctx?: Ctx): Promise<Response> {
  if (await limited(env.AUTH_LIMITER, ipKey(req, "login"))) return tooMany("too many auth requests");
  const parsed = await readBody(req);
  if (!parsed.ok) return parsed.res;
  const email = normalizeEmail(parsed.body?.email);
  if (!email) return err(400, "bad_request", "email invalid");
  const accountId = await sha256Hex(email);
  if (await limited(env.AUTH_LIMITER, `email:${accountId}:login`)) return tooMany("too many auth requests");

  if (typeof parsed.body?.password !== "string") return err(400, "bad_request", "password required");
  const dev = parseDevice(parsed.body?.device);
  if (!dev.ok) return dev.res;

  const pwInput = parsed.body.password.slice(0, 1024);
  const account = accounts(env, accountId);
  // Lock check + attempt counter are one atomic DO step before the slow scrypt, so parallel guesses cannot beat the limit.
  const st = await account.reserveAttempt();
  const now = Date.now();

  if (!st) {
    await dummyVerifyPassword(env, pwInput);
    return err(401, "invalid_credentials");
  }
  if (st.denied) return lockedResponse(st.failed.lockedUntil, now);

  const country = requestCountry(req);
  const wrong = async (): Promise<Response> => {
    if (st.failed.lockedUntil > now) {
      await account.addActivity("locked", country);
      return lockedResponse(st.failed.lockedUntil, now);
    }
    return err(401, "invalid_credentials");
  };
  if (!st.password) {
    await dummyVerifyPassword(env, pwInput);
    return wrong();
  }

  const ok = await verifyPassword(env, pwInput, st.password);
  if (!ok) return wrong();

  await account.recordSuccess();

  if (!st.emailVerified) {
    const issued = await account.issueCode("verify");
    if (env.AUTH_DEV_ECHO === "1") {
      return issued.code
        ? json({ error: "email_unverified", message: "email_unverified", devCode: issued.code }, 403)
        : err(403, "email_unverified");
    }
    if (issued.code) {
      const code = issued.code;
      await defer(ctx, () => sendMail(env, st.email, "verify", { code }));
    }
    return err(403, "email_unverified");
  }

  if (needsRehash(st.password, env)) {
    await account.rehashPassword(await hashPassword(env, pwInput));
  }

  const sess = await account.createSession(dev.device, country);
  if (!sess) return err(401, "invalid_credentials");
  await account.addActivity("login", country);
  return json({ token: sess.token, email: sess.email, expiresAt: sess.expiresAt, accountId: sess.accountId });
}

/** `POST /v1/auth/password/forgot { email }` -> `200 { ok: true }` */
export async function authPasswordForgot(req: Request, env: Env, ctx?: Ctx): Promise<Response> {
  if (await limited(env.AUTH_LIMITER, ipKey(req, "forgot"))) return tooMany("too many auth requests");
  const parsed = await readBody(req);
  if (!parsed.ok) return parsed.res;
  const email = normalizeEmail(parsed.body?.email);
  if (!email) return err(400, "bad_request", "email invalid");
  const accountId = await sha256Hex(email);
  if (await limited(env.AUTH_LIMITER, `email:${accountId}:forgot`)) return tooMany("too many auth requests");

  const issued = await accounts(env, accountId).issueCode("reset");
  if (!issued.exists) {
    await dummyVerifyPassword(env);
    return json({ ok: true });
  }
  if (env.AUTH_DEV_ECHO === "1") {
    return issued.code ? json({ ok: true, devCode: issued.code }) : json({ ok: true });
  }
  if (issued.code) {
    const code = issued.code;
    await defer(ctx, () => sendMail(env, email, "reset", { code }));
  }
  return json({ ok: true });
}

/** `POST /v1/auth/password/reset { email, code, newPassword }` -> `200 { ok: true }` */
export async function authPasswordReset(req: Request, env: Env, ctx?: Ctx): Promise<Response> {
  if (await limited(env.AUTH_LIMITER, ipKey(req, "reset"))) return tooMany("too many auth requests");
  const parsed = await readBody(req);
  if (!parsed.ok) return parsed.res;
  const email = normalizeEmail(parsed.body?.email);
  if (!email) return err(400, "bad_request", "email invalid");
  const accountId = await sha256Hex(email);
  if (await limited(env.AUTH_LIMITER, `email:${accountId}:reset`)) return tooMany("too many auth requests");

  if (typeof parsed.body?.code !== "string" || !CODE_RE.test(parsed.body.code.trim())) {
    return err(400, "bad_code");
  }
  if (typeof parsed.body?.newPassword !== "string") {
    return err(400, "bad_request", "newPassword required");
  }
  const newPw = normalizePassword(parsed.body.newPassword);
  const policy = checkPolicy(newPw, email);
  if (!policy.ok) return err(400, "weak_password", policy.reason);
  if ((await pwnedCount(newPw)) > 0) return err(400, "weak_password", "pwned");

  const account = accounts(env, accountId);
  const consumed = await account.consumeResetCode(parsed.body.code.trim());
  if (!consumed.ok) return err(400, "bad_code");

  const record = await hashPassword(env, newPw);
  await account.setPassword(record);
  await account.addActivity("password_reset", requestCountry(req));
  await defer(ctx, async () => {
    if (await account.claimNotice("password_changed")) await sendMail(env, consumed.email, "password_changed", {});
  });
  return json({ ok: true });
}

/** `POST /v1/auth/logout` (Bearer) -> `200 { ok: true }` */
export async function authLogout(req: Request, env: Env): Promise<Response> {
  const auth = await authenticateSession(req, env);
  if (!auth) return err(401, "unauthorized");
  const account = accounts(env, auth.accountId);
  await account.revokeSession(auth.sessionId);
  await account.addActivity("logout", requestCountry(req));
  return json({ ok: true });
}

/** `POST /v1/auth/logout-all` (Bearer) -> `200 { ok: true }` */
export async function authLogoutAll(req: Request, env: Env): Promise<Response> {
  const auth = await authenticateSession(req, env);
  if (!auth) return err(401, "unauthorized");
  const account = accounts(env, auth.accountId);
  await account.revokeAll();
  await account.addActivity("logout_all", requestCountry(req));
  return json({ ok: true });
}

/** `POST /v1/account/password { currentPassword?, newPassword }` (Bearer) -> `200 { ok: true }` */
export async function authChangePassword(req: Request, env: Env, ctx?: Ctx): Promise<Response> {
  const auth = await authenticateSession(req, env);
  if (!auth) return err(401, "unauthorized");
  if (await limited(env.AUTH_LIMITER, `email:${auth.accountId}:password`)) {
    return tooMany("too many password requests");
  }
  const parsed = await readBody(req);
  if (!parsed.ok) return parsed.res;
  if (typeof parsed.body?.newPassword !== "string") {
    return err(400, "bad_request", "newPassword required");
  }

  const account = accounts(env, auth.accountId);
  const st = await account.reserveAttempt({ onlyIfPassword: true });
  if (!st) return err(401, "unauthorized");
  const now = Date.now();

  if (st.password) {
    if (st.denied) return lockedResponse(st.failed.lockedUntil, now);
    if (typeof parsed.body?.currentPassword !== "string" || parsed.body.currentPassword.length === 0) {
      return err(401, "invalid_credentials");
    }
    const ok = await verifyPassword(env, parsed.body.currentPassword.slice(0, 1024), st.password);
    if (!ok) {
      if (st.failed.lockedUntil > now) return lockedResponse(st.failed.lockedUntil, now);
      return err(401, "invalid_credentials");
    }
    await account.recordSuccess();
  } else if (now - auth.createdAt >= LIMITS.SESSION_FRESH_MS) {
    return err(403, "reauth_required");
  }

  const newPw = normalizePassword(parsed.body.newPassword);
  const policy = checkPolicy(newPw, st.email);
  if (!policy.ok) return err(400, "weak_password", policy.reason);
  if ((await pwnedCount(newPw)) > 0) return err(400, "weak_password", "pwned");

  const record = await hashPassword(env, newPw);
  await account.setPassword(record, auth.sessionId);
  await account.addActivity("password_changed", requestCountry(req));
  await defer(ctx, async () => {
    if (await account.claimNotice("password_changed")) await sendMail(env, st.email, "password_changed", {});
  });
  return json({ ok: true });
}

/** `GET /v1/account/sessions` (Bearer) -> `200 SessionView[]` */
export async function authListSessions(req: Request, env: Env): Promise<Response> {
  const auth = await authenticateSession(req, env);
  if (!auth) return err(401, "unauthorized");
  return json(await accounts(env, auth.accountId).listSessions(auth.sessionId));
}

/** `DELETE /v1/account/sessions/<id>` (Bearer) -> `200 { ok: true }` */
export async function authRevokeSession(req: Request, env: Env, sessionId: string): Promise<Response> {
  const auth = await authenticateSession(req, env);
  if (!auth) return err(401, "unauthorized");
  if (!sessionId || sessionId.length > 128) return err(400, "bad_request", "session id invalid");
  const account = accounts(env, auth.accountId);
  const removed = await account.revokeSession(sessionId);
  if (removed) await account.addActivity("session_revoked", requestCountry(req));
  return json({ ok: true });
}

/** `GET /v1/account/activity` (Bearer) -> `200 ActivityEvent[]` */
export async function authGetActivity(req: Request, env: Env): Promise<Response> {
  const auth = await authenticateSession(req, env);
  if (!auth) return err(401, "unauthorized");
  return json(await accounts(env, auth.accountId).getActivity());
}

/** `DELETE /v1/account { password }` | `{ code }` (Bearer) -> `200 { ok: true }` */
export async function authDeleteAccount(req: Request, env: Env, ctx?: Ctx): Promise<Response> {
  const auth = await authenticateSession(req, env);
  if (!auth) return err(401, "unauthorized");
  if (await limited(env.AUTH_LIMITER, `email:${auth.accountId}:delete`)) {
    return tooMany("too many delete requests");
  }
  const parsed = await readBody(req);
  if (!parsed.ok) return parsed.res;

  const account = accounts(env, auth.accountId);
  const st = await account.reserveAttempt({ onlyIfPassword: true });
  if (!st) return err(401, "unauthorized");
  const now = Date.now();

  if (st.password) {
    if (st.denied) return lockedResponse(st.failed.lockedUntil, now);
    if (typeof parsed.body?.password !== "string" || parsed.body.password.length === 0) {
      return err(401, "invalid_credentials");
    }
    const ok = await verifyPassword(env, parsed.body.password.slice(0, 1024), st.password);
    if (!ok) {
      if (st.failed.lockedUntil > now) return lockedResponse(st.failed.lockedUntil, now);
      return err(401, "invalid_credentials");
    }
  } else {
    if (typeof parsed.body?.code !== "string" || !CODE_RE.test(parsed.body.code.trim())) {
      return err(400, "bad_code");
    }
    const consumed = await account.consumeResetCode(parsed.body.code.trim());
    if (!consumed.ok) return err(400, "bad_code");
  }

  const entIds = await account.deleteAccount();
  for (const entId of entIds) {
    await licenseOwners(env, entId).release(auth.accountId);
  }
  // No notice cooldown here: deleteAccount wipes the DO (and its send log), and a repeat needs a fresh verified account.
  await defer(ctx, () => sendMail(env, st.email, "account_deleted", {}));
  return json({ ok: true });
}

import { env, exports } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ipPrefix } from "../src/auth";
import { _resetGoogleCache } from "../src/entitlement";
import type { Env } from "../src/env";
import worker from "../src/index";
import { sendMail } from "../src/mail";
import { verifyToken } from "../src/token";
import { hex } from "../src/util";
import {
  calls,
  connect,
  disabledKeys,
  installFakes,
  newDevice,
  newGroupSecret,
  newIp,
  pwnedRanges,
  session,
  upstream,
} from "./helpers";
import { LIMITS } from "../src/config";

const TEST_SECRET = "test-secret-test-secret-test-secret-0123";
const GOOD_PW = "Correct-Horse-9182!";
const OTHER_PW = "Another-Staple-7364!";

let emailSeq = 0;
const newEmail = () => `user${++emailSeq}-${crypto.randomUUID().slice(0, 8)}@example.com`;

function envWith(overrides: Partial<Env>): Env {
  return new Proxy(env as unknown as Env, {
    get: (t, k) => (k in overrides ? (overrides as any)[k] : (t as any)[k]),
  });
}

async function api(
  path: string,
  opts: { method?: string; body?: unknown; token?: string; devEcho?: boolean; ip?: string; env?: Partial<Env> } = {},
): Promise<{ status: number; body: any; headers: Headers }> {
  const headers: Record<string, string> = { "cf-connecting-ip": opts.ip ?? newIp() };
  if (opts.body !== undefined) headers["content-type"] = "application/json";
  if (opts.token) headers.authorization = "Bearer " + opts.token;
  const req = new Request("https://relay.test" + path, {
    method: opts.method ?? (opts.body !== undefined ? "POST" : "GET"),
    headers,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
  const r =
    opts.devEcho || opts.env
      ? await worker.fetch(req, envWith({ AUTH_DEV_ECHO: opts.devEcho ? "1" : "0", ...opts.env }))
      : await exports.default.fetch(req);
  return { status: r.status, body: await r.json(), headers: r.headers };
}

const signup = (email: string, password = GOOD_PW, devEcho = true, ip = newIp()) =>
  api("/v1/auth/signup", { body: { email, password }, devEcho, ip });

const verifyEmail = (email: string, code: string, device?: string, ip = newIp()) =>
  api("/v1/auth/verify-email", { body: device !== undefined ? { email, code, device } : { email, code }, ip });

const login = (email: string, password: string, opts: { device?: string; devEcho?: boolean; ip?: string } = {}) =>
  api("/v1/auth/login", {
    body: opts.device !== undefined ? { email, password, device: opts.device } : { email, password },
    devEcho: opts.devEcho,
    ip: opts.ip,
  });

const forgotPassword = (email: string, devEcho = true, ip = newIp()) =>
  api("/v1/auth/password/forgot", { body: { email }, devEcho, ip });

const resetPassword = (email: string, code: string, newPassword: string, ip = newIp()) =>
  api("/v1/auth/password/reset", { body: { email, code, newPassword }, ip });

const getAccount = (token: string) => api("/v1/account", { method: "GET", token });

const linkLicense = (token: string, body: unknown, ip = newIp()) =>
  api("/v1/account/license", { method: "POST", token, body, ip });

async function createVerifiedAccount(
  email = newEmail(),
  password = GOOD_PW,
  device?: string,
): Promise<{ email: string; token: string; expiresAt: number; accountId: string }> {
  const s = await signup(email, password, true);
  expect(s.status).toBe(202);
  expect(s.body.devCode).toMatch(/^\d{6}$/);
  const v = await verifyEmail(email, s.body.devCode, device);
  expect(v.status).toBe(200);
  return v.body;
}

describe("relay accounts v2", () => {
  beforeEach(() => {
    calls.length = 0;
    upstream.dodoDown = false;
    upstream.googleDown = false;
    disabledKeys.clear();
    pwnedRanges.clear();
    _resetGoogleCache();
    installFakes();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("completes signup -> devCode -> verify-email -> session -> GET /v1/account and sets security headers", async () => {
    const t0 = Date.now();
    const nowSpy = vi.spyOn(Date, "now").mockReturnValue(t0);
    const rawEmail = `  Alice.${++emailSeq}@Example.COM `;

    const noEcho = await signup(rawEmail, OTHER_PW, false);
    expect(noEcho.status).toBe(202);
    expect(noEcho.body).toEqual({ ok: true });
    expect(noEcho.headers.get("cache-control")).toBe("no-store");
    expect(noEcho.headers.get("x-content-type-options")).toBe("nosniff");
    expect(noEcho.headers.get("strict-transport-security")).toBe("max-age=31536000");

    // Re-signup after 60 s cooldown overwrites pending password and issues a new verify code.
    nowSpy.mockReturnValue(t0 + 61_000);
    const started = await signup(rawEmail, GOOD_PW, true);
    expect(started.status).toBe(202);
    expect(started.body.ok).toBe(true);
    expect(started.body.devCode).toMatch(/^\d{6}$/);

    const verified = await verifyEmail(rawEmail.toUpperCase(), started.body.devCode, "Office PC");
    expect(verified.status).toBe(200);
    expect(verified.body.email).toBe(rawEmail.trim().toLowerCase());
    expect(verified.body.token).toMatch(/^fl1_[0-9a-f]{64}_[A-Za-z0-9_-]+$/);
    expect(verified.body.accountId).toMatch(/^[0-9a-f]{64}$/);
    expect(verified.body.expiresAt).toBeGreaterThan(t0 + 89 * 24 * 60 * 60 * 1000);

    const acc = await getAccount(verified.body.token);
    expect(acc.status).toBe(200);
    expect(acc.body).toEqual({
      email: rawEmail.trim().toLowerCase(),
      emailVerified: true,
      hasPassword: true,
      google: false,
      lifetime: false,
      remote: null,
      licenses: [],
    });

    // Removed v1 endpoints return 404.
    const oldStart = await api("/v1/auth/start", { body: { email: rawEmail } });
    expect(oldStart.status).toBe(404);
    const oldVerify = await api("/v1/auth/verify", { body: { email: rawEmail, code: "123456" } });
    expect(oldVerify.status).toBe(404);
  });

  it("enforces password policy (length, common list, email local part, HIBP)", async () => {
    const email = "harshal@example.com";
    expect((await signup(email, "short1234")).status).toBe(400);
    expect((await signup(email, "Password123")).status).toBe(400);
    expect((await signup(email, "my-Harshal-secret99")).status).toBe(400);

    const pwnedPw = "Unique-Breached-Pass-4821!";
    const sha1 = hex(await crypto.subtle.digest("SHA-1", new TextEncoder().encode(pwnedPw))).toUpperCase();
    pwnedRanges.set(sha1.slice(0, 5), `${sha1.slice(5)}:17\r\n`);
    const pwnedRes = await signup(email, pwnedPw);
    expect(pwnedRes.status).toBe(400);
    expect(pwnedRes.body.error).toBe("weak_password");
  });

  it("kills verify code after 5 wrong tries, rejects expired codes, and enforces single use", async () => {
    const email = newEmail();
    const s = await signup(email, GOOD_PW, true);
    const code: string = s.body.devCode;
    const wrong = code === "000000" ? "111111" : "000000";

    for (let i = 0; i < 5; i++) {
      const r = await verifyEmail(email, wrong);
      expect(r.status).toBe(400);
      expect(r.body.error).toBe("bad_code");
    }
    const dead = await verifyEmail(email, code);
    expect(dead.status).toBe(400);
    expect(dead.body.error).toBe("bad_code");

    // Expired code
    const t0 = Date.now();
    const nowSpy = vi.spyOn(Date, "now").mockReturnValue(t0);
    const email2 = newEmail();
    const s2 = await signup(email2, GOOD_PW, true);
    nowSpy.mockReturnValue(t0 + 10 * 60 * 1000 + 1);
    const exp = await verifyEmail(email2, s2.body.devCode);
    expect(exp.status).toBe(400);
    expect(exp.body.error).toBe("bad_code");
    nowSpy.mockRestore();

    // Single use
    const email3 = newEmail();
    const s3 = await signup(email3, GOOD_PW, true);
    expect((await verifyEmail(email3, s3.body.devCode)).status).toBe(200);
    const replay = await verifyEmail(email3, s3.body.devCode);
    expect(replay.status).toBe(400);
    expect(replay.body.error).toBe("bad_code");
  });

  it("gives a Google Play yearly plan Lifetime, kept after it ends unless it was refunded early", async () => {
    const kept = await createVerifiedAccount();
    const refunded = await createVerifiedAccount();
    const other = await createVerifiedAccount();
    for (const [a, purchaseToken] of [[kept, "yearly-kept-token"], [refunded, "yearly-refunded-token"]] as const) {
      expect((await linkLicense(a.token, { kind: "play", purchaseToken })).body.lifetime).toBe(true);
    }
    // No yearly base plan: Remote only.
    expect((await linkLicense(other.token, { kind: "play", purchaseToken: "acked-monthly-token" })).body.lifetime).toBe(false);

    disabledKeys.add("yearly-refunded-token");
    expect((await getAccount(refunded.token)).body.lifetime).toBe(false);

    vi.spyOn(Date, "now").mockReturnValue(Date.now() + LIMITS.TRIAL_MS + LIMITS.REFUND_WINDOW_MS + 60_000);
    expect((await getAccount(kept.token)).body.lifetime).toBe(true); // still running past the refund window
    disabledKeys.add("yearly-kept-token");
    const after = await getAccount(kept.token);
    expect([after.body.lifetime, after.body.remote]).toEqual([true, null]);
    vi.restoreAllMocks();
  });

  it("locks the account with 429 after 5 wrong passwords and unlocks after retryAfter", async () => {
    const t0 = Date.now();
    const nowSpy = vi.spyOn(Date, "now").mockReturnValue(t0);
    const { email } = await createVerifiedAccount();

    for (let i = 0; i < 4; i++) {
      const r = await login(email, OTHER_PW);
      expect(r.status).toBe(401);
      expect(r.body.error).toBe("invalid_credentials");
    }

    const fifth = await login(email, OTHER_PW);
    expect(fifth.status).toBe(429);
    expect(fifth.body.error).toBe("locked");
    expect(fifth.body.retryAfter).toBe(60);

    // Still locked even with the right password during the 60 s window.
    const whileLocked = await login(email, GOOD_PW);
    expect(whileLocked.status).toBe(429);
    expect(whileLocked.body.error).toBe("locked");

    // Unlocked once 60 s elapses; a good login resets the counter.
    nowSpy.mockReturnValue(t0 + 60_001);
    const ok = await login(email, GOOD_PW);
    expect(ok.status).toBe(200);
    expect(ok.body.token).toMatch(/^fl1_/);
  });

  it("returns 403 email_unverified on login before verification and issues a fresh code after cooldown", async () => {
    const t0 = Date.now();
    const nowSpy = vi.spyOn(Date, "now").mockReturnValue(t0);
    const email = newEmail();
    const s = await signup(email, GOOD_PW, true);
    expect(s.status).toBe(202);

    // Wrong password on unverified account must not reveal unverified state.
    const badPw = await login(email, OTHER_PW, { devEcho: true });
    expect(badPw.status).toBe(401);
    expect(badPw.body.error).toBe("invalid_credentials");

    // Within 60 s cooldown: 403 without minting a second code.
    const duringCooldown = await login(email, GOOD_PW, { devEcho: true });
    expect(duringCooldown.status).toBe(403);
    expect(duringCooldown.body.error).toBe("email_unverified");
    expect(duringCooldown.body.devCode).toBeUndefined();

    // After 60 s cooldown: 403 with a fresh verify code.
    nowSpy.mockReturnValue(t0 + 61_000);
    const resent = await login(email, GOOD_PW, { devEcho: true });
    expect(resent.status).toBe(403);
    expect(resent.body.error).toBe("email_unverified");
    expect(resent.body.devCode).toMatch(/^\d{6}$/);

    const verified = await verifyEmail(email, resent.body.devCode);
    expect(verified.status).toBe(200);
  });

  it("returns identical status and body for unknown vs known emails on signup, forgot, and login", async () => {
    const known = await createVerifiedAccount();
    const unknownEmail = newEmail();

    const sKnown = await signup(known.email, OTHER_PW, false);
    const sUnknown = await signup(unknownEmail, OTHER_PW, false);
    expect(sKnown.status).toBe(202);
    expect(sUnknown.status).toBe(202);
    expect(sKnown.body).toEqual(sUnknown.body);

    const fKnown = await forgotPassword(known.email, false);
    const fUnknown = await forgotPassword(newEmail(), false);
    expect(fKnown.status).toBe(200);
    expect(fUnknown.status).toBe(200);
    expect(fKnown.body).toEqual(fUnknown.body);

    const lKnown = await login(known.email, OTHER_PW);
    const lUnknown = await login(newEmail(), OTHER_PW);
    expect(lKnown.status).toBe(401);
    expect(lUnknown.status).toBe(401);
    expect(lKnown.body).toEqual(lUnknown.body);
  });

  it("resets password via forgot -> reset and revokes all existing sessions", async () => {
    const { email, token: oldToken } = await createVerifiedAccount();
    const secondLogin = await login(email, GOOD_PW, { device: "Phone" });
    expect(secondLogin.status).toBe(200);

    const forgot = await forgotPassword(email, true);
    expect(forgot.status).toBe(200);
    expect(forgot.body.devCode).toMatch(/^\d{6}$/);

    const reset = await resetPassword(email, forgot.body.devCode, OTHER_PW);
    expect(reset.status).toBe(200);
    expect(reset.body).toEqual({ ok: true });

    // Both old sessions are revoked.
    expect((await getAccount(oldToken)).status).toBe(401);
    expect((await getAccount(secondLogin.body.token)).status).toBe(401);

    // Old password fails; new password signs in.
    expect((await login(email, GOOD_PW)).status).toBe(401);
    const fresh = await login(email, OTHER_PW, { device: "Laptop" });
    expect(fresh.status).toBe(200);
    expect((await getAccount(fresh.body.token)).status).toBe(200);
  });

  it("changes password and revokes other sessions while keeping the current session", async () => {
    const { email, token: dev1Token } = await createVerifiedAccount(newEmail(), GOOD_PW, "Desktop");
    const dev2 = await login(email, GOOD_PW, { device: "Android" });
    expect(dev2.status).toBe(200);
    const dev2Token: string = dev2.body.token;

    const badCurrent = await api("/v1/account/password", {
      token: dev1Token,
      body: { currentPassword: "Wrong-Password-123!", newPassword: OTHER_PW },
    });
    expect(badCurrent.status).toBe(401);
    expect(badCurrent.body.error).toBe("invalid_credentials");

    const changed = await api("/v1/account/password", {
      token: dev1Token,
      body: { currentPassword: GOOD_PW, newPassword: OTHER_PW },
    });
    expect(changed.status).toBe(200);
    expect(changed.body).toEqual({ ok: true });

    expect((await getAccount(dev1Token)).status).toBe(200);
    expect((await getAccount(dev2Token)).status).toBe(401);
    expect((await login(email, OTHER_PW)).status).toBe(200);
  });

  it("lists sessions, revokes an individual session, reports activity, and supports logout / logout-all", async () => {
    const { email, token: t1 } = await createVerifiedAccount(newEmail(), GOOD_PW, "Windows PC");
    const l2 = await login(email, GOOD_PW, { device: "Pixel 9" });
    expect(l2.status).toBe(200);
    const t2: string = l2.body.token;

    const list = await api("/v1/account/sessions", { method: "GET", token: t1 });
    expect(list.status).toBe(200);
    expect(list.body).toHaveLength(2);
    const current = list.body.find((s: any) => s.current === true);
    const other = list.body.find((s: any) => s.current === false);
    expect(current.device).toBe("Windows PC");
    expect(other.device).toBe("Pixel 9");
    expect(other.tokenHash).toBeUndefined();

    const revoked = await api(`/v1/account/sessions/${encodeURIComponent(other.id)}`, {
      method: "DELETE",
      token: t1,
    });
    expect(revoked.status).toBe(200);
    expect((await getAccount(t2)).status).toBe(401);
    expect((await getAccount(t1)).status).toBe(200);

    const activity = await api("/v1/account/activity", { method: "GET", token: t1 });
    expect(activity.status).toBe(200);
    expect(Array.isArray(activity.body)).toBe(true);
    expect(activity.body.map((a: any) => a.type)).toEqual(
      expect.arrayContaining(["signup", "email_verified", "login", "session_revoked"]),
    );

    const l3 = await login(email, GOOD_PW, { device: "Tablet" });
    expect(l3.status).toBe(200);
    const outOne = await api("/v1/auth/logout", { method: "POST", token: l3.body.token });
    expect(outOne.status).toBe(200);
    expect((await getAccount(l3.body.token)).status).toBe(401);
    expect((await getAccount(t1)).status).toBe(200);

    const l4 = await login(email, GOOD_PW, { device: "Laptop" });
    expect(l4.status).toBe(200);
    const outAll = await api("/v1/auth/logout-all", { method: "POST", token: t1 });
    expect(outAll.status).toBe(200);
    expect((await getAccount(t1)).status).toBe(401);
    expect((await getAccount(l4.body.token)).status).toBe(401);
  });

  it("deletes an account, invalidates its sessions, and releases linked licenses", async () => {
    const a1 = await createVerifiedAccount();
    const licKey = "LIFE-del-9009";
    const linked = await linkLicense(a1.token, { kind: "dodo", key: licKey });
    expect(linked.status).toBe(200);

    const wrongPw = await api("/v1/account", {
      method: "DELETE",
      token: a1.token,
      body: { password: OTHER_PW },
    });
    expect(wrongPw.status).toBe(401);

    const deleted = await api("/v1/account", {
      method: "DELETE",
      token: a1.token,
      body: { password: GOOD_PW },
    });
    expect(deleted.status).toBe(200);
    expect(deleted.body).toEqual({ ok: true });

    expect((await getAccount(a1.token)).status).toBe(401);
    expect((await login(a1.email, GOOD_PW)).status).toBe(401);

    // Released LicenseOwner claim allows another account to link the same key.
    const a2 = await createVerifiedAccount();
    const relinked = await linkLicense(a2.token, { kind: "dodo", key: licKey });
    expect(relinked.status).toBe(200);
    expect(relinked.body.lifetime).toBe(true);
  });

  it("rejects account tokens as relay group tokens and relay group tokens as account tokens", async () => {
    const { token: acctToken } = await createVerifiedAccount();
    const sess = await session({
      deviceId: newDevice(),
      groupSecret: newGroupSecret(),
      license: { kind: "dodo", key: "REMOTE-tok-check" },
    });
    expect(sess.status).toBe(200);
    const sessToken: string = sess.body.token;

    expect(await verifyToken(TEST_SECRET, acctToken)).toBeNull();

    const wsRes = await exports.default.fetch("https://relay.test/v1/ws", {
      headers: { upgrade: "websocket", authorization: "Bearer " + acctToken },
    });
    expect(wsRes.status).toBe(401);

    const blobRes = await exports.default.fetch(`https://relay.test/v1/blobs/${crypto.randomUUID()}`, {
      headers: { authorization: "Bearer " + acctToken },
    });
    expect(blobRes.status).toBe(401);

    const accRes = await getAccount(sessToken);
    expect(accRes.status).toBe(401);

    const badAcctSess = await session({
      deviceId: newDevice(),
      groupSecret: newGroupSecret(),
      license: { kind: "account", token: sessToken },
    });
    expect(badAcctSess.status).toBe(401);
  });

  it("links a Lifetime key, reports lifetime:true on GET /v1/account, and reuses instanceId on re-link", async () => {
    const { email, token } = await createVerifiedAccount();
    const linked = await linkLicense(token, { kind: "dodo", key: "LIFE-acct-1001" });
    expect(linked.status).toBe(200);
    expect(linked.body).toEqual({
      email,
      emailVerified: true,
      hasPassword: true,
      google: false,
      lifetime: true,
      remote: null,
      licenses: [{ kind: "dodo", plan: "lifetime", label: "****1001" }],
    });

    const acc = await getAccount(token);
    expect(acc.status).toBe(200);
    expect(acc.body.lifetime).toBe(true);
    expect(acc.body.remote).toBeNull();
    expect(acc.body.licenses).toHaveLength(1);

    calls.length = 0;
    const relinked = await linkLicense(token, { kind: "dodo", key: "LIFE-acct-1001" });
    expect(relinked.status).toBe(200);
    expect(relinked.body.licenses).toHaveLength(1);
    expect(calls).toContain("POST https://dodo.test/licenses/validate");
    expect(calls).not.toContain("POST https://dodo.test/licenses/activate");
  });

  it("links a Remote key, re-verifies on GET /v1/account, and keeps last known value when store is down", async () => {
    const { token } = await createVerifiedAccount();
    const linked = await linkLicense(token, { kind: "dodo", key: "REMOTE-acct-2002" });
    expect(linked.status).toBe(200);
    expect(linked.body.lifetime).toBe(false);
    expect(linked.body.remote?.validUntil).toBeGreaterThan(Date.now());
    expect(linked.body.licenses).toEqual([{ kind: "dodo", plan: "remote", label: "****2002" }]);

    const checked = await getAccount(token);
    expect(checked.status).toBe(200);
    expect(checked.body.remote?.validUntil).toBeGreaterThan(Date.now());

    upstream.dodoDown = true;
    const whileDown = await getAccount(token);
    expect(whileDown.status).toBe(200);
    expect(whileDown.body.remote).toEqual(checked.body.remote);

    upstream.dodoDown = false;
    disabledKeys.add("REMOTE-acct-2002");
    const cancelled = await getAccount(token);
    expect(cancelled.status).toBe(200);
    expect(cancelled.body.remote).toBeNull();
  });

  it("returns 409 linked_elsewhere when linking a license to a second account", async () => {
    const a1 = await createVerifiedAccount();
    const a2 = await createVerifiedAccount();

    const first = await linkLicense(a1.token, { kind: "dodo", key: "LIFE-shared-3003" });
    expect(first.status).toBe(200);

    const second = await linkLicense(a2.token, { kind: "dodo", key: "LIFE-shared-3003" });
    expect(second.status).toBe(409);
    expect(second.body.error).toBe("linked_elsewhere");

    const invalid = await linkLicense(a2.token, { kind: "dodo", key: "DEAD-3003" });
    expect(invalid.status).toBe(400);
    expect(invalid.body.error).toBe("invalid");
  });

  it("allows POST /v1/session via {kind:'account'} for a Remote account and refuses an account without Remote", async () => {
    const noRemote = await createVerifiedAccount();
    const refusedEmpty = await session({
      deviceId: newDevice(),
      groupSecret: newGroupSecret(),
      license: { kind: "account", token: noRemote.token },
    });
    expect(refusedEmpty.status).toBe(402);
    expect(refusedEmpty.body.error).toBe("no_subscription");

    await linkLicense(noRemote.token, { kind: "dodo", key: "LIFE-only-4004" });
    const refusedLife = await session({
      deviceId: newDevice(),
      groupSecret: newGroupSecret(),
      license: { kind: "account", token: noRemote.token },
    });
    expect(refusedLife.status).toBe(402);
    expect(refusedLife.body.error).toBe("no_subscription");

    const withRemote = await createVerifiedAccount();
    const linked = await linkLicense(withRemote.token, { kind: "dodo", key: "REMOTE-sess-5005" });
    expect(linked.status).toBe(200);

    const ok = await session({
      deviceId: newDevice(),
      groupSecret: newGroupSecret(),
      license: { kind: "account", token: withRemote.token },
    });
    expect(ok.status).toBe(200);
    expect(typeof ok.body.token).toBe("string");
    const ws = await connect(ok.body.token);
    ws.ws.close();
  });

  it("sends transactional email through EMAIL binding when present and returns false when missing", async () => {
    expect(await sendMail({}, "nobody@example.com", "verify", { code: "123456" })).toBe(false);

    const sent: Array<{ to: string; from: string; subject: string; text: string; html?: string }> = [];
    const ok = await sendMail(
      {
        MAIL_FROM: "FlowLink <login@harshal.dev>",
        EMAIL: {
          async send(m) {
            sent.push(m);
          },
        },
      },
      "person@example.com",
      "verify",
      { code: "042918" },
    );
    expect(ok).toBe(true);
    expect(sent).toHaveLength(1);
    expect(sent[0].to).toBe("person@example.com");
    expect(sent[0].from).toBe("FlowLink <login@harshal.dev>");
    expect(sent[0].text).toContain("042918");
  });
  it("a later signup always overwrites a pending password and kills the earlier code, even during the cooldown", async () => {
    const t0 = Date.now();
    const nowSpy = vi.spyOn(Date, "now").mockReturnValue(t0);
    const email = newEmail();
    const attacker = await signup(email, OTHER_PW, true);
    expect(attacker.body.devCode).toMatch(/^\d{6}$/);

    // Victim signs up inside the 60 s cooldown: no new code, but the password record is replaced.
    const victim = await signup(email, GOOD_PW, true);
    expect(victim.status).toBe(202);
    expect(victim.body.devCode).toBeUndefined();

    // The code mailed for the attacker's password no longer verifies anything.
    expect((await verifyEmail(email, attacker.body.devCode)).status).toBe(400);
    expect((await login(email, OTHER_PW)).status).toBe(401);
    expect((await login(email, GOOD_PW, { devEcho: true })).status).toBe(403);

    nowSpy.mockReturnValue(t0 + 61_000);
    const resent = await login(email, GOOD_PW, { devEcho: true });
    expect(resent.status).toBe(403);
    expect(resent.body.devCode).toMatch(/^\d{6}$/);
    expect((await verifyEmail(email, resent.body.devCode)).status).toBe(200);
    expect((await login(email, OTHER_PW)).status).toBe(401);
    expect((await login(email, GOOD_PW)).status).toBe(200);
  });

  it("reserves password attempts atomically: parallel wrong guesses cannot exceed the lock threshold", async () => {
    const { email } = await createVerifiedAccount();
    const results = await Promise.all(Array.from({ length: 8 }, () => login(email, OTHER_PW)));
    const statuses = results.map((r) => r.status);
    expect(statuses.filter((s) => s === 401)).toHaveLength(4);
    expect(statuses.filter((s) => s === 429)).toHaveLength(4);
    expect((await login(email, GOOD_PW)).status).toBe(429);
  });

  it("sends each notice mail at most once per 10 minutes per account", async () => {
    const t0 = Date.now();
    const nowSpy = vi.spyOn(Date, "now").mockReturnValue(t0);
    const sent: Array<{ to: string; subject: string }> = [];
    const mailEnv: Partial<Env> = {
      EMAIL: {
        async send(m) {
          sent.push(m);
        },
      },
    };
    const { email, token } = await createVerifiedAccount();
    const attempt = () => api("/v1/auth/signup", { body: { email, password: OTHER_PW }, env: mailEnv });

    expect((await attempt()).status).toBe(202);
    expect((await attempt()).status).toBe(202);
    expect(sent.filter((m) => m.subject.includes("tried to sign up"))).toHaveLength(1);
    nowSpy.mockReturnValue(t0 + 10 * 60 * 1000 + 1);
    expect((await attempt()).status).toBe(202);
    expect(sent.filter((m) => m.subject.includes("tried to sign up"))).toHaveLength(2);

    const change = (currentPassword: string, newPassword: string) =>
      api("/v1/account/password", { token, body: { currentPassword, newPassword }, env: mailEnv });
    expect((await change(GOOD_PW, OTHER_PW)).status).toBe(200);
    expect((await change(OTHER_PW, GOOD_PW)).status).toBe(200);
    expect(sent.filter((m) => m.subject.includes("password was changed"))).toHaveLength(1);
  });

  it("keys rate limits by /64 for IPv6 and per route", async () => {
    expect(ipPrefix("1.2.3.4")).toBe("1.2.3.4");
    expect(ipPrefix("::ffff:1.2.3.4")).toBe("1.2.3.4");
    expect(ipPrefix("2001:db8:1:2:aaaa:bbbb:cccc:dddd")).toBe("2001:0db8:0001:0002::/64");
    expect(ipPrefix("2001:DB8:1:2::1")).toBe("2001:0db8:0001:0002::/64");
    expect(ipPrefix("2001:db8:1:3::1")).not.toBe(ipPrefix("2001:db8:1:2::1"));

    const net = `2001:db8:${(++emailSeq).toString(16)}:${Math.floor(Math.random() * 60000).toString(16)}`;
    const hit = (route: string, host: number) =>
      api(route, { body: {}, ip: `${net}::${host.toString(16)}` }).then((r) => r.status);
    const codes: number[] = [];
    for (let i = 1; i <= 12; i++) codes.push(await hit("/v1/auth/signup", i));
    expect(codes.slice(0, 10).every((c) => c === 400)).toBe(true);
    expect(codes.slice(10)).toContain(429);
    // Same network, other route: its own bucket.
    expect(await hit("/v1/auth/login", 99)).toBe(400);
  });
});

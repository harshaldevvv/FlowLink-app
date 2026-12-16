import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Env } from "../src/env";
import { _resetGoogleAuthCache } from "../src/google";
import worker from "../src/index";
import { calls, google, installFakes, makeGoogleKey, newIp, signIdToken, type TestKey } from "./helpers";

const CID = "client-123.apps.googleusercontent.com";
const GOOD_PW = "Correct-Horse-9182!";
const JWKS_CALL = "GET https://www.googleapis.com/oauth2/v3/certs";

let seq = 0;
const newEmail = () => `g${++seq}-${crypto.randomUUID().slice(0, 8)}@example.com`;

const sent: { to: string; subject: string; text: string }[] = [];

function testEnv(extra: Partial<Env> = {}): Env {
  const overrides: Partial<Env> = {
    GOOGLE_CLIENT_ID: CID,
    GOOGLE_CLIENT_SECRET: "secret",
    PUBLIC_URL: "https://relay.test",
    AUTH_DEV_ECHO: "1",
    EMAIL: {
      send: async (m) => {
        sent.push({ to: m.to, subject: m.subject, text: m.text });
      },
    },
    ...extra,
  };
  return new Proxy(env as unknown as Env, {
    get: (t, k) => (k in overrides ? (overrides as any)[k] : (t as any)[k]),
  });
}

async function call(path: string, init: { method?: string; body?: unknown; token?: string; env?: Env } = {}) {
  const headers: Record<string, string> = { "cf-connecting-ip": newIp() };
  if (init.body !== undefined) headers["content-type"] = "application/json";
  if (init.token) headers.authorization = "Bearer " + init.token;
  const req = new Request("https://relay.test" + path, {
    method: init.method ?? (init.body !== undefined ? "POST" : "GET"),
    headers,
    body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
  });
  return worker.fetch(req, init.env ?? testEnv());
}

async function api(path: string, init: Parameters<typeof call>[1] = {}) {
  const r = await call(path, init);
  return { status: r.status, body: await r.json<any>(), headers: r.headers };
}

const b64 = (b: Uint8Array) => btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const newVerifier = () => b64(crypto.getRandomValues(new Uint8Array(32)));
const challengeOf = async (v: string) => b64(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(v))));

type Begun = { state: string; nonce: string; verifier: string; challenge: string; url: URL };

async function begin(platform: "desktop" | "android" = "desktop", port = 53123): Promise<Begun> {
  const verifier = newVerifier();
  const challenge = await challengeOf(verifier);
  const r = await api("/v1/auth/google/start", {
    body: platform === "desktop" ? { codeChallenge: challenge, platform, port } : { codeChallenge: challenge, platform },
  });
  expect(r.status).toBe(200);
  const url = new URL(r.body.url);
  return { state: url.searchParams.get("state")!, nonce: url.searchParams.get("nonce")!, verifier, challenge, url };
}

let key: TestKey;

async function idToken(b: Begun, email: string, over: Record<string, unknown> = {}, signer: TestKey = key, header = {}) {
  return signIdToken(
    signer,
    {
      iss: "https://accounts.google.com",
      aud: CID,
      sub: "sub-" + email,
      email,
      email_verified: true,
      nonce: b.nonce,
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 600,
      ...over,
    },
    header,
  );
}

function callback(state: string, extra = "code=authcode") {
  return call(`/v1/auth/google/callback?${extra}&state=${encodeURIComponent(state)}`);
}

const ticketOf = (r: Response) => new URL(r.headers.get("location")!).searchParams.get("ticket")!;
const redeem = (ticket: string, codeVerifier: string, device?: string) =>
  api("/v1/auth/google/redeem", { body: { ticket, codeVerifier, ...(device ? { device } : {}) } });

/** start -> callback -> returns the callback response. */
async function signInGoogle(email: string, over: Record<string, unknown> = {}) {
  const b = await begin();
  google.idToken = await idToken(b, email, over);
  return { b, res: await callback(b.state) };
}

describe("google sign-in", () => {
  beforeEach(async () => {
    calls.length = 0;
    sent.length = 0;
    google.tokenStatus = 200;
    key = await makeGoogleKey("kid-1");
    google.jwks = [key.jwk];
    _resetGoogleAuthCache();
    installFakes();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("start validates input and builds the Google URL", async () => {
    const good = await newVerifier();
    const ch = await challengeOf(good);
    const bad = (body: unknown) => api("/v1/auth/google/start", { body });
    expect((await bad({ codeChallenge: "short", platform: "android" })).status).toBe(400);
    expect((await bad({ codeChallenge: ch + "=", platform: "android" })).status).toBe(400);
    expect((await bad({ codeChallenge: ch, platform: "desktop" })).status).toBe(400);
    expect((await bad({ codeChallenge: ch, platform: "desktop", port: 80 })).status).toBe(400);
    expect((await bad({ codeChallenge: ch, platform: "desktop", port: 70000 })).status).toBe(400);
    expect((await bad({ codeChallenge: ch, platform: "desktop", port: "5000" })).status).toBe(400);
    expect((await bad({ codeChallenge: ch, platform: "ios" })).status).toBe(400);

    const ok = await api("/v1/auth/google/start", { body: { codeChallenge: ch, platform: "desktop", port: 5000 } });
    expect(ok.status).toBe(200);
    const u = new URL(ok.body.url);
    expect(u.origin + u.pathname).toBe("https://accounts.google.com/o/oauth2/v2/auth");
    expect(u.searchParams.get("client_id")).toBe(CID);
    expect(u.searchParams.get("redirect_uri")).toBe("https://relay.test/v1/auth/google/callback");
    expect(u.searchParams.get("scope")).toBe("openid email");
    expect(u.searchParams.get("code_challenge_method")).toBe("S256");
    expect(u.searchParams.get("prompt")).toBe("select_account");
    expect(u.searchParams.get("code_challenge")).not.toBe(ch);

    const off = await api("/v1/auth/google/start", {
      body: { codeChallenge: ch, platform: "android" },
      env: testEnv({ GOOGLE_CLIENT_SECRET: undefined }),
    });
    expect(off.status).toBe(503);
    expect(off.body.error).toBe("unavailable");
  });

  it("full flow: new account -> ticket -> redeem -> GET /v1/account", async () => {
    const email = newEmail();
    const { b, res } = await signInGoogle(email);
    expect(res.status).toBe(302);
    const loc = new URL(res.headers.get("location")!);
    expect(loc.origin + loc.pathname).toBe("http://127.0.0.1:53123/cb");
    expect(res.headers.get("referrer-policy")).toBe("no-referrer");
    const ticket = loc.searchParams.get("ticket")!;
    expect(ticket).toMatch(/^[A-Za-z0-9_-]{43}$/);

    const s = await redeem(ticket, b.verifier, "Desk");
    expect(s.status).toBe(200);
    expect(s.body.email).toBe(email);
    expect(s.body.token).toMatch(/^fl1_[0-9a-f]{64}_/);

    const acc = await api("/v1/account", { token: s.body.token });
    expect(acc.status).toBe(200);
    expect(acc.body).toMatchObject({ email, emailVerified: true, google: true, hasPassword: false });
    expect(sent.length).toBe(0);
  });

  it("android: 200 page with flowlink://auth ticket link and strict CSP", async () => {
    const email = newEmail();
    const b = await begin("android");
    google.idToken = await idToken(b, email);
    const res = await callback(b.state);
    expect(res.status).toBe(200);
    expect(res.headers.get("content-security-policy")).toContain("default-src 'none'");
    const html = await res.text();
    expect(html).toContain("You can return to FlowLink");
    const m = /href="(flowlink:\/\/auth\?ticket=[A-Za-z0-9_-]{43})"/.exec(html);
    expect(m).not.toBeNull();
    const s = await redeem(m![1].split("ticket=")[1], b.verifier);
    expect(s.status).toBe(200);
  });

  it("links an existing verified password account and mails a notice", async () => {
    const email = newEmail();
    const su = await api("/v1/auth/signup", { body: { email, password: GOOD_PW } });
    const v = await api("/v1/auth/verify-email", { body: { email, code: su.body.devCode } });
    expect(v.status).toBe(200);

    const { b, res } = await signInGoogle(email);
    const s = await redeem(ticketOf(res), b.verifier);
    expect(s.status).toBe(200);
    const acc = await api("/v1/account", { token: s.body.token });
    expect(acc.body).toMatchObject({ google: true, hasPassword: true, emailVerified: true });
    expect(sent.filter((m) => m.to === email && /Google/.test(m.subject)).length).toBe(1);
    // password login still works
    const l = await api("/v1/auth/login", { body: { email, password: GOOD_PW } });
    expect(l.status).toBe(200);
  });

  it("wipes the password of an unverified signup when Google claims the email (pre-hijack)", async () => {
    const email = newEmail();
    const su = await api("/v1/auth/signup", { body: { email, password: GOOD_PW } });
    expect(su.status).toBe(202);
    const { b, res } = await signInGoogle(email);
    const s = await redeem(ticketOf(res), b.verifier);
    expect(s.status).toBe(200);
    const acc = await api("/v1/account", { token: s.body.token });
    expect(acc.body).toMatchObject({ google: true, hasPassword: false, emailVerified: true });
    expect((await api("/v1/auth/login", { body: { email, password: GOOD_PW } })).status).toBe(401);
    expect((await api("/v1/auth/verify-email", { body: { email, code: su.body.devCode } })).status).toBe(400);
  });

  it("refuses a different Google subject for the same email", async () => {
    const email = newEmail();
    const first = await signInGoogle(email, { sub: "sub-A" });
    expect(first.res.status).toBe(302);
    const second = await signInGoogle(email, { sub: "sub-B" });
    expect(second.res.status).toBe(302);
    const loc = new URL(second.res.headers.get("location")!);
    expect(loc.searchParams.get("error")).toBe("google_mismatch");
    expect(loc.searchParams.get("ticket")).toBeNull();
    // same sub still works
    const again = await signInGoogle(email, { sub: "sub-A" });
    expect(new URL(again.res.headers.get("location")!).searchParams.get("ticket")).toBeTruthy();
  });

  it("state is single use, unknown state and expired state show an error page", async () => {
    const email = newEmail();
    const b = await begin();
    google.idToken = await idToken(b, email);
    expect((await callback(b.state)).status).toBe(302);
    const replay = await callback(b.state);
    expect(replay.status).toBe(400);
    expect(replay.headers.get("location")).toBeNull();

    const unknown = await callback("nope-nope");
    expect(unknown.status).toBe(400);
    expect((await call("/v1/auth/google/callback?code=x")).status).toBe(400);

    const b2 = await begin();
    google.idToken = await idToken(b2, email);
    const spy = vi.spyOn(Date, "now").mockReturnValue(Date.now() + 11 * 60 * 1000);
    const late = await callback(b2.state);
    spy.mockRestore();
    expect(late.status).toBe(400);
  });

  it("Google error query redirects with ?error and consumes the state", async () => {
    const b = await begin();
    const r = await callback(b.state, "error=access_denied");
    expect(r.status).toBe(302);
    expect(new URL(r.headers.get("location")!).searchParams.get("error")).toBe("access_denied");
    expect((await callback(b.state)).status).toBe(400);
  });

  it("PKCE mismatch burns the ticket; tickets are single use", async () => {
    const { b, res } = await signInGoogle(newEmail());
    const ticket = ticketOf(res);
    expect((await redeem(ticket, newVerifier())).status).toBe(400);
    expect((await redeem(ticket, b.verifier)).status).toBe(400);

    const second = await signInGoogle(newEmail());
    const t2 = ticketOf(second.res);
    expect((await redeem(t2, second.b.verifier)).status).toBe(200);
    expect((await redeem(t2, second.b.verifier)).status).toBe(400);
  });

  it("expired ticket is rejected", async () => {
    const { b, res } = await signInGoogle(newEmail());
    const spy = vi.spyOn(Date, "now").mockReturnValue(Date.now() + 61_000);
    const r = await redeem(ticketOf(res), b.verifier);
    spy.mockRestore();
    expect(r.status).toBe(400);
  });

  describe("ID token verification", () => {
    async function expectRejected(over: Record<string, unknown> = {}, opts: { signer?: TestKey; header?: object; nonce?: boolean } = {}) {
      const b = await begin();
      google.idToken = await idToken(b, newEmail(), over, opts.signer ?? key, opts.header ?? {});
      const r = await callback(b.state);
      expect(r.status).toBe(302);
      const loc = new URL(r.headers.get("location")!);
      expect(loc.searchParams.get("ticket")).toBeNull();
      expect(loc.searchParams.get("error")).toBeTruthy();
    }

    it("rejects wrong audience", () => expectRejected({ aud: "someone-else" }));
    it("rejects wrong nonce", () => expectRejected({ nonce: "x".repeat(43) }));
    it("rejects expired token", () => expectRejected({ exp: Math.floor(Date.now() / 1000) - 120 }));
    it("rejects unverified email", () => expectRejected({ email_verified: false }));
    it("rejects wrong issuer", () => expectRejected({ iss: "https://evil.example" }));
    it("rejects missing sub", () => expectRejected({ sub: undefined }));
    it("rejects alg none/HS256 header", () => expectRejected({}, { header: { alg: "HS256" } }));

    it("rejects a bad signature (key not matching the published kid)", async () => {
      const other = await makeGoogleKey("kid-1");
      await expectRejected({}, { signer: other });
    });

    it("rejects when the token endpoint fails", async () => {
      const b = await begin();
      google.tokenStatus = 400;
      const r = await callback(b.state);
      expect(new URL(r.headers.get("location")!).searchParams.get("error")).toBeTruthy();
    });

    it("refetches the JWKS once on an unknown kid, then accepts", async () => {
      const first = await signInGoogle(newEmail());
      expect(new URL(first.res.headers.get("location")!).searchParams.get("ticket")).toBeTruthy();
      expect(calls.filter((c) => c === JWKS_CALL).length).toBe(1);

      const rotated = await makeGoogleKey("kid-2");
      google.jwks = [key.jwk, rotated.jwk];
      const b = await begin();
      google.idToken = await idToken(b, newEmail(), {}, rotated);
      const r = await callback(b.state);
      expect(new URL(r.headers.get("location")!).searchParams.get("ticket")).toBeTruthy();
      expect(calls.filter((c) => c === JWKS_CALL).length).toBe(2);

      // a totally unknown kid refetches once and fails
      const ghost = await makeGoogleKey("kid-ghost");
      const b2 = await begin();
      google.idToken = await idToken(b2, newEmail(), {}, ghost);
      const r2 = await callback(b2.state);
      expect(new URL(r2.headers.get("location")!).searchParams.get("error")).toBeTruthy();
      expect(calls.filter((c) => c === JWKS_CALL).length).toBe(3);
    });
  });
});

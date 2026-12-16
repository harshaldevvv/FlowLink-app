// Google sign-in (contract v2): relay is the OAuth client. Never logs codes, tokens, emails or Google subjects.
import { DurableObject } from "cloudflare:workers";
import { defer, ipKey, limited, parseDevice, readBody, requestCountry, tooMany, type Ctx } from "./auth";
import type { Env } from "./env";
import { sendMail } from "./mail";
import { constantTimeEqualStr, normalizeEmail } from "./password";
import { b64url, err, fromB64url, json, sha256Hex } from "./util";

const AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth";
const TOKEN_URL = "https://oauth2.googleapis.com/token";
const JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs";
const STATE_TTL_MS = 10 * 60 * 1000;
const TICKET_TTL_MS = 60 * 1000;
// A QR code on screen: long enough to pick up the phone and scan it.
const PAIR_TTL_MS = 5 * 60 * 1000;
const JWKS_TTL_MS = 60 * 60 * 1000;
const CLOCK_SKEW_S = 30;

const CHALLENGE_RE = /^[A-Za-z0-9_-]{43}$/;
const VERIFIER_RE = /^[A-Za-z0-9._~-]{43,128}$/;
const TICKET_RE = /^[A-Za-z0-9_-]{43}$/;

type StateValue = { nonce: string; googlePkceVerifier: string; appChallenge: string; redirect: string };
type TicketValue = { accountId: string; country: string };

/** Single-use, expiring key/value store. One instance per key (`idFromName(key)`), so `take` is atomic. */
export class AuthFlow extends DurableObject<Env> {
  async put(key: string, value: unknown, ttlMs: number): Promise<void> {
    await this.ctx.storage.put("v", { key, value, exp: Date.now() + ttlMs });
    await this.ctx.storage.setAlarm(Date.now() + ttlMs);
  }

  /** Expiry: an entry nobody redeemed must not sit in storage forever. */
  async alarm(): Promise<void> {
    await this.ctx.storage.deleteAll();
  }

  async take(key: string): Promise<unknown | null> {
    const row = await this.ctx.storage.get<{ key: string; value: unknown; exp: number }>("v");
    if (row) {
      await this.ctx.storage.deleteAlarm();
      await this.ctx.storage.deleteAll();
    }
    if (!row || row.key !== key || row.exp <= Date.now()) return null;
    return row.value;
  }
}

const flowStore = (env: Env, key: string) => env.AUTH_FLOWS.get(env.AUTH_FLOWS.idFromName(key));
const putFlow = (env: Env, key: string, value: unknown, ttl: number) => flowStore(env, key).put(key, value, ttl);
const takeFlow = async <T>(env: Env, key: string): Promise<T | null> => (await flowStore(env, key).take(key)) as T | null;

const rand32 = () => b64url(crypto.getRandomValues(new Uint8Array(32)));

async function s256(verifier: string): Promise<string> {
  return b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
}

const unavailable = (env: Env) => !env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET;

// ------------------------------------------------------------------ HTML

const HTML_HEADERS = {
  "content-type": "text/html; charset=utf-8",
  "cache-control": "no-store",
  "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'",
  "referrer-policy": "no-referrer",
};

const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

function htmlPage(status: number, title: string, message: string, extraHead = "", extraBody = ""): Response {
  const body =
    `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">` +
    `<title>${esc(title)}</title>${extraHead}<style>body{font-family:Arial,Helvetica,sans-serif;max-width:420px;margin:15vh auto;padding:0 20px;text-align:center;color:#111}` +
    `a.b{display:inline-block;margin-top:16px;padding:10px 18px;background:#111;color:#fff;border-radius:8px;text-decoration:none}</style></head>` +
    `<body><h2>${esc(title)}</h2><p>${esc(message)}</p>${extraBody}</body></html>`;
  return new Response(body, { status, headers: HTML_HEADERS });
}

/** Sends the browser back to the app. Desktop: 302 to loopback. Android: interstitial page (custom schemes via 302 are blocked by some browsers). */
function backToApp(redirect: string, params: Record<string, string>, message?: string): Response {
  const u = new URL(redirect);
  for (const [k, v] of Object.entries(params)) u.searchParams.set(k, v);
  const target = u.toString();
  if (redirect.startsWith("http://127.0.0.1:")) {
    return new Response(null, { status: 302, headers: { ...HTML_HEADERS, location: target } });
  }
  const t = esc(target);
  return htmlPage(
    200,
    message ? "Sign-in problem" : "You can return to FlowLink",
    message ?? "Sign-in finished. Tap the button if FlowLink does not open by itself.",
    `<meta http-equiv="refresh" content="0;url=${t}">`,
    `<a class="b" href="${t}">Open FlowLink</a>`,
  );
}

// ------------------------------------------------------------------ JWKS + ID token

type Jwk = JsonWebKey & { kid?: string };
let jwksCache: { at: number; keys: Jwk[] } | null = null;

export function _resetGoogleAuthCache(): void {
  jwksCache = null;
}

async function loadJwks(force: boolean): Promise<Jwk[]> {
  const now = Date.now();
  if (!force && jwksCache && now - jwksCache.at < JWKS_TTL_MS) return jwksCache.keys;
  const res = await fetch(JWKS_URL, { signal: AbortSignal.timeout(10_000) });
  if (!res.ok) throw new Error("jwks");
  const body = (await res.json()) as { keys?: Jwk[] };
  if (!Array.isArray(body.keys)) throw new Error("jwks");
  jwksCache = { at: now, keys: body.keys };
  return body.keys;
}

async function findKey(kid: string): Promise<Jwk | null> {
  let keys = await loadJwks(false);
  let k = keys.find((x) => x.kid === kid);
  if (!k) {
    keys = await loadJwks(true); // unknown kid: Google rotated, refetch once
    k = keys.find((x) => x.kid === kid);
  }
  return k ?? null;
}

type IdClaims = { sub: string; email: string };

async function verifyIdToken(idToken: string, clientId: string, nonce: string): Promise<IdClaims | null> {
  const parts = idToken.split(".");
  if (parts.length !== 3 || idToken.length > 8192) return null;
  const dec = new TextDecoder();
  let header: any, claims: any, sig: Uint8Array;
  try {
    header = JSON.parse(dec.decode(fromB64url(parts[0])));
    claims = JSON.parse(dec.decode(fromB64url(parts[1])));
    sig = fromB64url(parts[2]);
  } catch {
    return null;
  }
  if (header?.alg !== "RS256" || typeof header.kid !== "string") return null;
  const jwk = await findKey(header.kid);
  if (!jwk || jwk.kty !== "RSA") return null;
  const key = await crypto.subtle.importKey(
    "jwk",
    { kty: "RSA", n: jwk.n, e: jwk.e, alg: "RS256", ext: true },
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"],
  );
  const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, sig, new TextEncoder().encode(`${parts[0]}.${parts[1]}`));
  if (!ok) return null;

  if (claims?.iss !== "https://accounts.google.com" && claims?.iss !== "accounts.google.com") return null;
  const aud = claims.aud;
  if (!(aud === clientId || (Array.isArray(aud) && aud.includes(clientId)))) return null;
  if (typeof claims.exp !== "number" || claims.exp + CLOCK_SKEW_S < Date.now() / 1000) return null;
  if (typeof claims.nonce !== "string" || !constantTimeEqualStr(claims.nonce, nonce)) return null;
  if (claims.email_verified !== true) return null;
  if (typeof claims.sub !== "string" || !claims.sub || typeof claims.email !== "string") return null;
  return { sub: claims.sub, email: claims.email };
}

// ------------------------------------------------------------------ handlers

/** `POST /v1/auth/google/start { codeChallenge, platform, port? }` -> `200 { url }` */
export async function googleStart(req: Request, env: Env): Promise<Response> {
  if (await limited(env.AUTH_LIMITER, ipKey(req, "gstart"))) return tooMany("too many auth requests");
  const parsed = await readBody(req);
  if (!parsed.ok) return parsed.res;
  const b = parsed.body ?? {};
  if (typeof b.codeChallenge !== "string" || !CHALLENGE_RE.test(b.codeChallenge)) {
    return err(400, "bad_request", "codeChallenge invalid");
  }
  let redirect: string;
  if (b.platform === "desktop") {
    if (!Number.isInteger(b.port) || b.port < 1024 || b.port > 65535) return err(400, "bad_request", "port invalid");
    redirect = `http://127.0.0.1:${b.port}/cb`;
  } else if (b.platform === "android") {
    redirect = "flowlink://auth";
  } else {
    return err(400, "bad_request", "platform invalid");
  }
  if (unavailable(env) || !env.PUBLIC_URL) return err(503, "unavailable");

  const state = rand32();
  const nonce = rand32();
  const googlePkceVerifier = rand32();
  const value: StateValue = { nonce, googlePkceVerifier, appChallenge: b.codeChallenge, redirect };
  await putFlow(env, "state:" + state, value, STATE_TTL_MS);

  const u = new URL(AUTH_URL);
  u.searchParams.set("client_id", env.GOOGLE_CLIENT_ID!);
  u.searchParams.set("redirect_uri", `${env.PUBLIC_URL}/v1/auth/google/callback`);
  u.searchParams.set("response_type", "code");
  u.searchParams.set("scope", "openid email");
  u.searchParams.set("state", state);
  u.searchParams.set("nonce", nonce);
  u.searchParams.set("code_challenge", await s256(googlePkceVerifier));
  u.searchParams.set("code_challenge_method", "S256");
  u.searchParams.set("prompt", "select_account");
  return json({ url: u.toString() });
}

/** `GET /v1/auth/google/callback?code&state` (browser redirect from Google). */
export async function googleCallback(req: Request, env: Env, ctx?: Ctx): Promise<Response> {
  if (await limited(env.AUTH_LIMITER, ipKey(req, "gcb"))) {
    return htmlPage(429, "Too many attempts", "Wait a minute, go back to FlowLink and try again.");
  }
  const q = new URL(req.url).searchParams;
  const state = q.get("state") ?? "";
  const flow = state.length > 0 && state.length <= 128 ? await takeFlow<StateValue>(env, "state:" + state) : null;
  if (!flow) return htmlPage(400, "Sign-in expired", "This sign-in link expired or was already used. Go back to FlowLink and try again.");

  const fail = (code: string) => backToApp(flow.redirect, { error: code }, "Google sign-in did not finish. Go back to FlowLink and try again.");

  const gErr = q.get("error");
  if (gErr) return fail(/^[a-z_]{1,40}$/.test(gErr) ? gErr : "google_error");
  const code = q.get("code");
  if (!code || code.length > 2048 || unavailable(env) || !env.PUBLIC_URL) return fail("google_error");

  let claims: IdClaims | null = null;
  try {
    const res = await fetch(TOKEN_URL, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        code,
        client_id: env.GOOGLE_CLIENT_ID!,
        client_secret: env.GOOGLE_CLIENT_SECRET!,
        redirect_uri: `${env.PUBLIC_URL}/v1/auth/google/callback`,
        grant_type: "authorization_code",
        code_verifier: flow.googlePkceVerifier,
      }),
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) return fail("google_error");
    const tok = (await res.json()) as { id_token?: unknown };
    if (typeof tok.id_token !== "string") return fail("google_error");
    claims = await verifyIdToken(tok.id_token, env.GOOGLE_CLIENT_ID!, flow.nonce);
  } catch {
    return fail("google_unavailable");
  }
  if (!claims) return fail("google_error");
  const email = normalizeEmail(claims.email);
  if (!email) return fail("google_error");

  const accountId = await sha256Hex(email);
  const country = requestCountry(req);
  const acct = env.ACCOUNTS.get(env.ACCOUNTS.idFromName(accountId));
  const r = await acct.googleSignIn(claims.sub, email, country);
  if (!r.ok) {
    return backToApp(flow.redirect, { error: "google_mismatch" }, "Use your original sign-in. This email is linked to a different Google account.");
  }
  if (r.linked && !r.created) {
    await defer(ctx, async () => {
      if (await acct.claimNotice("google_linked")) await sendMail(env, email, "google_linked", {});
    });
  }

  const ticket = rand32();
  const tv: TicketValue = { accountId, country };
  await putFlow(env, "ticket:" + ticket, { ...tv, appChallenge: flow.appChallenge }, TICKET_TTL_MS);
  return backToApp(flow.redirect, { ticket });
}

/** `POST /v1/auth/google/redeem { ticket, codeVerifier, device? }` -> `200 Session` */
/**
 * A signed-in computer asks for a one-time ticket to put in its "Add a phone" QR code. The phone trades it,
 * with the verifier from the same code, at /v1/auth/google/redeem.
 */
export async function pairTicket(req: Request, env: Env, accountId: string): Promise<Response> {
  if (await limited(env.AUTH_LIMITER, "pair:" + accountId)) return tooMany("too many pairing codes");
  const parsed = await readBody(req);
  if (!parsed.ok) return parsed.res;
  const challenge = parsed.body?.challenge;
  if (typeof challenge !== "string" || !CHALLENGE_RE.test(challenge)) return err(400, "bad_request", "challenge invalid");
  const ticket = b64url(crypto.getRandomValues(new Uint8Array(32)));
  await putFlow(env, "ticket:" + ticket, { accountId, country: requestCountry(req), appChallenge: challenge }, PAIR_TTL_MS);
  return json({ ticket });
}

export async function googleRedeem(req: Request, env: Env): Promise<Response> {
  if (await limited(env.AUTH_LIMITER, ipKey(req, "gredeem"))) return tooMany("too many auth requests");
  const parsed = await readBody(req);
  if (!parsed.ok) return parsed.res;
  const b = parsed.body ?? {};
  if (typeof b.ticket !== "string" || !TICKET_RE.test(b.ticket)) return err(400, "bad_request", "ticket invalid");
  if (typeof b.codeVerifier !== "string" || !VERIFIER_RE.test(b.codeVerifier)) return err(400, "bad_request", "codeVerifier invalid");
  const dev = parseDevice(b.device);
  if (!dev.ok) return dev.res;

  // take() burns the ticket first, so a wrong verifier cannot be retried.
  const t = await takeFlow<TicketValue & { appChallenge: string }>(env, "ticket:" + b.ticket);
  if (!t) return err(400, "invalid_ticket");
  if (!constantTimeEqualStr(await s256(b.codeVerifier), t.appChallenge)) return err(400, "invalid_ticket");

  const sess = await env.ACCOUNTS.get(env.ACCOUNTS.idFromName(t.accountId)).createSession(dev.device, t.country);
  if (!sess) return err(400, "invalid_ticket");
  return json({ token: sess.token, email: sess.email, expiresAt: sess.expiresAt, accountId: sess.accountId });
}

// Relay group session tokens: "v1.<base64url(JSON claims)>.<base64url(HMAC-SHA256(secret, "v1." + claims))>".
// Signed and checked only by the Worker; clients treat them as opaque.
import { b64url, fromB64url, UUID_RE } from "./util";

export interface Claims {
  /** groupId (64 hex) */
  g: string;
  /** deviceId (uuid) */
  d: string;
  /** expiry, ms since epoch */
  exp: number;
}

const enc = new TextEncoder();

async function key(secret: string | undefined): Promise<CryptoKey> {
  // Fail closed on a missing or weak secret: no token can be issued or accepted.
  if (!secret || secret.length < 32) throw new Error("RELAY_TOKEN_SECRET missing or shorter than 32 chars");
  return crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}

async function signPayload(secret: string | undefined, payload: unknown): Promise<string> {
  const body = "v1." + b64url(JSON.stringify(payload));
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", await key(secret), enc.encode(body)));
  return body + "." + b64url(sig);
}

async function verifyPayload(secret: string | undefined, token: string): Promise<unknown> {
  const k = await key(secret); // a config error must surface, not read as "bad token"
  const parts = token.split(".");
  if (parts.length !== 3 || parts[0] !== "v1" || token.length > 1024) return null;
  try {
    const sig = fromB64url(parts[2]);
    // crypto.subtle.verify compares in constant time.
    if (!(await crypto.subtle.verify("HMAC", k, sig, enc.encode(parts[0] + "." + parts[1])))) return null;
    return JSON.parse(new TextDecoder().decode(fromB64url(parts[1])));
  } catch {
    return null;
  }
}

export async function signToken(secret: string | undefined, c: Claims): Promise<string> {
  return signPayload(secret, { g: c.g, d: c.d, exp: c.exp });
}

/** Returns the claims of a valid, unexpired session token, otherwise null. Never throws on bad input. */
export async function verifyToken(secret: string | undefined, token: string, now = Date.now()): Promise<Claims | null> {
  const c = (await verifyPayload(secret, token)) as (Claims & { typ?: unknown }) | null;
  if (
    typeof c !== "object" || c === null ||
    c.typ !== undefined ||
    typeof c.g !== "string" || !/^[0-9a-f]{64}$/.test(c.g) ||
    typeof c.d !== "string" || !UUID_RE.test(c.d) ||
    typeof c.exp !== "number" || !(c.exp > now)
  ) return null;
  return { g: c.g, d: c.d, exp: c.exp };
}

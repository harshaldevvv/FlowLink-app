// Password normalization, policy checks, HIBP k-anonymity lookup, and peppered scrypt hashing.
// Never logs passwords, hashes, salts or emails.
import { scryptAsync } from "@noble/hashes/scrypt.js";
import { COMMON_PASSWORDS } from "./common-passwords";
import { LIMITS } from "./config";
import type { Env } from "./env";
import { fromHex, hex } from "./util";

export type PasswordRecord = {
  algo: "scrypt";
  n: number;
  r: number;
  p: number;
  salt: string;
  hash: string;
};

export type PolicyResult =
  | { ok: true }
  | { ok: false; reason: "too_short" | "too_long" | "common" | "contains_email" };

const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_DK_LEN = 32;
const SALT_BYTES = 16;

const enc = new TextEncoder();
const COMMON_SET = new Set<string>(COMMON_PASSWORDS.map((p) => p.toLowerCase()));
const DUMMY_SALT = new Uint8Array(SALT_BYTES);
const DUMMY_HASH = new Uint8Array(SCRYPT_DK_LEN);

/** Email normalization: NFKC, trim, lowercase, <= 254 chars, exact one `@`, no control chars or spaces. */
export function normalizeEmail(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const e = raw.normalize("NFKC").trim().toLowerCase();
  if (e.length < 3 || e.length > 254) return null;
  if (/[\u0000-\u001f\u007f-\u009f\s]/.test(e)) return null;
  const parts = e.split("@");
  if (parts.length !== 2) return null;
  const [local, domain] = parts;
  if (!local || !domain || !domain.includes(".") || domain.startsWith(".") || domain.endsWith(".")) return null;
  return e;
}

/** Password normalization: Unicode NFKC (never trimmed). */
export function normalizePassword(password: string): string {
  return password.normalize("NFKC");
}

/** Policy: 10..128 chars, not in common password list, not equal to or containing email local part (>= 4 chars). */
export function checkPolicy(password: string, email?: string): PolicyResult {
  const pw = normalizePassword(password);
  if (pw.length < LIMITS.PASSWORD_MIN_LEN) return { ok: false, reason: "too_short" };
  if (pw.length > LIMITS.PASSWORD_MAX_LEN) return { ok: false, reason: "too_long" };
  const lower = pw.toLowerCase();
  if (COMMON_SET.has(lower)) return { ok: false, reason: "common" };
  if (typeof email === "string" && email.length > 0) {
    const normEmail = email.normalize("NFKC").trim().toLowerCase();
    const at = normEmail.indexOf("@");
    const local = at >= 0 ? normEmail.slice(0, at) : normEmail;
    if (local.length >= 4 && lower.includes(local)) {
      return { ok: false, reason: "contains_email" };
    }
  }
  return { ok: true };
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function constantTimeEqualStr(a: string, b: string): boolean {
  return constantTimeEqual(enc.encode(a), enc.encode(b));
}

/** HMAC-SHA256 with `PASSWORD_PEPPER`. Fails closed if the pepper is missing or shorter than 32 chars. */
export async function pepperHmac(pepper: string | undefined, data: string): Promise<Uint8Array> {
  if (!pepper || pepper.length < 32) {
    throw new Error("PASSWORD_PEPPER missing or shorter than 32 chars");
  }
  const key = await crypto.subtle.importKey("raw", enc.encode(pepper), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(data)));
}

function getScryptN(env?: Pick<Env, "AUTH_SCRYPT_LOG_N">): number {
  const raw = env?.AUTH_SCRYPT_LOG_N;
  if (raw === undefined || raw === "") return 2 ** LIMITS.DEFAULT_SCRYPT_LOG_N;
  const logN = Number(raw);
  if (!Number.isInteger(logN) || logN < 1 || logN > 20) {
    throw new Error("AUTH_SCRYPT_LOG_N invalid");
  }
  return 2 ** logN;
}

export async function hashPassword(
  env: Pick<Env, "PASSWORD_PEPPER" | "AUTH_SCRYPT_LOG_N">,
  pw: string,
): Promise<PasswordRecord> {
  const peppered = await pepperHmac(env.PASSWORD_PEPPER, normalizePassword(pw));
  const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  const n = getScryptN(env);
  const derived = await scryptAsync(peppered, salt, { N: n, r: SCRYPT_R, p: SCRYPT_P, dkLen: SCRYPT_DK_LEN });
  return { algo: "scrypt", n, r: SCRYPT_R, p: SCRYPT_P, salt: hex(salt), hash: hex(derived) };
}

export async function verifyPassword(
  env: Pick<Env, "PASSWORD_PEPPER" | "AUTH_SCRYPT_LOG_N">,
  pw: string,
  stored: PasswordRecord,
): Promise<boolean> {
  const peppered = await pepperHmac(env.PASSWORD_PEPPER, normalizePassword(pw));
  if (
    !stored ||
    stored.algo !== "scrypt" ||
    !Number.isInteger(stored.n) ||
    stored.n < 2 ||
    stored.n > 2 ** 20 ||
    (stored.n & (stored.n - 1)) !== 0 ||
    stored.r !== SCRYPT_R ||
    stored.p !== SCRYPT_P
  ) {
    return false;
  }
  let salt: Uint8Array;
  let expected: Uint8Array;
  try {
    salt = fromHex(stored.salt);
    expected = fromHex(stored.hash);
  } catch {
    return false;
  }
  if (salt.length !== SALT_BYTES || expected.length !== SCRYPT_DK_LEN) return false;
  const derived = await scryptAsync(peppered, salt, { N: stored.n, r: stored.r, p: stored.p, dkLen: SCRYPT_DK_LEN });
  return constantTimeEqual(derived, expected);
}

/** Equalizes timing on unknown emails and passwordless (Google-only) accounts. */
export async function dummyVerifyPassword(
  env: Pick<Env, "PASSWORD_PEPPER" | "AUTH_SCRYPT_LOG_N">,
  pw = "dummy-password",
): Promise<void> {
  const peppered = await pepperHmac(env.PASSWORD_PEPPER, normalizePassword(pw));
  const n = getScryptN(env);
  const derived = await scryptAsync(peppered, DUMMY_SALT, { N: n, r: SCRYPT_R, p: SCRYPT_P, dkLen: SCRYPT_DK_LEN });
  constantTimeEqual(derived, DUMMY_HASH);
}

export function needsRehash(stored: PasswordRecord, env?: Pick<Env, "AUTH_SCRYPT_LOG_N">): boolean {
  const targetN = getScryptN(env);
  return stored.algo !== "scrypt" || stored.n !== targetN || stored.r !== SCRYPT_R || stored.p !== SCRYPT_P;
}

/**
 * Checks Have I Been Pwned k-anonymity range API (`Add-Padding: true`, 3 s timeout).
 * Returns breach count (> 0 when pwned), or 0 when not found or if the lookup fails.
 */
export async function pwnedCount(password: string): Promise<number> {
  const pw = normalizePassword(password);
  const sha1 = hex(await crypto.subtle.digest("SHA-1", enc.encode(pw))).toUpperCase();
  const prefix = sha1.slice(0, 5);
  const suffix = sha1.slice(5);
  try {
    const r = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
      headers: { "Add-Padding": "true" },
      signal: AbortSignal.timeout(LIMITS.HIBP_TIMEOUT_MS),
    });
    if (!r.ok) return 0;
    const text = await r.text();
    for (const line of text.split(/\r?\n/)) {
      const colon = line.indexOf(":");
      if (colon !== 35) continue;
      if (line.slice(0, 35).toUpperCase() === suffix) {
        const count = Number(line.slice(36).trim());
        return Number.isFinite(count) && count > 0 ? count : 0;
      }
    }
    return 0;
  } catch {
    return 0;
  }
}

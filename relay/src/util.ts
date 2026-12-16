const enc = new TextEncoder();

export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export const ZERO_ID = "00000000-0000-0000-0000-000000000000";

export function hex(buf: ArrayBuffer | Uint8Array): string {
  const b = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

export function fromHex(s: string): Uint8Array {
  if (s.length % 2 || /[^0-9a-f]/i.test(s)) throw new Error("bad hex");
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
  return out;
}

export async function sha256Hex(data: string | Uint8Array): Promise<string> {
  return hex(await crypto.subtle.digest("SHA-256", typeof data === "string" ? enc.encode(data) : data));
}

export function b64url(data: Uint8Array | string): string {
  const b = typeof data === "string" ? enc.encode(data) : data;
  let s = "";
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromB64url(s: string): Uint8Array {
  if (/[^A-Za-z0-9_-]/.test(s)) throw new Error("bad base64url");
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Device uuid string <-> the 16 raw bytes used on the wire (hex digits in string order). */
export function idToBytes(id: string): Uint8Array {
  return fromHex(id.replace(/-/g, ""));
}
export function bytesToId(b: Uint8Array): string {
  const h = hex(b);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

export function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store", ...headers },
  });
}

export function err(status: number, error: string, message = error, headers: Record<string, string> = {}): Response {
  return json({ error, message }, status, headers);
}

export function csv(v: string | undefined): string[] {
  return (v ?? "").split(",").map((s) => s.trim()).filter(Boolean);
}

/** Allowed padded lengths of the sealed plaintext: powers of two from 512 B to 1 MiB, then whole MiB. */
export function isBucket(n: number): boolean {
  if (!Number.isSafeInteger(n) || n < PAD_MIN) return false;
  if (n <= MIB) return (n & (n - 1)) === 0;
  return n % MIB === 0;
}
export const PAD_MIN = 512;
const MIB = 1024 * 1024;

export function monthKey(now = Date.now()): string {
  return "usage:" + new Date(now).toISOString().slice(0, 7);
}

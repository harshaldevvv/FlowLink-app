// Reference client crypto for the relay (PROTOCOL.md "Remote / relay"), used by the tests.
// Clients may port this: key derivation, FLK1 frame, padding + sealing, signed acks.
const enc = new TextEncoder();
const MIB = 1024 * 1024;

export interface Keys {
  encKey: CryptoKey; // AES-CTR, FLK1 payload
  macKey: CryptoKey; // HMAC-SHA256
  sealKey: CryptoKey; // AES-CTR, relay envelope
  groupSecretHex: string;
}

const hex = (b: ArrayBuffer | Uint8Array) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");

async function hmac(key: CryptoKey, data: string | Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, typeof data === "string" ? enc.encode(data) : data));
}

export async function deriveKeys(syncKey: string): Promise<Keys> {
  const norm = syncKey.replace(/[^A-Za-z0-9]/g, "").toUpperCase();
  const base = await crypto.subtle.importKey("raw", enc.encode(norm), "PBKDF2", false, ["deriveBits"]);
  const bits = new Uint8Array(await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: enc.encode("flowlink.v1.salt"), iterations: 100000 }, base, 512));
  const encKey = await crypto.subtle.importKey("raw", bits.slice(0, 32), "AES-CTR", false, ["encrypt", "decrypt"]);
  const macKey = await crypto.subtle.importKey("raw", bits.slice(32), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
  const groupSecret = await hmac(macKey, "flowlink.relay.v1.group");
  const sealRaw = await hmac(macKey, "flowlink.relay.v1.seal");
  const sealKey = await crypto.subtle.importKey("raw", sealRaw, "AES-CTR", false, ["encrypt", "decrypt"]);
  return { encKey, macKey, sealKey, groupSecretHex: hex(groupSecret) };
}

const ctr = (key: CryptoKey, iv: Uint8Array, data: Uint8Array, op: "encrypt" | "decrypt") =>
  crypto.subtle[op]({ name: "AES-CTR", counter: iv, length: 128 }, key, data).then((b) => new Uint8Array(b));

/** FLK1 frame exactly as on TCP 47821 (without the ack byte). */
export async function buildFlk1(k: Keys, header: Record<string, unknown>, plaintext: Uint8Array): Promise<Uint8Array> {
  const iv = crypto.getRandomValues(new Uint8Array(16));
  const h = enc.encode(JSON.stringify({ ...header, iv: hex(iv), size: plaintext.length }));
  const ct = await ctr(k.encKey, iv, plaintext, "encrypt");
  const mac = await hmac(k.macKey, concat(h, ct));
  const len = new Uint8Array(4);
  new DataView(len.buffer).setInt32(0, h.length);
  return concat(enc.encode("FLK1"), len, h, ct, mac);
}

export async function parseFlk1(k: Keys, inner: Uint8Array): Promise<{ header: any; plaintext: Uint8Array }> {
  if (new TextDecoder().decode(inner.subarray(0, 4)) !== "FLK1") throw new Error("not FLK1");
  const hl = new DataView(inner.buffer, inner.byteOffset).getInt32(4);
  const h = inner.subarray(8, 8 + hl);
  const header = JSON.parse(new TextDecoder().decode(h));
  const ct = inner.subarray(8 + hl, 8 + hl + header.size);
  const mac = inner.subarray(8 + hl + header.size, 8 + hl + header.size + 32); // bytes after this = padding
  if (!(await crypto.subtle.verify("HMAC", k.macKey, mac, concat(h, ct)))) throw new Error("bad MAC");
  const iv = Uint8Array.from(header.iv.match(/../g), (x: string) => parseInt(x, 16));
  return { header, plaintext: await ctr(k.encKey, iv, ct, "decrypt") };
}

/** Bucket: next power of two >= 512 up to 1 MiB, then next whole MiB. */
export function bucket(n: number): number {
  if (n <= 512) return 512;
  if (n <= MIB) return 2 ** Math.ceil(Math.log2(n));
  return Math.ceil(n / MIB) * MIB;
}

/** sealed = iv || AES-256-CTR(sealKey, iv, inner || zero padding up to bucket(len)). */
export async function seal(k: Keys, inner: Uint8Array): Promise<Uint8Array> {
  const padded = new Uint8Array(bucket(inner.length));
  padded.set(inner);
  const iv = crypto.getRandomValues(new Uint8Array(16));
  return concat(iv, await ctr(k.sealKey, iv, padded, "encrypt"));
}

export async function unseal(k: Keys, sealed: Uint8Array): Promise<Uint8Array> {
  return ctr(k.sealKey, sealed.subarray(0, 16), sealed.subarray(16), "decrypt");
}

/** Signed ack inner JSON. */
export async function buildAck(k: Keys, iv: string, ok: boolean): Promise<Uint8Array> {
  const sig = hex(await hmac(k.macKey, `ack|${iv}|${ok ? 1 : 0}`));
  return enc.encode(JSON.stringify({ kind: "ack", iv, ok, sig }));
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

export function contains(hay: Uint8Array, needle: string): boolean {
  const n = enc.encode(needle);
  outer: for (let i = 0; i + n.length <= hay.length; i++) {
    for (let j = 0; j < n.length; j++) if (hay[i + j] !== n[j]) continue outer;
    return true;
  }
  return false;
}

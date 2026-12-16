import { env, exports } from "cloudflare:workers";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { LIMITS } from "../src/config";
import { fromB64url } from "../src/util";
import { disabledKeys, installFakes, newIp, upstream } from "./helpers";

beforeEach(() => {
  installFakes();
  upstream.dodoDown = false;
});

const device = (n: number) => n.toString(16).padStart(64, "0");
let seq = 0;
const newKey = (prefix = "LIFE") => `${prefix}-receipt-${++seq}`;

async function post(path: string, body: unknown): Promise<{ status: number; body: any }> {
  const r = await exports.default.fetch(
    new Request("https://relay.test" + path, {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": newIp() },
      body: JSON.stringify(body),
    }),
  );
  return { status: r.status, body: await r.json() };
}
const activate = (key: string, dev: string) => post("/v1/license/activate", { kind: "dodo", key, device: dev });
const release = (key: string, dev: string) => post("/v1/license/release", { kind: "dodo", key, device: dev });

describe("license receipts", () => {
  it("signs a receipt bound to the device", async () => {
    const r = await activate(newKey(), device(1));
    expect(r.status).toBe(200);
    const [body, sig] = r.body.receipt.split(".");
    const pub = await crypto.subtle.importKey(
      "jwk",
      { kty: "RSA", n: (env as any).TEST_LICENSE_PUBKEY, e: "AQAB" },
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"],
    );
    expect(await crypto.subtle.verify("RSASSA-PKCS1-v1_5", pub, fromB64url(sig), new TextEncoder().encode(body))).toBe(true);
    const p = JSON.parse(new TextDecoder().decode(fromB64url(body)));
    expect(p).toMatchObject({ v: 1, plan: "lifetime", dev: device(1) });
    expect(p.exp - p.iat).toBe(LIMITS.RECEIPT_TTL_MS);
  });

  it("stops at the device limit, and a removed device frees a slot", async () => {
    const key = newKey();
    for (let i = 0; i < LIMITS.MAX_LICENSE_DEVICES; i++) expect((await activate(key, device(i))).status).toBe(200);
    const over = await activate(key, device(99));
    expect([over.status, over.body.error]).toEqual([409, "device_limit"]);
    expect((await activate(key, device(0))).status).toBe(200); // a known device renews
    expect((await release(key, device(0))).status).toBe(200);
    expect((await activate(key, device(99))).status).toBe(200);
  });

  it("refuses a disabled key, also after it worked", async () => {
    const key = newKey();
    expect((await activate(key, device(1))).status).toBe(200);
    disabledKeys.add(key);
    const r = await activate(key, device(1));
    expect([r.status, r.body.error]).toEqual([403, "license_invalid"]);
  });

  it("keeps local sync after a yearly plan ends, but not a monthly or a refunded one", async () => {
    const [yearly, monthly, refunded] = [newKey("YEARLY"), newKey("REMOTE"), newKey("YEARLY")];
    for (const k of [yearly, monthly, refunded]) expect((await activate(k, device(1))).body.plan).toBe("remote");

    disabledKeys.add(refunded); // dies inside the refund window
    expect((await activate(refunded, device(1))).status).toBe(403);

    const later = Date.now() + LIMITS.TRIAL_MS + LIMITS.REFUND_WINDOW_MS + 60_000;
    const clock = vi.spyOn(Date, "now").mockReturnValue(later);
    try {
      expect((await activate(yearly, device(1))).status).toBe(200); // still paid for
      disabledKeys.add(yearly);
      disabledKeys.add(monthly);
      const kept = await activate(yearly, device(1));
      expect([kept.status, kept.body.plan]).toEqual([200, "lifetime"]);
      expect((await activate(monthly, device(1))).status).toBe(403);
    } finally {
      clock.mockRestore();
    }
  });

  it("gives a cancelled yearly trial nothing, however late it is checked", async () => {
    const key = newKey("YEARLY");
    const first = await activate(key, device(1));
    const p = JSON.parse(new TextDecoder().decode(fromB64url(first.body.receipt.split(".")[0])));
    expect(p.exp - p.iat).toBeLessThanOrEqual(LIMITS.TRIAL_MS + 24 * 60 * 60 * 1000 + 1000);

    disabledKeys.add(key);
    const clock = vi.spyOn(Date, "now").mockReturnValue(Date.now() + 90 * 24 * 60 * 60 * 1000);
    try {
      expect((await activate(key, device(1))).status).toBe(403);
    } finally {
      clock.mockRestore();
    }
  });

  it("gives a one-time year pass full receipts, and keeps local sync once the year is over", async () => {
    const key = newKey("PASS");
    const r = await activate(key, device(1));
    expect(r.body.plan).toBe("remote");
    const p = JSON.parse(new TextDecoder().decode(fromB64url(r.body.receipt.split(".")[0])));
    expect(p.exp - p.iat).toBe(LIMITS.RECEIPT_TTL_MS); // no trial cap

    const clock = vi.spyOn(Date, "now").mockReturnValue(Date.now() + LIMITS.TRIAL_MS + LIMITS.REFUND_WINDOW_MS + 60_000);
    try {
      expect((await activate(key, device(1))).status).toBe(200); // past the refund window: paid for
      clock.mockReturnValue(Date.now() + 366 * 24 * 60 * 60 * 1000);
      disabledKeys.add(key); // the year is over
      const kept = await activate(key, device(1));
      expect([kept.status, kept.body.plan]).toEqual([200, "lifetime"]);
    } finally {
      clock.mockRestore();
    }
  });

  it("never calls a license invalid when the store is down", async () => {
    upstream.dodoDown = true;
    expect((await activate(newKey(), device(1))).status).toBe(503);
  });

  it("rejects a malformed device and an anonymous account request", async () => {
    expect((await activate(newKey(), "nope")).status).toBe(400);
    expect((await post("/v1/account/receipt", { device: device(1) })).status).toBe(401);
    expect((await post("/v1/license/release", { device: device(1) })).status).toBe(401);
  });
});

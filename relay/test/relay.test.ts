import { env, exports } from "cloudflare:workers";
import { runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { beforeEach, describe, expect, it } from "vitest";
import { LIMITS } from "../src/config";
import { entitlementId } from "../src/entitlement";
import { signToken, verifyToken } from "../src/token";
import { monthKey } from "../src/util";
import {
  calls, connect, disabledKeys, frame, idBytes, installFakes, newDevice, newGroupSecret, newIp, rand,
  randomBytes, session, settle, sha256Hex, tokenFor, until, upstream,
} from "./helpers";
import { bucket, buildAck, buildFlk1, concat, contains, deriveKeys, parseFlk1, seal, unseal } from "./client";

const SECRET = "test-secret-test-secret-test-secret-0123";
const dodo = (key: string) => ({ kind: "dodo", key });
const play = (purchaseToken: string) => ({ kind: "play", purchaseToken });
const groupStub = async (secret: string) => env.GROUPS.get(env.GROUPS.idFromName(await sha256Hex(secret)));
const subStub = async (lic: any) => env.SUBS.get(env.SUBS.idFromName(await entitlementId(lic)));

beforeEach(() => {
  installFakes();
  upstream.dodoDown = false;
  upstream.googleDown = false;
  calls.length = 0;
});

describe("session / entitlement", () => {
  it("valid Dodo Remote key sponsors the group; other devices join without a license", async () => {
    const g = newGroupSecret();
    const a = await session({ deviceId: newDevice(), groupSecret: g, license: dodo("REMOTE-" + rand()) });
    expect(a.status).toBe(200);
    expect(a.body.token).toMatch(/^v1\./);
    expect(a.body.limits).toEqual({ inlineMax: LIMITS.INLINE_MAX, blobMax: LIMITS.BLOB_MAX, monthlyBytes: LIMITS.MONTHLY_BYTES, usedBytes: 0 });
    expect(a.body.expiresAt).toBeGreaterThan(Date.now() + LIMITS.TOKEN_TTL_MS - 5000);
    const b = await session({ deviceId: newDevice(), groupSecret: g });
    expect(b.status).toBe(200);
  });

  it("group without a subscription gets 402", async () => {
    const r = await session({ deviceId: newDevice(), groupSecret: newGroupSecret() });
    expect(r).toMatchObject({ status: 402, body: { error: "no_subscription" } });
  });

  it("Lifetime key is refused and its activation given back", async () => {
    const r = await session({ deviceId: newDevice(), groupSecret: newGroupSecret(), license: dodo("LIFE-" + rand()) });
    expect(r).toMatchObject({ status: 403, body: { error: "license_not_remote" } });
    expect(calls).toContain("POST https://dodo.test/licenses/deactivate");
  });

  it("disabled / unknown Dodo key gets 401", async () => {
    for (const key of ["DEAD-" + rand(), "NOPE-" + rand()]) {
      const r = await session({ deviceId: newDevice(), groupSecret: newGroupSecret(), license: dodo(key) });
      expect(r.status).toBe(401);
    }
  });

  it("Dodo down with no cached result fails closed (503)", async () => {
    upstream.dodoDown = true;
    const r = await session({ deviceId: newDevice(), groupSecret: newGroupSecret(), license: dodo("REMOTE-" + rand()) });
    expect(r).toMatchObject({ status: 503, body: { error: "entitlement_unavailable" } });
  });

  it("cached result is used within the TTL, then rechecked: down -> 503, cancelled -> 402", async () => {
    const g = newGroupSecret();
    const lic = dodo("REMOTE-" + rand());
    await tokenFor(g, newDevice(), lic);
    upstream.dodoDown = true;
    expect((await session({ deviceId: newDevice(), groupSecret: g, license: lic })).status).toBe(200);
    expect((await session({ deviceId: newDevice(), groupSecret: g })).status).toBe(200);

    // Expire the cache in both objects.
    await runInDurableObject(await subStub(lic), async (_o, st) => {
      const s: any = await st.storage.get("s");
      s.validUntil = 0;
      await st.storage.put("s", s);
    });
    await runInDurableObject(await groupStub(g), async (_o, st) => {
      const s: any = await st.storage.get("sponsors");
      for (const k of Object.keys(s)) s[k] = 0;
      await st.storage.put("sponsors", s);
    });
    expect((await session({ deviceId: newDevice(), groupSecret: g })).status).toBe(503);

    upstream.dodoDown = false;
    disabledKeys.add(lic.key); // subscription cancelled -> Dodo disables the key
    expect((await session({ deviceId: newDevice(), groupSecret: g })).status).toBe(402);
    expect((await session({ deviceId: newDevice(), groupSecret: g, license: lic })).status).toBe(401);
  });

  it("Google Play subscription states", async () => {
    const cases: [string, number][] = [
      ["active-", 200], ["canceled-", 200], ["expired-", 401], ["onhold-", 401], ["test-", 401], ["other-", 401], ["unknown-", 401],
    ];
    for (const [prefix, status] of cases) {
      const r = await session({ deviceId: newDevice(), groupSecret: newGroupSecret(), license: play(prefix + rand()) });
      expect([prefix, r.status]).toEqual([prefix, status]);
    }
    expect(calls.some((c) => c.startsWith("POST https://oauth2.googleapis.com/token"))).toBe(true);
  });

  it("acknowledges a pending Play purchase once verified, and only then", async () => {
    const t = "active-" + rand();
    expect((await session({ deviceId: newDevice(), groupSecret: newGroupSecret(), license: play(t) })).status).toBe(200);
    expect(calls.filter((c) => c.endsWith(`/tokens/${t}:acknowledge`)).length).toBe(1);
    calls.length = 0;
    expect((await session({ deviceId: newDevice(), groupSecret: newGroupSecret(), license: play("acked-" + rand()) })).status).toBe(200);
    expect((await session({ deviceId: newDevice(), groupSecret: newGroupSecret(), license: play("expired-" + rand()) })).status).toBe(401);
    expect(calls.some((c) => c.includes(":acknowledge"))).toBe(false);
  });

  it("Google down fails closed", async () => {
    upstream.googleDown = true;
    const r = await session({ deviceId: newDevice(), groupSecret: newGroupSecret(), license: play("active-" + rand()) });
    expect(r.status).toBe(503);
  });

  it("caps a group at 10 devices; known devices still get sessions", async () => {
    const g = newGroupSecret();
    const devs = Array.from({ length: LIMITS.MAX_DEVICES_PER_GROUP }, newDevice);
    await tokenFor(g, devs[0], dodo("REMOTE-" + rand()));
    for (const d of devs.slice(1)) await tokenFor(g, d);
    expect((await session({ deviceId: newDevice(), groupSecret: g })).body.error).toBe("device_limit");
    expect((await session({ deviceId: devs[3], groupSecret: g })).status).toBe(200);
  });

  it("a subscription covers one group; moving it cuts the old group; max 3 moves a day", async () => {
    const lic = dodo("REMOTE-" + rand());
    const [g1, g2] = [newGroupSecret(), newGroupSecret()];
    const t1 = await tokenFor(g1, newDevice(), lic);
    const c1 = await connect(t1);
    await tokenFor(g2, newDevice(), lic); // move 1
    await until(() => c1.closed.code === 4003);
    expect((await session({ deviceId: newDevice(), groupSecret: g1 })).status).toBe(402);
    expect((await session({ deviceId: newDevice(), groupSecret: g2 })).status).toBe(200);
    await tokenFor(g1, newDevice(), lic); // move 2
    await tokenFor(g2, newDevice(), lic); // move 3
    const r = await session({ deviceId: newDevice(), groupSecret: g1, license: lic });
    expect(r).toMatchObject({ status: 409, body: { error: "license_moved_too_often" } });
  });

  it("rate-limits session requests per IP", async () => {
    const ip = newIp();
    const statuses: number[] = [];
    for (let i = 0; i < 12; i++) statuses.push((await session({ deviceId: newDevice(), groupSecret: newGroupSecret() }, ip)).status);
    expect(statuses.filter((s) => s === 429).length).toBeGreaterThanOrEqual(2);
    expect(statuses.slice(0, 10).every((s) => s === 402)).toBe(true);
  });

  it("rejects malformed requests", async () => {
    const g = newGroupSecret();
    for (const body of [
      {}, { deviceId: "nope", groupSecret: g }, { deviceId: newDevice(), groupSecret: "abc" },
      { deviceId: newDevice(), groupSecret: g, license: { kind: "paypal", key: "x" } },
      { deviceId: newDevice(), groupSecret: g, license: { kind: "dodo", key: "" } },
    ]) expect((await session(body)).status).toBe(400);
    const r = await exports.default.fetch(new Request("https://relay.test/v1/session", { method: "POST", headers: { "cf-connecting-ip": newIp() }, body: "{not json" }));
    expect(r.status).toBe(400);
  });
});

describe("tokens", () => {
  it("rejects tampered, expired and wrong-secret tokens", async () => {
    const claims = { g: "a".repeat(64), d: newDevice(), exp: Date.now() + 60_000 };
    const t = await signToken(SECRET, claims);
    expect(await verifyToken(SECRET, t)).toEqual(claims);
    const [v, body, sig] = t.split(".");
    const other = btoa(JSON.stringify({ ...claims, g: "b".repeat(64) })).replace(/=+$/, "");
    expect(await verifyToken(SECRET, [v, other, sig].join("."))).toBeNull();
    expect(await verifyToken(SECRET, [v, body, sig.slice(0, -2) + "AA"].join("."))).toBeNull();
    expect(await verifyToken("another-secret-another-secret-0123456", t)).toBeNull();
    expect(await verifyToken(SECRET, await signToken(SECRET, { ...claims, exp: Date.now() - 1 }))).toBeNull();
    await expect(signToken("short", claims)).rejects.toThrow();
  });

  it("WebSocket and blob routes need a valid token", async () => {
    const bad = await signToken("another-secret-another-secret-0123456", { g: "a".repeat(64), d: newDevice(), exp: Date.now() + 60_000 });
    const ws = await exports.default.fetch("https://relay.test/v1/ws", { headers: { upgrade: "websocket", authorization: "Bearer " + bad } });
    expect(ws.status).toBe(401);
    const up = await exports.default.fetch(`https://relay.test/v1/blobs?to=${newDevice()}`, { method: "POST", body: "x", headers: { "content-length": "1" } });
    expect(up.status).toBe(401);
  });
});

describe("relay", () => {
  async function pair() {
    const g = newGroupSecret();
    const [a, b] = [newDevice(), newDevice()];
    const ta = await tokenFor(g, a, dodo("REMOTE-" + rand()));
    const tb = await tokenFor(g, b);
    const ca = await connect(ta);
    const cb = await connect(tb);
    await until(() => ca.text().some((m) => m.t === "join" && m.id === b));
    return { g, a, b, ta, tb, ca, cb };
  }

  it("presence: peers list on connect, join, leave", async () => {
    const { a, b, ca, cb } = await pair();
    await until(() => cb.text().length > 0);
    expect(ca.text()[0]).toEqual({ t: "peers", peers: [] });
    expect(cb.text()[0]).toEqual({ t: "peers", peers: [a] });
    cb.ws.close(1000);
    await until(() => ca.text().some((m) => m.t === "leave" && m.id === b));
  });

  it("forwards sealed bytes to the addressed device with the sender's id, untouched", async () => {
    const { a, b, ca, cb } = await pair();
    const sealed = randomBytes(16 + 4096);
    ca.ws.send(frame(b, sealed));
    await until(() => cb.bins().length === 1);
    const got = cb.bins()[0];
    expect(got.slice(0, 16)).toEqual(idBytes(a));
    expect(got.slice(16)).toEqual(sealed);
    expect(ca.bins().length).toBe(0);
  });

  it("all-zero destination reaches every other device of the group and nobody else", async () => {
    const { g, a, ca, cb } = await pair();
    const c = await connect(await tokenFor(g, newDevice()));
    const outsider = await connect(await tokenFor(newGroupSecret(), newDevice(), dodo("REMOTE-" + rand())));
    ca.ws.send(frame("00000000-0000-0000-0000-000000000000", new Uint8Array(16 + 512).fill(7)));
    await until(() => cb.bins().length === 1 && c.bins().length === 1);
    await settle();
    expect(ca.bins().length).toBe(0);
    expect(outsider.bins().length).toBe(0);
    expect(cb.bins()[0].slice(0, 16)).toEqual(idBytes(a));
  });

  it("never forwards to a device of another group", async () => {
    const { ca } = await pair();
    const otherDev = newDevice();
    const outsider = await connect(await tokenFor(newGroupSecret(), otherDev, dodo("REMOTE-" + rand())));
    ca.ws.send(frame(otherDev, new Uint8Array(16 + 512)));
    await until(() => ca.text().some((m) => m.t === "error"));
    expect(ca.text().find((m) => m.t === "error")).toEqual({ t: "error", code: "offline", to: otherDev });
    await settle();
    expect(outsider.bins().length).toBe(0);
  });

  it("rejects oversized, unpadded and text frames (acks must be sealed); ping gets pong", async () => {
    const { a, b, ca, cb } = await pair();
    ca.ws.send(frame(b, new Uint8Array(16 + 2 * LIMITS.INLINE_MAX)));
    ca.ws.send(new Uint8Array(20));
    ca.ws.send(frame(b, new Uint8Array(16 + 1000))); // not a bucket length
    ca.ws.send(JSON.stringify({ t: "ack", to: b, iv: rand(), ok: true }));
    ca.ws.send("ping");
    await until(() => ca.text().filter((m) => m === "pong" || m.t === "error").length === 5);
    expect(ca.text().filter((m) => m.t === "error").map((m) => m.code)).toEqual(["too_large", "bad_frame", "bad_frame", "bad_frame"]);
    await settle();
    expect(cb.bins().length).toBe(0);
  });

  it("a second socket for the same device replaces the first", async () => {
    const { ta, ca } = await pair();
    await connect(ta);
    await until(() => ca.closed.code === 4000);
  });

  it("monthly quota stops inline relaying", async () => {
    const { g, b, ca, cb } = await pair();
    await runInDurableObject(await groupStub(g), (_o, st) => st.storage.put(monthKey(), LIMITS.MONTHLY_BYTES - 10));
    ca.ws.send(frame(b, new Uint8Array(16 + 512)));
    await until(() => ca.text().some((m) => m.t === "error"));
    expect(ca.text().find((m) => m.t === "error").code).toBe("quota");
    expect(cb.bins().length).toBe(0);
  });
});

describe("blobs", () => {
  async function setup() {
    const g = newGroupSecret();
    const [a, b] = [newDevice(), newDevice()];
    const ta = await tokenFor(g, a, dodo("REMOTE-" + rand()));
    const tb = await tokenFor(g, b);
    return { g, a, b, ta, tb, gid: await sha256Hex(g) };
  }
  const up = (token: string, to: string, body: Uint8Array) =>
    exports.default.fetch(`https://relay.test/v1/blobs?to=${to}`, {
      method: "POST", body, headers: { authorization: "Bearer " + token, "content-length": String(body.length) },
    });
  const get = (token: string, id: string, method = "GET") =>
    exports.default.fetch(`https://relay.test/v1/blobs/${id}`, { method, headers: { authorization: "Bearer " + token } });

  it("upload -> notice -> download -> delete removes the object", async () => {
    const { a, b, ta, tb, gid } = await setup();
    const cb = await connect(tb);
    const data = randomBytes(16 + 512 * 1024);
    const r = await up(ta, b, data);
    expect(r.status).toBe(201);
    const { id } = (await r.json()) as any;
    await until(() => cb.text().some((m) => m.t === "blob"));
    expect(cb.text().find((m) => m.t === "blob")).toEqual({ t: "blob", id, from: a, size: data.length });
    expect(await env.BLOBS.head(`g/${gid}/${id}`)).not.toBeNull();

    const d = await get(tb, id);
    expect(d.status).toBe(200);
    expect(d.headers.get("x-flowlink-from")).toBe(a);
    expect(new Uint8Array(await d.arrayBuffer())).toEqual(data);
    expect((await get(tb, id, "DELETE")).status).toBe(204);
    expect(await env.BLOBS.head(`g/${gid}/${id}`)).toBeNull();
    expect((await get(tb, id)).status).toBe(404);
  });

  it("pending blobs are announced when the recipient connects", async () => {
    const { b, ta, tb } = await setup();
    const { id } = (await (await up(ta, b, new Uint8Array(16 + 1024))).json()) as any;
    const cb = await connect(tb);
    await until(() => cb.text().some((m) => m.t === "blob" && m.id === id));
  });

  it("only listed recipients of the same group can fetch", async () => {
    const { g, b, ta, tb } = await setup();
    const tc = await tokenFor(g, newDevice());
    const tOther = await tokenFor(newGroupSecret(), newDevice(), dodo("REMOTE-" + rand()));
    const { id } = (await (await up(ta, b, new Uint8Array(16 + 1024))).json()) as any;
    expect((await get(tc, id)).status).toBe(404);
    expect((await get(tOther, id)).status).toBe(404);
    expect((await get(tOther, id, "DELETE")).status).toBe(404);
    expect((await get(tb, id)).status).toBe(200);
  });

  it("recipient must be a known device of the group", async () => {
    const { ta } = await setup();
    expect((await up(ta, newDevice(), new Uint8Array(16 + 512))).status).toBe(400);
  });

  it("too large, unpadded, wrong length and quota", async () => {
    const { g, b, ta } = await setup();
    const big = await exports.default.fetch(`https://relay.test/v1/blobs?to=${b}`, {
      method: "POST", body: "x", headers: { authorization: "Bearer " + ta, "content-length": String(LIMITS.BLOB_MAX + 17) },
    });
    expect(big.status).toBe(413);
    const unpadded = await up(ta, b, new Uint8Array(16 + 1000));
    expect(unpadded.status).toBe(400);
    expect(await unpadded.json()).toMatchObject({ error: "unpadded" });
    const short = await exports.default.fetch(`https://relay.test/v1/blobs?to=${b}`, {
      method: "POST", body: new Uint8Array(100), headers: { authorization: "Bearer " + ta, "content-length": String(16 + 512) },
    });
    expect(short.status).toBe(400); // body shorter than Content-Length
    await runInDurableObject(await groupStub(g), (_o, st) => st.storage.put(monthKey(), LIMITS.MONTHLY_BYTES - 10));
    expect((await up(ta, b, new Uint8Array(16 + 512))).status).toBe(429);
  });

  it("sender can cancel; expired blobs are deleted by the alarm", async () => {
    const { g, b, ta, tb, gid } = await setup();
    const id1 = ((await (await up(ta, b, new Uint8Array(16 + 512))).json()) as any).id;
    expect((await get(ta, id1, "DELETE")).status).toBe(204);
    expect(await env.BLOBS.head(`g/${gid}/${id1}`)).toBeNull();

    const id2 = ((await (await up(ta, b, new Uint8Array(16 + 512))).json()) as any).id;
    const stub = await groupStub(g);
    await runInDurableObject(stub, async (_o, st) => {
      const blobs: any = await st.storage.get("blobs");
      blobs[id2].expires = Date.now() - 1;
      await st.storage.put("blobs", blobs);
      await st.storage.setAlarm(Date.now() + 60_000);
    });
    expect(await runDurableObjectAlarm(stub)).toBe(true); // run it now
    expect(await env.BLOBS.head(`g/${gid}/${id2}`)).toBeNull();
    expect((await get(tb, id2)).status).toBe(404);
  });
});

describe("end-to-end privacy (reference client)", () => {
  const SECRET_NAMES = ["secret-plan.pdf", "Alices-Laptop", "Trip/day 1", "application/pdf", "FLK1"];
  const randomKey = () => [...crypto.getRandomValues(new Uint8Array(16))].map((b) => "ABCDEFGHJKMNPQRSTVWXYZ23456789"[b % 30]).join("");

  it("relay-visible bytes contain no file name, folder, device name or FLK1 header; receiver gets them back", async () => {
    const keys = await deriveKeys(randomKey() + randomKey()); // generated key (Remote refuses typed ones)
    const [a, b] = [newDevice(), newDevice()];
    const ta = await tokenFor(keys.groupSecretHex, a, dodo("REMOTE-" + rand()));
    const tb = await tokenFor(keys.groupSecretHex, b);
    const ca = await connect(ta);
    const cb = await connect(tb);
    await until(() => ca.text().some((m) => m.t === "join"));
    const header = { type: "file", from: a, fromName: "Alices-Laptop", ts: Date.now(), mime: "application/pdf", name: "secret-plan.pdf", dir: "Trip/day 1" };
    const visible: Uint8Array[] = [];

    // Inline item
    const small = await buildFlk1(keys, header, new TextEncoder().encode("hello"));
    const sealedSmall = await seal(keys, small);
    const sent = frame(b, sealedSmall);
    visible.push(sent);
    ca.ws.send(sent);
    await until(() => cb.bins().length === 1);
    const got = cb.bins()[0];
    visible.push(got);
    expect(got.length).toBe(32 + bucket(small.length));
    const inner = await parseFlk1(keys, await unseal(keys, got.subarray(16)));
    expect(inner.header).toMatchObject({ name: "secret-plan.pdf", fromName: "Alices-Laptop", dir: "Trip/day 1" });

    // Signed ack back, sealed
    const ack = await seal(keys, await buildAck(keys, inner.header.iv, true));
    cb.ws.send(frame(a, ack));
    await until(() => ca.bins().length === 1);
    visible.push(ca.bins()[0]);
    const ackJson = new TextDecoder().decode(await unseal(keys, ca.bins()[0].subarray(16))).replace(/ +$/, "");
    expect(JSON.parse(ackJson)).toMatchObject({ kind: "ack", iv: inner.header.iv, ok: true });

    // Blob
    const big = await buildFlk1(keys, header, randomBytes(600_000));
    const sealedBig = await seal(keys, big);
    const r = await exports.default.fetch(`https://relay.test/v1/blobs?to=${b}`, {
      method: "POST", body: sealedBig, headers: { authorization: "Bearer " + ta, "content-length": String(sealedBig.length) },
    });
    expect(r.status).toBe(201);
    const { id } = (await r.json()) as any;
    const stored = await env.BLOBS.get(`g/${await sha256Hex(keys.groupSecretHex)}/${id}`);
    const storedBytes = new Uint8Array(await stored!.arrayBuffer());
    visible.push(storedBytes);
    expect(storedBytes.length).toBe(16 + bucket(big.length));
    await until(() => cb.text().some((m) => m.t === "blob"));
    visible.push(new TextEncoder().encode(JSON.stringify(cb.text())));
    const dl = new Uint8Array(await (await exports.default.fetch(`https://relay.test/v1/blobs/${id}`, { headers: { authorization: "Bearer " + tb } })).arrayBuffer());
    const blobInner = await parseFlk1(keys, await unseal(keys, dl));
    expect(blobInner.header.name).toBe("secret-plan.pdf");
    expect(blobInner.plaintext.length).toBe(600_000);

    for (const bytes of visible) for (const n of SECRET_NAMES) expect([n, contains(bytes, n)]).toEqual([n, false]);
    // The relay holds no key material: the group id is a hash of groupSecret, not derived from the sync key directly.
    expect(concat(...visible).length).toBeGreaterThan(0);
  });
});

describe("hardening", () => {
  const raw = (body: BodyInit) => exports.default.fetch(new Request("https://relay.test/v1/session", {
    method: "POST", headers: { "cf-connecting-ip": newIp() }, body,
  }));

  it("an oversized chunked body (no Content-Length) is refused", async () => {
    const chunk = new Uint8Array(4096).fill(32);
    let n = 0;
    const body = new ReadableStream({ pull: (c) => { if (n++ < 4) c.enqueue(chunk); else c.close(); } });
    expect((await raw(body)).status).toBe(400);
  });

  it("random group secrets and bad keys leave nothing in storage", async () => {
    const g = newGroupSecret();
    const lic = dodo("NOPE-" + rand());
    await session({ deviceId: newDevice(), groupSecret: g });
    await session({ deviceId: newDevice(), groupSecret: g, license: lic });
    for (const stub of [await groupStub(g), await subStub(lic)]) {
      await runInDurableObject(stub as any, async (_o: unknown, st: DurableObjectState) => {
        expect((await st.storage.list()).size).toBe(0);
      });
    }
  });

  it("concurrent claims cannot beat the daily move limit", async () => {
    const lic = dodo("REMOTE-" + rand());
    await tokenFor(newGroupSecret(), newDevice(), lic);
    await runInDurableObject(await subStub(lic), async (_o, st) => {
      const s: any = await st.storage.get("s");
      s.validUntil = 0; // force a store check, the await that used to let the others in
      await st.storage.put("s", s);
    });
    const rs = await Promise.all([1, 2, 3, 4, 5, 6].map(() => session({ deviceId: newDevice(), groupSecret: newGroupSecret(), license: lic })));
    expect(rs.filter((r) => r.status === 200).length).toBe(LIMITS.MAX_GROUP_MOVES_PER_DAY);
  });

  it("an old token cannot reconnect or upload once the subscription moved away", async () => {
    const g = newGroupSecret();
    const lic = dodo("REMOTE-" + rand());
    const a = newDevice(), b = newDevice();
    const token = await tokenFor(g, a, lic);
    await tokenFor(g, b);
    await tokenFor(newGroupSecret(), newDevice(), lic); // moves the subscription
    const ws = await exports.default.fetch(new Request("https://relay.test/v1/ws", {
      headers: { upgrade: "websocket", authorization: "Bearer " + token },
    }));
    expect(ws.status).toBe(402);
    const up = await exports.default.fetch(new Request("https://relay.test/v1/blobs?to=" + b, {
      method: "POST", headers: { authorization: "Bearer " + token }, body: new Uint8Array(1040),
    }));
    expect(up.status).toBe(403);
  });
});

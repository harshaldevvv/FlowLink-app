// One Durable Object per sync group (name = groupId = hex(SHA256(groupSecret))).
// Knows: which subscriptions sponsor the group, its devices, this month's usage, pending blobs and the live
// sockets. Forwards sealed bytes between devices of this group only; it cannot read them.
import { DurableObject } from "cloudflare:workers";
import { LIMITS } from "./config";
import type { Env } from "./env";
import { bytesToId, idToBytes, isBucket, monthKey, UUID_RE, ZERO_ID } from "./util";

interface Blob {
  from: string;
  to: string[];
  size: number;
  expires: number;
  committed: boolean;
  month?: string; // usage counter the bytes were charged to
}

interface Attachment {
  d: string; // deviceId
  exp: number; // token expiry
}

export type AdmitResult =
  | { ok: true; usedBytes: number }
  | { ok: false; error: "no_subscription" | "entitlement_unavailable" | "device_limit" };

export type ReserveResult =
  | { ok: true; id: string; key: string }
  | { ok: false; status: number; error: string };

const IV_LEN = 16;
const ID_LEN = 16;

export class Group extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    // Keep-alive answered without waking the object (no duration charge).
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  // ------------------------------------------------------------ sponsorship + devices

  async addSponsor(gid: string, entId: string, validUntil: number): Promise<void> {
    await this.ctx.storage.put("gid", gid);
    const s = (await this.ctx.storage.get<Record<string, number>>("sponsors")) ?? {};
    s[entId] = validUntil;
    await this.ctx.storage.put("sponsors", s);
  }

  /** The subscription moved to another group. If nothing else sponsors this group, cut live sockets. */
  async dropSponsor(entId: string): Promise<void> {
    const s = (await this.ctx.storage.get<Record<string, number>>("sponsors")) ?? {};
    delete s[entId];
    await this.ctx.storage.put("sponsors", s);
    const now = Date.now();
    if (!Object.values(s).some((v) => v > now)) {
      for (const ws of this.ctx.getWebSockets()) ws.close(4003, "subscription moved or ended");
    }
  }

  /** Is the group entitled right now? Re-asks the subscriptions whose cached verdict expired. */
  private async entitled(gid: string, now: number): Promise<"yes" | "no" | "unavailable"> {
    const s = (await this.ctx.storage.get<Record<string, number>>("sponsors")) ?? {};
    if (Object.values(s).some((v) => v > now)) return "yes";
    let unavailable = false, yes = false;
    for (const entId of Object.keys(s)) {
      const r = await this.env.SUBS.get(this.env.SUBS.idFromName(entId)).refresh(gid);
      if (r.status === "valid") { s[entId] = r.validUntil; yes = true; }
      else if (r.status === "invalid") delete s[entId];
      else unavailable = true;
    }
    if (Object.keys(s).length || yes) await this.ctx.storage.put("sponsors", s);
    else await this.ctx.storage.delete("sponsors");
    return yes ? "yes" : unavailable ? "unavailable" : "no";
  }

  async admit(gid: string, deviceId: string): Promise<AdmitResult> {
    const now = Date.now();
    const e = await this.entitled(gid, now);
    if (e === "no") return { ok: false, error: "no_subscription" };
    if (e === "unavailable") return { ok: false, error: "entitlement_unavailable" };
    await this.ctx.storage.put("gid", gid); // only for sponsored groups: random secrets leave nothing behind
    const devices = (await this.ctx.storage.get<Record<string, number>>("devices")) ?? {};
    for (const [d, seen] of Object.entries(devices)) if (seen < now - LIMITS.DEVICE_FORGET_MS) delete devices[d];
    if (!(deviceId in devices) && Object.keys(devices).length >= LIMITS.MAX_DEVICES_PER_GROUP) {
      return { ok: false, error: "device_limit" };
    }
    devices[deviceId] = now;
    await this.ctx.storage.put("devices", devices);
    return { ok: true, usedBytes: (await this.ctx.storage.get<number>(monthKey(now))) ?? 0 };
  }

  private async addUsage(bytes: number): Promise<boolean> {
    const k = monthKey();
    const used = (await this.ctx.storage.get<number>(k)) ?? 0;
    if (used + bytes > LIMITS.MONTHLY_BYTES) return false;
    await this.ctx.storage.put(k, used + bytes);
    return true;
  }

  // ------------------------------------------------------------ WebSocket relay

  /** Only reachable through the Worker, which already verified the token and set x-device / x-exp. */
  async fetch(req: Request): Promise<Response> {
    const deviceId = req.headers.get("x-device") ?? "";
    const exp = Number(req.headers.get("x-exp"));
    if (req.headers.get("upgrade")?.toLowerCase() !== "websocket" || !UUID_RE.test(deviceId) || !(exp > Date.now())) {
      return new Response("bad request", { status: 400 });
    }
    // A token outlives a moved or cancelled subscription by up to an hour: ask again.
    const gid = await this.ctx.storage.get<string>("gid");
    if (!gid || (await this.entitled(gid, Date.now())) === "no") return new Response("no subscription", { status: 402 });
    for (const old of this.ctx.getWebSockets(deviceId)) old.close(4000, "replaced by a newer connection");
    const { 0: client, 1: server } = new WebSocketPair();
    this.ctx.acceptWebSocket(server, [deviceId]);
    server.serializeAttachment({ d: deviceId, exp } satisfies Attachment);

    const online = new Set<string>();
    for (const ws of this.live()) {
      const a = ws.deserializeAttachment() as Attachment;
      if (a.d !== deviceId) { online.add(a.d); ws.send(JSON.stringify({ t: "join", id: deviceId })); }
    }
    server.send(JSON.stringify({ t: "peers", peers: [...online] }));
    const blobs = (await this.ctx.storage.get<Record<string, Blob>>("blobs")) ?? {};
    for (const [id, b] of Object.entries(blobs)) {
      if (b.committed && b.to.includes(deviceId)) server.send(JSON.stringify({ t: "blob", id, from: b.from, size: b.size }));
    }
    return new Response(null, { status: 101, webSocket: client });
  }

  /** Open sockets whose token has not expired; expired ones are closed on the way. */
  private live(deviceId?: string): WebSocket[] {
    const now = Date.now();
    const out: WebSocket[] = [];
    for (const ws of this.ctx.getWebSockets(deviceId)) {
      if (ws.readyState !== WebSocket.OPEN) continue;
      const a = ws.deserializeAttachment() as Attachment | null;
      if (!a || a.exp <= now) { ws.close(4001, "token expired"); continue; }
      out.push(ws);
    }
    return out;
  }

  async webSocketMessage(ws: WebSocket, msg: string | ArrayBuffer): Promise<void> {
    const me = ws.deserializeAttachment() as Attachment | null;
    if (!me || me.exp <= Date.now()) { ws.close(4001, "token expired"); return; }
    const fail = (code: string, to?: string) => ws.send(JSON.stringify({ t: "error", code, ...(to ? { to } : {}) }));

    // Text frames carry nothing but the auto-answered "ping"; acks travel sealed like everything else.
    if (typeof msg === "string") return fail("bad_frame");

    const bytes = new Uint8Array(msg);
    const padded = bytes.length - ID_LEN - IV_LEN;
    if (padded > LIMITS.INLINE_MAX) return fail("too_large");
    if (!isBucket(padded)) return fail("bad_frame"); // unpadded lengths would leak item sizes
    const to = bytesToId(bytes.subarray(0, ID_LEN));
    if (to === me.d) return fail("bad_frame");
    const targets = to === ZERO_ID
      ? this.live().filter((t) => (t.deserializeAttachment() as Attachment).d !== me.d)
      : this.live(to);
    if (!targets.length) return fail("offline", to === ZERO_ID ? undefined : to);
    if (!(await this.addUsage(bytes.length))) return fail("quota", to === ZERO_ID ? undefined : to);
    // Replace the destination with the authenticated sender; the sealed payload is passed on untouched.
    bytes.set(idToBytes(me.d), 0);
    for (const t of targets) t.send(bytes);
  }

  async webSocketClose(ws: WebSocket, code: number): Promise<void> {
    const me = ws.deserializeAttachment() as Attachment | null;
    try { ws.close(code === 1005 ? 1000 : code, "closed"); } catch { /* already closed */ }
    if (!me || code === 4000) return; // replaced: the device is still online
    if (this.ctx.getWebSockets(me.d).some((w) => w !== ws && w.readyState === WebSocket.OPEN)) return;
    const out = JSON.stringify({ t: "leave", id: me.d });
    for (const t of this.live()) if (t !== ws) t.send(out);
  }

  async webSocketError(ws: WebSocket): Promise<void> {
    await this.webSocketClose(ws, 1011);
  }

  // ------------------------------------------------------------ blobs

  async reserveBlob(from: string, to: string[], size: number): Promise<ReserveResult> {
    const gid = await this.ctx.storage.get<string>("gid");
    if (!gid || (await this.entitled(gid, Date.now())) === "no") return { ok: false, status: 403, error: "no_subscription" };
    if (size - IV_LEN > LIMITS.BLOB_MAX) return { ok: false, status: 413, error: "too_large" };
    if (!isBucket(size - IV_LEN)) return { ok: false, status: 400, error: "unpadded" };
    const devices = (await this.ctx.storage.get<Record<string, number>>("devices")) ?? {};
    const uniq = [...new Set(to)];
    if (!uniq.length || uniq.length > LIMITS.MAX_RECIPIENTS || uniq.some((d) => d === from || !(d in devices))) {
      return { ok: false, status: 400, error: "bad_request" };
    }
    const blobs = (await this.ctx.storage.get<Record<string, Blob>>("blobs")) ?? {};
    const pending = Object.values(blobs);
    if (pending.length >= LIMITS.MAX_PENDING_BLOBS ||
        pending.reduce((n, b) => n + b.size, 0) + size > LIMITS.MAX_PENDING_BYTES) {
      return { ok: false, status: 429, error: "quota" };
    }
    if (!(await this.addUsage(size))) return { ok: false, status: 429, error: "quota" };
    const id = crypto.randomUUID();
    const now = Date.now();
    blobs[id] = { from, to: uniq, size, expires: now + LIMITS.BLOB_TTL_MS, committed: false, month: monthKey(now) };
    await this.ctx.storage.put("blobs", blobs);
    await this.schedule(blobs);
    return { ok: true, id, key: `g/${gid}/${id}` };
  }

  async commitBlob(id: string): Promise<void> {
    const blobs = (await this.ctx.storage.get<Record<string, Blob>>("blobs")) ?? {};
    const b = blobs[id];
    if (!b) return;
    b.committed = true;
    await this.ctx.storage.put("blobs", blobs);
    const note = JSON.stringify({ t: "blob", id, from: b.from, size: b.size });
    for (const d of b.to) for (const ws of this.live(d)) ws.send(note);
  }

  /** Upload failed: forget the blob and give the bytes back to the monthly allowance. */
  async abortBlob(id: string): Promise<void> {
    const blobs = (await this.ctx.storage.get<Record<string, Blob>>("blobs")) ?? {};
    const b = blobs[id];
    if (!b) return;
    delete blobs[id];
    await this.ctx.storage.put("blobs", blobs);
    const k = b.month ?? monthKey();
    await this.ctx.storage.put(k, Math.max(0, ((await this.ctx.storage.get<number>(k)) ?? 0) - b.size));
  }

  async openBlob(id: string, deviceId: string): Promise<{ key: string; from: string; size: number } | null> {
    const gid = await this.ctx.storage.get<string>("gid");
    const b = ((await this.ctx.storage.get<Record<string, Blob>>("blobs")) ?? {})[id];
    if (!gid || !b || !b.committed || b.expires <= Date.now() || !b.to.includes(deviceId)) return null;
    return { key: `g/${gid}/${id}`, from: b.from, size: b.size };
  }

  /** Recipient is done with it (or the sender cancels). Deletes the object once nobody needs it. */
  async doneBlob(id: string, deviceId: string): Promise<boolean> {
    const gid = await this.ctx.storage.get<string>("gid");
    const blobs = (await this.ctx.storage.get<Record<string, Blob>>("blobs")) ?? {};
    const b = blobs[id];
    if (!gid || !b || !b.committed || (b.from !== deviceId && !b.to.includes(deviceId))) return false;
    b.to = b.from === deviceId ? [] : b.to.filter((d) => d !== deviceId);
    const unused = b.to.length === 0;
    if (unused) delete blobs[id];
    await this.ctx.storage.put("blobs", blobs);
    if (unused) await this.env.BLOBS.delete(`g/${gid}/${id}`);
    return true;
  }

  private async schedule(blobs: Record<string, Blob>): Promise<void> {
    const next = Math.min(...Object.values(blobs).map((b) => b.expires));
    if (Number.isFinite(next)) await this.ctx.storage.setAlarm(next);
    else await this.ctx.storage.deleteAlarm();
  }

  /** Deletes expired blobs (the R2 lifecycle rule is only the backstop). */
  async alarm(): Promise<void> {
    const gid = await this.ctx.storage.get<string>("gid");
    const blobs = (await this.ctx.storage.get<Record<string, Blob>>("blobs")) ?? {};
    const now = Date.now();
    const expired = Object.keys(blobs).filter((id) => blobs[id].expires <= now);
    for (const id of expired) delete blobs[id];
    await this.ctx.storage.put("blobs", blobs);
    await this.schedule(blobs);
    if (gid && expired.length) await this.env.BLOBS.delete(expired.map((id) => `g/${gid}/${id}`));
  }
}

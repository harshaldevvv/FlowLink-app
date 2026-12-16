// One Durable Object per subscription credential (name = entitlementId). Holds the credential (server side
// only), the cached store verdict, and which sync group the subscription currently covers.
import { DurableObject } from "cloudflare:workers";
import { LIMITS } from "./config";
import { verify, type Cred } from "./entitlement";
import type { Env } from "./env";

interface SubState {
  cred: Cred;
  group?: string;
  instanceId?: string; // Dodo activation used by the relay
  validUntil: number; // 0 = not currently known valid
  moves: number[]; // timestamps of group changes
}

export type ClaimResult =
  | { ok: true; validUntil: number; prevGroup?: string }
  | { ok: false; error: "license_invalid" | "license_not_remote" | "entitlement_unavailable" | "license_moved_too_often" };

export type RefreshResult = { status: "valid"; validUntil: number } | { status: "invalid" } | { status: "unavailable" };

export class Subscription extends DurableObject<Env> {
  // A store check is a network call, which lets other requests in: run claim/refresh one at a time,
  // or concurrent claims all pass the daily move limit.
  private queue: Promise<unknown> = Promise.resolve();
  private serial<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.queue.then(fn, fn);
    this.queue = run.catch(() => {});
    return run;
  }

  private async load(): Promise<SubState | undefined> {
    return this.ctx.storage.get<SubState>("s");
  }

  /** Re-checks with the store if the cached verdict expired. Mutates and saves st. */
  private async check(st: SubState, now: number): Promise<"valid" | "invalid" | "not_remote" | "unavailable"> {
    if (st.validUntil > now) return "valid";
    const v = await verify(this.env, st.cred, st.instanceId, now);
    if (v.status === "valid") {
      st.validUntil = v.validUntil;
      if (v.instanceId) st.instanceId = v.instanceId;
    } else if (v.status === "invalid") {
      st.validUntil = 0;
      st.instanceId = undefined;
    }
    // Nothing is stored for a key that never worked (guesses, typos).
    if (st.group !== undefined || v.status === "valid") await this.ctx.storage.put("s", st);
    return v.status === "invalid" && v.reason === "not_a_remote_product" ? "not_remote" : v.status;
  }

  /** A device presented this credential from `group`: verify it and make it cover `group`. */
  claim(group: string, cred: Cred): Promise<ClaimResult> {
    return this.serial(() => this.doClaim(group, cred));
  }

  private async doClaim(group: string, cred: Cred): Promise<ClaimResult> {
    const now = Date.now();
    const st: SubState = (await this.load()) ?? { cred, validUntil: 0, moves: [] };
    st.cred = cred; // same entitlementId => same key/token
    const moving = st.group !== undefined && st.group !== group;
    if (moving) {
      st.moves = st.moves.filter((t) => t > now - 24 * 60 * 60 * 1000);
      if (st.moves.length >= LIMITS.MAX_GROUP_MOVES_PER_DAY) return { ok: false, error: "license_moved_too_often" };
    }
    const status = await this.check(st, now);
    if (status === "invalid") return { ok: false, error: "license_invalid" };
    if (status === "not_remote") return { ok: false, error: "license_not_remote" };
    if (status === "unavailable") return { ok: false, error: "entitlement_unavailable" };
    const prevGroup = moving ? st.group : undefined;
    if (moving) st.moves.push(now);
    st.group = group;
    await this.ctx.storage.put("s", st);
    return { ok: true, validUntil: st.validUntil, prevGroup };
  }

  /** Called by a group whose cached sponsorship expired. */
  refresh(group: string): Promise<RefreshResult> {
    return this.serial(() => this.doRefresh(group));
  }

  private async doRefresh(group: string): Promise<RefreshResult> {
    const st = await this.load();
    if (!st || st.group !== group) return { status: "invalid" };
    const status = await this.check(st, Date.now());
    if (status === "valid") return { status, validUntil: st.validUntil };
    return { status: status === "unavailable" ? "unavailable" : "invalid" };
  }
}

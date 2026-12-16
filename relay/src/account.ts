// Account Durable Object (name = accountId = sha256Hex(normalized email)) and LicenseOwner DO
// (name = entitlementId). Holds password record, OTP code HMACs, sessions, activity, and linked licenses.
import { DurableObject } from "cloudflare:workers";
import { LIMITS } from "./config";
import { verify, verifyLicense, type Cred, type Plan } from "./entitlement";
import type { Env } from "./env";
import { constantTimeEqualStr, pepperHmac, type PasswordRecord } from "./password";
import { b64url, hex, sha256Hex } from "./util";

export type LicenseView = {
  kind: "dodo" | "play";
  plan: Plan;
  label: string;
};

export type LicenseEntry = {
  entId: string;
  cred: Cred;
  plan: Plan;
  label: string;
  instanceId?: string;
  validUntil?: number;
  /** Yearly Remote: includes Lifetime. */
  yearly?: boolean;
};

export type AccountView = {
  email: string;
  emailVerified: boolean;
  hasPassword: boolean;
  google: boolean;
  lifetime: boolean;
  remote: { validUntil: number } | null;
  licenses: LicenseView[];
};

export type CodePurpose = "verify" | "reset";

export type CodeState = {
  hash: string;
  exp: number;
  tries: number;
};

export type SessionEntry = {
  id: string;
  tokenHash: string;
  createdAt: number;
  lastSeen: number;
  device: string;
  countryCode: string;
};

export type SessionView = {
  id: string;
  device: string;
  createdAt: number;
  lastSeen: number;
  current: boolean;
};

export type CreatedSession = {
  id: string;
  token: string;
  email: string;
  expiresAt: number;
  accountId: string;
};

export type ResolvedSession = {
  id: string;
  email: string;
  createdAt: number;
};

export type ActivityEvent = {
  type: string;
  time: number;
  country: string;
};

export type SendLog = {
  sentAt: number[];
  lastByPurpose: Partial<Record<CodePurpose, number>>;
  /** Last send time per notice template (see `claimNotice`). */
  notices: Record<string, number>;
};

export type AccountState = {
  email: string;
  emailVerified: boolean;
  password?: PasswordRecord;
  googleSub?: string;
  licenses: LicenseEntry[];
  sessions: SessionEntry[];
  failed: { count: number; lockedUntil: number };
  codes: { verify?: CodeState; reset?: CodeState };
  sendLog: SendLog;
  activity: ActivityEvent[];
  createdAt: number;
};

export type ReserveResult = {
  email: string;
  emailVerified: boolean;
  password?: PasswordRecord;
  googleSub?: string;
  failed: { count: number; lockedUntil: number };
  /** True when the account was already locked: no attempt was reserved and the password must not be checked. */
  denied: boolean;
};

export type SignupResult = {
  kind: "new" | "pending" | "exists";
  code?: string;
};

function randomCode(): string {
  const buf = new Uint32Array(1);
  let n = 0;
  do {
    crypto.getRandomValues(buf);
    n = buf[0];
  } while (n >= 4_294_000_000);
  return String(n % 1_000_000).padStart(6, "0");
}

function isSessionExpired(s: SessionEntry, now: number): boolean {
  return now - s.createdAt >= LIMITS.SESSION_ABSOLUTE_MS || now - s.lastSeen >= LIMITS.SESSION_IDLE_MS;
}

export class Account extends DurableObject<Env> {
  private queue: Promise<unknown> = Promise.resolve();
  private serial<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.queue.then(fn, fn);
    this.queue = run.catch(() => {});
    return run;
  }

  private async loadRaw(): Promise<Partial<AccountState> | undefined> {
    return this.ctx.storage.get<Partial<AccountState>>("s");
  }

  private hydrate(raw: Partial<AccountState> | undefined, fallbackEmail = ""): AccountState {
    const now = Date.now();
    return {
      email: typeof raw?.email === "string" && raw.email ? raw.email : fallbackEmail,
      emailVerified: typeof raw?.emailVerified === "boolean" ? raw.emailVerified : false,
      ...(raw?.password ? { password: raw.password } : {}),
      ...(typeof raw?.googleSub === "string" && raw.googleSub ? { googleSub: raw.googleSub } : {}),
      licenses: Array.isArray(raw?.licenses) ? raw.licenses : [],
      sessions: Array.isArray(raw?.sessions) ? raw.sessions : [],
      failed: {
        count: typeof raw?.failed?.count === "number" ? raw.failed.count : 0,
        lockedUntil: typeof raw?.failed?.lockedUntil === "number" ? raw.failed.lockedUntil : 0,
      },
      codes: {
        ...(raw?.codes?.verify ? { verify: raw.codes.verify } : {}),
        ...(raw?.codes?.reset ? { reset: raw.codes.reset } : {}),
      },
      sendLog: {
        sentAt: Array.isArray(raw?.sendLog?.sentAt) ? raw.sendLog.sentAt : [],
        lastByPurpose:
          raw?.sendLog?.lastByPurpose && typeof raw.sendLog.lastByPurpose === "object"
            ? { ...raw.sendLog.lastByPurpose }
            : {},
        notices:
          raw?.sendLog?.notices && typeof raw.sendLog.notices === "object" ? { ...raw.sendLog.notices } : {},
      },
      activity: Array.isArray(raw?.activity) ? raw.activity : [],
      createdAt: typeof raw?.createdAt === "number" ? raw.createdAt : now,
    };
  }

  private async save(st: AccountState): Promise<void> {
    await this.ctx.storage.put("s", st);
  }

  private pushActivity(st: AccountState, type: string, country: string, now: number): void {
    st.activity.push({ type, time: now, country });
    if (st.activity.length > LIMITS.MAX_ACTIVITY_EVENTS) {
      st.activity.splice(0, st.activity.length - LIMITS.MAX_ACTIVITY_EVENTS);
    }
  }

  /** Mints a 6-digit code if 60 s per-purpose cooldown and 5/hour send cap allow; mutates `st` in memory. */
  private async mintCode(st: AccountState, purpose: CodePurpose, now: number): Promise<string | null> {
    st.sendLog.sentAt = st.sendLog.sentAt.filter((t) => now - t < LIMITS.AUTH_CODE_WINDOW_MS);
    const last = st.sendLog.lastByPurpose[purpose] ?? 0;
    if (last > 0 && now - last < LIMITS.AUTH_CODE_COOLDOWN_MS) return null;
    if (st.sendLog.sentAt.length >= LIMITS.AUTH_CODE_HOURLY_CAP) return null;

    const code = randomCode();
    const hash = hex(await pepperHmac(this.env.PASSWORD_PEPPER, `${purpose}|${st.email}|${code}`));
    st.codes[purpose] = { hash, exp: now + LIMITS.AUTH_CODE_TTL_MS, tries: 0 };
    st.sendLog.sentAt.push(now);
    st.sendLog.lastByPurpose[purpose] = now;
    return code;
  }

  /** Constant-time HMAC verification, 5 tries then dead, single use. Saves `st` on failure. */
  private async checkAndConsumeCode(
    st: AccountState,
    purpose: CodePurpose,
    code: string,
    now: number,
  ): Promise<boolean> {
    const entry = st.codes[purpose];
    if (!entry) return false;
    if (entry.exp <= now || entry.tries >= LIMITS.AUTH_CODE_MAX_TRIES) {
      delete st.codes[purpose];
      await this.save(st);
      return false;
    }
    const candidateHash = hex(await pepperHmac(this.env.PASSWORD_PEPPER, `${purpose}|${st.email}|${code}`));
    if (constantTimeEqualStr(entry.hash, candidateHash)) {
      delete st.codes[purpose];
      return true;
    }
    entry.tries += 1;
    if (entry.tries >= LIMITS.AUTH_CODE_MAX_TRIES) {
      delete st.codes[purpose];
    }
    await this.save(st);
    return false;
  }

  /** Creates or overwrites an unverified password signup, or reports an existing verified account. */
  signup(email: string, passwordRecord: PasswordRecord, country = ""): Promise<SignupResult> {
    return this.serial(async () => {
      const now = Date.now();
      const raw = await this.loadRaw();
      if (!raw || !raw.email) {
        const st = this.hydrate(raw, email);
        st.email = email;
        st.emailVerified = false;
        st.password = passwordRecord;
        st.createdAt = now;
        const code = await this.mintCode(st, "verify", now);
        this.pushActivity(st, "signup", country, now);
        await this.save(st);
        return code ? { kind: "new", code } : { kind: "new" };
      }

      const st = this.hydrate(raw, email);
      if (st.emailVerified || st.googleSub) {
        return { kind: "exists" };
      }

      // A pending signup is always overwritten, even when no new code can be minted (cooldown / hourly cap), and every
      // older code dies with the old password, so a code mailed for someone else's password never verifies this one.
      st.email = email;
      st.password = passwordRecord;
      st.failed = { count: 0, lockedUntil: 0 };
      st.sessions = [];
      st.codes = {};
      const code = await this.mintCode(st, "verify", now);
      await this.save(st);
      return code ? { kind: "pending", code } : { kind: "pending" };
    });
  }

  /** Issues a `verify` or `reset` code for an existing account, subject to 60 s cooldown and 5/hour cap. */
  issueCode(purpose: CodePurpose): Promise<{ exists: boolean; code?: string }> {
    return this.serial(async () => {
      const raw = await this.loadRaw();
      if (!raw || !raw.email) return { exists: false };
      const now = Date.now();
      const st = this.hydrate(raw);
      const code = await this.mintCode(st, purpose, now);
      if (code !== null) {
        await this.save(st);
        return { exists: true, code };
      }
      return { exists: true };
    });
  }

  /** Verifies a 6-digit `verify` code (5 tries then dead, single use) and marks `emailVerified = true`. */
  verifyEmail(code: string): Promise<{ ok: true; email: string } | { ok: false }> {
    return this.serial(async () => {
      const raw = await this.loadRaw();
      if (!raw || !raw.email) return { ok: false };
      const now = Date.now();
      const st = this.hydrate(raw);
      const ok = await this.checkAndConsumeCode(st, "verify", code, now);
      if (!ok) return { ok: false };
      st.emailVerified = true;
      await this.save(st);
      return { ok: true, email: st.email };
    });
  }

  /**
   * Atomically checks the lock and, if open, reserves one password attempt BEFORE the (slow) scrypt check, so
   * concurrent guesses cannot exceed the limit: 5 attempts -> lock 60 s, doubling per further attempt up to 1 h.
   * A correct password calls `recordSuccess` to undo the reservation. Returns null if no account exists.
   * `onlyIfPassword`: do not count attempts on accounts without a password (Google-only).
   */
  reserveAttempt(opts: { onlyIfPassword?: boolean } = {}): Promise<ReserveResult | null> {
    return this.serial(async () => {
      const raw = await this.loadRaw();
      if (!raw || !raw.email) return null;
      const now = Date.now();
      const st = this.hydrate(raw);
      const view = (denied: boolean): ReserveResult => ({
        email: st.email,
        emailVerified: st.emailVerified,
        ...(st.password ? { password: st.password } : {}),
        ...(st.googleSub ? { googleSub: st.googleSub } : {}),
        failed: { count: st.failed.count, lockedUntil: st.failed.lockedUntil },
        denied,
      });
      if (st.failed.lockedUntil > now) return view(true);
      if (opts.onlyIfPassword && !st.password) return view(false);
      st.failed.count += 1;
      if (st.failed.count >= LIMITS.AUTH_LOCK_THRESHOLD) {
        const exp = Math.min(20, st.failed.count - LIMITS.AUTH_LOCK_THRESHOLD);
        const dur = Math.min(LIMITS.AUTH_LOCK_MAX_MS, LIMITS.AUTH_LOCK_BASE_MS * 2 ** exp);
        st.failed.lockedUntil = now + dur;
      } else {
        st.failed.lockedUntil = 0;
      }
      await this.save(st);
      return view(false);
    });
  }

  /** True (and recorded) if a notice mail of this template may go out now: at most one per 10 min per account. */
  claimNotice(template: string): Promise<boolean> {
    return this.serial(async () => {
      const raw = await this.loadRaw();
      if (!raw || !raw.email) return false;
      const now = Date.now();
      const st = this.hydrate(raw);
      const last = st.sendLog.notices[template] ?? 0;
      if (last > 0 && now - last < LIMITS.NOTICE_COOLDOWN_MS) return false;
      st.sendLog.notices[template] = now;
      await this.save(st);
      return true;
    });
  }

  /** Resets the failed-login counter and lock state on a valid password check. */
  recordSuccess(): Promise<void> {
    return this.serial(async () => {
      const raw = await this.loadRaw();
      if (!raw || !raw.email) return;
      const st = this.hydrate(raw);
      if (st.failed.count !== 0 || st.failed.lockedUntil !== 0) {
        st.failed = { count: 0, lockedUntil: 0 };
        await this.save(st);
      }
    });
  }

  /** Updates stored scrypt parameters after a successful login without revoking active sessions. */
  rehashPassword(record: PasswordRecord): Promise<void> {
    return this.serial(async () => {
      const raw = await this.loadRaw();
      if (!raw || !raw.email) return;
      const st = this.hydrate(raw);
      st.password = record;
      await this.save(st);
    });
  }

  /** Mints an opaque `fl1_<accountId>_<32 random bytes b64url>` session token (stores SHA-256 hex, max 20). */
  createSession(device: string, country: string): Promise<CreatedSession | null> {
    return this.serial(async () => {
      const raw = await this.loadRaw();
      if (!raw || !raw.email) return null;
      const now = Date.now();
      const st = this.hydrate(raw);
      st.sessions = st.sessions.filter((s) => !isSessionExpired(s, now));

      const accountId = await sha256Hex(st.email);
      const id = crypto.randomUUID();
      const rand = crypto.getRandomValues(new Uint8Array(32));
      const token = `fl1_${accountId}_${b64url(rand)}`;
      const tokenHash = await sha256Hex(token);

      st.sessions.push({
        id,
        tokenHash,
        createdAt: now,
        lastSeen: now,
        device,
        countryCode: country,
      });
      if (st.sessions.length > LIMITS.MAX_SESSIONS_PER_ACCOUNT) {
        st.sessions.sort((a, b) => a.createdAt - b.createdAt);
        st.sessions.splice(0, st.sessions.length - LIMITS.MAX_SESSIONS_PER_ACCOUNT);
      }
      await this.save(st);
      return {
        id,
        token,
        email: st.email,
        expiresAt: now + LIMITS.SESSION_ABSOLUTE_MS,
        accountId,
      };
    });
  }

  /** Resolves a session by token SHA-256 hex (30 d idle sliding, 90 d absolute; touches lastSeen >= 10 min). */
  resolveSession(tokenHash: string): Promise<ResolvedSession | null> {
    return this.serial(async () => {
      const raw = await this.loadRaw();
      if (!raw || !raw.email) return null;
      const now = Date.now();
      const st = this.hydrate(raw);
      let matched: SessionEntry | null = null;
      for (const s of st.sessions) {
        if (constantTimeEqualStr(s.tokenHash, tokenHash)) matched = s;
      }
      if (!matched) return null;
      if (isSessionExpired(matched, now)) {
        st.sessions = st.sessions.filter((s) => s.id !== matched!.id && !isSessionExpired(s, now));
        await this.save(st);
        return null;
      }
      if (now - matched.lastSeen >= LIMITS.SESSION_TOUCH_MS) {
        matched.lastSeen = now;
        st.sessions = st.sessions.filter((s) => !isSessionExpired(s, now));
        await this.save(st);
      }
      return { id: matched.id, email: st.email, createdAt: matched.createdAt };
    });
  }

  /** Lists active sessions without token hashes, marking `currentId`. */
  listSessions(currentId: string): Promise<SessionView[]> {
    return this.serial(async () => {
      const raw = await this.loadRaw();
      if (!raw || !raw.email) return [];
      const now = Date.now();
      const st = this.hydrate(raw);
      return st.sessions
        .filter((s) => !isSessionExpired(s, now))
        .map((s) => ({
          id: s.id,
          device: s.device,
          createdAt: s.createdAt,
          lastSeen: s.lastSeen,
          current: s.id === currentId,
        }));
    });
  }

  /** Revokes one session by id. */
  revokeSession(id: string): Promise<boolean> {
    return this.serial(async () => {
      const raw = await this.loadRaw();
      if (!raw || !raw.email) return false;
      const st = this.hydrate(raw);
      const before = st.sessions.length;
      st.sessions = st.sessions.filter((s) => s.id !== id);
      if (st.sessions.length === before) return false;
      await this.save(st);
      return true;
    });
  }

  /** Revokes all sessions, optionally keeping `exceptId`. */
  revokeAll(exceptId?: string): Promise<number> {
    return this.serial(async () => {
      const raw = await this.loadRaw();
      if (!raw || !raw.email) return 0;
      const st = this.hydrate(raw);
      const before = st.sessions.length;
      st.sessions = exceptId ? st.sessions.filter((s) => s.id === exceptId) : [];
      const removed = before - st.sessions.length;
      if (removed > 0) await this.save(st);
      return removed;
    });
  }

  /** Sets a new password, marks email verified, resets lock state, and revokes all (or all other) sessions. */
  setPassword(record: PasswordRecord, exceptSessionId?: string): Promise<boolean> {
    return this.serial(async () => {
      const raw = await this.loadRaw();
      if (!raw || !raw.email) return false;
      const st = this.hydrate(raw);
      st.password = record;
      st.emailVerified = true;
      st.failed = { count: 0, lockedUntil: 0 };
      delete st.codes.verify;
      delete st.codes.reset;
      st.sessions = exceptSessionId ? st.sessions.filter((s) => s.id === exceptSessionId) : [];
      await this.save(st);
      return true;
    });
  }

  /** Consumes a single-use 6-digit `reset` code (5 tries then dead). */
  consumeResetCode(code: string): Promise<{ ok: true; email: string } | { ok: false }> {
    return this.serial(async () => {
      const raw = await this.loadRaw();
      if (!raw || !raw.email) return { ok: false };
      const now = Date.now();
      const st = this.hydrate(raw);
      const ok = await this.checkAndConsumeCode(st, "reset", code, now);
      if (!ok) return { ok: false };
      await this.save(st);
      return { ok: true, email: st.email };
    });
  }

  /** Wipes all account storage and returns linked entitlement ids so `LicenseOwner` claims can be released. */
  deleteAccount(): Promise<string[]> {
    return this.serial(async () => {
      const raw = await this.loadRaw();
      const entIds = Array.isArray(raw?.licenses) ? raw.licenses.map((l) => l.entId) : [];
      await this.ctx.storage.deleteAll();
      return entIds;
    });
  }

  /** Returns up to the last 50 account activity events. */
  getActivity(): Promise<ActivityEvent[]> {
    return this.serial(async () => {
      const raw = await this.loadRaw();
      if (!raw || !raw.email) return [];
      return this.hydrate(raw).activity;
    });
  }

  /** Appends an activity event (capped at the last 50 events). */
  addActivity(type: string, country: string): Promise<void> {
    return this.serial(async () => {
      const raw = await this.loadRaw();
      if (!raw || !raw.email) return;
      const st = this.hydrate(raw);
      this.pushActivity(st, type, country, Date.now());
      await this.save(st);
    });
  }

  /** Google sign-in for a verified Google email: creates, links, or accepts the account (see docs/ACCOUNTS.md). */
  googleSignIn(
    sub: string,
    email: string,
    country = "",
  ): Promise<{ ok: true; created: boolean; linked: boolean } | { ok: false }> {
    return this.serial(async () => {
      const now = Date.now();
      const raw = await this.loadRaw();
      const exists = Boolean(raw && raw.email);
      const st = this.hydrate(exists ? raw : undefined, email);
      if (exists && st.googleSub && st.googleSub !== sub) return { ok: false };
      let created = false;
      let linked = false;
      if (!exists) {
        st.email = email;
        st.createdAt = now;
        created = true;
      }
      if (!st.googleSub) {
        if (exists) {
          linked = true;
          if (!st.emailVerified) {
            // Pre-hijack defense: an unverified password signup must not survive a verified Google owner.
            delete st.password;
            st.codes = {};
            st.sessions = [];
            st.failed = { count: 0, lockedUntil: 0 };
          }
        }
        st.googleSub = sub;
      }
      st.emailVerified = true;
      this.pushActivity(st, created ? "signup_google" : linked ? "google_linked" : "login_google", country, now);
      await this.save(st);
      return { ok: true, created, linked };
    });
  }

  /** Returns an already-linked license entry by entitlementId (so re-linking reuses its Dodo instanceId). */
  getLicense(entId: string): Promise<LicenseEntry | null> {
    return this.serial(async () => {
      const raw = await this.loadRaw();
      if (!raw) return null;
      const st = this.hydrate(raw);
      return st.licenses.find((l) => l.entId === entId) ?? null;
    });
  }

  /** Links or updates a license entry on this account (idempotent on re-link). */
  addLicense(entry: LicenseEntry, email?: string): Promise<void> {
    return this.serial(async () => {
      const raw = await this.loadRaw();
      const st = this.hydrate(raw, email ?? "");
      if (email && !st.email) st.email = email;
      const idx = st.licenses.findIndex((l) => l.entId === entry.entId);
      if (idx >= 0) st.licenses[idx] = entry;
      else st.licenses.push(entry);
      await this.save(st);
    });
  }

  /** Re-verifies Remote licenses with the store on every call; keeps last known value if unavailable. */
  getAccount(email?: string, skipVerifyEntId?: string): Promise<AccountView> {
    return this.serial(async () => {
      const raw = await this.loadRaw();
      if (!raw) {
        return {
          email: email ?? "",
          emailVerified: false,
          hasPassword: false,
          google: false,
          lifetime: false,
          remote: null,
          licenses: [],
        };
      }
      const st = this.hydrate(raw, email ?? "");
      const now = Date.now();
      let dirty = false;
      let lifetime = false;
      let remoteValidUntil = 0;

      for (const lic of st.licenses) {
        if (lic.plan === "lifetime") {
          if (skipVerifyEntId && lic.entId === skipVerifyEntId) {
            lifetime = true;
            continue;
          }
          // Re-checked too, so a refunded or disabled key stops counting. An unreachable store changes nothing.
          const v = await verifyLicense(this.env, lic.cred, lic.instanceId, "lifetime", now);
          if (v.status !== "invalid") lifetime = true;
          if (v.status === "valid" && v.instanceId && v.instanceId !== lic.instanceId) {
            lic.instanceId = v.instanceId;
            dirty = true;
          }
          continue;
        }
        if (skipVerifyEntId && lic.entId === skipVerifyEntId) {
          if (lic.yearly) lifetime = true;
          if ((lic.validUntil ?? 0) > remoteValidUntil) remoteValidUntil = lic.validUntil!;
          continue;
        }
        const v = await verify(this.env, lic.cred, lic.instanceId, now);
        // The yearly plan includes Lifetime: while it runs, and after it ends unless it was refunded.
        if (lic.yearly) {
          const owner = this.env.LICENSE_OWNERS.get(this.env.LICENSE_OWNERS.idFromName(lic.entId));
          if (v.status === "valid") await owner.markYearly();
          if (v.status !== "invalid" || (await owner.keepsLifetime())) lifetime = true;
        }
        if (v.status === "valid") {
          lic.validUntil = v.validUntil;
          if (v.instanceId && v.instanceId !== lic.instanceId) lic.instanceId = v.instanceId;
          dirty = true;
          if (v.validUntil > remoteValidUntil) remoteValidUntil = v.validUntil;
        } else if (v.status === "invalid") {
          if (lic.validUntil !== 0 || lic.instanceId !== undefined) {
            lic.validUntil = 0;
            lic.instanceId = undefined;
            dirty = true;
          }
        } else if ((lic.validUntil ?? 0) > remoteValidUntil) {
          // Store unavailable: keep the last known value and do not drop it.
          remoteValidUntil = lic.validUntil!;
        }
      }

      if (dirty) await this.save(st);
      return {
        email: st.email || (email ?? ""),
        emailVerified: st.emailVerified,
        hasPassword: Boolean(st.password),
        google: Boolean(st.googleSub),
        lifetime,
        remote: remoteValidUntil > 0 ? { validUntil: remoteValidUntil } : null,
        licenses: st.licenses.map((l) => ({ kind: l.cred.kind, plan: l.plan, label: l.label })),
      };
    });
  }

  /** The credentials that may unlock the apps (docs/LICENSING.md). The store is asked before a receipt is signed. */
  getLifetimeCreds(): Promise<Cred[]> {
    return this.serial(async () => {
      const raw = await this.loadRaw();
      if (!raw) return [];
      return this.hydrate(raw).licenses.filter((l) => l.plan === "lifetime" || l.yearly).map((l) => l.cred);
    });
  }

  /** Returns the account's Remote credential for `POST /v1/session` `{ kind: "account" }`, or null. */
  getRemoteCred(): Promise<Cred | null> {
    return this.serial(async () => {
      const raw = await this.loadRaw();
      if (!raw) return null;
      const st = this.hydrate(raw);
      const remotes = st.licenses.filter((l) => l.plan === "remote");
      if (!remotes.length) return null;
      let best = remotes[remotes.length - 1];
      for (const l of remotes) {
        if ((l.validUntil ?? 0) >= (best.validUntil ?? 0)) best = l;
      }
      return best.cred;
    });
  }
}

type DeviceState = {
  instanceId?: string;
  plan?: Plan;
  licenseId?: string;
  /** When this key was first seen as a working yearly subscription. */
  yearlySince?: number;
  /** The yearly key still worked after the trial and the refund window: it was paid for. */
  yearlyPaid?: boolean;
  /** A one-time year pass: paid up front, so its receipts are not cut short for a trial. */
  pass?: boolean;
  /** When this key was first seen as a working subscription: its trial started no later than this. */
  remoteSince?: number;
  /** Device hash -> last time it asked for a receipt. */
  devices: Record<string, number>;
  /** Times a device was removed by hand. */
  releases: number[];
};

export type DeviceClaim =
  | { ok: true; plan: Plan; licenseId?: string; email?: string; expiresBy?: number }
  | { ok: false; error: "license_invalid" | "device_limit" | "unavailable" };

/** Notes that a yearly key works now. A cancelled trial never gets as far as `yearlyPaid`. */
function sawYearly(st: DeviceState, now: number): void {
  st.yearlySince ??= now;
  if (now - st.yearlySince > LIMITS.TRIAL_MS + LIMITS.REFUND_WINDOW_MS) st.yearlyPaid = true;
}

/** One per license: which account holds it, and which devices it unlocks. */
export class LicenseOwner extends DurableObject<Env> {
  private queue: Promise<unknown> = Promise.resolve();
  private serial<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.queue.then(fn, fn);
    this.queue = run.catch(() => {});
    return run;
  }

  private async state(): Promise<DeviceState> {
    return (await this.ctx.storage.get<DeviceState>("lic")) ?? { devices: {}, releases: [] };
  }

  async claim(accountId: string): Promise<{ ok: true } | { ok: false }> {
    const owner = await this.ctx.storage.get<string>("accountId");
    if (owner !== undefined && owner !== accountId) return { ok: false };
    if (owner === undefined) await this.ctx.storage.put("accountId", accountId);
    return { ok: true };
  }

  /** Forgets the owning account. The device list stays, or deleting an account would reset the device limit. */
  async release(accountId: string): Promise<void> {
    const owner = await this.ctx.storage.get<string>("accountId");
    if (owner === accountId) await this.ctx.storage.delete("accountId");
  }

  markYearly(): Promise<void> {
    return this.serial(async () => {
      const st = await this.state();
      sawYearly(st, Date.now());
      await this.ctx.storage.put("lic", st);
    });
  }

  /** A yearly key that was paid for keeps local sync for good. */
  async keepsLifetime(): Promise<boolean> {
    return (await this.state()).yearlyPaid === true;
  }

  /** Checks the license with the store and gives `device` one of its slots. */
  claimDevice(cred: Cred, device: string): Promise<DeviceClaim> {
    return this.serial(async () => {
      const st = await this.state();
      const now = Date.now();
      const v = await verifyLicense(this.env, cred, st.instanceId, st.plan, now);
      if (v.status === "unavailable") return { ok: false, error: "unavailable" };
      let plan: Plan;
      if (v.status === "valid") {
        st.instanceId = v.instanceId;
        st.plan = plan = v.plan;
        if (v.licenseId) st.licenseId = v.licenseId;
        if (v.pass) st.pass = true;
        if (v.yearly || st.yearlySince !== undefined) sawYearly(st, now);
        if (plan === "remote" && !st.pass) st.remoteSince ??= now;
      } else if (st.yearlyPaid) {
        plan = "lifetime"; // the year is over: Remote stops, local sync stays
      } else {
        return { ok: false, error: "license_invalid" };
      }
      for (const [d, seen] of Object.entries(st.devices)) {
        if (seen <= now - LIMITS.RECEIPT_TTL_MS) delete st.devices[d];
      }
      const full = !(device in st.devices) && Object.keys(st.devices).length >= LIMITS.MAX_LICENSE_DEVICES;
      if (!full) st.devices[device] = now;
      await this.ctx.storage.put("lic", st);
      if (full) return { ok: false, error: "device_limit" };
      // While the subscription may still be in its trial, the receipt ends with the trial (plus a day for
      // the first charge), so cancelling does not leave weeks of offline use behind.
      const trialEnd = (st.remoteSince ?? 0) + LIMITS.TRIAL_MS + 24 * 60 * 60 * 1000;
      const expiresBy = plan === "remote" && now < trialEnd ? Math.max(trialEnd, now + 24 * 60 * 60 * 1000) : undefined;
      return { ok: true, plan, licenseId: st.licenseId, email: v.status === "valid" ? v.email : undefined, expiresBy };
    });
  }

  releaseDevice(device: string): Promise<{ ok: boolean }> {
    return this.serial(async () => {
      const st = await this.state();
      if (!(device in st.devices)) return { ok: true };
      const now = Date.now();
      st.releases = st.releases.filter((t) => t > now - LIMITS.RELEASE_WINDOW_MS);
      if (st.releases.length >= LIMITS.MAX_DEVICE_RELEASES) return { ok: false };
      st.releases.push(now);
      delete st.devices[device];
      await this.ctx.storage.put("lic", st);
      return { ok: true };
    });
  }
}

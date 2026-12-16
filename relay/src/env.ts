import type { Account, LicenseOwner } from "./account";
import type { StoreEnv } from "./entitlement";
import type { AuthFlow } from "./google";
import type { Group } from "./group";
import type { Subscription } from "./subscription";

export interface MailEnv {
  EMAIL?: {
    send(m: { to: string; from: string; subject: string; text: string; html?: string }): Promise<unknown>;
  };
  MAIL_FROM?: string;
}

export interface Env extends StoreEnv, MailEnv {
  GROUPS: DurableObjectNamespace<Group>;
  SUBS: DurableObjectNamespace<Subscription>;
  ACCOUNTS: DurableObjectNamespace<Account>;
  LICENSE_OWNERS: DurableObjectNamespace<LicenseOwner>;
  AUTH_FLOWS: DurableObjectNamespace<AuthFlow>;
  BLOBS: R2Bucket;
  AUTH_LIMITER: RateLimit;
  API_LIMITER: RateLimit;
  /** Secret (`wrangler secret put RELAY_TOKEN_SECRET`): >= 32-char HMAC signing secret for relay group session tokens. */
  RELAY_TOKEN_SECRET?: string;
  /** Secret (`wrangler secret put PASSWORD_PEPPER`): >= 32-char HMAC secret for password pre-hashing and OTP code storage. */
  PASSWORD_PEPPER?: string;
  /** Secret (`wrangler secret put LICENSE_SIGNING_KEY`): base64 PKCS#8 RSA key that signs license receipts. */
  LICENSE_SIGNING_KEY?: string;
  /** Scrypt work factor exponent (`N = 2^AUTH_SCRYPT_LOG_N`), default `"15"`. */
  AUTH_SCRYPT_LOG_N?: string;
  /** Google OAuth 2.0 Web client credentials (job B). */
  GOOGLE_CLIENT_ID?: string;
  GOOGLE_CLIENT_SECRET?: string;
  /** Public base URL of the relay Worker. */
  PUBLIC_URL?: string;
  /** Test-only ("1"): echo `devCode` in auth code responses and skip sending mail. Never set in production. */
  AUTH_DEV_ECHO?: string;
}

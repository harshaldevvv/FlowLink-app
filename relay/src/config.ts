// Fair-use limits and timings. Every limit the relay enforces lives here.
export const LIMITS = {
  /** Relay session token lifetime. */
  TOKEN_TTL_MS: 60 * 60 * 1000,
  /** Account session idle sliding lifetime (30 days). */
  SESSION_IDLE_MS: 30 * 24 * 60 * 60 * 1000,
  /** Account session absolute lifetime (90 days). */
  SESSION_ABSOLUTE_MS: 90 * 24 * 60 * 60 * 1000,
  /** Minimum interval between `lastSeen` storage updates on session resolution (10 minutes). */
  SESSION_TOUCH_MS: 10 * 60 * 1000,
  /** Fresh-session window in which a Google-only account may set a first password without `currentPassword` (10 minutes). */
  SESSION_FRESH_MS: 10 * 60 * 1000,
  /** Maximum active sessions kept per account (oldest dropped). */
  MAX_SESSIONS_PER_ACCOUNT: 20,
  /** Maximum recent activity events stored per account. */
  MAX_ACTIVITY_EVENTS: 50,
  /** Maximum length of a session `device` free-text label. */
  MAX_DEVICE_LABEL: 60,
  /** Email verification / password reset 6-digit code lifetime (10 minutes). */
  AUTH_CODE_TTL_MS: 10 * 60 * 1000,
  /** Maximum wrong attempts allowed per 6-digit code before the code is dead. */
  AUTH_CODE_MAX_TRIES: 5,
  /** Cooldown between code sends for the same purpose (60 seconds). */
  AUTH_CODE_COOLDOWN_MS: 60 * 1000,
  /** Maximum code emails sent per hour per email address. */
  AUTH_CODE_HOURLY_CAP: 5,
  /** Sliding window for `AUTH_CODE_HOURLY_CAP` (1 hour). */
  AUTH_CODE_WINDOW_MS: 60 * 60 * 1000,
  /** Minimum gap between two notice mails (signup_attempt, password_changed, google_linked) per account and template (10 minutes). */
  NOTICE_COOLDOWN_MS: 10 * 60 * 1000,
  /** Consecutive password failures before account lockout starts. */
  AUTH_LOCK_THRESHOLD: 5,
  /** Initial lockout duration on reaching `AUTH_LOCK_THRESHOLD` (60 seconds). */
  AUTH_LOCK_BASE_MS: 60 * 1000,
  /** Maximum lockout duration as failures continue doubling (1 hour). */
  AUTH_LOCK_MAX_MS: 60 * 60 * 1000,
  /** Password length bounds (characters after NFKC normalization). */
  PASSWORD_MIN_LEN: 10,
  PASSWORD_MAX_LEN: 128,
  /** Default log2(N) for scrypt (`N = 2^15`). */
  DEFAULT_SCRYPT_LOG_N: 15,
  /** Timeout for best-effort HIBP k-anonymity range check. */
  HIBP_TIMEOUT_MS: 3_000,
  /** How long a positive store check (Dodo / Google Play) is trusted before asking the store again. */
  ENTITLEMENT_TTL_MS: 30 * 60 * 1000,
  /** The free trial set on the Dodo subscription products. */
  TRIAL_MS: 14 * 24 * 60 * 60 * 1000,
  /** The site's refund period. A yearly key that dies inside it was refunded: nothing is kept. */
  REFUND_WINDOW_MS: 14 * 24 * 60 * 60 * 1000,
  /** A license receipt is valid this long; apps renew it halfway (docs/LICENSING.md). */
  RECEIPT_TTL_MS: 60 * 24 * 60 * 60 * 1000,
  /** Devices one license unlocks at a time. A device that stops renewing frees its slot after RECEIPT_TTL_MS. */
  MAX_LICENSE_DEVICES: 5,
  /** "Remove this device" per license per 30 days, so slots cannot be rotated among many devices. */
  MAX_DEVICE_RELEASES: 5,
  RELEASE_WINDOW_MS: 30 * 24 * 60 * 60 * 1000,
  /** Devices per sync group (= per subscription, since one subscription covers one group). */
  MAX_DEVICES_PER_GROUP: 10,
  /** A device not seen for this long no longer counts against MAX_DEVICES_PER_GROUP. */
  DEVICE_FORGET_MS: 30 * 24 * 60 * 60 * 1000,
  /** How often one subscription may move to a different sync group per 24 h. */
  MAX_GROUP_MOVES_PER_DAY: 3,
  /** Largest padded sealed plaintext sent inline (the WS message adds 16-byte id + 16-byte iv). */
  INLINE_MAX: 1024 * 1024,
  /** Largest padded sealed plaintext of a blob (the body adds the 16-byte iv). Under the 100 MB body limit of Free/Pro zones. */
  BLOB_MAX: 95 * 1024 * 1024,
  /** Blobs are deleted this long after upload if not collected (R2 lifecycle rule = 1 day as backstop). */
  BLOB_TTL_MS: 24 * 60 * 60 * 1000,
  /** Bytes relayed (inline + blob uploads) per group per calendar month (UTC). */
  MONTHLY_BYTES: 100 * 1000 * 1000 * 1000,
  MAX_PENDING_BLOBS: 200,
  MAX_PENDING_BYTES: 5 * 1000 * 1000 * 1000,
  /** Recipients per blob (a group has at most 10 devices). */
  MAX_RECIPIENTS: 9,
  /** Largest JSON request body for session and auth endpoints. */
  MAX_SESSION_BODY: 8 * 1024,
} as const;

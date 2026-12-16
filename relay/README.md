# FlowLink Remote relay

Cloudflare Worker + Durable Objects + R2 that relays end-to-end encrypted FlowLink items between a user's
devices over the internet (paid "FlowLink Remote" subscription). Design: [DESIGN.md](DESIGN.md).
Wire format: [../PROTOCOL.md](../PROTOCOL.md) "Remote / relay".

```
npm install
npm test          # vitest in workerd (Dodo + Google APIs are faked)
```

## Owner setup (nothing below has been done; do it only when you approve going live)

### 1. Cloudflare dashboard

1. **Workers & Pages -> Plans:** Workers Paid ($5/month). Durable Objects + R2 need a payment method.
2. **R2 -> Create bucket:** name `flowlink-relay-blobs`, location automatic.
   Then the bucket -> **Settings -> Object lifecycle rules -> Add rule:** prefix `g/`, "Delete objects"
   after **1 day**. (CLI alternative: `npx wrangler r2 bucket lifecycle add flowlink-relay-blobs expire-blobs g/ --expire-days 1`.)
3. **Custom domain** for the Worker (after first deploy): Worker -> Settings -> Domains & Routes -> add
   `flowlink-relay.harshal.dev` (one level under harshal.dev so Universal SSL covers it). `wrangler deploy` creates it from `routes` in `wrangler.toml` when the harshal.dev zone is on the same account; otherwise add it here.
4. Optional: **Durable Objects spending limit** (Workers -> Durable Objects) as a safety cap.

### 2. Config values (`wrangler.toml` `[vars]`, not secret)

| Var | Set to |
|---|---|
| `DODO_API_BASE` | `https://live.dodopayments.com` (test mode: `https://test.dodopayments.com`) |
| `DODO_REMOTE_PRODUCT_IDS` | the Dodo product ids of FlowLink Remote monthly and yearly, comma-separated (NOT the Lifetime product) |
| `DODO_LIFETIME_PRODUCT_IDS` | the Dodo product id(s) of FlowLink Lifetime, comma-separated (for linking Lifetime keys to accounts) |
| `PLAY_PACKAGE_NAME` | the Android package name of the Play app |
| `PLAY_PRODUCT_IDS` | the Play subscription product id(s) of FlowLink Remote |
| `PLAY_ALLOW_TEST_PURCHASES` | `false` in production (`true` only while testing with license testers) |
| `MAIL_FROM` | sender address on the domain onboarded in Cloudflare Email Service, e.g. `FlowLink <login@mail.harshal.dev>` |
| `PUBLIC_URL` | the Worker public base URL, e.g. `https://flowlink-relay.harshal.dev` (used for the Google redirect URI) |

Also replace `namespace_id = "1001"` under `[[ratelimits]]` with any positive integer unique in your account.

### 3. Secrets (`wrangler secret put <NAME>`, run in `relay/`)

| Secret | What |
|---|---|
| `RELAY_TOKEN_SECRET` | random string, at least 32 characters, e.g. output of `openssl rand -base64 48`. Rotating it logs every device out of the relay for up to a minute (they fetch a new token). |
| `GOOGLE_SERVICE_ACCOUNT_JSON` | the whole JSON key file of a Google Cloud service account (see below). Paste the file contents. |
| `PASSWORD_PEPPER` | random string, at least 32 characters. Pre-hashes passwords and keys the 6-digit email codes. Rotating it invalidates every stored password hash (users must reset), so set it once. |
| `GOOGLE_CLIENT_ID` | client id of the Google Cloud OAuth client (Web application), see "Google sign-in" below. |
| `GOOGLE_CLIENT_SECRET` | client secret of that OAuth client. |

Email (Cloudflare Email Service, no third-party provider): on the Workers Paid plan, Cloudflare dashboard ->
Email -> Email Service -> onboard the sending domain (add the DNS records it shows) and keep `MAIL_FROM` on that
domain. `wrangler.toml` already declares the `send_email` binding `EMAIL`.

Google sign-in: Google Cloud console -> APIs & Services -> Credentials -> Create OAuth client ID -> **Web application**.
Authorized redirect URIs: `https://flowlink-relay.harshal.dev/v1/auth/google/callback` (the `PUBLIC_URL` value plus
`/v1/auth/google/callback`; add `http://localhost:8787/v1/auth/google/callback` for `wrangler dev`). One client serves desktop and
Android. The OAuth consent screen stays in **Testing** (only listed test users can sign in) until you click
**Publish app**; do that before release. Scopes needed: `openid` and `email` only.

Local development: put the secrets in `relay/.dev.vars` (git-ignored), e.g. `PASSWORD_PEPPER=...`, `RELAY_TOKEN_SECRET=...`,
`GOOGLE_CLIENT_ID=...`, `GOOGLE_CLIENT_SECRET=...`. For local runs without email you may add `AUTH_DEV_ECHO=1` there so codes come
back in the response (`devCode`). **Never set `AUTH_DEV_ECHO` in production** (not as a var, not as a secret): it returns sign-in codes to
whoever asks.

Google Play service account:
1. Google Cloud console (project linked to the Play Console) -> IAM -> Service accounts -> Create; then
   Keys -> Add key -> JSON. Enable the **Google Play Android Developer API** for that project.
2. Play Console -> **Users and permissions -> Invite new users:** the service account's email, app access
   to FlowLink, permission **"View financial data, orders, and cancellation survey responses"** (needed by
   `purchases.subscriptionsv2.get`). It can take up to 24 h to start working.

Dodo needs no secret: the relay uses Dodo's public license endpoints (activate once, then validate).

### 4. Dodo products (for the dodo-product session / owner)

FlowLink Remote monthly + yearly: subscription products with a **License Key** entitlement,
**License Length: No expiration** (validity then follows the subscription), activation limit **11**
(10 devices + 1 used by the relay). Their product ids go into `DODO_REMOTE_PRODUCT_IDS`.

### 5. Deploy (only after approval)

```
npx wrangler deploy
```

First deploy creates the Durable Object classes (migrations `v1` to `v3`: groups, subscriptions, accounts, license owners, Google sign-in flows). Check with
`curl -X POST https://flowlink-relay.harshal.dev/v1/session -d '{}'` -> `400 bad_request`.

### Security notes (accepted risks)

Two denial-of-service cases are inherent to the accounts contract and accepted: anyone who knows an email can keep that
account locked out by guessing wrong passwords (the lock doubles per attempt, 1 h maximum), and anyone can burn the
per-email verification/reset code allowance (5 sends per hour). Both only deny service; neither reveals or grants access.
Rate limit keys are `ip:<route>:<address>` (IPv6 reduced to its /64); bearer routes are also limited per network before an
Account Durable Object is woken, and mail is sent after the response so latency does not reveal whether an account exists.

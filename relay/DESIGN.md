# FlowLink Remote relay - design

Paid add-on (FlowLink Remote, $2.99/mo or $24/yr). Lets a user's own devices sync clipboard and files when
they are on different networks. Wire format: `PROTOCOL.md`, section "Remote / relay".

## Rules it is built around

1. **End-to-end encryption stays.** Plaintext the relay can see: routing ids (group, device, blob ids),
   the auth token, padded (bucketed) lengths and timing. File/folder names, device names, mime, real sizes
   and acks are only inside the sealed envelope. It never sees the sync key, `encKey`, `macKey` or `sealKey`.
   A test (`end-to-end privacy`) runs a reference client and checks every relay-visible byte (forwarded
   frames, the stored R2 object, notices) for the file name, folder, device name and FLK1 magic.
2. **Direct first.** LAN broadcast, unicast to remembered IPs and Tailscale are tried first, per item. The
   relay is a fallback, so most traffic of most users never reaches it.
3. **No secrets in clients.** Store checks (Dodo, Google Play) run in the Worker with Worker secrets.
4. **Fail closed for the relay only.** If a store cannot be asked and no fresh cached answer exists, the
   relay refuses; local sync is never touched.

## Pieces (Cloudflare)

| Piece | What it holds |
|---|---|
| Worker (`src/index.ts`) | HTTP API: `POST /v1/session`, `GET /v1/ws`, `/v1/blobs`. Verifies tokens, rate-limits auth, streams blobs to/from R2. Stateless. |
| Durable Object `Group` (one per sync group, name = `groupId`) | sponsors (which subscriptions cover the group, with cache expiry), devices (last seen), monthly usage, pending blobs, live WebSockets (hibernation API, so idle sockets cost no duration). |
| Durable Object `Subscription` (one per credential, name = `dodo:`/`play:` + SHA-256 of key/token) | the credential (server side only), cached store verdict, Dodo activation id, which group it covers, recent group moves. |
| R2 bucket `flowlink-relay-blobs` | sealed blobs at `g/<groupId>/<blobId>`; deleted on delivery, by the DO alarm at 24 h, and by a 1-day lifecycle rule as backstop. |
| Rate Limiting binding `AUTH_LIMITER` | 10 session requests / 60 s per IP and per credential. |

## Group identity (why the relay cannot learn the key, and why a group id is not enough to join)

```
groupSecret = HMAC-SHA256(macKey, "flowlink.relay.v1.group")   device -> relay, over TLS, per session request
groupId     = hex(SHA256(groupSecret))                          relay-side routing id / DO name / R2 prefix
sealKey     = HMAC-SHA256(macKey, "flowlink.relay.v1.seal")    never leaves devices
```

* HMAC is a PRF: `groupSecret` reveals nothing about `macKey` or `sealKey`. But guessing the sync key from
  `groupSecret` is possible offline at one PBKDF2 (100 000 iterations) per guess, so **Remote requires a
  generated sync key of >= 128 random bits**; clients refuse Remote with a typed passphrase.
* `groupId` is a hash of `groupSecret`, so somebody who learns a `groupId` (logs, R2 key names) still cannot
  get a session for that group.
* Even a full group member on the relay cannot forge items for other devices without `macKey`: every item
  is an FLK1 frame checked with the existing HMAC, exactly as on LAN. The relay stamps the authenticated
  sender id on each forwarded message, and receivers cross-check it with the MAC-covered `from`.

## Sealing (hiding headers from the relay, reusing FLK1 byte-for-byte)

FLK1 headers are plaintext (`fromName`, file `name`, `mime`, `dir`). Over the relay, each FLK1 frame,
hello datagram or ack is zero-padded to a length bucket (512 B .. 1 MiB in powers of two, then whole MiB)
and wrapped once: `iv || AES-256-CTR(sealKey, iv, padded)`. The relay refuses unpadded lengths, so a
buggy client cannot leak exact sizes. No separate MAC: the inner FLK1 MAC (or hello/ack `sig`) covers every
byte, so a flipped outer bit is a failed inner MAC. Acks are signed (`HMAC(macKey, "ack|iv|1/0")`) so the
relay cannot fake delivery. Receivers keep seen FLK1 `iv`s for 24 h 15 min to drop replays, and accept
`ts` up to 24 h 15 min old only for blob items. Clients reuse their AES-CTR, FLK1 writer and parser
(`test/client.ts` is a reference); sealing is a stream transform, so large files never sit in memory.

## Entitlement

* A device with a subscription sends it with its session request: Dodo license key, or Play purchase token.
* `Subscription` DO checks it with the store and caches a positive answer for 30 min
  (`ENTITLEMENT_TTL_MS`; Play: also capped by the paid-until time).
  * **Dodo:** keys of subscription products have no expiry and Dodo disables them when the subscription is on
    hold, paused, cancelled or expired. The relay calls `POST /licenses/activate` once (instance name
    "FlowLink Remote relay") - the response carries `product.product_id`, which must be one of
    `DODO_REMOTE_PRODUCT_IDS` (a valid Lifetime key gets `403 license_not_remote`; its activation is given
    back). All products share one license entitlement, so this product check is the only thing that keeps
    Lifetime keys off the relay. Later checks:
    `POST /licenses/validate` with that instance id. Public endpoints, so no Dodo API key is needed.
  * **Play:** `purchases.subscriptionsv2.get` with a service-account token (JWT RS256, cached ~1 h).
    Accepted states: ACTIVE, IN_GRACE_PERIOD, CANCELED (auto-renew off but paid until `expiryTime`). The
    product must be in `PLAY_PRODUCT_IDS`; the package is fixed by config, never taken from the client.
    Test purchases are refused unless `PLAY_ALLOW_TEST_PURCHASES = "true"`. After a valid check the relay
    acknowledges the purchase (only while `acknowledgementState` is pending; Play refunds unacknowledged
    purchases after 3 days). An acknowledge failure does not deny access and is retried at the next check.
* Lapsed subscription: the relay refuses relay access only; it never tells clients to relock local sync.
* Clients call the relay only if they hold a Remote license or the user turned Remote on, so Lifetime and
  trial devices send nothing to it.
* **One subscription covers one sync group** (the group it was last presented from). Every device of a
  covered group can get sessions with no license of its own - a Play subscriber's PCs work without a second
  purchase. Moving a subscription to another group drops it from the old group (its sockets are closed,
  code 4003); at most 3 moves per 24 h stops one key being shared round-robin between groups.
* **10 devices per group** (= per subscription; same as the Lifetime activation limit). A device unseen for
  30 days stops counting.
* When a cached answer expires, the group asks its subscriptions again. Store down + no fresh cache = 503.
* Session token: `v1.<claims>.<HMAC-SHA256>` with `RELAY_TOKEN_SECRET`, claims `{g, d, exp}`, 1 h.
  Every WS message and HTTP call re-checks it; sockets with an expired token are closed (4001).

## Relaying

* WebSocket per device. Binary message = 16-byte destination id (all-zero = broadcast) + sealed bytes. The
  relay checks size and quota, swaps the destination for the sender id and sends it to live sockets of
  that group only. Nothing is queued for offline devices (same as LAN).
* Blobs (> 1 MiB): `POST` streams into R2 through a `FixedLengthStream` (exact `Content-Length`
  enforced), recipients must be known devices of the group, a WS notice tells them, `GET` streams it out,
  `DELETE` by each recipient (or the sender) removes it. DO alarm deletes at 24 h.
* All limits are constants in `src/config.ts` and are returned to clients in the session reply.

## Threats considered

| Threat | Answer |
|---|---|
| Relay operator / Cloudflare reads data | sealed + FLK1-encrypted; relay holds no key material that decrypts |
| Stranger learns a `groupId` | cannot join (needs `groupSecret`); cannot inject (needs `macKey`) |
| Stolen session token | 1 h lifetime, bound to one group and device id |
| Shared license key | 1 group at a time, 3 moves/day, 10 devices/group |
| Lifetime key used for Remote | Dodo product id check |
| Brute-forcing license keys | 10 tries/min per IP and per key; Dodo key space |
| Store outage | fail closed for relay after cache expiry; local sync unaffected |
| Abuse as free storage / CDN | 24 h TTL, 5 GB / 200 pending blobs, 100 GB/month, blobs only to known devices |

## Not built (v1)

* Blobs above 95 MiB (zone body limit is 100 MB on Free/Pro): chunked upload would lift it. Clients
  should say "too large for Remote; connect directly".
* WebRTC / QUIC hole punching to bypass the relay.
* Usage dashboard and per-account admin tools.

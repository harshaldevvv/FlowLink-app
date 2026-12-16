# FlowLink protocol v1

Every device runs the same two listeners and the same crypto, so any device can talk to any other
(PC <-> PC, PC <-> phone, phone <-> phone).

## Shared key

All devices in a "group" are set up with the same sync key, e.g. `K7Q2-M9XA-P3TR`.

* Normalise: drop every char that is not `A-Z a-z 0-9`, then uppercase.
* `PBKDF2-HMAC-SHA256(password = normalised key, salt = "flowlink.v1.salt", iterations = 100000, 64 bytes)`
  * bytes 0..31  -> `encKey` (AES-256)
  * bytes 32..63 -> `macKey` (HMAC-SHA256)
* `group` = first 8 hex chars of `SHA256(macKey)` (lets a device say "found X, but it uses a different key").

## Discovery - UDP 47820

Every ~5-8 s each device sends a JSON datagram to every interface's directed broadcast address,
to `255.255.255.255`, and unicast to the last known IP of every remembered peer (so it still works
on networks that drop broadcasts, or over Tailscale/VPN after adding the IP once).

```json
{"app":"flowlink","v":1,"kind":"hello","id":"<uuid>","name":"Desk PC","platform":"windows",
 "port":47821,"ts":1730000000000,"group":"a1b2c3d4","sig":"<hex>"}
```

`sig = hex(HMAC(macKey, "hello|" + kind + "|" + id + "|" + name + "|" + platform + "|" + port + "|" + ts))`

A receiver that has not heard from that peer in the last 10 s answers with the same packet, `kind:"reply"`,
unicast to the sender.  A peer is "online" when it was heard from in the last 30 s.

## Transfer - TCP 47821, one connection per item

```
"FLK1"                    4 bytes magic
headerLength              int32 big-endian (<= 65536)
header                    UTF-8 JSON
ciphertext                header.size bytes, AES-256-CTR(encKey, iv), counter = full 128-bit big-endian
mac                       32 bytes HMAC-SHA256(macKey, headerBytes || ciphertext)
<- ack                    1 byte: 1 = accepted, 0 = rejected
```

Header:

```json
{"type":"clip|file","from":"<uuid>","fromName":"Phone","ts":1730000000000,"iv":"<32 hex>",
 "size":1234,"mime":"text/plain|image/png|...","name":"photo.jpg","dir":"Trip/day 1"}
```

`name` is a file name, never a path. `dir` is optional and left out for a loose file: when a folder is
sent, it is the folder the file sits in, relative to the download folder and starting with the picked
folder, with `/` separators. Senders add it only for `windows` receivers; for others they flatten the
path into `name` (`Trip - day 1 - photo.jpg`). A receiver that does not know `dir` ignores it.

A receiver that uses `dir` must refuse the transfer if any segment is empty, `.` or `..`, ends in a dot
or a space, contains a character that is invalid in file names (this covers `\` and drive letters) or is
a reserved device name (`CON`, `NUL`, `COM1`, ...). It must check that the result stays inside the
download folder, and create the folders only after the MAC verified. `name` is cleaned the same way
(path parts dropped, bad characters replaced).

Receivers reject headers whose `ts` is more than 15 minutes off, bad MACs, and clips over 50 MB.
Files are written to a temporary/pending location and only published after the MAC verifies.

## Remote / relay (FlowLink Remote subscription) - v1

Used only when a peer cannot be reached directly (LAN broadcast, unicast to remembered IP, Tailscale).
Direct always wins: a client tries the direct path first and falls back to the relay per item.
The relay is a Cloudflare Worker at `https://flowlink-relay.harshal.dev` (clients keep it in config, not
hard-coded in several places). Everything it can see in plaintext:
routing ids (group id, device ids, blob ids), the auth token, padded (bucketed) lengths and timing.
Item headers (file and folder names, device names, mime, real size) and contents are only ever inside
the end-to-end envelope. The sync key, `encKey`, `macKey` and `sealKey` never leave the devices.

### When a client may talk to the relay (privacy)

Only if the device holds a Remote license (Dodo Remote key or Play `flowlink_remote` subscription) **or**
the user turned on "Use FlowLink Remote" on that device. Lifetime/trial devices with Remote off send
nothing to the relay, not even `/v1/session`.

Remote also requires a **generated sync key** of at least 128 random bits. The relay sees `groupSecret`,
which allows offline guessing of a weak key at PBKDF2 cost. Checkable format: after normalising (see
"Shared key"), the key is **at least 26 characters, all from `ABCDEFGHJKLMNPQRSTUVWXYZ23456789`**
(32 symbols, 5 bits each, 26 chars = 130 bits), generated from a CSPRNG and shown in groups of 4 or 5
with dashes. Clients refuse to turn Remote on for any key that fails this check. Today's 12-character keys
(60 bits) do not qualify: turning Remote on means generating a new long key and entering it on every device.

### Keys (derived from the existing `macKey`)

* `groupSecret = HMAC-SHA256(macKey, "flowlink.relay.v1.group")` - 32 bytes, sent to the relay (64 hex)
  when asking for a session. Proves membership; the relay cannot get `macKey`/`encKey`/`sealKey` from it.
* `groupId = hex(SHA256(groupSecret))` - computed by the relay; the routing id. Knowing `groupId` alone
  does not let anyone join.
* `sealKey = HMAC-SHA256(macKey, "flowlink.relay.v1.seal")` - 32 bytes, AES-256 key, never sent anywhere.

Labels are ASCII, no terminator; the HMAC input is the label bytes only.

### Sealing and padding

Everything sent through the relay, inline or as a blob, is *sealed*:

```
padded = inner || 0x00 ... 0x00          length = bucket(len(inner))
sealed = iv (16 random bytes) || AES-256-CTR(sealKey, iv, padded)   counter = full 128-bit big-endian (as FLK1)
bucket(n) = 512 if n <= 512; next power of two if n <= 1 MiB; else n rounded up to a whole MiB
```

The relay refuses any sealed item whose `padded` length is not a bucket (`bad_frame` / `400 unpadded`).
`inner` is one of:

* a complete FLK1 frame exactly as on TCP 47821, byte-for-byte: `"FLK1"`, headerLength, header,
  ciphertext, mac (no ack byte). The frame is self-delimiting; bytes after the mac are padding and are
  ignored. Integrity comes from the inner FLK1 MAC; receivers run the same checks as on LAN (MAC, size
  limits, `dir`/`name` rules) with one change: **for items that arrived as a blob, `ts` may be up to
  24 h + 15 min old** (inline items keep the 15 min rule).
* a discovery datagram JSON (`kind` `hello` or `reply`), byte-for-byte as on UDP 47820, checked by its
  `sig`. `port` is `0` over the relay.
* an ack JSON: `{"kind":"ack","iv":"<32 hex>","ok":true,"sig":"<hex>"}` with
  `sig = hex(HMAC-SHA256(macKey, "ack|" + iv + "|" + ("1" or "0")))`. `iv` = the inner FLK1 header `iv`.
  Same meaning as the LAN ack byte. Receivers ignore an ack with a bad `sig`.

JSON inners: strip trailing `0x00` bytes before parsing. Tell inners apart by the first byte after
unsealing: `F` = FLK1, `{` = JSON (`kind` says which).

The outer CTR layer has no MAC on purpose: the inner FLK1 MAC / `sig` covers every byte that matters.
Never trust the relay's `from` id: the MAC-covered inner `from`/`id` is authoritative; a mismatch with
the relay's `from` is a reject.

**Replay:** the relay could resend old sealed items. Receivers remember the inner FLK1 `iv` of every
accepted item for 24 h 15 min and drop repeats (and acks for an `iv` they did not send or already got).

### Device ids on the wire

16 raw bytes = the device uuid's 32 hex digits in string order (`a1b2c3d4-...` -> `a1 b2 c3 d4 ...`).
C#: do NOT use `Guid.ToByteArray()` (mixed-endian); use `Convert.FromHexString(id.Replace("-",""))`.
All-zero (16 x `00`) = "every other device of my group that is online".

### 1. Session - `POST /v1/session`

Request (`Content-Type: application/json`, body <= 8 KiB):

```json
{"deviceId":"<uuid>","groupSecret":"<64 hex>",
 "license":{"kind":"dodo","key":"<Dodo license key>"}           // optional
 // or    {"kind":"play","purchaseToken":"<Play purchase token>"}
}
```

* A sync group can use the relay while at least one of its devices has presented a valid FlowLink
  Remote subscription. Every other device in that group then gets sessions with no license of its own
  (a Play subscriber's PCs work). A device that holds a license sends it on every session request.
* One subscription covers one group at a time (sending it from a new group moves it, at most 3 moves per
  24 h). Max 10 devices per group (devices not seen for 30 days drop off).
* Reply `200`:

```json
{"token":"v1....","expiresAt":1733650000000,
 "limits":{"inlineMax":1048576,"blobMax":99614720,"monthlyBytes":100000000000,"usedBytes":12345}}
```

  `inlineMax` / `blobMax` are the largest allowed `padded` length (an inline WS message adds 32 bytes:
  id + iv; a blob body adds 16 bytes: iv). A file fits a blob if `bucket(FLK1 frame length) <= blobMax`;
  the FLK1 frame is the file + header + 40 bytes.
* Errors (`{"error":"<code>","message":"..."}`):

| HTTP | `error` | Meaning / client action |
|---|---|---|
| 400 | `bad_request` | malformed request (bug) |
| 401 | `license_invalid` | key/token unknown, disabled, expired, on hold, or a Play test purchase |
| 402 | `no_subscription` | no active Remote subscription covers this group |
| 403 | `license_not_remote` | a valid key, but not a Remote product (e.g. a Lifetime key) |
| 403 | `device_limit` | 10 devices already in this group |
| 409 | `license_moved_too_often` | subscription moved between groups 3 times in 24 h |
| 429 | `rate_limited` | 10 requests / min per IP and per license; honour `Retry-After` |
| 503 | `entitlement_unavailable` | Dodo/Google unreachable and no fresh cached result; relay fails closed |

* The token is valid for 1 h; get a new one before `expiresAt` and reconnect. Never log or show it.
* Retry: backoff 1 s doubling to 5 min, with jitter. After `401`/`402`/`403`/`409` wait at least 15 min
  or until the user changes the license / key.

**Play (Android):** one subscription product `flowlink_remote` with base plans `monthly` and `yearly`.
After a purchase, the app sends `{"kind":"play","purchaseToken":...}`. The relay verifies it with
`purchases.subscriptionsv2.get` (states ACTIVE, IN_GRACE_PERIOD, or CANCELED until `expiryTime`;
test purchases refused in production) and then **acknowledges the purchase itself** (only while
`acknowledgementState` is pending, so repeating is harmless). The app does not need to acknowledge; doing
so as well is harmless.

**Dodo (desktop/site):** the relay activates the key once under the name "FlowLink Remote relay"
(this uses 1 of the key's activations) to learn its product id, then uses `/licenses/validate` for later
checks. Clients hold no store secrets.

When a subscription lapses the relay only refuses relay access; it sends no signal to relock local sync.

### 2. Live channel - WebSocket `GET /v1/ws`

Header `Authorization: Bearer <token>` (no token in the URL). No WebSocket extensions are needed
(clients should not offer `permessage-deflate`). One socket per device; a second socket for the same
device replaces the first (close code `4000`).

Binary messages:

```
client -> relay:  to   (16 bytes, all-zero = all online peers) || sealed
relay  -> client: from (16 bytes, set by the relay)            || sealed
```

Text messages:

| direction | message | meaning |
|---|---|---|
| relay -> client | `{"t":"peers","peers":["<uuid>",...]}` | sent once after connect: devices of the group online now |
| relay -> client | `{"t":"join","id":"<uuid>"}` / `{"t":"leave","id":"<uuid>"}` | presence changes |
| relay -> client | `{"t":"blob","id":"<blobId>","from":"<uuid>","size":<n>}` | a blob waits for you (re-sent for every pending blob after connect); `size` = sealed length |
| relay -> client | `{"t":"error","code":"offline|too_large|quota|expired|bad_frame","to":"<uuid>?"}` | item not delivered |
| client -> relay | `ping` -> relay answers `pong` | keep-alive, every 30-90 s |

Any other text from a client is `bad_frame`; acks are sealed binary items (see Sealing).
After `peers` and on every `join`, send a sealed `hello` to all-zero; answer a sealed `hello` with a
sealed `reply` unicast (same rules as UDP). A peer is online while the relay lists it.
Close codes: `4000` replaced, `4001` token expired (get a new token, reconnect), `4003` subscription
moved/ended (fall back to direct).
Inline items to an offline device are dropped (`error offline`), like LAN. Wait up to 60 s for an
inline item's ack.

### 3. Blobs (any size up to `blobMax`)

Used for items over `inlineMax`, and for items of any size to a device that is offline or asleep (it
collects them within 24 h).

1. `POST /v1/blobs?to=<uuid>[,<uuid>...]` with `Authorization: Bearer`, exact `Content-Length`, body =
   sealed bytes. Recipients must be devices of the group that had a session before.
   `201 {"id":"<blobId>"}` means **queued**, not delivered: the recipient's ack may come much later or
   never. Errors: `400 bad_request` / `400 unpadded` / `400 upload_failed` (body shorter than declared),
   `411 length_required`, `413 too_large`, `429 quota`.
2. Each recipient gets `{"t":"blob",...}` now or when it next connects (blobs wait up to 24 h).
3. Recipient: `GET /v1/blobs/<id>` (bearer) -> sealed bytes, streamed; header `x-flowlink-from`.
   Unseal, verify the FLK1 MAC (`ts` window 24 h 15 min, replay check), publish the file, send a sealed ack.
4. Recipient: `DELETE /v1/blobs/<id>` after it verified (or rejected) the item. The blob is deleted when
   every recipient deleted it, the sender deletes it (cancel), or 24 h passed. `404` = gone.

### Limits (relay config, sent in the session reply; clients must not hard-code)

Padded inline item 1 MiB; padded blob 95 MiB; 100 GB relayed per group per calendar month (UTC);
200 pending blobs / 5 GB pending per group; 10 session requests per minute per IP and per license.

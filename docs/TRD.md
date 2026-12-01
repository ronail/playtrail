# Playtrail: Technical Requirements and Design

Status: deployed. See [Verification](#verification) for what has been checked
there. The code is in [src/](../src/index.ts); the
sketches below are illustrative; the source is authoritative.
Security decisions are recorded in [adr/](adr/).

## Architecture

One Cloudflare Worker (TypeScript, no dependencies in v1), one R2 bucket and, for
rooms, one R2 object per action ([src/room.ts](../src/room.ts)).
No other database and no scheduled jobs. An R2 lifecycle rule handles retention
of logs; rooms are not expired yet.

```
game client ──PUT──▶ Worker ──put-if-absent──▶ R2 {client_id}/{batch_id}.ndjson
                                                 │ lifecycle rule: expire at 14 days
developer ──────────── S3-compatible read ───────▶ R2
```

## Setup

```toml
# wrangler.toml
name = "playtrail"
main = "src/index.ts"
compatibility_date = "2026-11-01"
# Old versions must not stay reachable on their own URLs after a fix.
preview_urls = false

[[r2_buckets]]
binding = "BUCKET"
bucket_name = "playtrail-logs"

[[ratelimits]]
name = "REGISTER_LIMIT"
namespace_id = "1001"
simple = { limit = 5, period = 60 }

[[ratelimits]]
name = "UPLOAD_LIMIT"
namespace_id = "1002"
simple = { limit = 10, period = 60 }

[[ratelimits]]
name = "ROOM_LIMIT"
namespace_id = "1003"
simple = { limit = 60, period = 60 }

[[ratelimits]]
name = "POLL_LIMIT"
namespace_id = "1004"
simple = { limit = 120, period = 60 }
```

The four `limit` values above are defaults. Rate limit bindings are deploy-time
config, so a Worker variable cannot change them. Instead, `npm run deploy` and
`npm run dev` go through [scripts/wrangler.mjs](../scripts/wrangler.mjs): if
`REGISTER_LIMIT`, `UPLOAD_LIMIT`, `ROOM_LIMIT` or `POLL_LIMIT` is set in the shell (CI passes the repository
variables of the same names), it writes `wrangler.limits.toml` with those limits
and runs Wrangler with it. Unset or empty means the default. Anything but a
positive whole number stops before Wrangler runs. `period` stays 60; Cloudflare
allows only 10 or 60.

```sh
npx wrangler r2 bucket create playtrail-logs
npx wrangler r2 bucket lifecycle add playtrail-logs --name expire-14d --expire-days 14
openssl rand -base64 32 | npx wrangler secret put MASTER_KEY
```

Also set a billing notification in the Cloudflare dashboard, keep the bucket
private, and give readers a read-only R2 token.

## API

HTTPS only. A plain HTTP request gets 403 (except on `localhost`, `127.0.0.1` and
`[::1]`, for local development) and is not redirected, so a misconfigured client
fails visibly instead of sending in the clear. Every response sends
`Strict-Transport-Security: max-age=31536000`.

Both IDs must match `[\w-]{1,64}`, and the path regex is anchored:
`^/v1/logs/([\w-]{1,64})/([\w-]{1,64})$`. This blocks path traversal.

### `POST /v1/register`

The request must carry one proof, else 401: a Google ID token (web), a Play
Integrity token (Android) or the CI build signature.
Rate limited (before the proof is checked) with `REGISTER_LIMIT`, keyed by `CF-Connecting-IP`: the
whole address for IPv4, the /64 prefix for IPv6 (the IP is not stored). The
response carries the key, so it is sent with `Cache-Control: no-store`. Returns:

```json
{"client_id": "<id>", "key": "<base64>"}
```

`key = HMAC-SHA256(MASTER_KEY, client_id)`. It is derived, not stored.

**Web proof: Google sign-in.** No build headers; the body is:

```json
{"google_id_token": "<ID token>"}
```

The Worker requires all of:

- `alg` `RS256`, and a signature that verifies against the key `kid` names in
  `https://www.googleapis.com/oauth2/v3/certs` (cached per `Cache-Control`; an
  unknown `kid` refetches at most once per 10 s per isolate, and gets 503 while
  that refetch is running or has failed)
- `iss` `accounts.google.com` or `https://accounts.google.com`
- `aud` equal to `GOOGLE_CLIENT_ID`, and `azp` equal to it or to one of the
  comma-separated `GOOGLE_PRESENTERS` (native Android or iOS client IDs; unset by
  default). A service account can choose its token's `aud`, not its `azp`. What
  `azp` holds in real native tokens is not yet verified (#18).
- `exp` not passed, and `iat` within 300 s of the server, either side
- a non-empty `sub`

Else 401, also when `GOOGLE_CLIENT_ID` is unset; 503 if the keys cannot be
fetched. `client_id` is unpadded base64url
`HMAC-SHA256(MASTER_KEY, "google\n" + sub)`, so an account always gets the same
one. No other claim is read, stored or logged. For other proofs `client_id` is a
random UUID.

**CI proof: build signature.**

| Header | Value |
|---|---|
| `X-Build` | build ID, a key of the `BUILD_KEYS` secret |
| `X-Timestamp` | Unix seconds, digits only, within 300 s of the server |
| `X-Build-Signature` | base64 Ed25519 signature of `register\n{build}\n{timestamp}` |

`BUILD_KEYS` is `{"<build>":"<base64 raw public key>"}`. Unset refuses this proof
(401); malformed is a 500.

**Android proof: Play Integrity.** No build headers; a JSON body instead:

```json
{"package_name": "com.example.game", "challenge": "<from /v1/challenge>", "integrity_token": "<Standard request token>"}
```

The app requests the token with `requestHash` = unpadded base64url
`SHA256(challenge)`. The Worker gets an access token with `GOOGLE_SA_KEY`, calls
`decodeIntegrityToken` and requires all of:

- `package_name` listed in `ANDROID_APPS` and equal to `requestPackageName`
- a valid challenge, and the matching `requestHash`
- `requestDetails.timestampMillis` within 300 s
- `appRecognitionVerdict` = `PLAY_RECOGNIZED` and an allowlisted certificate digest
- `MEETS_DEVICE_INTEGRITY`

Licensing is not required. The package and challenge are checked before Google is
called, but anyone can fetch a challenge, so junk tokens still reach Google. Google clears the verdicts of a token decoded a second time, so no nonce
is stored (not yet confirmed with a real token). `client_id` is random: verdicts
carry no install ID. Default quotas are 10,000 token requests and 10,000 decodes
per app per day. `GOOGLE_BASE` replaces both Google origins, for tests only;
it is ignored unless it points at this machine.

A request with two proofs, or part of one, gets 401. A body over 32 KB gets 413.
If Google cannot be reached or answers with anything but success or 400, register
returns 503: retry later. `GOOGLE_BASE` also replaces the origin of Google's
sign-in keys, under the same condition.

### `GET /v1/challenge`

For native app proofs. Returns `{"challenge": "{ts}.{mac}"}` with
`Cache-Control: no-store`, where `mac` is base64url
`HMAC-SHA256(MASTER_KEY, "challenge\n{ts}")`. Valid for 300 s and not single use.
Nothing is stored, it is not rate limited, and browsers are not expected to call
it.

### `PUT /v1/logs/{client_id}/{batch_id}`

Headers: `Content-Type: application/x-ndjson`,
`X-Signature: base64(HMAC-SHA256(key, client_id + "\n" + batch_id + "\n" + body))`.

`batch_id` is a ULID, generated once when the batch is sealed and reused on
every retry.

| Response | Meaning | Client action |
|---|---|---|
| 201 | stored | drop the batch |
| 200 | already stored | drop the batch |
| 401 | bad signature | register again, start a new `client_id` |
| 403 | plain HTTP | use `https://` |
| 404 | bad path | fix the client |
| 413 | over 32 KB | split the batch |
| 429 / 5xx / network | not stored or unknown | back off, retry with the same `batch_id` |

PUT rather than POST: the client names the resource, so no short-lived
idempotency key store is needed.

### Rooms

`POST` and `GET /v1/rooms/{room}/actions`. The path is anchored:
`^/v1/rooms/([0-9a-f-]{36}_[\w-]{22})/actions$`, and the MAC must match
(compared in constant time); any other room ID is 404. `POST /v1/rooms` issues
one: `crypto.randomUUID()`, `_`, then the first 22 base64url characters of
`HMAC-SHA256(MASTER_KEY, "room\n" + uuid)` (`Cache-Control: no-store`, no
signature, no limit: it costs one HMAC and stores nothing). Shared by link:
there is no member list, and no state per client.
A room exists from its first append.

Storage: `rooms/{room}/a/{seq, zero-padded to 12 digits}` in `BUCKET`, a JSON
`{seq, by, id, at, public}`. The prefix cannot collide with uploads
(`{client_id}/{batch}.ndjson`): client IDs are UUIDs or 43-character base64url
strings, never `rooms`, and no one holds a key for any other ID.

| Header | Value |
|---|---|
| `X-Client` | the caller's `client_id`; never read from the body or query |
| `X-Timestamp` | Unix seconds, digits only, within 300 s of the server |
| `X-Signature` | base64 HMAC-SHA256 with the client's key (as for uploads) |

The signed text is `room:{op}\n{room}\n{timestamp}\n` plus, for `append`
(`op`), the raw body, or for `read`, the `after` query value (`0` if absent). A
`:` cannot appear in a client ID, so no room signature is valid for an upload
and no upload signature for a room call. Order of checks: body size (413), then
signature (401), then the rate limit (429), keyed by `X-Client`: `ROOM_LIMIT`
for append, `POLL_LIMIT` for read.

**Append** body, at most 32 KB (`readBody`):

```json
{"after": 0, "id": "<[\w-]{1,64}>", "public": <any JSON>}
```

| Response | Meaning |
|---|---|
| 201 `{"seq"}` | appended |
| 200 `{"seq"}` | the object at `after + 1` is this client's own with this `id`: a retry |
| 409 `{"last"}` | `after` is not the room's last seq: fetch, then submit again |
| 400 | bad body, or a field other than the three above |
| 401 / 413 / 429 | as above |

Optional body fields: `private` (any JSON), `visible_to` (up to 16 IDs),
`release` `{to: [up to 16 IDs], after: 1..3600}` (needs a non-empty `visible_to`)
and `claim` (the seq of an earlier action). Bad ones are 400.

Stored per action: `{seq, by, at, at_ms, id, public, private, visible_to, release, claim}`
(`at_ms` is the same time as `at`, for exact comparisons, and is not returned).
`seq` is 1, 2, 3 …; `by` is
`X-Client`; `at` is the server's ISO time. The client cannot set them (a body
with `by` or `at` is 400). 
Append algorithm: (1) if `after > 0`, `head` key `after`; missing means `after`
is ahead of the room: 409 (`last` by binary search, then forward probing).
(2) `put` key `after + 1` with `If-None-Match: *`: stored, 201. (3) Otherwise
`get` it: same `by` and `id` is a retry, 200 `{seq}`; anything else is 409 with
`last` found by probing forward from there. Contract: **a retry sends the same
body, `after` included**, so it meets its own object at the same key. (The
Durable Object version also answered 200 for a retry with a newer `after`.)
Cost: 1 Class B (head) + 1 Class A (put) per append, plus 1 get when it loses.

Accepted races (weak consistency): the `head` check and the `put` are not
atomic, so a client with an `after` just ahead of a concurrent writer can leave a
gap; two submits for one seq are safe (one `put` wins). Readers stop at the
first gap. The server does no game validation.

**Read**: `GET ...?after=N` (digits, up to 15) returns
`{"actions": [{seq, by, at, id, public, ...}], "last": <room's last seq>}`, oldest
first, at most 500 with `seq > N`. Clients poll. Read algorithm: `get` key
`N + 1` alone; while every key in the batch exists, `get` the next batch in
parallel (2, 4, 8 … capped at 32); stop at the first miss, keeping the prefix.
`last` is the highest seq returned, or `N` if none. R2 bills a miss as a read, so
an idle poll costs exactly one Class B read; a poll with k new actions costs
about k + 1 (plus up to the batch size in misses when the batch overshoots).

**Visibility**: the caller is the verified `X-Client`, never the body or query. An
action with a non-empty `visible_to` that does not include the caller is still
returned, with `private` removed and `seq`, `by`, `at`, `id`, `public`,
`visible_to`, `release` and `claim` kept, so there is no seq gap and others know
whom to ask. `private` is returned to the caller R when `visible_to` is empty or
has R, or when all of these hold:

1. R is in `release.to`.
2. R appended an action with `claim` = that seq.
3. At least `release.after` s of server time passed since that claim's `at`.
4. No client in `visible_to` appended anything with `at` in
   (claim `at`, claim `at` + `after`].

Any one of R's claims may satisfy 2 to 4. Release is permanent: once true, later
actions by the owner fall outside the window, so it stays true. The window starts
at the claim's `seq`, not its time, so an owner action in the same millisecond
still counts. Accepted risk: an
owner who is slow, or offline for `after` seconds, loses the secret to anyone in
`release.to` who claims; after release it cannot be taken back. Actions are
compared by the server's clock only.

**Shuffle**: `POST /v1/rooms/{room}/hands/{hand}/shuffle` (`hand` is `[\w-]{1,64}`;
path regex `^/v1/rooms/([\w-]{22,64})/hands/([\w-]{1,64})/shuffle$`). Signed
text is `room:shuffle\n{room}/{hand}\n{timestamp}\n` plus the raw body, so a
signature is good for one hand only. Same order of checks as an append, with
`ROOM_LIMIT`. Body, at most 32 KB:

```json
{"ids": [<1..1000 unique strings or safe integers>],
 "seats": [{"user": "<id>", "count": 1, "to": ["<id>", ...], "release": {"to": [...], "after": 5}}]}
```

1 to 16 seats; `to` is 1 to 16 IDs (default `[user]`); `release` is as for an
append; the counts sum to at most `ids.length`; other fields are 400. 201
`{"seqs": [...]}` (one per seat in order, then the public action; not necessarily consecutive), 409 when this
room already shuffled this `hand` (by anyone), 400 for a bad body.

The Worker shuffles (Fisher-Yates, `crypto.getRandomValues` with
rejection sampling, so no modulo bias), then deals `count` ids to each seat in
order. Each dealt id gets 16 random bytes as a salt (base64url, no padding). Its
hash is `base64url(SHA-256(UTF-8(JSON.stringify([id, salt]))))`, `id` being the
value as `JSON.stringify` renders it after parsing (`1.0` hashes as `1`). Weak
consistency (ADR-0009): the Worker first puts the marker `rooms/{room}/hands/{hand}`
with `If-None-Match: *`; if it exists, 409, so a hand is dealt at most once even
under parallel requests. It then appends the actions one at a time, each at the next free seq
(probed forward from the room's last seq, put-if-absent, forward again on a
conflict), so other actions may fall between them. Appended
actions (`by` = caller, ID `shuffle:{hand}:{i}` and `shuffle:{hand}`, which a
client's ID cannot match because of `:`):

- per seat `i`: `public {type: "shuffle-deal", hand, seat: i}`, `private {ids, salts}`,
  `visible_to` = `to`, and the seat's `release`;
- last, public `{type: "shuffle", hand, ids, seats: [{user, count, to, release, hashes}], deals: [seq, ...]}`
  with each seat's `hashes` sorted, so they don't show which card is which, and
  `deals` the seqs of the seat actions, in seat order, because they need not be adjacent.

If the Worker dies mid-deal, the hand stays marked with some seat actions and no
public action (or part of it); that hand cannot be retried, and a client treats it as
a deal it rejects and re-deals under a new hand ID. A client that later sees `ids`
and `salts` checks them against the hashes. Whoever the shuffle is private to
learns them; the server sees all of them, as for any `private`.

Cost on R2: one Class A put for the marker, one per action (seats + 1), plus the
heads that find the last seq (a miss is billed too).

Cost on R2: a claim append adds one `head` of the claimed key (it must exist and
be at most `after`). A read evaluates release only for a hidden action whose
`release.to` has the caller; that needs the actions after it, taken from the read
when it reached the end of the room, otherwise scanned forward from the next seq,
at most 500 per such action (past that, no release: it fails closed). A
read with no such action costs nothing extra.

### Polling flag

Optional (#19, [ADR-0010](adr/0010-polling-flag.md)). When `FLAGS` is bound, a
201 append or shuffle puts `{"seq": n}` at
`base64url(HMAC-SHA256(MASTER_KEY, "flag\n" + room)).json` with
`Cache-Control: no-store`; a 200 read adds that name as `flag`. A failed put is
logged and the append still succeeds. The flag bucket holds no action data. Not
deployed: the public bucket and its custom domain are not set up, and
R2 write limits per object (about one a second) are unverified.

### CORS

`X-Signature` and `application/x-ndjson` trigger a preflight. Answer `OPTIONS`
with 204, and send these on **every** response, including errors:

```
Access-Control-Allow-Origin: *
Access-Control-Allow-Methods: GET, POST, PUT, OPTIONS
Access-Control-Allow-Headers: Content-Type, X-Signature, X-Client, X-Build, X-Timestamp, X-Build-Signature
Access-Control-Max-Age: 86400
```

`*` is acceptable because there are no cookies or ambient credentials, and it
works with game portals whose origins change.

## Event envelope (client convention)

```json
{"seq": 41, "ts": "2026-11-24T10:00:00Z", "type": "tile_discarded", "data": {}}
```

`seq` is a per-client counter for ordering and gap detection. The server never
parses the body.

## Upload sketch

```ts
interface Env {
  BUCKET: R2Bucket;
  MASTER_KEY: string;
  UPLOAD_LIMIT: RateLimit;
}
const MAX = 32 * 1024;
const enc = new TextEncoder();
const hmacKey = (raw: BufferSource, use: KeyUsage) =>
  crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, [use]);
const clientKey = async (env: Env, id: string) =>
  crypto.subtle.sign("HMAC", await hmacKey(enc.encode(env.MASTER_KEY), "sign"), enc.encode(id));

// after matching the path to (id, batch):
if (Number(req.headers.get("content-length") ?? 0) > MAX)
  return new Response("too large", { status: 413 }); // early reject only
const body = await req.arrayBuffer();
if (body.byteLength === 0) return new Response("empty", { status: 400 });
if (body.byteLength > MAX) return new Response("too large", { status: 413 }); // the real check

const msg = new Uint8Array([...enc.encode(`${id}\n${batch}\n`), ...new Uint8Array(body)]);
let ok = false;
try {
  const sig = Uint8Array.from(atob(req.headers.get("x-signature") ?? ""), c => c.charCodeAt(0));
  ok = await crypto.subtle.verify("HMAC", await hmacKey(await clientKey(env, id), "verify"), sig, msg);
} catch { /* bad base64 */ }
if (!ok) return new Response("unauthorized", { status: 401 });

// after the signature, so nobody else can use up this client's allowance
if (!(await env.UPLOAD_LIMIT.limit({ key: id })).success)
  return new Response("slow down", { status: 429 });

const key = `${id}/${batch}.ndjson`;
const put = await env.BUCKET.put(key, body, {
  onlyIf: new Headers({ "If-None-Match": "*" }), // put-if-absent
});
if (put) return new Response(null, { status: 201 });
// Only report success if the object really exists, so a client never drops data.
return new Response(null, { status: (await env.BUCKET.head(key)) ? 200 : 500 });
```

**Put-if-absent must be tested against a real bucket** (`wrangler dev --remote`),
not only locally: the wildcard behaviour on the Workers binding is not clearly
documented. Test that a first upload stores and that a second one with a
different body leaves the first unchanged.

## Client contract

1. Append actions to a local queue.
2. On flush, seal a batch (32 KB or less), assign a ULID, persist both.
3. Sign and `PUT`. Delete the batch on 200/201; otherwise retry with exponential
   backoff.
4. Never let an upload failure affect gameplay.

## Retention

The lifecycle rule expires each object 14 days after it was uploaded.

- Active players lose older batches too. This is intended: it needs no code, no
  state and no paid plan.
- Deletion is not instant at the 14-day mark; allow about a day (unverified).
- A very late retry of an expired batch stores it again. Accepted.

### Erasure on request

The developer deletes the player's prefix with any S3-compatible tool, for
example:

```sh
rclone delete r2:playtrail-logs/<client_id>/
```

This needs a write-capable token. Copies already exported must be deleted too.

## Security

Treat the endpoint as write-only and close to anonymous: a determined attacker
can register.

| Threat | Mitigation | What remains |
|---|---|---|
| Secret extracted from the game | Web builds ship none | A player can use their own token or key in a script |
| Stolen Google ID token | Accepted only within 300 s of issue | Whoever uses it in time gets that player's upload key, which stays valid. Only rotating `MASTER_KEY` revokes it |
| Replayed CI build proof | 300 s window either side | A captured request replays for 300 s, up to 600 s if stamped ahead |
| One genuine Android device registering repeatedly | Register limit only | The limit is weak, and there is no per-device cap |
| Junk Play Integrity tokens using up the decode quota | Register limit only (weak). The package and challenge checks stop only unlisted packages and bad challenges | If failed decodes count against the quota (unknown), a few addresses could use up a day's quota and stop Android registration. A hard cap would be needed |
| Leaked CI signing seed | Kept in a GitHub secret | Whoever has it can register until `ci` is removed from `BUILD_KEYS` |
| Key read off the network | HTTPS only, HSTS, `no-store` | A first request sent over `http://` is already exposed before the 403: an upload body and signature. A client set to `http://` has no protection against an active attacker, who can forward its register request over HTTPS and read the key |
| Weak `MASTER_KEY` | Setup generates 32 random bytes | Anyone registered can brute-force a weak one offline, then sign for any ID |
| Writing under another client's ID | Server-issued IDs, signed requests | Nothing known |
| Tampering | Signature covers IDs and body | Nothing known |
| Replay | Same `batch_id`, so nothing is written | An expired batch can be replayed once more |
| Storage abuse | 32 KB cap, upload limit, 14-day expiry | One ID can still hold about 6 GB; many IDs, more |
| Mass registration | One ID per Google account; limit per IPv4 address or IPv6 /64, best effort | Many accounts give many IDs. The limit is weak (see Verification). A hard cap needs a WAF rule on a custom domain or a Durable Object |
| Request flooding | Rate limits | Rejected requests still count toward the daily quota; unsigned uploads are not limited. Needs a WAF rule on a custom domain |
| Compromised CI action or old version | Actions pinned to commits; preview URLs off | A malicious npm dev dependency could still reach the deploy token. `main` is only as safe as who can push to it |
| Room ID guessed or leaked | Server-issued UUIDv4 with a MAC, signed requests, rate limits | Anyone with the ID and a registered key can read and append. A leaked link is not revocable. Rooms never expire yet, and a 32 KB cap per action is the only bound on size |
| Hostile content | Readers parse defensively, escape on display and export | Relies on readers |
| Personal data in logs | Don't enable request logging or store IPs | Players may be identifiable from content. A web player's logs are also linked to a pseudonymous ID for their Google account |

The rate limit binding is approximate and counted per Cloudflare location, so it
is not an exact cap. The Workers Free daily request quota is shared by **every
Worker in the account**: a flood can take your other Workers down until it
resets. Use a separate account if that matters.

Rotating `MASTER_KEY` invalidates every client, which then registers again. It
also changes every Google-derived `client_id`.

## Attestation (phase 2, optional)

Verify a platform token once, at `/register`. This phase needs extra libraries
or secrets.

| Platform | Mechanism | Notes |
|---|---|---|
| Android | Play Integrity standard request | Built, see [register](#post-v1register) |
| iOS | App Attest | Needs a server challenge (`GET /v1/challenge`, stateless HMAC nonce, 5 minutes) |
| Web | Google sign-in (built, see [register](#post-v1register)) | Proves an account, not our build |
| Desktop | none | Cannot register |

**Weakest-path rule:** a bot claims whichever platform is weakest, so a stronger
check on one platform adds little until the others match it.

**App Attest.** Verify the certificate chain to Apple's root, the nonce, the key
ID, the app ID hash, the `aaguid` (production, not development) and that the
counter is 0. The nonce is stateless, so one attestation can be resent within
5 minutes: derive `client_id = hex(HMAC(MASTER_KEY, "attest:" + keyId))` so a
resend returns the same ID instead of a new one. Parsing CBOR and X.509 needs
libraries and may exceed the Free plan's 10 ms CPU limit.

## Cost

Checked 2026-11-24; recheck [Workers](https://developers.cloudflare.com/workers/platform/pricing/)
and [R2](https://developers.cloudflare.com/r2/pricing/) pricing.

- Workers Free: 100k requests/day, 10 ms CPU.
- Rooms use R2 only; see [ADR-0007](adr/0007-rooms-on-r2.md). Each append is one
  Class A (put) and one Class B (head); each read costs one Class B per action
  plus one miss.
- R2 free monthly: 10 GB, 1M Class A (writes and lists), 10M Class B, free egress.
- 1,000 batches a day is about 30k writes a month and at most about 450 MB
  stored, so $0. Readers' list calls also count as Class A.

## Alternatives considered

| Option | Why not |
|---|---|
| Hosted ingest or game analytics services | None found with both idempotent writes and automatic expiry at $0 |
| AWS Lambda + S3 | Similar shape; reasonable if already on AWS |
| Worker + D1 | A schema and database for data nobody queries |
| Appending to one file | Object stores don't support it |
| Shared bearer token | Public once shipped, and allows spoofing |
| Delete a client's data after 14 days idle | Needs a sweep job that outgrows the Free plan and stored progress |

## Verification

Checked on a deployment, 2026-11-25:

- Put-if-absent works on a real bucket: a second upload with a different body
  returned 200 and left the first unchanged. The head-then-put fallback is not
  needed.
- The lifecycle command works and the `expire-14d` rule is listed.
- Both rate limit bindings deployed and returned 429 (register after 5, upload
  after 11 in one run; the limits are approximate, and see the later check below).
- A 40,000-byte body returned 413, with and without `Content-Length`. A body that
  never ends timed out instead, so early rejection of it is confirmed only
  locally. Cause not investigated.
- A browser page on another origin registered (200) and uploaded (201).

Checked again on the deployment, 2026-11-25, before the security changes were
deployed ([evidence](evidence/2026-11-25-security.md)):

- A client-sent `CF-Connecting-IP` is rejected at the edge (403, error 1000), so
  the register limit key cannot be spoofed.
- **The register limit did not hold across new connections:** over 30
  registrations, each on its own connection, all returned 200. On one reused
  connection, 429 appeared. Source IP, location and the deployed limit
  (5) were stable. Do not count on it against a deliberate client.

Checked on the deployment, 2026-11-26, after the security changes and
registration proofs were deployed
([evidence](evidence/2026-11-26-live-checks.md)):

- Plain HTTP register returns 403; HSTS and `no-store` are sent.
- Register without a proof returns 401. With the CI release key it works, and
  uploads work with the key returned.
- `GET /v1/challenge` returns 200.

Checked by hand, 2026-11-29, with a real Google account from a browser page on
`localhost` ([evidence](evidence/2026-11-29-google-signin-real-token.md)):
registration and uploads work, and signing in again gives the same `client_id`.

Still to verify:

- Rooms on a deployment: the two new rate limits and the R2 operation counts. Rooms are tested only locally.
- An overridden rate limit on a deployment. Overrides are tested only locally and
  with `wrangler deploy --dry-run`. Cloudflare documents no minimum or maximum
  for `limit`.
- On a deployment: the IPv6 /64 register limit applies and preview URLs are off.
- Android with a real token: it registers, and reuse is refused. Also CPU time
  of the RS256 signature.
- Google sign-in from a Godot web export and from a game's HTTPS origin.
  A throwaway Godot 4.7 export only loaded Google's script and drew the button.
  Also whether Google ever returns a token issued more than 300 s earlier.
- Expiry: object
  `ce3b948d-e5d8-4ca6-8386-c47f58712c1e/limit-check-008b08d0-5bcd-4488-88ed-32f583560528.ndjson`
  (uploaded 2026-11-25) should be gone by 2026-12-11.
- App Attest quotas.

## References

- [R2 object lifecycles](https://developers.cloudflare.com/r2/buckets/object-lifecycles)
- [R2 Workers API](https://developers.cloudflare.com/r2/api/workers/workers-api-reference/)
- [Rate limit binding](https://developers.cloudflare.com/workers/runtime-apis/bindings/rate-limit/)

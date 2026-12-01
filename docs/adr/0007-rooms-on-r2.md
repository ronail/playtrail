# ADR-0007: Rooms on R2 with conditional puts

**Status:** Accepted. Not deployed; checked locally only.
**Date:** 2026-12-01

## Context

Turn-based games want a minimal multiplayer backend: a shared, ordered action
list where two clients should not take the same turn (issue #14). Playtrail needs
only weak consistency and low atomicity, and R2 is already in use.

## Decision

- One R2 object per action, `rooms/{room}/a/{seq, 12 digits}`, written with
  `If-None-Match: *`. The client submits `after`; the server puts key `after + 1`.
  If that key exists, the submit is stale (409 `{last}`) unless the object is the
  caller's own with the same `id`, which is a retry (200). A retry must send the
  same body. `after` ahead of the room is 409 too.
- Reads fetch `after + 1` alone, then grow the batch (2, 4 ... 32) while every
  key hits, up to 500. An idle poll is one Class B read.
- The server issues room IDs (`POST /v1/rooms`): a UUIDv4 (122 random bits; not
  v7, whose timestamp would cut randomness and reveal when the room was made)
  plus `_` and the first 22 base64url characters of
  `HMAC-SHA256(MASTER_KEY, "room\n" + uuid)`. Any other ID is 404, so a client
  cannot pick a guessable one, and nothing is stored. Shared by link. There is no
  member list and no per-client state; anyone with the ID and a registered key
  can read and append.
- Clients poll with `GET`. No WebSocket or push. A room exists from its first append.
- Every room call is signed with the client's key over `room:{op}\n...`, checked
  before its rate limit. `by` is the signed `X-Client`; the body cannot set it.
- Separate limits: `ROOM_LIMIT` for appends, `POLL_LIMIT` for reads.
- The server does no game validation. Unknown body fields are 400.

## Options considered

| Option | Trade-off | Outcome |
|---|---|---|
| R2 conditional puts | Weak consistency; a key per seq orders writes; a small race on `after` ahead | Chosen |
| Durable Object per room | Exact ordering and atomic multi-action writes, but a second storage product, a migration, and duration billing; more than weak consistency needs | Dropped |
| D1 | Needs a schema and a global transaction for the counter | Rejected |
| Member list per room | State to store and manage; the ID in the link is enough for now | Rejected |
| WebSockets | Push is nicer; polling is simpler | Rejected |

## Cost

Checked against Cloudflare's pricing pages on 2026-12-01, assuming 4 players
polling every 2 s and one move every 10 s (about 7,600 Worker requests per
room-hour):

| Per room-hour | R2 (chosen) | Durable Object |
|---|---|---|
| Operations | ~9,000 Class B (1 per idle poll, a few per move), 360 Class A | ~7,600 requests, few SQLite rows |
| Free | 10M Class B, 1M Class A a month: ~1,100 room-hours a month | SQLite-backed only on Free; 100k requests and 13k GB-s a day |
| Paid | ~$0.005 ($0.36 / M Class B, $4.50 / M Class A) | ~$0.007 ($0.15 / M requests, plus duration: the object never idles between polls) |

Neither sets the ceiling: the Workers Free plan's 100,000 requests a day (about
13 room-hours) is reached first. A rejected conditional put still bills as
Class A. Keeping an idle poll to one read is what keeps R2 cheap; the polling
flag (#19) moves idle polls off the Worker.

## Consequences

- Races are accepted: the `head(after)` check and the `put` are not atomic, so a
  gap is possible; readers stop at the first gap. Two submits for one seq are safe.
- A retry with a newer `after` is 409, unlike the Durable Object version.
- Rooms do not expire, unlike logs. A lifecycle rule on `rooms/` is needed before
  this runs for long.
- A leaked room link cannot be revoked.
- Rooms are bound to a client ID, so rotating `MASTER_KEY` ends every `by`.

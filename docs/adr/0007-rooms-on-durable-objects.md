# ADR-0007: Rooms on Durable Objects

**Status:** Accepted. Not deployed; checked locally only.
**Date:** 2026-12-01

## Context

Turn-based games want a minimal multiplayer backend: a shared, ordered action
list where two clients cannot take the same turn (issue #14). R2 cannot do this:
objects are not appended to and nothing numbers them.

## Decision

- One SQLite-backed Durable Object per room (`ROOMS`, class `Room`) numbers actions
  with `seq`, refuses a stale `after` (409) and stores `(by, id)` uniquely so a
  retry returns the same `seq`.
- The server issues room IDs (`POST /v1/rooms`): a UUIDv4 (122 random bits; not
  v7, whose timestamp would cut randomness and reveal when the room was made)
  plus `_` and the first 22 base64url characters of
  `HMAC-SHA256(MASTER_KEY, "room\n" + uuid)`. Any other ID is 404, so a client
  cannot pick a guessable one, and nothing is stored. Shared by link. There is no
  member list and no per-client state; anyone with the ID and a registered key
  can read and append.
- Clients poll with `GET`. No WebSocket or push.
- A room exists from its first append. No create call.
- Every room call is signed with the client's key over `room:{op}\n...`, checked
  before its rate limit. `by` is the signed `X-Client`; the body cannot set it.
- Separate limits: `ROOM_LIMIT` for appends, `POLL_LIMIT` for reads.
- The server does no game validation. Unknown body fields are 400, so later
  additions are explicit.

## Options considered

| Option | Trade-off | Outcome |
|---|---|---|
| Durable Object per room | One more binding and a migration; ordering is exact | Chosen |
| D1 | Needs a schema and a global transaction for the counter | Rejected |
| R2 conditional puts | A key per seq can order writes, but reads need list calls and cost more | Rejected |
| Member list per room | State to store and manage; the ID in the link is enough for now | Rejected |
| WebSockets | Push is nicer; polling is simpler and cheaper to reason about | Rejected |

## Consequences

- Durable Objects on the Workers Free plan: whether the quotas cover polling at
  the assumed volume is **unverified**. Every poll is a request to the object.
- Rooms do not expire, unlike logs. A cleanup or alarm is needed before this
  runs for long.
- A leaked room link cannot be revoked.
- Rooms are bound to a client ID, so rotating `MASTER_KEY` ends every `by`.

# ADR-0008: Private actions, claim and release

**Status:** Accepted. Not deployed; checked locally only.
**Date:** 2026-12-01

## Context

Card-like games need a hand only one player sees, and a way on to the game when
that player disappears (issue #15).

## Decision

- An action may carry `private` and `visible_to`. A reader outside `visible_to`
  gets the action without `private`; it is never omitted, so `seq` has no gaps.
- `release {to, after}` lets a listed client claim the private part: it appends
  `claim: <seq>`, and `after` seconds later gets it, unless anyone in
  `visible_to` appended in between. Release is permanent.
- The server's clock decides (`at_ms` stored in the action beside the ISO `at`, not returned). No timers or alarms:
  the rule is evaluated on every read.

## Consequences

- The server and its storage see every `private`. This is visibility between
  clients, not encryption.
- A slow owner can lose the secret to someone in `release.to`. Accepted.
- Rooms are R2 objects (ADR-0007), so there is no schema to upgrade. A read
  evaluates release only for hidden actions addressed to the caller, scanning at
  most 500 actions past each. Past that, no release (fails closed): the window must be seen to end.
- A claim's window starts at the claim's `seq`, not its time, so an owner action
  in the same millisecond still counts.

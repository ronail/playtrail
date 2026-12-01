# ADR-0009: Server-side shuffle

**Status:** Accepted. Not deployed; checked locally only.
**Date:** 2026-12-01

## Context

A card game cannot trust any one player to shuffle (issue #16).

## Decision

- The Worker shuffles with `crypto.getRandomValues` and deals private actions
  (ADR-0008) to the seats, plus one public action with a salted SHA-256 per dealt
  id and `deals`, the seqs of the seat actions.
- Once per hand: a marker `rooms/{room}/hands/{hand}` is put with
  `If-None-Match: *` first; if it exists, 409. Only one shuffle wins it.
- Then the actions are appended one at a time at the next free seq (put-if-absent,
  forward on a conflict). Rooms are on R2 with weak consistency (ADR-0007), so
  nothing is atomic: other actions may land between the deals, which is why
  `deals` is listed.
- A Worker that dies mid-deal leaves the hand marked and partly dealt. Accepted: a
  client already has to re-deal under a new hand after a shuffle it rejects (#16).
- The signature covers `room/hand`, so it works for one hand only.
- Server action IDs contain `:`, which a client's cannot, so a client cannot
  block a hand by squatting its ID.

## Consequences

- The server sees every card. The hashes let players check a revealed card
  later; they do not hide anything from the server.
- Hashes are sorted, so the public record does not show which card went where.
- Cost: one Class A put for the marker plus one per action (seats + 1), and the
  heads that find the last seq.
- Nothing per client is stored: the state is the actions themselves.

# ADR-0009: Server-side shuffle

**Status:** Accepted. Not deployed; checked locally only.
**Date:** 2026-12-01

## Context

A card game cannot trust any one player to shuffle (issue #16).

## Decision

- The room's Durable Object shuffles with `crypto.getRandomValues` and deals
  private actions (ADR-0008) to the seats, plus one public action with a salted
  SHA-256 per dealt id. A hand is dealt once per room (409 after).
- The signature covers `room/hand`, so it works for one hand only.
- Server action IDs contain `:`, which a client's cannot, so a client cannot
  block a hand by squatting its ID.

## Consequences

- The server sees every card. The hashes let players check a revealed card
  later; they do not hide anything from the server.
- Hashes are sorted, so the public record does not show which card went where.
- Nothing per client is stored: the state is the actions themselves.

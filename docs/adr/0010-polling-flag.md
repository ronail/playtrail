# ADR-0010: Optional public polling flag

**Status:** Accepted. Not deployed; checked locally only.

## Context

Four players polling every 2 s cost 7,200 Worker requests per room-hour (#19).

## Decision

- An optional `FLAGS` R2 binding. When set, each successful append or shuffle
  writes the room's latest `seq` to a public object; reads return its name.
- The name is an HMAC of the room under `MASTER_KEY`: members learn it from a
  signed read, strangers cannot derive it. The newline keeps it apart from
  client keys and challenges.
- Best effort: a flag write never fails the append. Clients keep a slow
  fallback read for a flag left behind.
- Unbound by default, so deploys need no new infrastructure.

## Consequences

- Turning it on needs a public bucket on a custom domain (account setup).
- The first step the issue suggests, polling every 5 s, is a client change and
  needs nothing here.

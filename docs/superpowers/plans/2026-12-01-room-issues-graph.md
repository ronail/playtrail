# Graph prompt: implement the room issues (#14, #15, #16)

Orchestrator: the main Claude Code session. Roles from `~/.claude/agents/`: `executor`, `tester`, `critic`. No router or hooks: routing is a fixed loop the orchestrator runs.

## Scope

| Issue | Status | Branch | PR base |
|---|---|---|---|
| #14 room actions | build | `claude/room-actions` off `origin/main` | `main` |
| #15 `visible_to`, claim and release | build | `claude/visible-to` off `claude/room-actions` | `claude/room-actions` |
| #16 shuffle | build | `claude/shuffle` off `claude/visible-to` | `claude/visible-to` |
| #18 mobile sign-in | blocked | none | Acceptance needs real Android and iOS ID tokens. The allowlist change depends on what their `azp` holds. |
| #19 polling flag | deferred | none | The issue says to poll every 5 s first. The flag needs a public R2 bucket on a custom domain, which is account setup. |

The work is serial: each issue builds on the previous branch. Never merge, because a push to `main` deploys.

## Decisions (defaults, stated in each PR)

- **Room access:** the server issues room IDs (`POST /v1/rooms`): UUIDv4 + `_` + a 22-character MAC under `MASTER_KEY`, shared by link. Any other ID gets 404. (Changed after review: originally any `[\w-]{22,64}` the client chose.) No member list and no stored per-client state.
- **Transport:** polling. **Creation:** a room exists from its first append.
- **Storage:** one R2 object per action in `BUCKET`, key `rooms/{room}/a/{seq:012}`, written with `If-None-Match: *` (a Durable Object was dropped: weak consistency suffices; see ADR-0007). Appends are not atomic across keys.
- **Auth for every room call (#15: read authentication):**
  - Headers: `X-Client: <client_id>`, `X-Timestamp: <unix s>`, `X-Signature: base64 HMAC-SHA256`.
  - The key is the client's existing key.
  - Signed text: `room:<op>\n<room>\n<ts>\n` + `<extra>`, where `<op>` is `append`, `read` or `shuffle`.
    - `<extra>` for append and shuffle: the raw body.
    - `<extra>` for read: `<after>`.
  - The `:` cannot appear in `[\w-]`, so no room signature is ever a valid upload signature.
  - The timestamp must be within `WINDOW` (`fresh()` in `src/proof.ts`).
  - The caller is `X-Client`, never anything in the body or query.
- **Routes:**
  - `POST /v1/rooms/{room}/actions`
    - Body: `{"after": <last seq seen, 0 for none>, "id": "<client action id [\w-]{1,64}>", "public": <any JSON>}`.
    - 201 `{"seq"}` when appended.
    - 200 `{"seq"}` when this `by`+`id` already landed (a retry).
    - 409 `{"last"}` when `after` is stale.
    - 400 for a bad body.
  - `GET /v1/rooms/{room}/actions?after=N`: 200 `{"actions": [...], "last": <seq>}`, oldest first, at most 500.
  - #16 adds `POST /v1/rooms/{room}/hands/{hand}/shuffle`.
- **Stored action:** `{seq, by, at, id, public}`.
  - The server sets `by` and `at`. The client can't set them.
  - #15 adds `private`, `visible_to`, `release` and `claim`.
- **Limits:**
  - New `ROOM_LIMIT` (appends and shuffles, 60 per 60 s) and `POLL_LIMIT` (reads, 120 per 60 s), each keyed by client ID and applied after the signature check.
  - Both get overrides in `scripts/wrangler.mjs`, like `UPLOAD_LIMIT`.
- **Bodies:** stay within 32 KB through `readBody`.
- **CORS:** add `GET` and `X-Client` in `src/index.ts`, and in the exact-match constant in `test/api.test.mjs`.
- **#15 rules:**
  - Fetch strips `private` (never omits the action) unless one of these holds:
    - `visible_to` is empty or missing.
    - The caller is in `visible_to`.
    - The claim and release rule holds. All four conditions in the issue are checked using the server's `at`.
  - `visible_to` and `release.to` are lists of client IDs, up to 16 entries, with `release.after` an integer from 1 to 3600.
  - A claim is `{"claim": <seq>}` on an ordinary append.
- **#16 rules:**
  - Request: `{"ids": [...], "seats": [{"user": "<id>", "count": n, "to": [<ids>]?, "release"?: {...}}]}`.
    - `ids` are JSON strings or integers.
    - The counts must sum to no more than the length of `ids`.
  - Deal with a Fisher-Yates shuffle using `crypto.getRandomValues`, with rejection sampling.
  - Each dealt ID gets a 16-byte salt.
  - Hash: `sha256(UTF-8(JSON.stringify([id, salt_base64url])))`, written as base64url.
  - Append one private action per seat: `private: {ids, salts}`, `visible_to` = `to` (default `[user]`), with its `release`.
  - Append one public action: `{type: "shuffle", hand, ids, seats: [{user, count, to, release, hashes}]}`, with each seat's hashes sorted.
  - The second shuffle for the same room and hand gets 409.
  - The appends are atomic inside the Durable Object.
  - A shuffle doesn't take `after`. It is server-ordered.

## Loop, once per issue, in order

```
executor ──> tester ──pass──> critic ──pass──> orchestrator: evidence, commit, push, PR
   ^           │fail             │fail
   └───────────┴─────────────────┘   (at most 2 rounds, then stop and report)
```

### executor prompt

> Repo `the repo root`, branch `<branch>` (already checked out). Implement issue #<n> as specified in `docs/superpowers/plans/2026-12-01-room-issues-graph.md` (the Decisions section) and the issue text below. Read `src/index.ts`, `src/proof.ts`, `test/api.test.mjs`, `scripts/wrangler.mjs`, `wrangler.toml`, `README.md`, `docs/PRD.md` and `docs/TRD.md` first, and match their style: terse, few files, comments only for non-obvious reasons. Add black-box tests to `test/api.test.mjs`. Update `README.md` (with an example), `docs/PRD.md`, `docs/TRD.md`, and add an ADR in `docs/adr/` if a design decision is new. Run `npm run check` and `npm test` until both pass. Do not commit. Return the files you changed and the test summary line.
> Issue: <issue body>
> Critic or tester feedback from the last round, if any: <feedback>

### tester prompt

> In `the repo root`, run `npm run check` and `npm test`. Report pass or fail, the summary lines, and for each failure the test name, assertion and likely cause. Do not edit files.

### critic prompt

> Review `git diff origin/<base>` in `the repo root` for issue #<n>. Criteria:
> 1. Every acceptance item in the issue below is met and has a test.
> 2. The Decisions section of `docs/superpowers/plans/2026-12-01-room-issues-graph.md` is followed.
> 3. Every item on the `.github/PULL_REQUEST_TEMPLATE.md` checklist holds. In particular: signatures are domain-separated and checked before rate limits; CORS headers are on every response; bodies stay within 32 KB; there is no stored per-client state.
> 4. There are no bugs in sequencing, idempotency or visibility. Is a hidden `private` field ever leaked?
> 5. The docs are updated.
>
> Return PASS or FAIL with numbered, concrete defects (file:line). Do not fix anything.

## State crossing edges

- **orchestrator → executor:** issue number, issue body, branch, and the feedback list.
- **executor → tester:** the working tree.
- **tester → critic or executor:** pass or fail, plus the failures.
- **critic → orchestrator or executor:** the verdict and the defect list.
- **orchestrator → PR:**
  - `docs/evidence/2026-12-01-<slug>.md` with the real `npm test` and `npm run check` output.
  - A body built from the PR template, including the decisions and anything not verified (for example, the deployment has not been tested).

## Where the code departed from this plan

- Shuffle signs `room:shuffle\n<room>/<hand>\n<ts>\n` + body, so a signature is good for one hand only.
- Server-made action IDs use `:` (`shuffle:<hand>`), which a client action ID cannot contain.
- A claim window starts at the claim's `seq`, not its time.

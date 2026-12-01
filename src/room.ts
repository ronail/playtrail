const ID = /^[\w-]{1,64}$/;
const MAX_BATCH = 32;
const CAP = 500;

// Rooms live in R2, one object per action, and need only weak consistency (ADR-0007).
// The prefix cannot collide with uploads ({client_id}/{batch}.ndjson): client IDs are
// UUIDs or 43-character base64url strings, never "rooms", and nobody holds a key for another ID.
// Only the Worker calls these, after checking the signature; `by` is the verified caller.
const key = (room: string, seq: number) => `rooms/${room}/a/${String(seq).padStart(12, "0")}`;

type Action = { seq: number; by: string; id: string; at: string; public: unknown };

// Consecutive seqs after `after`, up to `cap`. R2 bills a miss too, so start with one read (an idle
// poll costs one) and double the parallel batch (1, 2, 4 ... 32) while every key hits.
async function scan(bucket: R2Bucket, room: string, after: number, cap: number, full: boolean): Promise<Action[]> {
  const found: Action[] = [];
  let size = 1;
  while (found.length < cap) {
    const from = after + found.length + 1;
    const batch = await Promise.all(
      Array.from({ length: Math.min(size, cap - found.length) }, async (_, i) => {
        const k = key(room, from + i);
        if (full) return (await bucket.get(k))?.json<Action>() ?? null;
        return (await bucket.head(k)) ? ({ seq: from + i } as Action) : null;
      }),
    );
    const hit = batch.findIndex((action) => !action);
    found.push(...batch.slice(0, hit < 0 ? batch.length : hit) as Action[]);
    if (hit >= 0) break;
    size = Math.min(size * 2, MAX_BATCH);
  }
  return found;
}

// The highest seq at or after `from`, given that `from` exists (or is 0).
async function lastFrom(bucket: R2Bucket, room: string, from: number): Promise<number> {
  for (;;) {
    const more = await scan(bucket, room, from, CAP, false);
    if (!more.length) return from;
    from = more[more.length - 1].seq;
  }
}

// ponytail: binary search assumes no gaps; a client with an `after` far ahead is a bug, so ~40 heads is fine.
async function lastBefore(bucket: R2Bucket, room: string, after: number): Promise<number> {
  let lo = 0, hi = Math.min(after, 1e12);
  while (hi - lo > 1) {
    const mid = Math.floor((lo + hi) / 2);
    if (await bucket.head(key(room, mid))) lo = mid;
    else hi = mid;
  }
  return lastFrom(bucket, room, lo);
}

export async function readActions(bucket: R2Bucket, room: string, after: number): Promise<Response> {
  const actions = await scan(bucket, room, after, CAP, true);
  return Response.json({ actions, last: actions.length ? actions[actions.length - 1].seq : after });
}

// Contract: a retry sends the same body, `after` included, so it meets its own object at the same key.
export async function appendAction(bucket: R2Bucket, room: string, by: string, text: string): Promise<Response> {
  let body: { after?: unknown; id?: unknown; public?: unknown };
  try {
    body = JSON.parse(text);
  } catch {
    return new Response("bad body", { status: 400 });
  }
  // Unknown fields are refused, so a client can never set `by` or `at`.
  const { after, id, public: data, ...rest } = body ?? {};
  if (
    !body || typeof body !== "object" || Array.isArray(body) || Object.keys(rest).length ||
    !Number.isSafeInteger(after) || (after as number) < 0 || typeof id !== "string" || !ID.test(id) || !("public" in body)
  )
    return new Response("bad body", { status: 400 });

  const n = after as number;
  const stale = async (from: number) => Response.json({ last: await lastFrom(bucket, room, from) }, { status: 409 });
  // ponytail: this check and the put below can race (weak consistency is accepted); a gap is then possible but harmless.
  if (n > 0 && !(await bucket.head(key(room, n)))) return Response.json({ last: await lastBefore(bucket, room, n) }, { status: 409 });

  const seq = n + 1;
  const action: Action = { seq, by, id, at: new Date().toISOString(), public: data };
  const put = await bucket.put(key(room, seq), JSON.stringify(action), { onlyIf: new Headers({ "If-None-Match": "*" }) });
  if (put) return Response.json({ seq }, { status: 201 });
  const taken = await (await bucket.get(key(room, seq)))?.json<Action>();
  if (taken?.by === by && taken.id === id) return Response.json({ seq });
  return stale(seq);
}

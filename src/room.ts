import { toBase64Url } from "./proof";

const ID = /^[\w-]{1,64}$/;

const MAX_BATCH = 32;
const CAP = 500;
const ids = (v: unknown): v is string[] => Array.isArray(v) && v.length <= 16 && v.every((x) => typeof x === "string" && ID.test(x));

// Rooms live in R2, one object per action, and need only weak consistency (ADR-0007).
// The prefix cannot collide with uploads ({client_id}/{batch}.ndjson): client IDs are
// UUIDs or 43-character base64url strings, never "rooms", and nobody holds a key for another ID.
// Only the Worker calls these, after checking the signature; `by` is the verified caller.
const key = (room: string, seq: number) => `rooms/${room}/a/${String(seq).padStart(12, "0")}`;

// Same checks as an append's release.
const releaseOk = (r: any) =>
  !!r && typeof r === "object" && Object.keys(r).length === 2 && ids(r.to) && Number.isSafeInteger(r.after) && r.after >= 1 && r.after <= 3600;

// Uniform in [0, n): reject the tail of the range that would bias a modulo.
function below(n: number): number {
  const limit = 2 ** 32 - (2 ** 32 % n);
  const x = new Uint32Array(1);
  do crypto.getRandomValues(x);
  while (x[0] >= limit);
  return x[0] % n;
}

type Release = { to: string[]; after: number };
// `at_ms` is stored for the release rule and never returned. `visible_to` is stored only when non-empty.
type Action = {
  seq: number; by: string; id: string; at: string; at_ms: number; public: unknown;
  private?: unknown; visible_to?: string[]; release?: Release; claim?: number;
};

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

// Claim and release: `me` is in release.to, and one of its claims on `x.seq` is `after` s old with no
// action by anyone in visible_to inside that window. Once true it stays true: later actions by the
// owner are outside the window. `later` is every action after x, so the claim is found in it.
// `complete`: `later` runs to the end of the room. If not, the window must be seen to end, or no release.
function released(x: Action, [later, complete]: [Action[], boolean], me: string): boolean {
  const ms = x.release!.after * 1000;
  return later.some(
    (c) =>
      c.by === me && c.claim === x.seq && Date.now() >= c.at_ms + ms &&
      (complete || later.some((a) => a.seq > c.seq && a.at_ms > c.at_ms + ms)) &&
      // After the claim by seq, not by time: an owner action in the same millisecond still counts.
      !later.some((a) => a.seq > c.seq && a.at_ms <= c.at_ms + ms && x.visible_to!.includes(a.by)),
  );
}

// `me` is the verified caller. A hidden action keeps every field but `private`, so seqs have no gaps.
export async function readActions(bucket: R2Bucket, room: string, after: number, me: string): Promise<Response> {
  const loaded = await scan(bucket, room, after, CAP, true);
  // The actions after x: reuse the read when it reaches the end of the room (it stopped on a miss,
  // not on the cap), otherwise scan on. Only done for a hidden action addressed to `me`, so the common read costs nothing extra.
  // ponytail: at most 500 more actions are looked at; past that a claim is missed (fails closed: no
  // release). Page or index by claim if rooms get that long.
  const later = async (x: Action): Promise<[Action[], boolean]> => {
    const base = loaded.filter((a) => a.seq > x.seq);
    if (loaded.length < CAP) return [base, true];
    const more = await scan(bucket, room, loaded[loaded.length - 1].seq, CAP, true);
    return [[...base, ...more], more.length < CAP];
  };
  const actions = await Promise.all(
    loaded.map(async (x) => {
      const { at_ms, private: priv, ...out } = x;
      const hidden = x.visible_to?.length && !x.visible_to.includes(me);
      const show = priv !== undefined && (!hidden || (x.release?.to.includes(me) && released(x, await later(x), me)));
      return show ? { ...out, private: priv } : out;
    }),
  );
  return Response.json({ actions, last: loaded.length ? loaded[loaded.length - 1].seq : after });
}

// Contract: a retry sends the same body, `after` included, so it meets its own object at the same key.
export async function appendAction(bucket: R2Bucket, room: string, by: string, text: string): Promise<Response> {
  let body: { after?: unknown; id?: unknown; public?: unknown; private?: unknown; visible_to?: any; release?: any; claim?: unknown };
  try {
    body = JSON.parse(text);
  } catch {
    return new Response("bad body", { status: 400 });
  }
  // Unknown fields are refused, so a client can never set `by` or `at`.
  const { after, id, public: data, private: priv, visible_to: vt, release, claim, ...rest } = body ?? {};
  if (
    !body || typeof body !== "object" || Array.isArray(body) || Object.keys(rest).length ||
    !Number.isSafeInteger(after) || (after as number) < 0 || typeof id !== "string" || !ID.test(id) || !("public" in body) ||
    (vt !== undefined && !ids(vt)) ||
    (release !== undefined &&
      (!vt?.length || !release || typeof release !== "object" || Object.keys(release).length !== 2 || !ids(release.to) ||
        !Number.isSafeInteger(release.after) || release.after < 1 || release.after > 3600)) ||
    (claim !== undefined && (!Number.isSafeInteger(claim) || (claim as number) < 1))
  )
    return new Response("bad body", { status: 400 });

  const n = after as number;
  const stale = async (from: number) => Response.json({ last: await lastFrom(bucket, room, from) }, { status: 409 });
  // ponytail: this check and the put below can race (weak consistency is accepted); a gap is then possible but harmless.
  if (n > 0 && !(await bucket.head(key(room, n)))) return Response.json({ last: await lastBefore(bucket, room, n) }, { status: 409 });

  // A claim names an action that exists, and one before this.
  if (claim !== undefined && ((claim as number) > n || !(await bucket.head(key(room, claim as number))))) return new Response("bad body", { status: 400 });

  const seq = n + 1;
  const now = new Date();
  const action: Action = {
    seq, by, id, at: now.toISOString(), at_ms: now.getTime(), public: data,
    ...(priv !== undefined && { private: priv }), ...(vt?.length && { visible_to: vt }), ...(release && { release }), ...(claim !== undefined && { claim: claim as number }),
  };
  const put = await bucket.put(key(room, seq), JSON.stringify(action), { onlyIf: new Headers({ "If-None-Match": "*" }) });
  if (put) return Response.json({ seq }, { status: 201 });
  const taken = await (await bucket.get(key(room, seq)))?.json<Action>();
  if (taken?.by === by && taken.id === id) return Response.json({ seq });
  return stale(seq);
}

// POST /rooms/<room>/hands/<hand>/shuffle. `by` is the verified caller.
// ponytail: no atomicity (ADR-0009). A marker object is put first, so a hand is dealt at most once. The
// deal actions are then appended one by one at the next free seq, so other actions may interleave (the
// public action lists the deals' seqs in `deals`). If the Worker dies mid-deal the hand stays marked
// with a partial deal, and clients re-deal with a new hand ID, as they must for a deal they reject.
export async function shuffle(bucket: R2Bucket, room: string, by: string, hand: string, text: string): Promise<Response> {
  const bad = () => new Response("bad body", { status: 400 });
  let b: any;
  try {
    b = JSON.parse(text);
  } catch {
    return bad();
  }
  if (!b || typeof b !== "object" || Object.keys(b).length !== 2 || !Array.isArray(b.ids) || !Array.isArray(b.seats)) return bad();
  const all: (string | number)[] = b.ids;
  if (all.length > 1000 || b.seats.length < 1 || b.seats.length > 16) return bad();
  if (!all.every((x) => typeof x === "string" || Number.isSafeInteger(x)) || new Set(all.map((x) => JSON.stringify(x))).size !== all.length) return bad();
  let total = 0;
  const seats: { user: string; count: number; to: string[]; release?: Release }[] = [];
  for (const s of b.seats) {
    if (!s || typeof s !== "object" || Array.isArray(s)) return bad();
    const { user, count, to = [user], release, ...rest } = s;
    if (
      Object.keys(rest).length || typeof user !== "string" || !ID.test(user) || !Number.isSafeInteger(count) || count < 1 ||
      !ids(to) || !to.length || (release !== undefined && !releaseOk(release))
    )
      return bad();
    total += count;
    seats.push({ user, count, to, release });
  }
  if (total > all.length) return bad();

  // Once per hand: whoever puts the marker deals.
  const marker = await bucket.put(`rooms/${room}/hands/${hand}`, by, { onlyIf: new Headers({ "If-None-Match": "*" }) });
  if (!marker) return new Response("already shuffled", { status: 409 });

  const deck = [...all];
  for (let i = deck.length - 1; i > 0; i--) {
    const j = below(i + 1);
    [deck[i], deck[j]] = [deck[j], deck[i]];
  }
  let at = 0;
  const dealt = await Promise.all(
    seats.map(async (s) => {
      const mine = deck.slice(at, (at += s.count));
      const salts = mine.map(() => toBase64Url(crypto.getRandomValues(new Uint8Array(16))));
      const hashes = await Promise.all(
        mine.map(async (id, i) => toBase64Url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(JSON.stringify([id, salts[i]]))))),
      );
      return { ids: mine, salts, hashes: hashes.sort() };
    }),
  );

  // Put-if-absent at the next free seq, moving forward on a conflict.
  let seq = await lastFrom(bucket, room, 0);
  const now = new Date();
  const append = async (id: string, pub: unknown, priv?: unknown, vt?: string[], release?: Release): Promise<number> => {
    for (;;) {
      seq++;
      const action: Action = {
        seq, by, id, at: now.toISOString(), at_ms: now.getTime(), public: pub,
        ...(priv !== undefined && { private: priv }), ...(vt?.length && { visible_to: vt }), ...(release && { release }),
      };
      if (await bucket.put(key(room, seq), JSON.stringify(action), { onlyIf: new Headers({ "If-None-Match": "*" }) })) return seq;
    }
  };
  // `:` is not allowed in a client's action ID, so these cannot collide with or be squatted by one.
  const deals: number[] = [];
  for (const [i, s] of seats.entries())
    deals.push(await append(`shuffle:${hand}:${i}`, { type: "shuffle-deal", hand, seat: i }, { ids: dealt[i].ids, salts: dealt[i].salts }, s.to, s.release));
  const last = await append(`shuffle:${hand}`, {
    type: "shuffle",
    hand,
    ids: all,
    seats: seats.map((s, i) => ({ user: s.user, count: s.count, to: s.to, release: s.release, hashes: dealt[i].hashes })),
    deals,
  });
  return Response.json({ seqs: [...deals, last] }, { status: 201 });
}

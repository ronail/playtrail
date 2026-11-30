const ID = /^[\w-]{1,64}$/;
import { toBase64Url } from "./proof";

const ids = (v: unknown): v is string[] => Array.isArray(v) && v.length <= 16 && v.every((x) => typeof x === "string" && ID.test(x));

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

// One room, one object: it handles one request at a time, and there is no await between
// reading the last seq and inserting, so numbering cannot race. Only the Worker calls it,
// after checking the signature; X-By is the verified caller.
export class Room {
  private sql: SqlStorage;

  constructor(ctx: DurableObjectState) {
    this.sql = ctx.storage.sql;
    this.sql.exec(
      'CREATE TABLE IF NOT EXISTS actions (seq INTEGER PRIMARY KEY, "by" TEXT NOT NULL, id TEXT NOT NULL, at TEXT NOT NULL, at_ms INTEGER NOT NULL, public TEXT NOT NULL, private TEXT, visible_to TEXT, release TEXT, claim INTEGER, UNIQUE ("by", id))',
    );
    // Rooms made before visibility existed: add the missing columns.
    const have = new Set(this.sql.exec("SELECT name FROM pragma_table_info('actions')").toArray().map((r) => r.name));
    for (const col of ["at_ms INTEGER NOT NULL DEFAULT 0", "private TEXT", "visible_to TEXT", "release TEXT", "claim INTEGER"])
      if (!have.has(col.split(" ")[0])) this.sql.exec(`ALTER TABLE actions ADD COLUMN ${col}`);
  }

  private last = () => this.sql.exec("SELECT COALESCE(MAX(seq), 0) AS n FROM actions").one().n as number;

  // Claim and release: `me` is in release.to, and one of its claims on `seq` is `after` s old with
  // no action by anyone in visible_to inside that window. Once true it stays true: later actions
  // by the owner are outside the window.
  private released(seq: number, release: { to: string[]; after: number } | undefined, me: string, vt: string[]) {
    if (!release?.to.includes(me)) return false;
    const ms = release.after * 1000;
    return this.sql
      .exec('SELECT seq, at_ms FROM actions WHERE "by" = ? AND claim = ? ORDER BY seq', me, seq)
      .toArray()
      .some((c) => {
        const t = c.at_ms as number;
        // After the claim by seq, not by time: an owner action in the same millisecond still counts.
        return (
          Date.now() >= t + ms &&
          !this.sql.exec('SELECT "by" FROM actions WHERE seq > ? AND at_ms <= ?', c.seq, t + ms).toArray().some((x) => vt.includes(x.by as string))
        );
      });
  }

  // POST /shuffle/<hand>. The hashes (async) are made first; the check and the inserts that follow
  // have no await, so nothing can interleave and a hand is dealt at most once.
  private async shuffle(by: string, hand: string, text: string): Promise<Response> {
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
    const seats: { user: string; count: number; to: string[]; release?: { to: string[]; after: number } }[] = [];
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
    if (this.sql.exec("SELECT 1 FROM actions WHERE id = ?", `shuffle:${hand}`).toArray().length) return new Response("already shuffled", { status: 409 });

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

    // No await from here on.
    if (this.sql.exec("SELECT 1 FROM actions WHERE id = ?", `shuffle:${hand}`).toArray().length) return new Response("already shuffled", { status: 409 });
    const now = new Date();
    const put = (id: string, pub: unknown, priv?: unknown, vt?: string[], release?: unknown) =>
      this.sql
        .exec(
          'INSERT INTO actions ("by", id, at, at_ms, public, private, visible_to, release) VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING seq',
          by, id, now.toISOString(), now.getTime(), JSON.stringify(pub), priv === undefined ? null : JSON.stringify(priv),
          vt ? JSON.stringify(vt) : null, release === undefined ? null : JSON.stringify(release),
        )
        .one().seq as number;
    // `:` is not allowed in a client's action ID, so these cannot collide with or be squatted by one.
    const seqs = seats.map((s, i) =>
      put(`shuffle:${hand}:${i}`, { type: "shuffle-deal", hand, seat: i }, { ids: dealt[i].ids, salts: dealt[i].salts }, s.to, s.release),
    );
    seqs.push(
      put(`shuffle:${hand}`, {
        type: "shuffle",
        hand,
        ids: all,
        seats: seats.map((s, i) => ({ user: s.user, count: s.count, to: s.to, release: s.release, hashes: dealt[i].hashes })),
      }),
    );
    return Response.json({ seqs }, { status: 201 });
  }

  async fetch(req: Request): Promise<Response> {
    const hand = /^\/shuffle\/([\w-]+)$/.exec(new URL(req.url).pathname)?.[1];
    if (hand) return this.shuffle(req.headers.get("X-By") ?? "", hand, await req.text());
    if (req.method === "GET") {
      const after = Number(new URL(req.url).searchParams.get("after"));
      const me = req.headers.get("X-By") ?? "";
      const actions = this.sql
        .exec("SELECT * FROM actions WHERE seq > ? ORDER BY seq LIMIT 500", after)
        .toArray()
        .map((r) => {
          const vt: string[] = r.visible_to ? JSON.parse(r.visible_to as string) : [];
          const release = r.release ? JSON.parse(r.release as string) : undefined;
          const out: Record<string, unknown> = { seq: r.seq, by: r.by, at: r.at, id: r.id, public: JSON.parse(r.public as string) };
          if (vt.length) out.visible_to = vt;
          if (release) out.release = release;
          if (r.claim !== null) out.claim = r.claim;
          if (r.private !== null && (!vt.length || vt.includes(me) || this.released(r.seq as number, release, me, vt)))
            out.private = JSON.parse(r.private as string);
          return out;
        });
      return Response.json({ actions, last: this.last() });
    }

    const by = req.headers.get("X-By") ?? "";
    let body: { after?: unknown; id?: unknown; public?: unknown; private?: unknown; visible_to?: any; release?: any; claim?: unknown };
    try {
      body = JSON.parse(await req.text());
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

    // First, because a retry's `after` is stale by then.
    const seen = this.sql.exec('SELECT seq FROM actions WHERE "by" = ? AND id = ?', by, id).toArray()[0];
    if (seen) return Response.json({ seq: seen.seq });
    const last = this.last();
    if (after !== last) return Response.json({ last }, { status: 409 });
    if (claim !== undefined && (claim as number) > last) return new Response("bad body", { status: 400 });
    const now = new Date();
    const j = (v: unknown) => (v === undefined ? null : JSON.stringify(v));
    const { seq } = this.sql
      .exec(
        'INSERT INTO actions ("by", id, at, at_ms, public, private, visible_to, release, claim) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING seq',
        by, id, now.toISOString(), now.getTime(), JSON.stringify(data), j(priv), vt?.length ? j(vt) : null, j(release), claim ?? null,
      )
      .one();
    return Response.json({ seq }, { status: 201 });
  }
}

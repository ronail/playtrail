const ID = /^[\w-]{1,64}$/;

// One room, one object: it handles one request at a time, and there is no await between
// reading the last seq and inserting, so numbering cannot race. Only the Worker calls it,
// after checking the signature; X-By is the verified caller.
export class Room {
  private sql: SqlStorage;

  constructor(ctx: DurableObjectState) {
    this.sql = ctx.storage.sql;
    this.sql.exec(
      'CREATE TABLE IF NOT EXISTS actions (seq INTEGER PRIMARY KEY, "by" TEXT NOT NULL, id TEXT NOT NULL, at TEXT NOT NULL, public TEXT NOT NULL, UNIQUE ("by", id))',
    );
  }

  private last = () => this.sql.exec("SELECT COALESCE(MAX(seq), 0) AS n FROM actions").one().n as number;

  async fetch(req: Request): Promise<Response> {
    if (req.method === "GET") {
      const after = Number(new URL(req.url).searchParams.get("after"));
      const actions = this.sql
        .exec('SELECT seq, "by", at, id, public FROM actions WHERE seq > ? ORDER BY seq LIMIT 500', after)
        .toArray()
        .map((row) => ({ ...row, public: JSON.parse(row.public as string) }));
      return Response.json({ actions, last: this.last() });
    }

    const by = req.headers.get("X-By") ?? "";
    let body: { after?: unknown; id?: unknown; public?: unknown };
    try {
      body = JSON.parse(await req.text());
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

    // First, because a retry's `after` is stale by then.
    const seen = this.sql.exec('SELECT seq FROM actions WHERE "by" = ? AND id = ?', by, id).toArray()[0];
    if (seen) return Response.json({ seq: seen.seq });
    const last = this.last();
    if (after !== last) return Response.json({ last }, { status: 409 });
    const { seq } = this.sql
      .exec('INSERT INTO actions ("by", id, at, public) VALUES (?, ?, ?, ?) RETURNING seq', by, id, new Date().toISOString(), JSON.stringify(data))
      .one();
    return Response.json({ seq }, { status: 201 });
  }
}

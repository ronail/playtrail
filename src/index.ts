import { fresh, fromBuild, fromGoogle, fromPlay, hmacKey, LOCAL_HOSTS, newChallenge, toBase64Url, type GoogleEnv, type PlayEnv } from "./proof";

export { Room } from "./room";

interface Env extends PlayEnv, GoogleEnv {
  BUCKET: R2Bucket;
  BUILD_KEYS?: string;
  REGISTER_LIMIT: RateLimit;
  UPLOAD_LIMIT: RateLimit;
  ROOM_LIMIT: RateLimit;
  POLL_LIMIT: RateLimit;
  ROOMS: DurableObjectNamespace;
  FLAGS?: R2Bucket; // optional public bucket for polling flags (#19)
}

const MAX = 32 * 1024;
const LOG_PATH = /^\/v1\/logs\/([\w-]{1,64})\/([\w-]{1,64})$/;
// A room ID is a UUIDv4 plus a MAC under MASTER_KEY: only IDs this server issued are rooms,
// so no client can pick a guessable one, and nothing is stored.
const ROOM_PATH = /^\/v1\/rooms\/([0-9a-f-]{36}_[\w-]{22})\/actions$/;
const SHUFFLE_PATH = /^\/v1\/rooms\/([0-9a-f-]{36}_[\w-]{22})\/hands\/([\w-]{1,64})\/shuffle$/;
const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, X-Signature, X-Client, X-Build, X-Timestamp, X-Build-Signature",
  "Access-Control-Max-Age": "86400",
};
const enc = new TextEncoder();

const reply = (status: number, text?: string) => new Response(text ?? null, { status });

const masterMac = async (env: Env, text: string) =>
  crypto.subtle.sign("HMAC", await hmacKey(enc.encode(env.MASTER_KEY), "sign"), enc.encode(text));
// The client's key is derived from its ID, so nothing is stored.
const clientKey = masterMac;

// One host usually holds a whole IPv6 /64, so limit by that, not by address.
function limitKey(ip: string): string {
  if (!ip.includes(":") || ip.includes(".")) return ip; // IPv4, or IPv4-mapped
  const [head, tail] = ip.split("::").map((part) => (part ? part.split(":") : []));
  const groups = tail ? [...head, ...Array<string>(8 - head.length - tail.length).fill("0"), ...tail] : head;
  return groups.slice(0, 4).join(":");
}

// Stops at the cap: anyone can send a body, so never buffer more than we accept.
async function readBody(req: Request): Promise<Uint8Array | null> {
  const buf = new Uint8Array(MAX);
  let size = 0;
  for await (const chunk of req.body ?? []) {
    if (size + chunk.byteLength > MAX) return null;
    buf.set(chunk, size);
    size += chunk.byteLength;
  }
  return buf.subarray(0, size);
}

// The parsed body, if it is a Google sign-in request.
function googleRequest(body: Uint8Array): { google_id_token: unknown } | null {
  try {
    const value = JSON.parse(new TextDecoder().decode(body));
    return value && Object.hasOwn(value, "google_id_token") ? value : null;
  } catch {
    return null;
  }
}

async function register(req: Request, env: Env): Promise<Response> {
  const ip = req.headers.get("CF-Connecting-IP") ?? "local";
  if (!(await env.REGISTER_LIMIT.limit({ key: limitKey(ip) })).success) return reply(429, "slow down");

  // One proof: a Google or Play Integrity body, or the three build headers. Never two.
  const body = await readBody(req);
  if (!body) return reply(413, "too large");
  const hasBuild = ["X-Build", "X-Timestamp", "X-Build-Signature"].some((name) => req.headers.has(name));
  const refuse = (status: number) => reply(status, status === 503 ? "try again" : "unauthorized");
  let client_id: string = crypto.randomUUID();
  const google = body.byteLength ? googleRequest(body) : null;
  if (google) {
    if (hasBuild || ["package_name", "challenge", "integrity_token"].some((field) => field in google)) return refuse(401);
    const account = await fromGoogle(google.google_id_token, env);
    if (typeof account === "number") return refuse(account);
    // Same account, same ID. The newline cannot appear in a client ID, so this is nobody's upload key.
    client_id = toBase64Url(await masterMac(env, `google\n${account.sub}`));
  } else {
    let status: number;
    if (body.byteLength) status = hasBuild ? 401 : await fromPlay(body, env);
    else status = (await fromBuild(req.headers, env)) ? 200 : 401;
    if (status !== 200) return refuse(status);
  }
  const key = btoa(String.fromCharCode(...new Uint8Array(await clientKey(env, client_id))));
  return Response.json({ client_id, key }, { headers: { "Cache-Control": "no-store" } });
}

async function signed(req: Request, env: Env, id: string, prefix: string, body: Uint8Array): Promise<boolean> {
  const head = enc.encode(prefix);
  const msg = new Uint8Array(head.length + body.byteLength);
  msg.set(head);
  msg.set(body, head.length);
  try {
    const sig = Uint8Array.from(atob(req.headers.get("x-signature") ?? ""), (c) => c.charCodeAt(0));
    return await crypto.subtle.verify("HMAC", await hmacKey(await clientKey(env, id), "verify"), sig, msg);
  } catch {
    return false; // bad base64
  }
}

async function upload(req: Request, env: Env, id: string, batch: string): Promise<Response> {
  if (Number(req.headers.get("content-length") ?? 0) > MAX) return reply(413, "too large"); // early reject only
  const body = await readBody(req);
  if (!body) return reply(413, "too large"); // the real check
  if (body.byteLength === 0) return reply(400, "empty");

  if (!(await signed(req, env, id, `${id}\n${batch}\n`, body))) return reply(401, "unauthorized");

  // After the signature, so nobody else can use up this client's allowance.
  if (!(await env.UPLOAD_LIMIT.limit({ key: id })).success) return reply(429, "slow down");

  const key = `${id}/${batch}.ndjson`;
  const put = await env.BUCKET.put(key, body, { onlyIf: new Headers({ "If-None-Match": "*" }) });
  if (put) return reply(201);
  // Only report success if the object really exists, so a client never drops data.
  return reply((await env.BUCKET.head(key)) ? 200 : 500);
}

const roomMac = async (env: Env, uuid: string) => toBase64Url(await masterMac(env, `room\n${uuid}`)).slice(0, 22);
const newRoom = async (env: Env) => {
  const uuid = crypto.randomUUID();
  return Response.json({ room: `${uuid}_${await roomMac(env, uuid)}` }, { status: 201, headers: { "Cache-Control": "no-store" } });
};
async function issued(env: Env, name: string): Promise<boolean> {
  const uuid = name.slice(0, 36), mac = name.slice(37); // the MAC may contain "_" itself
  const expected = await roomMac(env, uuid);
  // Constant time: compare MACs of both, not the strings.
  const key = await hmacKey(crypto.getRandomValues(new Uint8Array(32)), "sign");
  const [x, y] = await Promise.all([mac, expected].map((t) => crypto.subtle.sign("HMAC", key, enc.encode(t))));
  return new Uint8Array(x).every((byte, i) => byte === new Uint8Array(y)[i]);
}

// The caller is X-Client. Its signature covers the operation and room, so it is no upload signature.
// A shuffle (hand set) is a POST signed over `room/hand`, so it cannot be replayed on another hand.
async function room(req: Request, env: Env, name: string, url: URL, hand?: string): Promise<Response> {
  if (!(await issued(env, name))) return reply(404, "not found");
  const append = req.method === "POST";
  let body: Uint8Array = new Uint8Array(0);
  if (append) {
    if (Number(req.headers.get("content-length") ?? 0) > MAX) return reply(413, "too large"); // early reject only
    const read = await readBody(req);
    if (!read) return reply(413, "too large");
    body = read;
  }
  const after = url.searchParams.get("after") ?? "0";
  if (!append && !/^\d{1,15}$/.test(after)) return reply(400, "bad after");

  const client = req.headers.get("x-client") ?? "";
  const ts = req.headers.get("x-timestamp") ?? "";
  if (!/^[\w-]{1,64}$/.test(client) || !/^\d+$/.test(ts) || !fresh(Number(ts))) return reply(401, "unauthorized");
  const prefix = `room:${hand ? "shuffle" : append ? "append" : "read"}\n${hand ? `${name}/${hand}` : name}\n${ts}\n`;
  if (!(await signed(req, env, client, prefix, append ? body : enc.encode(after)))) return reply(401, "unauthorized");

  if (!(await (append ? env.ROOM_LIMIT : env.POLL_LIMIT).limit({ key: client })).success) return reply(429, "slow down");

  const stub = env.ROOMS.get(env.ROOMS.idFromName(name));
  const res = await stub.fetch(hand ? `https://room/shuffle/${hand}` : append ? "https://room/" : `https://room/?after=${after}`, {
    method: req.method,
    headers: { "X-By": client },
    body: append ? body.slice() : undefined,
  });
  if (!env.FLAGS || res.status !== (append ? 201 : 200)) return new Response(res.body, res); // stub headers are immutable

  // Polling flag: an unguessable public object holding only the room's latest seq. Members learn
  // its name from a read. Best effort: a failed write never fails the append.
  const flag = `${toBase64Url(await masterMac(env, `flag\n${name}`))}.json`;
  const data = (await res.json()) as { seq?: number; seqs?: number[]; last?: number };
  if (!append) return Response.json({ ...data, flag });
  try {
    await env.FLAGS.put(flag, JSON.stringify({ seq: data.seq ?? Math.max(...(data.seqs ?? [0])) }), {
      httpMetadata: { contentType: "application/json", cacheControl: "no-store" },
    });
  } catch (err) {
    console.error("flag write failed", err);
  }
  return Response.json(data, { status: 201 });
}

async function handle(req: Request, env: Env): Promise<Response> {
  const { protocol, hostname, pathname } = new URL(req.url);
  // Refused, not redirected: a client on http:// must be fixed, or it keeps sending in the clear.
  // Plain HTTP is allowed on localhost only.
  if (protocol === "http:" && !LOCAL_HOSTS.includes(hostname)) return reply(403, "use https");
  if (req.method === "OPTIONS") return reply(204);
  if (req.method === "GET" && pathname === "/v1/challenge")
    return Response.json({ challenge: await newChallenge(env.MASTER_KEY) }, { headers: { "Cache-Control": "no-store" } });
  if (req.method === "POST" && pathname === "/v1/register") return register(req, env);
  if (req.method === "POST" && pathname === "/v1/rooms") return newRoom(env);
  const log = req.method === "PUT" && LOG_PATH.exec(pathname);
  if (log) return upload(req, env, log[1], log[2]);
  const rooms = (req.method === "POST" || req.method === "GET") && ROOM_PATH.exec(pathname);
  if (rooms) return room(req, env, rooms[1], new URL(req.url));
  const shuffle = req.method === "POST" && SHUFFLE_PATH.exec(pathname);
  if (shuffle) return room(req, env, shuffle[1], new URL(req.url), shuffle[2]);
  return reply(404, "not found");
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    let res: Response;
    try {
      res = await handle(req, env);
    } catch (err) {
      console.error(err);
      res = reply(500, "error");
    }
    for (const [name, value] of Object.entries(CORS)) res.headers.set(name, value);
    res.headers.set("Strict-Transport-Security", "max-age=31536000");
    return res;
  },
};

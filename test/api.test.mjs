// Black-box HTTP tests. Local by default; BASE_URL=https://... tests a deployment.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync, execFileSync } from "node:child_process";
import { createHash, createHmac, createPrivateKey, createPublicKey, generateKeyPairSync, randomUUID, sign as edSign, verify } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, request } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

const remote = process.env.BASE_URL;
const base = remote?.replace(/\/$/, "") ?? "http://localhost:8787";
const wrangler = "node_modules/.bin/wrangler";
const CORS = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, POST, PUT, OPTIONS",
  "access-control-allow-headers": "Content-Type, X-Signature, X-Client, X-Build, X-Timestamp, X-Build-Signature",
  "access-control-max-age": "86400",
};
// Fresh local state per run: rate limit counts and objects would otherwise carry over.
const state = remote ? undefined : mkdtempSync(join(tmpdir(), "playtrail-"));
// Local runs expect the limits `npm run dev` would use: wrangler.toml unless overridden.
const limits = {
  register: Number(process.env.REGISTER_LIMIT || 5),
  upload: Number(process.env.UPLOAD_LIMIT || 10),
  room: Number(process.env.ROOM_LIMIT || 60),
  poll: Number(process.env.POLL_LIMIT || 120),
};
let server, a, b, c;
let ips = 0;

// A low limit can refuse the suite's own requests: wait for the next window.
const retry = async (send) => {
  let res = await send();
  for (let i = 0; res.status === 429 && i < 14; i++) {
    await sleep(5000);
    res = await send();
  }
  return res;
};

// Release key that proves a web build. Local runs make one; a deployment needs one it already lists.
if (remote) assert.ok(process.env.BUILD_ID && process.env.BUILD_SEED, "BASE_URL tests need BUILD_ID and BUILD_SEED");
const BUILD_ID = remote ? process.env.BUILD_ID : "test";
const buildKey = remote
  ? createPrivateKey({
      key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(process.env.BUILD_SEED, "base64")]),
      format: "der",
      type: "pkcs8",
    })
  : generateKeyPairSync("ed25519").privateKey;
const buildPublic = Buffer.from(createPublicKey(buildKey).export({ format: "jwk" }).x, "base64url").toString("base64");

const now = () => Math.floor(Date.now() / 1000);
const buildHeaders = (ts = now(), build = BUILD_ID) => ({
  "X-Build": build,
  "X-Timestamp": String(ts),
  "X-Build-Signature": edSign(null, Buffer.from(`register\n${build}\n${ts}`), buildKey).toString("base64"),
});

// Stand-in for Google (local only). The integrity token says how decoding it should answer.
const PACKAGE = "com.example.game";
const CERT = "test-cert-digest";
const google = remote ? undefined : generateKeyPairSync("rsa", { modulusLength: 2048 });
const saKey = google && JSON.stringify({
  client_email: "test@example.iam.gserviceaccount.com",
  private_key: google.privateKey.export({ type: "pkcs8", format: "pem" }),
});
const stub = { tokenStatus: 200, decodes: 0, certsStatus: 200, certsCache: "no-store", certsAge: "0", certsBody: null, certsFetches: 0 };
const CLIENT_ID = "test-client.apps.googleusercontent.com";
const KID = "test-kid";
const PRESENTER = "test-android.apps.googleusercontent.com";
const validJwt = (jwt = "") => {
  const [header, claims, signature] = jwt.split(".");
  if (!signature || !verify("sha256", Buffer.from(`${header}.${claims}`), google.publicKey, Buffer.from(signature, "base64url"))) return false;
  const { iss, scope, aud, exp } = JSON.parse(Buffer.from(claims, "base64url"));
  return iss === "test@example.iam.gserviceaccount.com" && scope === "https://www.googleapis.com/auth/playintegrity"
    && aud === "https://oauth2.googleapis.com/token" && exp > Date.now() / 1000;
};
const googleStub = createServer(async (req, res) => {
  let text = "";
  for await (const chunk of req) text += chunk;
  const answer = (status, body = {}) => res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(body));
  if (req.url === "/oauth2/v3/certs") {
    stub.certsFetches++;
    res.setHeader("cache-control", stub.certsCache);
    res.setHeader("age", stub.certsAge);
    return answer(stub.certsStatus, stub.certsBody ?? { keys: [{ ...google.publicKey.export({ format: "jwk" }), kid: KID, alg: "RS256", use: "sig" }] });
  }
  if (req.url === "/token") {
    const form = new URLSearchParams(text);
    const ok = form.get("grant_type") === "urn:ietf:params:oauth:grant-type:jwt-bearer" && validJwt(form.get("assertion") ?? "");
    return answer(ok ? stub.tokenStatus : 401, { access_token: "stub-access-token" });
  }
  if (req.url !== `/v1/${PACKAGE}:decodeIntegrityToken` || req.headers.authorization !== "Bearer stub-access-token") return answer(404);
  stub.decodes++;
  const { status = 200, body } = JSON.parse(Buffer.from(JSON.parse(text).integrity_token, "base64"));
  answer(status, body);
});

// The local server trusts CF-Connecting-IP, so each address gets its own register allowance.
// A deployment sets the header itself.
const postRegister = (ip = `203.0.113.${++ips}`, { headers = buildHeaders(), body } = {}) =>
  fetch(`${base}/v1/register`, { method: "POST", headers: remote ? headers : { ...headers, "CF-Connecting-IP": ip }, body });

const register = async () => {
  const res = await retry(() => postRegister());
  assert.equal(res.status, 200);
  return res.json();
};

const sign = (key, id, batch, body) =>
  createHmac("sha256", Buffer.from(key, "base64")).update(`${id}\n${batch}\n`).update(body).digest("base64");

// signature: undefined = sign correctly, null = omit the header
const put = (client, body, { batch = randomUUID(), key = client.key, signature, signed = body, stream = false, wait = true } = {}) => {
  const sig = signature === undefined ? sign(key, client.client_id, batch, signed) : signature;
  const send = () => fetch(`${base}/v1/logs/${client.client_id}/${batch}`, {
    method: "PUT",
    headers: { "content-type": "application/x-ndjson", ...(sig === null ? {} : { "x-signature": sig }) },
    ...(stream ? { body: new Blob([body]).stream(), duplex: "half" } : { body }),
  });
  return wait ? retry(send) : send();
};

const readObject = (path, bucket = "playtrail-logs") =>
  execFileSync(wrangler, ["r2", "object", "get", `${bucket}/${path}`, "--pipe", ...(remote ? ["--remote"] : ["--local", "--persist-to", state])], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });

const assertCors = (res) => {
  for (const [name, value] of Object.entries(CORS)) assert.equal(res.headers.get(name), value, name);
};

before(async () => {
  if (!remote) {
    await new Promise((resolve) => googleStub.listen(0, "127.0.0.1", resolve)); // any free port
    // Local runs bind the optional polling flag bucket (#19). Next to wrangler.toml: its paths are relative.
    writeFileSync("wrangler.test.toml", readFileSync("wrangler.toml", "utf8") + '\n[[r2_buckets]]\nbinding = "FLAGS"\nbucket_name = "playtrail-flags"\n');
    const args = ["scripts/wrangler.mjs", "dev", "--port", "8787", "--var", "MASTER_KEY:test-only-key", "--var", `BUILD_KEYS:${JSON.stringify({ test: buildPublic })}`, "--persist-to", state, "--config", "wrangler.test.toml",
      "--var", `ANDROID_APPS:${JSON.stringify({ [PACKAGE]: [CERT] })}`, "--var", `GOOGLE_SA_KEY:${saKey}`,
      "--var", `GOOGLE_BASE:http://127.0.0.1:${googleStub.address().port}`, "--var", `GOOGLE_CLIENT_ID:${CLIENT_ID}`,
      "--var", `GOOGLE_PRESENTERS:${PRESENTER},other-presenter.apps.googleusercontent.com`];
    server = spawn(process.execPath, args, {
      stdio: ["ignore", "ignore", "inherit"], // shows why it did not start
      detached: true,
    });
    const deadline = Date.now() + 30_000;
    while (!(await fetch(base).catch(() => null))) {
      assert.ok(Date.now() < deadline && server.exitCode === null, "wrangler dev did not start");
      await new Promise((r) => setTimeout(r, 250));
    }
  }
  // Only two registrations are shared, to stay within a deployment's limit.
  a = await register();
  b = await register();
  c = await register();
}, { timeout: 150_000 });

after(() => {
  if (server && server.exitCode === null) process.kill(-server.pid);
  googleStub.close();
  if (state) rmSync(state, { recursive: true, force: true });
  if (!remote) rmSync("wrangler.test.toml", { force: true });
});

// The response carries the key, so nothing may keep a copy.
test("register response is not cacheable", async () => {
  const res = await retry(() => postRegister());
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("cache-control"), "no-store");
});

// fetch cannot set Host, which is how the local server is told it is not on localhost.
const plainHttp = (method, path) =>
  new Promise((resolve, reject) => {
    const url = remote ? new URL(path, base.replace(/^https:/, "http:")) : new URL(path, base);
    request(url, { method, headers: remote ? {} : { host: "example.com" } }, (res) => {
      res.resume();
      resolve(res);
    })
      .on("error", reject)
      .end();
  });

test("plain HTTP is refused", async () => {
  for (const [method, path] of [["POST", "/v1/register"], ["PUT", "/v1/logs/a/b"], ["OPTIONS", "/v1/register"]]) {
    const res = await plainHttp(method, path);
    // A zone set to always use HTTPS redirects at the edge, before the Worker.
    if (remote && [301, 308].includes(res.statusCode)) continue;
    assert.equal(res.statusCode, 403, `${method} ${path}`);
    assert.equal(res.headers["access-control-allow-origin"], "*");
  }
});

test("register returns id and key", () => {
  assert.match(a.client_id, /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
  assert.equal(Buffer.from(a.key, "base64").length, 32);
  assert.notEqual(a.client_id, b.client_id);
});

test("register without a proof is refused", async () => {
  const res = await retry(() => postRegister(undefined, { headers: {} }));
  assert.equal(res.status, 401);
  assertCors(res);
});

// Local only: this many registrations would hit a deployment's limit.
test("bad build proof is refused", { skip: !!remote }, async () => {
  const good = buildHeaders();
  const without = (name) => Object.fromEntries(Object.entries(good).filter(([key]) => key !== name));
  const cases = {
    "wrong signature": { ...good, "X-Build-Signature": Buffer.alloc(64).toString("base64") },
    "non-base64 signature": { ...good, "X-Build-Signature": "!!not base64!!" },
    "short signature": { ...good, "X-Build-Signature": Buffer.alloc(10).toString("base64") },
    "old timestamp": buildHeaders(now() - 301),
    // 302, so a second ticking over cannot bring it inside the window.
    "future timestamp": buildHeaders(now() + 302),
    "timestamp not a number": buildHeaders("abc"),
    "unknown build": buildHeaders(now(), "nope"),
    "__proto__": buildHeaders(now(), "__proto__"),
    "constructor": buildHeaders(now(), "constructor"),
    "no X-Build": without("X-Build"),
    "no X-Timestamp": without("X-Timestamp"),
    "no X-Build-Signature": without("X-Build-Signature"),
  };
  for (const [name, headers] of Object.entries(cases))
    assert.equal((await postRegister(undefined, { headers })).status, 401, name);
});

const getChallenge = async () => {
  const res = await fetch(`${base}/v1/challenge`);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("cache-control"), "no-store");
  return (await res.json()).challenge;
};

test("challenge has the expected shape", async () => {
  assert.match(await getChallenge(), /^\d+\.[\w-]{43}$/);
});

// Both are HMACs under MASTER_KEY: a challenge must never double as an upload key.
test("a challenge is not a client key", async () => {
  const [ts, mac] = (await getChallenge()).split(".");
  const forged = { client_id: ts, key: Buffer.from(mac, "base64url").toString("base64") };
  assert.equal((await put(forged, "x\n")).status, 401);
});

// A registration as the Android app sends it, with the verdict the stub will return for it.
const playBody = async ({ challenge, status, request = {}, app = {}, device, payload, pkg = PACKAGE } = {}) => {
  challenge ??= await getChallenge();
  const verdict = {
    requestDetails: {
      requestPackageName: PACKAGE,
      requestHash: createHash("sha256").update(challenge).digest("base64url"),
      timestampMillis: String(Date.now()),
      ...request,
    },
    appIntegrity: { appRecognitionVerdict: "PLAY_RECOGNIZED", certificateSha256Digest: [CERT], ...app },
    deviceIntegrity: { deviceRecognitionVerdict: device ?? ["MEETS_DEVICE_INTEGRITY"] },
  };
  const body = payload ?? { tokenPayloadExternal: verdict };
  const integrity_token = Buffer.from(JSON.stringify({ status, body })).toString("base64");
  return JSON.stringify({ package_name: pkg, challenge, integrity_token });
};
const postPlay = (body, headers = {}) => postRegister(undefined, { headers, body });

test("play token registers", { skip: !!remote }, async () => {
  const res = await postPlay(await playBody());
  assert.equal(res.status, 200);
  const client = await res.json();
  assert.equal(Buffer.from(client.key, "base64").length, 32);
  assert.equal((await put(client, "x\n")).status, 201);
});

test("bad verdicts are refused", { skip: !!remote }, async () => {
  const challengeAt = (ts) =>
    `${ts}.${createHmac("sha256", "test-only-key").update(`challenge\n${ts}`).digest("base64url")}`;
  const cases = {
    "other package in verdict": { request: { requestPackageName: "com.other" } },
    "other request hash": { request: { requestHash: "x" } },
    "old verdict": { request: { timestampMillis: String(Date.now() - 301_000) } },
    "no verdict time": { request: { timestampMillis: undefined } },
    "unrecognized app": { app: { appRecognitionVerdict: "UNRECOGNIZED_VERSION" } },
    "other certificate": { app: { certificateSha256Digest: ["other"] } },
    "no certificate": { app: { certificateSha256Digest: undefined } },
    "weak device": { device: ["MEETS_BASIC_INTEGRITY"] },
    "empty payload": { payload: { tokenPayloadExternal: {} } },
    "no payload": { payload: {} },
    "expired challenge": { challenge: challengeAt(now() - 301) },
    "forged challenge": { challenge: `${now()}.${"A".repeat(43)}` },
    "malformed challenge": { challenge: "nonsense" },
    "undecodable challenge": { challenge: `${now()}.!!!` },
  };
  for (const [name, options] of Object.entries(cases))
    assert.equal((await postPlay(await playBody(options))).status, 401, name);
});

test("bad play requests never reach Google", { skip: !!remote }, async () => {
  const before = stub.decodes;
  const cases = {
    "unlisted package": await playBody({ pkg: "com.other" }),
    "__proto__ package": await playBody({ pkg: "__proto__" }),
    "not JSON": "nonsense",
    "null": "null",
    "missing fields": JSON.stringify({ package_name: PACKAGE }),
  };
  for (const [name, body] of Object.entries(cases)) assert.equal((await postPlay(body)).status, 401, name);
  assert.equal((await postPlay(await playBody(), buildHeaders())).status, 401, "both proofs");
  assert.equal((await postPlay(await playBody(), { "X-Build": "test" })).status, 401, "a proof and a half");
  assert.equal((await postPlay("x".repeat(32769))).status, 413, "oversize");
  assert.equal(stub.decodes, before);
});

test("google failure is retryable", { skip: !!remote }, async () => {
  assert.equal((await postPlay(await playBody({ status: 500 }))).status, 503, "decode 500");
  assert.equal((await postPlay(await playBody({ status: 403 }))).status, 503, "decode 403");
  assert.equal((await postPlay(await playBody({ status: 400 }))).status, 401, "decode 400");
  stub.tokenStatus = 500;
  try {
    assert.equal((await postPlay(await playBody())).status, 503, "token 500");
  } finally {
    stub.tokenStatus = 200;
  }
});

// A Google ID token, signed with the stub's key unless a test says otherwise.
const part = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
const idToken = ({ claims = {}, header = {}, signer = (data) => edSign("sha256", data, google.privateKey) } = {}) => {
  const unsigned = `${part({ alg: "RS256", kid: KID, typ: "JWT", ...header })}.${part({
    iss: "https://accounts.google.com",
    aud: CLIENT_ID,
    azp: CLIENT_ID,
    sub: "1234567890",
    name: "Zoë 李",
    iat: now(),
    exp: now() + 3600,
    ...claims,
  })}`;
  return `${unsigned}.${signer(Buffer.from(unsigned)).toString("base64url")}`;
};
const postGoogle = (token, { ip, headers = {}, extra = {} } = {}) =>
  postRegister(ip, { headers, body: JSON.stringify({ google_id_token: token, ...extra }) });
const googleClient = async (options) => {
  const res = await postGoogle(idToken(options));
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("cache-control"), "no-store");
  return res.json();
};

test("a bad google token is refused", async () => {
  const res = await retry(() => postRegister(undefined, { headers: {}, body: JSON.stringify({ google_id_token: "a.b.c" }) }));
  assert.equal(res.status, 401);
});

test("google sign-in registers, and the same account keeps its id", { skip: !!remote }, async () => {
  const first = await googleClient();
  assert.match(first.client_id, /^[\w-]{43}$/);
  assert.equal((await put(first, "x\n")).status, 201);
  const again = await googleClient({ claims: { iss: "accounts.google.com", iat: now() - 290 } });
  assert.deepEqual(again, first);
  assert.notEqual((await googleClient({ claims: { sub: "other" } })).client_id, first.client_id);
});

test("bad google tokens are refused", { skip: !!remote }, async () => {
  const other = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
  const publicPem = google.publicKey.export({ type: "spki", format: "pem" });
  const cases = {
    "other issuer": { claims: { iss: "https://example.com" } },
    "other audience": { claims: { aud: "other" } },
    "audience list": { claims: { aud: [CLIENT_ID] } },
    "no azp": { claims: { azp: undefined } },
    "expired": { claims: { exp: now() - 1 } },
    "no exp": { claims: { exp: undefined } },
    "old iat": { claims: { iat: now() - 301 } },
    "future iat": { claims: { iat: now() + 302 } },
    "no iat": { claims: { iat: undefined } },
    "no sub": { claims: { sub: undefined } },
    "empty sub": { claims: { sub: "" } },
    "numeric sub": { claims: { sub: 5 } },
    "alg none": { header: { alg: "none" }, signer: () => Buffer.alloc(0) },
    "alg HS256": { header: { alg: "HS256" }, signer: (data) => createHmac("sha256", publicPem).update(data).digest() },
    // Signed with the real key, so only the alg check can refuse it.
    "alg RS512 label": { header: { alg: "RS512" } },
    "unknown kid": { header: { kid: "nope" } },
    "wrong key": { signer: (data) => edSign("sha256", data, other) },
  };
  for (const [name, options] of Object.entries(cases))
    assert.equal((await postGoogle(idToken(options))).status, 401, name);
});

// A native sign-in may name the app's own client ID as azp. Not yet checked against real tokens (#18).
test("a listed presenter registers to the same id as web", { skip: !!remote }, async () => {
  const web = await googleClient({ claims: { sub: "presenter-user" } });
  const mobile = await googleClient({ claims: { sub: "presenter-user", azp: PRESENTER } });
  assert.equal(mobile.client_id, web.client_id);
  for (const azp of ["unlisted.apps.googleusercontent.com", "", `${PRESENTER},x`])
    assert.equal((await postGoogle(idToken({ claims: { azp } }))).status, 401, JSON.stringify(azp));
});

// Regression: anyone can mint a Google-signed token for any aud with a service account. Its azp and
// sub are the account's own ID, and everything else passes.
test("a service account token cannot register", { skip: !!remote }, async () => {
  const id = "107517467455664443765";
  const claims = { sub: id, azp: id, email: "bot@example.iam.gserviceaccount.com", email_verified: true };
  assert.equal((await postGoogle(idToken({ claims }))).status, 401);
  assert.equal((await postGoogle(idToken({ claims: { ...claims, azp: CLIENT_ID } }))).status, 200, "only azp is refused");
});

test("junk google requests never fetch keys", { skip: !!remote }, async () => {
  const before = stub.certsFetches;
  const tokens = [5, "", "a.b", "a.b.c", "!!.!!.!!", `${part(null)}.${part(null)}.x`, idToken({ claims: { aud: "other" } })];
  for (const token of tokens) assert.equal((await postGoogle(token)).status, 401, String(token));
  for (const field of ["integrity_token", "package_name", "challenge"])
    assert.equal((await postGoogle(idToken(), { extra: { [field]: "x" } })).status, 401, `both bodies: ${field}`);
  assert.equal((await postGoogle(idToken(), { headers: buildHeaders() })).status, 401, "both proofs");
  assert.equal(stub.certsFetches, before);
});

test("unfetchable google keys are retryable", { skip: !!remote }, async () => {
  stub.certsStatus = 500;
  try {
    assert.equal((await postGoogle(idToken())).status, 503, "keys 500");
    stub.certsStatus = 200;
    stub.certsBody = {};
    assert.equal((await postGoogle(idToken())).status, 503, "no keys in the answer");
  } finally {
    stub.certsStatus = 200;
    stub.certsBody = null;
  }
});

test("google keys are cached for max-age", { skip: !!remote }, async () => {
  stub.certsCache = "public, max-age=2";
  try {
    const before = stub.certsFetches;
    await googleClient();
    await googleClient();
    assert.equal(stub.certsFetches, before + 1);
    await sleep(2100);
    await googleClient();
    assert.equal(stub.certsFetches, before + 2);
    // Age counts against max-age: this copy is already stale when it arrives.
    await sleep(2100);
    stub.certsAge = "2";
    await googleClient();
    await googleClient();
    assert.equal(stub.certsFetches, before + 4);
  } finally {
    stub.certsCache = "no-store";
    stub.certsAge = "0";
    await sleep(2100); // let the cached copy lapse before other tests
  }
});

test("first upload 201, retry 200, object unchanged", async () => {
  const batch = randomUUID();
  const first = '{"seq":1}\n';
  assert.equal((await put(a, first, { batch })).status, 201);
  assert.equal((await put(a, '{"seq":2}\n', { batch })).status, 200);
  assert.equal(readObject(`${a.client_id}/${batch}.ndjson`), first);
});

test("bad signature, altered body, other client's id", async () => {
  assert.equal((await put(a, "x\n", { signature: Buffer.alloc(32).toString("base64") })).status, 401);
  assert.equal((await put(a, "x\n", { signed: "y\n" })).status, 401);
  assert.equal((await put(a, "x\n", { key: b.key })).status, 401);
});

test("missing or non-base64 signature", async () => {
  assert.equal((await put(a, "x\n", { signature: null })).status, 401);
  assert.equal((await put(a, "x\n", { signature: "!!not base64!!" })).status, 401);
});

test("size limits", async () => {
  assert.equal((await put(a, "")).status, 400);
  assert.equal((await put(a, "x".repeat(32768))).status, 201);
  assert.equal((await put(a, "x".repeat(32769))).status, 413);
});

test("streamed oversize body", async () => {
  assert.equal((await put(a, "x".repeat(40000), { stream: true })).status, 413);
});

// A body that never ends: only a Worker that stops reading at the cap can answer.
// Local only: it timed out against a deployment, where finite oversize bodies get 413.
test("oversize body is rejected without reading it all", { skip: !!remote }, async () => {
  const body = new ReadableStream({ start: (c) => c.enqueue(new Uint8Array(40000)) });
  const res = await fetch(`${base}/v1/logs/a/b`, {
    method: "PUT",
    body,
    duplex: "half",
    signal: AbortSignal.timeout(5000),
  });
  assert.equal(res.status, 413);
});

test("bad paths", async () => {
  const cases = [
    ["PUT", `/v1/logs/${"a".repeat(65)}/b`],
    ["PUT", "/v1/logs/a%2Fb/c"],
    ["PUT", "/v1/logs/a/b.c"],
    ["PUT", "/v1/logs/a/b/c"],
    ["POST", "/v1/nope"],
    ["GET", "/v1/logs/a/b"],
    ["GET", "/v1/register"],
  ];
  for (const [method, path] of cases) {
    const res = await fetch(base + path, { method });
    assert.equal(res.status, 404, `${method} ${path}`);
    assertCors(res);
  }
});

test("cors", async () => {
  const preflight = await fetch(`${base}/v1/logs/a/b`, { method: "OPTIONS" });
  assert.equal(preflight.status, 204);
  assertCors(preflight);
  assert.equal(preflight.headers.get("strict-transport-security"), "max-age=31536000");
  const denied = await put(a, "x\n", { signature: null });
  assert.equal(denied.status, 401);
  assertCors(denied);
});

// Rooms. signature/key: as for put. A room needs no setup: it exists from its first append.
const roomSign = (key, op, room, ts, extra) =>
  createHmac("sha256", Buffer.from(key, "base64")).update(`room:${op}\n${room}\n${ts}\n`).update(extra).digest("base64");
const roomHeaders = (client, op, room, extra, { ts = now(), key = client.key, signature, as = client.client_id } = {}) => ({
  ...(as === null ? {} : { "x-client": as }),
  "x-timestamp": String(ts),
  ...(signature === null ? {} : { "x-signature": signature ?? roomSign(key, op, room, ts, extra) }),
});
const roomUrl = (room) => `${base}/v1/rooms/${room}/actions`;
const append = (client, room, body, options = {}) => {
  const text = typeof body === "string" ? body : JSON.stringify(body);
  return retry(() => fetch(roomUrl(room), { method: "POST", headers: roomHeaders(client, "append", room, text, options), body: text }));
};
const readRoom = (client, room, after = 0, options = {}) =>
  retry(() => fetch(`${roomUrl(room)}?after=${after}`, { headers: roomHeaders(client, "read", room, String(after), options) }));
// A read without the polling flag name, which depends on the deployment (#19).
const roomState = ({ flag, ...rest }) => rest;
// Rooms are issued by the server.
const newRoom = async () => {
  const res = await fetch(`${base}/v1/rooms`, { method: "POST" });
  assert.equal(res.status, 201);
  return (await res.json()).room;
};
const act = (id, after, data = { move: id }) => ({ after, id, public: data });

test("room actions are numbered, retries and stale submits are told apart", async () => {
  const room = await newRoom();
  const first = await append(a, room, act("m1", 0));
  assert.equal(first.status, 201);
  assert.deepEqual(await first.json(), { seq: 1 });
  assertCors(first);
  const second = await append(b, room, act("m2", 1));
  assert.equal(second.status, 201);
  assert.deepEqual(await second.json(), { seq: 2 });
  // A retry lands on its own seq, even though `after` is stale by now.
  const retried = await append(a, room, act("m1", 0));
  assert.equal(retried.status, 200);
  assert.deepEqual(await retried.json(), { seq: 1 });
  // Another client may reuse an action ID.
  assert.equal((await append(a, room, act("m2", 2))).status, 201);
  const stale = await append(b, room, act("m3", 1));
  assert.equal(stale.status, 409);
  assert.deepEqual(await stale.json(), { last: 3 });
  assert.equal((await append(b, room, act("m4", 4))).status, 409, "after a seq that does not exist");
  assert.equal((await readRoom(a, room)).status, 200);
  assert.equal((await append(a, room, act("m5", 3))).status, 201);
});

// One turn, many takers: exactly one wins, whatever the arrival order.
test("parallel submits on the same seq: one lands, the rest are stale", async () => {
  const room = await newRoom();
  const results = await Promise.all([1, 2, 3, 4].map((n) => append(n % 2 ? a : b, room, act(`p${n}`, 0))));
  assert.deepEqual(results.map((res) => res.status).sort(), [201, 409, 409, 409]);
});

// The Worker sets X-By itself; a client cannot speak for someone else.
test("an X-By header from the client is ignored", async () => {
  const room = await newRoom();
  const text = JSON.stringify(act("s1", 0));
  const res = await retry(() => fetch(roomUrl(room), { method: "POST", headers: { ...roomHeaders(a, "append", room, text), "x-by": b.client_id }, body: text }));
  assert.equal(res.status, 201);
  assert.equal((await (await readRoom(a, room)).json()).actions[0].by, a.client_id);
});

// Local only: the deployment has no flag bucket yet.
test("appends and shuffles move the room's polling flag", { skip: !!remote }, async () => {
  const room = await newRoom();
  await append(a, room, act("f1", 0));
  const { flag } = await (await readRoom(b, room)).json();
  assert.match(flag, /^[\w-]{43}\.json$/);
  assert.deepEqual(JSON.parse(readObject(flag, "playtrail-flags")), { seq: 1 });
  await shuffle(a, room, "fh", { ids: [1, 2], seats: [{ user: a.client_id, count: 1 }] });
  assert.deepEqual(JSON.parse(readObject(flag, "playtrail-flags")), { seq: 3 }, "the flag holds no action data");
  assert.notEqual((await (await readRoom(a, await newRoom())).json()).flag, flag, "one flag per room");
});

test("room read returns actions oldest first, with by and at set by the server", async () => {
  const room = await newRoom();
  const before = Date.now() - 1000;
  await append(a, room, act("x1", 0, { n: 1 }));
  await append(b, room, act("x2", 1, [2, "two", null]));
  const res = await readRoom(b, room);
  assert.equal(res.status, 200);
  assertCors(res);
  const { actions, last } = await res.json();
  assert.equal(last, 2);
  assert.deepEqual(actions.map(({ at, ...rest }) => rest), [
    { seq: 1, by: a.client_id, id: "x1", public: { n: 1 } },
    { seq: 2, by: b.client_id, id: "x2", public: [2, "two", null] },
  ]);
  for (const { at } of actions) assert.ok(Date.parse(at) >= before && Date.parse(at) <= Date.now() + 1000, at);
  assert.deepEqual((await (await readRoom(a, room, 1)).json()).actions.map((x) => x.seq), [2]);
  assert.deepEqual(roomState(await (await readRoom(a, room, 2)).json()), { actions: [], last: 2 });
  assert.deepEqual(roomState(await (await readRoom(a, await newRoom())).json()), { actions: [], last: 0 }, "an empty room");
});

test("bad room bodies are refused, and by and at cannot be set", async () => {
  const room = await newRoom();
  const cases = {
    "client-supplied by": { ...act("y", 0), by: b.client_id },
    "client-supplied at": { ...act("y", 0), at: "2020-01-01T00:00:00Z" },
    "client-supplied seq": { ...act("y", 0), seq: 9 },
    "unknown field": { ...act("y", 0), extra: 1 },
    "no after": { id: "y", public: 1 },
    "negative after": act("y", -1),
    "fractional after": act("y", 0.5),
    "string after": act("y", "0"),
    "no id": { after: 0, public: 1 },
    "bad id": act("a b", 0),
    "long id": act("y".repeat(65), 0),
    "no public": { after: 0, id: "y" },
    "array": [],
    "null": null,
    "not JSON": "nonsense",
  };
  for (const [name, body] of Object.entries(cases)) assert.equal((await append(a, room, body)).status, 400, name);
  assert.deepEqual(roomState(await (await readRoom(a, room)).json()), { actions: [], last: 0 }, "nothing was stored");
  assert.equal((await readRoom(a, room, "x")).status, 400, "bad after");
  assert.equal((await append(a, room, act("y", 0, null))).status, 201, "null is any JSON");
});

// Visibility. a is the owner of a hidden action; b and c are other clients.
// A deployment is slower, and its 429 retries wait 5 s: a 1 s claim window would pass before the next read.
const CLAIM_WAIT = remote ? 20 : 1;
const hidden = (id, after, extra = {}) => ({ ...act(id, after), private: { hand: [1, 2] }, visible_to: [a.client_id], ...extra });
const seqOf = async (client, room, n) => (await (await readRoom(client, room)).json()).actions.find((x) => x.seq === n);

test("private actions: the owner sees them, others get them stripped without a seq gap", async () => {
  const room = await newRoom();
  assert.equal((await append(a, room, hidden("h1", 0, { release: { to: [b.client_id], after: 5 } }))).status, 201);
  assert.equal((await append(b, room, act("p1", 1, { x: 1 }))).status, 201);
  const mine = (await (await readRoom(a, room)).json()).actions;
  assert.deepEqual(mine[0].private, { hand: [1, 2] });
  assert.deepEqual(mine[0].visible_to, [a.client_id]);
  const theirs = (await (await readRoom(b, room)).json()).actions;
  assert.deepEqual(theirs.map((x) => x.seq), [1, 2]);
  const { at, ...stripped } = theirs[0];
  assert.deepEqual(stripped, { seq: 1, by: a.client_id, id: "h1", public: { move: "h1" }, visible_to: [a.client_id], release: { to: [b.client_id], after: 5 } });
  assert.ok(!("private" in theirs[1]) && !("visible_to" in theirs[1]), "a public action");
  // Empty or absent visible_to is public.
  assert.deepEqual((await (await append(a, room, { ...act("e1", 2), private: 7, visible_to: [] })).json()), { seq: 3 });
  assert.equal((await seqOf(b, room, 3)).private, 7);
  assert.equal((await append(a, room, { ...act("e2", 3), private: null })).status, 201);
  assert.equal((await seqOf(b, room, 4)).private, null);
});

test("the caller cannot claim to be someone else for visibility", async () => {
  const room = await newRoom();
  await append(a, room, hidden("h1", 0));
  const res = await retry(() => fetch(`${roomUrl(room)}?after=0&client=${a.client_id}&by=${a.client_id}`, {
    headers: { ...roomHeaders(b, "read", room, "0"), "x-by": a.client_id },
  }));
  assert.ok(!("private" in (await res.json()).actions[0]));
  const bad = await append(b, room, { ...act("i1", 1), by: a.client_id });
  assert.equal(bad.status, 400);
});

test("retry and stale responses never carry private data", async () => {
  const room = await newRoom();
  assert.equal((await append(a, room, hidden("r1", 0))).status, 201);
  const retried = await append(a, room, hidden("r1", 0));
  assert.deepEqual(await retried.json(), { seq: 1 });
  const stale = await append(b, room, hidden("r2", 0));
  assert.deepEqual(await stale.json(), { last: 1 });
});

test("claim: private is released after the wait, only to release.to, and only if the owner stays quiet", async () => {
  const room = await newRoom();
  const release = { to: [b.client_id], after: CLAIM_WAIT };
  await append(a, room, hidden("h1", 0, { release })); // 1
  assert.equal((await append(b, room, { ...act("c1", 1), claim: 1 })).status, 201); // 2
  assert.ok(!("private" in (await seqOf(b, room, 1))), "claim before the wait");
  await sleep(CLAIM_WAIT * 1000 + 200);
  assert.deepEqual((await seqOf(b, room, 1)).private, { hand: [1, 2] }, "claim after the wait");
  assert.deepEqual((await seqOf(b, room, 1)).private, { hand: [1, 2] }, "and it stays");

  // The owner acts inside the window: false alarm.
  const room2 = await newRoom();
  await append(a, room2, hidden("h1", 0, { release }));
  await append(b, room2, { ...act("c1", 1), claim: 1 });
  await append(a, room2, act("o1", 2));
  await sleep(CLAIM_WAIT * 1000 + 200);
  assert.ok(!("private" in (await seqOf(b, room2, 1))), "owner acted");
  // A later claim, with a quiet owner, works.
  await append(b, room2, { ...act("c2", 3), claim: 1 });
  await sleep(CLAIM_WAIT * 1000 + 200);
  assert.ok("private" in (await seqOf(b, room2, 1)), "a later claim");

  // c is not in release.to; it holds no claim either way.
  const room3 = await newRoom();
  await append(a, room3, hidden("h1", 0, { release }));
  await append(c, room3, { ...act("c1", 1), claim: 1 });
  await sleep(CLAIM_WAIT * 1000 + 200);
  assert.ok(!("private" in (await seqOf(c, room3, 1))), "not in release.to");
  assert.ok(!("private" in (await seqOf(b, room3, 1))), "no claim");
});

test("bad visibility fields are refused", async () => {
  const room = await newRoom();
  await append(a, room, act("w", 0));
  const rel = { to: [b.client_id], after: 5 };
  const cases = {
    "visible_to not an array": hidden("y", 1, { visible_to: a.client_id }),
    "visible_to bad id": hidden("y", 1, { visible_to: ["a b"] }),
    "visible_to non-string": hidden("y", 1, { visible_to: [1] }),
    "visible_to too long": hidden("y", 1, { visible_to: Array.from({ length: 17 }, (_, i) => `u${i}`) }),
    "release without visible_to": { ...act("y", 1), release: rel },
    "release with empty visible_to": { ...act("y", 1), visible_to: [], release: rel },
    "release not an object": hidden("y", 1, { release: 5 }),
    "release.to too long": hidden("y", 1, { release: { ...rel, to: Array.from({ length: 17 }, (_, i) => `u${i}`) } }),
    "release.to bad id": hidden("y", 1, { release: { ...rel, to: ["a b"] } }),
    "release.after 0": hidden("y", 1, { release: { ...rel, after: 0 } }),
    "release.after 3601": hidden("y", 1, { release: { ...rel, after: 3601 } }),
    "release.after fractional": hidden("y", 1, { release: { ...rel, after: 1.5 } }),
    "release extra field": hidden("y", 1, { release: { ...rel, x: 1 } }),
    "claim string": { ...act("y", 1), claim: "1" },
    "claim zero": { ...act("y", 1), claim: 0 },
    "claim a seq that does not exist": { ...act("y", 1), claim: 2 },
  };
  for (const [name, body] of Object.entries(cases)) assert.equal((await append(a, room, body)).status, 400, name);
  assert.equal((await readRoom(a, room)).status, 200);
  assert.equal((await (await readRoom(a, room)).json()).last, 1, "nothing was stored");
  assert.equal((await append(a, room, { ...act("ok", 1), claim: 1 })).status, 201);
});

// Shuffles. The signed room segment is `room/hand`.
const shuffle = (client, room, hand, body, options = {}) => {
  const text = typeof body === "string" ? body : JSON.stringify(body);
  return retry(() =>
    fetch(`${base}/v1/rooms/${room}/hands/${hand}/shuffle`, { method: "POST", headers: roomHeaders(client, "shuffle", `${room}/${hand}`, text, options), body: text }),
  );
};
const b64url = (buf) => buf.toString("base64url");

test("parallel shuffles of one hand: one deals, the other is refused", async () => {
  const room = await newRoom();
  const body = { ids: [1, 2, 3, 4], seats: [{ user: a.client_id, count: 2 }] };
  const results = await Promise.all([shuffle(a, room, "p", body), shuffle(b, room, "p", body)]);
  assert.deepEqual(results.map((res) => res.status).sort(), [201, 409]);
  assertCors(results.find((res) => res.status === 409));
  assert.equal((await (await readRoom(a, room)).json()).actions.length, 2, "one deal and one public record");
});

test("shuffle deals ids to seats, with private cards and verifiable public hashes", async () => {
  const room = await newRoom();
  const ids = Array.from({ length: 20 }, (_, i) => (i % 2 ? i : `c${i}`));
  const seats = [{ user: a.client_id, count: 5 }, { user: b.client_id, count: 3, to: [b.client_id, c.client_id] }, { user: c.client_id, count: 1 }];
  const res = await shuffle(a, room, "h1", { ids, seats });
  assert.equal(res.status, 201);
  assertCors(res);
  assert.deepEqual(await res.json(), { seqs: [1, 2, 3, 4] });
  const view = async (client) => (await (await readRoom(client, room)).json()).actions;
  const [mine, theirs, cs, pub] = await view(a);
  assert.deepEqual(pub.public.ids, ids);
  assert.deepEqual(pub.public.deals, [1, 2, 3], "the public action lists the deal seqs");
  assert.deepEqual(pub.public.deals.map((s) => [mine, theirs, cs][s - 1].public.seat), [0, 1, 2]);
  assert.equal(pub.by, a.client_id);
  assert.deepEqual(mine.public, { type: "shuffle-deal", hand: "h1", seat: 0 });
  assert.equal(mine.private.ids.length, 5);
  assert.ok(!("private" in theirs) && !("private" in cs), "other seats are stripped for the dealer");
  assert.deepEqual(theirs.visible_to, [b.client_id, c.client_id]);
  const bv = await view(b);
  const cv = await view(c);
  assert.ok(!("private" in bv[0]) && !("private" in bv[2]));
  assert.equal(bv[1].private.ids.length, 3);
  assert.equal(cv[1].private.ids.length, 3, "c is in to");
  assert.equal(cv[2].private.ids.length, 1);
  // Every dealt id is from the request, once.
  const dealt = [mine, bv[1], cv[2]].flatMap((x) => x.private.ids);
  assert.equal(new Set(dealt.map((x) => JSON.stringify(x))).size, 9);
  for (const id of dealt) assert.ok(ids.some((x) => x === id));
  // A client checks each hash against the revealed id and salt.
  for (const [i, x] of [mine, bv[1], cv[2]].entries()) {
    const want = x.private.ids.map((id, k) => b64url(createHash("sha256").update(JSON.stringify([id, x.private.salts[k]])).digest()));
    assert.equal(Buffer.from(x.private.salts[0], "base64url").length, 16);
    const got = pub.public.seats[i].hashes;
    assert.deepEqual(got, [...got].sort(), "sorted");
    assert.deepEqual(got, [...want].sort());
  }
  assert.deepEqual(pub.public.seats.map((x) => [x.user, x.count, x.to]), [
    [a.client_id, 5, [a.client_id]], [b.client_id, 3, [b.client_id, c.client_id]], [c.client_id, 1, [c.client_id]],
  ]);
  assert.equal((await shuffle(b, room, "h1", { ids, seats })).status, 409, "same hand twice, even by another client");
  assert.equal((await shuffle(a, room, "h2", { ids, seats })).status, 201, "another hand");
  assert.equal((await (await readRoom(a, room)).json()).last, 8);
});

test("shuffle order is random and fills a whole deck", async () => {
  const ids = Array.from({ length: 52 }, (_, i) => i);
  const seat = [{ user: a.client_id, count: 52 }];
  const deal = async () => {
    const room = await newRoom();
    await shuffle(a, room, "h", { ids, seats: seat });
    return (await (await readRoom(a, room)).json()).actions[0].private.ids;
  };
  const [x, y] = [await deal(), await deal()];
  assert.deepEqual([...x].sort((p, q) => p - q), ids);
  assert.notDeepEqual(x, y);
});

test("a seat's release works with claim", async () => {
  const room = await newRoom();
  const release = { to: [b.client_id], after: CLAIM_WAIT };
  assert.equal((await shuffle(a, room, "h", { ids: [1, 2, 3], seats: [{ user: a.client_id, count: 2, release }] })).status, 201);
  assert.ok(!("private" in (await seqOf(b, room, 1))));
  await append(b, room, { ...act("c1", 2), claim: 1 });
  await sleep(CLAIM_WAIT * 1000 + 200);
  assert.equal((await seqOf(b, room, 1)).private.ids.length, 2);
});

test("bad shuffle bodies are refused", async () => {
  const room = await newRoom();
  const seat = { user: a.client_id, count: 1 };
  const rel = { to: [b.client_id], after: 5 };
  const cases = {
    "dupe ids": { ids: [1, 1], seats: [seat] },
    "dupe string among mixed": { ids: ["1", 1, "1"], seats: [seat] },
    "bad id type": { ids: [1.5], seats: [seat] },
    "object id": { ids: [{}], seats: [seat] },
    "too many ids": { ids: Array.from({ length: 1001 }, (_, i) => i), seats: [seat] },
    "counts too big": { ids: [1, 2], seats: [{ ...seat, count: 2 }, seat] },
    "count 0": { ids: [1], seats: [{ ...seat, count: 0 }] },
    "bad user": { ids: [1], seats: [{ ...seat, user: "a b" }] },
    "no user": { ids: [1], seats: [{ count: 1 }] },
    "no seats": { ids: [1], seats: [] },
    "too many seats": { ids: Array.from({ length: 17 }, (_, i) => i), seats: Array.from({ length: 17 }, () => seat) },
    "empty to": { ids: [1], seats: [{ ...seat, to: [] }] },
    "to too long": { ids: [1], seats: [{ ...seat, to: Array.from({ length: 17 }, (_, i) => `u${i}`) }] },
    "bad release": { ids: [1], seats: [{ ...seat, release: { ...rel, after: 0 } }] },
    "seat extra field": { ids: [1], seats: [{ ...seat, x: 1 }] },
    "extra field": { ids: [1], seats: [seat], after: 0 },
    "no ids": { seats: [seat] },
    "not JSON": "nonsense",
  };
  for (const [name, body] of Object.entries(cases)) assert.equal((await shuffle(a, room, "h", body)).status, 400, name);
  assert.deepEqual(roomState(await (await readRoom(a, room)).json()), { actions: [], last: 0 }, "nothing was stored");
  assert.equal((await shuffle(a, room, "h", { ids: ["1", 1], seats: [seat] })).status, 201, "1 and \"1\" differ");
});

test("shuffle needs a signature for this room and hand", async () => {
  const room = await newRoom();
  const text = JSON.stringify({ ids: [1], seats: [{ user: a.client_id, count: 1 }] });
  const cases = {
    "other hand": roomHeaders(a, "shuffle", `${room}/other`, text),
    "room only": roomHeaders(a, "shuffle", room, text),
    "append signature": roomHeaders(a, "append", room, text),
    "other client's key": roomHeaders(a, "shuffle", `${room}/h`, text, { key: b.key }),
    "no signature": roomHeaders(a, "shuffle", `${room}/h`, text, { signature: null }),
  };
  for (const [name, headers] of Object.entries(cases)) {
    const res = await retry(() => fetch(`${base}/v1/rooms/${room}/hands/h/shuffle`, { method: "POST", headers, body: text }));
    assert.equal(res.status, 401, name);
  }
  assert.equal((await retry(() => fetch(`${base}/v1/rooms/${room}/hands/${"h".repeat(65)}/shuffle`, { method: "POST", headers: roomHeaders(a, "shuffle", `${room}/h`, text), body: text }))).status, 404);
  assert.deepEqual(roomState(await (await readRoom(a, room)).json()), { actions: [], last: 0 }, "nothing was stored");
});

test("room calls need a valid signature", async () => {
  const room = await newRoom();
  const text = JSON.stringify(act("s1", 0));
  const send = (headers, body = text) => fetch(roomUrl(room), { method: "POST", headers, body });
  const good = roomHeaders(a, "append", room, text);
  const cases = {
    "wrong signature": { ...good, "x-signature": Buffer.alloc(32).toString("base64") },
    "non-base64 signature": { ...good, "x-signature": "!!not base64!!" },
    "no signature": roomHeaders(a, "append", room, text, { signature: null }),
    "no client": roomHeaders(a, "append", room, text, { as: null }),
    "other client's key": roomHeaders(a, "append", room, text, { key: b.key }),
    "someone else's id": { ...good, "x-client": b.client_id },
    "old timestamp": roomHeaders(a, "append", room, text, { ts: now() - 301 }),
    "future timestamp": roomHeaders(a, "append", room, text, { ts: now() + 302 }),
    "timestamp not a number": { ...good, "x-timestamp": "abc" },
    "signed for another room": roomHeaders(a, "append", await newRoom(), text),
    "signed for a read": roomHeaders(a, "read", room, text),
    "signed for another timestamp": { ...good, "x-timestamp": String(now() - 1) },
    "upload signature": { ...roomHeaders(a, "append", room, text, { signature: sign(a.key, a.client_id, room, text) }) },
  };
  for (const [name, headers] of Object.entries(cases)) {
    const res = await send(headers);
    assert.equal(res.status, 401, name);
    assertCors(res);
  }
  assert.equal((await send(good, text.replace("s1", "s2"))).status, 401, "altered body");
  const readHeaders = roomHeaders(a, "read", room, "0");
  assert.equal((await fetch(`${roomUrl(room)}?after=1`, { headers: readHeaders })).status, 401, "altered after");
  assert.equal((await fetch(roomUrl(room), { headers: readHeaders })).status, 200, "a missing after is 0");
  assert.equal((await fetch(roomUrl(room), { headers: roomHeaders(a, "read", room, "0", { signature: sign(a.key, a.client_id, room, "0") }) })).status, 401, "upload signature on a read");
  assert.deepEqual(roomState(await (await readRoom(a, room)).json()), { actions: [], last: 0 }, "nothing was stored");
});

test("only server-issued room ids are rooms", async () => {
  const room = await newRoom();
  assert.match(room, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}_[\w-]{22}$/);
  assert.notEqual(await newRoom(), room);
  const uuid = room.slice(0, 36), mac = room.slice(37);
  const forged = [`${randomUUID()}_${mac}`, `${uuid}_${"A".repeat(22)}`, `${uuid}_${mac.slice(0, 21)}`, "a".repeat(22), uuid];
  for (const name of forged) {
    const res = await readRoom(a, name);
    assert.equal(res.status, 404, name);
    assertCors(res);
  }
  assert.equal((await readRoom(a, room)).status, 200);
  assert.equal((await fetch(roomUrl(room), { method: "PUT" })).status, 404);
  const issued = await fetch(`${base}/v1/rooms`, { method: "POST" });
  assert.equal(issued.headers.get("cache-control"), "no-store");
  assertCors(issued);
});

test("room body size limit", async () => {
  const room = await newRoom();
  const fits = JSON.stringify(act("big", 0, "x".repeat(32768 - 40)));
  assert.ok(fits.length <= 32768);
  assert.equal((await append(a, room, fits)).status, 201);
  const big = JSON.stringify(act("big2", 1, "x".repeat(32768)));
  assert.equal((await append(a, room, big)).status, 413);
  const streamed = await fetch(roomUrl(room), {
    method: "POST",
    headers: roomHeaders(a, "append", room, big),
    body: new Blob([big]).stream(),
    duplex: "half",
  });
  assert.equal(streamed.status, 413);
});

test("cors preflight allows GET and X-Client", async () => {
  const res = await fetch(roomUrl(randomUUID()), { method: "OPTIONS" });
  assert.equal(res.status, 204);
  assertCors(res);
});

test("an invalid limit override stops before wrangler runs", () => {
  const env = { ...process.env, REGISTER_LIMIT: "", UPLOAD_LIMIT: "abc" };
  const run = spawnSync(process.execPath, ["scripts/wrangler.mjs", "deploy", "--dry-run"], { env, encoding: "utf8" });
  assert.equal(run.status, 1);
  assert.match(run.stderr, /UPLOAD_LIMIT must be a positive whole number/);
  assert.equal(run.stdout, "");
});

// Exactly `limit` requests succeed, then 429. The local simulator counts in fixed windows
// aligned to the clock, so don't start just before one ends.
// ponytail: assumes `limit` requests take under 10 s; huge overrides could straddle a window.
const assertLimit = async (limit, status, send) => {
  const left = 60_000 - (Date.now() % 60_000);
  if (left < 10_000) await sleep(left + 100);
  for (let i = 1; i <= limit; i++) assert.equal((await send()).status, status, `request ${i} of ${limit}`);
  const refused = await send();
  assert.equal(refused.status, 429, `request ${limit + 1}`);
  assertCors(refused);
};

// Deployed limits are approximate and per location, so these are local only.
test("register is rate limited", { skip: !!remote }, async () => {
  await assertLimit(limits.register, 200, () => postRegister("198.51.100.1"));
});

test("upload is rate limited", { skip: !!remote }, async () => {
  const client = await register();
  await assertLimit(limits.upload, 201, () => put(client, "x\n", { wait: false }));
});

// One host usually holds a whole IPv6 /64, so the /64 shares one allowance.
test("register limit covers a whole IPv6 /64", { skip: !!remote }, async () => {
  // Different spellings and hosts, all inside 2001:db8:0:1::/64.
  const same = ["2001:db8:0:1::1", "2001:db8:0:1::2", "2001:db8::1:0:0:0:3", "2001:db8:0:1:ffff:ffff:ffff:ffff"];
  let limited = false;
  for (let i = 0; i <= 2 * limits.register && !limited; i++)
    limited = (await postRegister(same[i % same.length])).status === 429;
  assert.ok(limited, "no 429 within one /64");
  assert.equal((await postRegister("2001:db8:0:2::1")).status, 200, "neighbouring /64");
});

test("register is rate limited for google sign-in too", { skip: !!remote }, async () => {
  const token = idToken();
  await assertLimit(limits.register, 200, () => postGoogle(token, { ip: "198.51.100.2" }));
});

test("room appends and reads are rate limited separately", { skip: !!remote }, async () => {
  const client = await register();
  // A new room each time, so every request that is allowed is a 201.
  await assertLimit(limits.room, 201, async () => {
    const room = await newRoom();
    const body = JSON.stringify(act("r", 0));
    return fetch(roomUrl(room), { method: "POST", headers: roomHeaders(client, "append", room, body), body });
  });
  // The refused append did not touch the poll allowance.
  await assertLimit(limits.poll, 200, async () => {
    const room = await newRoom();
    return fetch(roomUrl(room), { headers: roomHeaders(client, "read", room, "0") });
  });
});

test("bad room signatures do not use up a client's allowance", { skip: !!remote }, async () => {
  const client = await register();
  const room = await newRoom();
  const bad = { ...roomHeaders(client, "append", room, "{}", { signature: Buffer.alloc(32).toString("base64") }) };
  for (let i = 0; i < limits.room + 2; i++)
    assert.equal((await fetch(roomUrl(room), { method: "POST", headers: bad, body: "{}" })).status, 401);
  assert.equal((await append(client, room, act("z", 0))).status, 201);
});

test("bad signatures do not use up a client's upload allowance", { skip: !!remote }, async () => {
  const client = await register();
  const bad = Buffer.alloc(32).toString("base64");
  for (let i = 0; i < limits.upload + 2; i++)
    assert.equal((await put(client, "x\n", { signature: bad, wait: false })).status, 401);
  assert.equal((await put(client, "x\n", { wait: false })).status, 201);
});

// Without the guard, a token with no aud and no azp would match the unset ID.
test("google sign-in is refused without a client id", { skip: !!remote, timeout: 60_000 }, async () => {
  const probe = createServer();
  await new Promise((resolve) => probe.listen(0, "127.0.0.1", resolve));
  const { port } = probe.address();
  await new Promise((resolve) => probe.close(resolve));
  const dir = mkdtempSync(join(tmpdir(), "playtrail-"));
  const bare = spawn(process.execPath, ["scripts/wrangler.mjs", "dev", "--port", String(port), "--var", "MASTER_KEY:test-only-key",
    "--var", `GOOGLE_BASE:http://127.0.0.1:${googleStub.address().port}`, "--persist-to", dir],
    { stdio: ["ignore", "ignore", "inherit"], detached: true });
  try {
    const url = `http://localhost:${port}`;
    const deadline = Date.now() + 30_000;
    while (!(await fetch(url).catch(() => null))) {
      assert.ok(Date.now() < deadline && bare.exitCode === null, "wrangler dev did not start");
      await sleep(250);
    }
    const body = JSON.stringify({ google_id_token: idToken({ claims: { aud: undefined, azp: undefined } }) });
    assert.equal((await fetch(`${url}/v1/register`, { method: "POST", body })).status, 401);
  } finally {
    if (bare.exitCode === null) process.kill(-bare.pid);
    rmSync(dir, { recursive: true, force: true });
  }
});

// Google rotates its keys; a copy cached before the rotation must not lock players out until it expires.
test("an unknown kid refetches the keys, at most once per cooldown", { skip: !!remote, timeout: 60_000 }, async () => {
  const next = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = (pair, kid) => ({ ...pair.publicKey.export({ format: "jwk" }), kid, alg: "RS256", use: "sig" });
  const rotated = () => idToken({ header: { kid: "next-kid" }, signer: (data) => edSign("sha256", data, next.privateKey) });
  stub.certsCache = "public, max-age=25";
  try {
    await googleClient(); // caches the old keys
    stub.certsBody = { keys: [jwk(google, KID), jwk(next, "next-kid")] };
    const before = stub.certsFetches;
    assert.equal((await postGoogle(rotated())).status, 401, "inside the cooldown");
    assert.equal(stub.certsFetches, before);
    await sleep(10_100);
    stub.certsStatus = 500;
    assert.equal((await postGoogle(rotated())).status, 503, "refetch failed");
    assert.equal((await postGoogle(rotated())).status, 503, "still retryable, without another fetch");
    assert.equal(stub.certsFetches, before + 1);
    await googleClient(); // the old key still works
    stub.certsStatus = 200;
    stub.certsCache = "no-store"; // so the next copy leaves nothing cached for later runs
    await sleep(10_100);
    assert.equal((await postGoogle(rotated())).status, 200, "after the cooldown");
    assert.equal(stub.certsFetches, before + 2);
  } finally {
    stub.certsStatus = 200;
    stub.certsCache = "no-store";
    stub.certsBody = null;
  }
});

test("junk kids refetch once per cooldown", { skip: !!remote, timeout: 60_000 }, async () => {
  stub.certsCache = "public, max-age=12";
  try {
    await googleClient();
    const before = stub.certsFetches;
    await sleep(10_100);
    stub.certsCache = "public, max-age=1";
    for (let i = 0; i < 3; i++) assert.equal((await postGoogle(idToken({ header: { kid: "junk" } }))).status, 401);
    assert.equal(stub.certsFetches, before + 1);
  } finally {
    stub.certsCache = "no-store";
  }
});

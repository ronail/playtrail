// Proof for a registration: a signed-in Google account, or one of our own builds.
export const hmacKey = (raw: BufferSource, use: "sign" | "verify") =>
  crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, [use]);

const WINDOW = 300; // seconds
const enc = new TextEncoder();
const fromBase64 = (text: string) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
const fromBase64Url = (text: string) => fromBase64(text.replace(/-/g, "+").replace(/_/g, "/"));
export const fresh = (seconds: number) => Math.abs(Math.floor(Date.now() / 1000) - seconds) <= WINDOW;

export const toBase64Url = (bytes: ArrayBuffer | Uint8Array) =>
  btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

// Stateless: the challenge carries its own time and MAC. The newline cannot appear in a
// client ID, so a challenge MAC is never anyone's upload key.
export async function newChallenge(masterKey: string): Promise<string> {
  const ts = Math.floor(Date.now() / 1000);
  const key = await hmacKey(enc.encode(masterKey), "sign");
  return `${ts}.${toBase64Url(await crypto.subtle.sign("HMAC", key, enc.encode(`challenge\n${ts}`)))}`;
}

// A web release signs with the key it ships with. Extractable, so a deterrent only.
export async function fromBuild(headers: Headers, env: { BUILD_KEYS?: string }): Promise<boolean> {
  const build = headers.get("X-Build");
  const ts = headers.get("X-Timestamp");
  const signature = headers.get("X-Build-Signature");
  if (!env.BUILD_KEYS || !build || !ts || !signature || !/^\d+$/.test(ts) || !fresh(Number(ts))) return false;
  // Outside any try: bad configuration is a 500, not the client's fault.
  const keys = JSON.parse(env.BUILD_KEYS) as Record<string, string>;
  if (!Object.hasOwn(keys, build)) return false;
  const key = await crypto.subtle.importKey("raw", fromBase64(keys[build]), "Ed25519", false, ["verify"]);
  let bytes: Uint8Array;
  try {
    bytes = fromBase64(signature);
  } catch {
    return false;
  }
  if (bytes.length !== 64) return false; // verify throws on any other length
  return crypto.subtle.verify("Ed25519", key, bytes, enc.encode(`register\n${build}\n${ts}`));
}

async function validChallenge(value: string, masterKey: string): Promise<boolean> {
  const [ts, mac = ""] = value.split(".");
  if (!/^\d+$/.test(ts) || !fresh(Number(ts))) return false;
  let bytes: Uint8Array;
  try {
    bytes = fromBase64Url(mac);
  } catch {
    return false;
  }
  const key = await hmacKey(enc.encode(masterKey), "verify");
  return crypto.subtle.verify("HMAC", key, bytes, enc.encode(`challenge\n${ts}`));
}

export const LOCAL_HOSTS = ["localhost", "127.0.0.1", "[::1]"];

// Whoever answers at GOOGLE_BASE is trusted as Google, so only this machine may.
function localBase({ GOOGLE_BASE }: { GOOGLE_BASE?: string }): string | undefined {
  return GOOGLE_BASE && LOCAL_HOSTS.includes(new URL(GOOGLE_BASE).hostname) ? GOOGLE_BASE : undefined;
}

export interface PlayEnv {
  MASTER_KEY: string;
  ANDROID_APPS?: string; // {"<package>":["<certificate digest>"]}
  GOOGLE_SA_KEY?: string; // service account JSON
  GOOGLE_BASE?: string; // tests only: replaces the Google origins
}

const TOKEN_URL = "https://oauth2.googleapis.com/token";

async function serviceJwt(account: { client_email: string; private_key: string }): Promise<string> {
  const part = (value: object) => toBase64Url(enc.encode(JSON.stringify(value)));
  const iat = Math.floor(Date.now() / 1000);
  const unsigned = `${part({ alg: "RS256", typ: "JWT" })}.${part({
    iss: account.client_email,
    scope: "https://www.googleapis.com/auth/playintegrity",
    aud: TOKEN_URL,
    iat,
    exp: iat + 3600,
  })}`;
  const key = await crypto.subtle.importKey(
    "pkcs8",
    fromBase64(account.private_key.replace(/-----[^-]+-----|\s/g, "")),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return `${unsigned}.${toBase64Url(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, enc.encode(unsigned)))}`;
}

interface Verdict {
  requestDetails?: { requestPackageName?: string; requestHash?: string; timestampMillis?: string };
  appIntegrity?: { appRecognitionVerdict?: string; certificateSha256Digest?: string[] };
  deviceIntegrity?: { deviceRecognitionVerdict?: string[] };
}

// Google decodes the token and clears the verdicts if it is decoded again, so replays fail
// without us storing anything. 503 means try again; 401 means this proof is no good.
export async function fromPlay(body: Uint8Array, env: PlayEnv): Promise<200 | 401 | 503> {
  if (!env.ANDROID_APPS || !env.GOOGLE_SA_KEY) return 401;
  const apps = JSON.parse(env.ANDROID_APPS) as Record<string, string[]>;
  let request: { package_name?: unknown; challenge?: unknown; integrity_token?: unknown } | null;
  try {
    request = JSON.parse(new TextDecoder().decode(body));
  } catch {
    return 401;
  }
  const { package_name: pkg, challenge, integrity_token } = request ?? {};
  if (typeof pkg !== "string" || typeof challenge !== "string" || typeof integrity_token !== "string") return 401;
  // Both before calling Google. Anyone can fetch a challenge, so junk tokens can still reach it.
  if (!Object.hasOwn(apps, pkg) || !(await validChallenge(challenge, env.MASTER_KEY))) return 401;

  const assertion = await serviceJwt(JSON.parse(env.GOOGLE_SA_KEY)); // bad key: 500
  let verdict: Verdict;
  try {
    const token = await fetch(localBase(env) ? `${localBase(env)}/token` : TOKEN_URL, {
      method: "POST",
      body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion }),
      signal: AbortSignal.timeout(10_000),
    });
    if (!token.ok) throw new Error(`Google token: ${token.status}`);
    const { access_token } = (await token.json()) as { access_token: string };
    const origin = localBase(env) ?? "https://playintegrity.googleapis.com";
    const decoded = await fetch(`${origin}/v1/${encodeURIComponent(pkg)}:decodeIntegrityToken`, {
      method: "POST",
      headers: { Authorization: `Bearer ${access_token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ integrity_token }),
      signal: AbortSignal.timeout(10_000),
    });
    if (decoded.status === 400) return 401; // not a token Google can read
    if (!decoded.ok) throw new Error(`Google decode: ${decoded.status}`);
    verdict = ((await decoded.json()) as { tokenPayloadExternal?: Verdict }).tokenPayloadExternal ?? {};
  } catch (err) {
    console.error(err);
    return 503;
  }

  const { requestDetails, appIntegrity, deviceIntegrity } = verdict;
  const hash = toBase64Url(await crypto.subtle.digest("SHA-256", enc.encode(challenge)));
  const ok =
    requestDetails?.requestPackageName === pkg &&
    requestDetails.requestHash === hash &&
    Math.abs(Date.now() - Number(requestDetails.timestampMillis)) <= WINDOW * 1000 &&
    appIntegrity?.appRecognitionVerdict === "PLAY_RECOGNIZED" &&
    appIntegrity.certificateSha256Digest?.some((digest) => apps[pkg].includes(digest)) &&
    deviceIntegrity?.deviceRecognitionVerdict?.includes("MEETS_DEVICE_INTEGRITY");
  return ok ? 200 : 401;
}

export interface GoogleEnv {
  GOOGLE_CLIENT_ID?: string;
  GOOGLE_PRESENTERS?: string; // comma-separated: native app client IDs allowed as azp
  GOOGLE_BASE?: string; // tests only: replaces the Google origins
}

type Jwk = JsonWebKey & { kid?: string };
// Per isolate. Unsigned tokens with valid claims can cause a fetch while nothing is cached, or for an
// unknown kid; only the register limit bounds the first.
// ponytail: after a rotation, an unknown kid waits up to COOLDOWN for new keys; one refetch per
// COOLDOWN per isolate, however many junk kids arrive.
const COOLDOWN = 10_000;
// unsure: a refetch is running or failed, so "no such kid" is not an answer yet.
let certs: { url: string; keys: Jwk[]; expires: number; tried: number; unsure?: boolean } | undefined;

async function googleKeys(env: GoogleEnv, kid: unknown): Promise<Jwk[]> {
  const url = `${localBase(env) ?? "https://www.googleapis.com"}/oauth2/v3/certs`;
  if (certs?.url === url && Date.now() < certs.expires) {
    if (certs.keys.some((key) => key.kid === kid)) return certs.keys;
    if (Date.now() - certs.tried < COOLDOWN) {
      if (certs.unsure) throw new Error("Google keys: refetch not done");
      return certs.keys;
    }
    certs.tried = Date.now(); // before the fetch, so a failing one is not repeated either
    certs.unsure = true; // a successful fetch replaces certs
  }
  const res = await fetch(url, { signal: AbortSignal.timeout(10_000) });
  if (!res.ok) throw new Error(`Google keys: ${res.status}`);
  const { keys } = (await res.json()) as { keys: Jwk[] };
  if (!Array.isArray(keys)) throw new Error("Google keys: no keys");
  const maxAge = Number(/max-age=(\d+)/.exec(res.headers.get("cache-control") ?? "")?.[1] ?? 0);
  certs = { url, keys, expires: Date.now() + (maxAge - Number(res.headers.get("age") ?? 0)) * 1000, tried: Date.now() };
  return keys;
}

// Returns the account's subject. Nothing else in the token is read, stored or logged.
export async function fromGoogle(token: unknown, env: GoogleEnv): Promise<{ sub: string } | 401 | 503> {
  if (!env.GOOGLE_CLIENT_ID || typeof token !== "string") return 401;
  const parts = token.split(".");
  if (parts.length !== 3) return 401;
  let header: { alg?: unknown; kid?: unknown };
  let claims: { iss?: unknown; aud?: unknown; azp?: unknown; exp?: unknown; iat?: unknown; sub?: unknown };
  let signature: Uint8Array;
  try {
    const json = (text: string) => JSON.parse(new TextDecoder().decode(fromBase64Url(text))) ?? {};
    [header, claims] = [json(parts[0]), json(parts[1])];
    signature = fromBase64Url(parts[2]);
  } catch {
    return 401;
  }
  const { iss, aud, azp, exp, iat, sub } = claims;
  // All before fetching keys.
  const ok =
    header.alg === "RS256" &&
    (iss === "https://accounts.google.com" || iss === "accounts.google.com") &&
    aud === env.GOOGLE_CLIENT_ID &&
    // A service account can mint a token with any aud, but its azp is its own ID.
    typeof azp === "string" && (azp === env.GOOGLE_CLIENT_ID || (env.GOOGLE_PRESENTERS ?? "").split(",").includes(azp)) &&
    typeof exp === "number" && exp > Date.now() / 1000 &&
    // Google's token lives about an hour; this is what limits a stolen one.
    typeof iat === "number" && fresh(iat);
  if (!ok || typeof sub !== "string" || !sub) return 401;

  let keys: Jwk[];
  try {
    keys = await googleKeys(env, header.kid);
  } catch (err) {
    console.error(err);
    return 503;
  }
  const jwk = keys.find((key) => key.kid === header.kid);
  if (!jwk) return 401;
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const signed = enc.encode(`${parts[0]}.${parts[1]}`);
  return (await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, signature, signed)) ? { sub } : 401;
}

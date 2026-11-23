/**
 * Public keys for validators: parse a JWKS (spec/tokens.md section 3),
 * fetch and cache it, and keep working while the issuer can't be reached.
 *
 * - A fresh cache (younger than `ttl`) answers without a request.
 * - An unknown `kid` triggers a refetch, at most once per `refetchInterval`,
 *   so a flood of tokens with made-up `kid`s can't become a flood of
 *   requests to the issuer.
 * - When a refresh fails, the last good keys keep working for up to
 *   `maxStale` seconds after they were fetched.
 */

import { type Clock, type Fetcher, checkFetchUrl, defaultFetch, positive, systemClock } from "./http.js";
import { type CryptoKey, ES256, Malformed, b64urlDecode, hasOwn, isObject, parseStrict } from "./jose.js";

export const JWKS_PATH = "/.well-known/jwks.json";

export class UnknownKey extends Error {
  constructor(message = "no published key has that kid") {
    super(message);
    this.name = "UnknownKey";
  }
}

export class KeyUnavailable extends Error {
  constructor(message = "the issuer's keys couldn't be fetched") {
    super(message);
    this.name = "KeyUnavailable";
  }
}

/** Where a validator gets the issuer's public keys. */
export interface KeySource {
  get(kid: string): Promise<CryptoKey>;
}

function coordinateOk(value: unknown): value is string {
  try {
    return b64urlDecode(value).length === 32;
  } catch (error) {
    if (error instanceof Malformed) return false;
    throw error;
  }
}

// P-256 (SEC 2, FIPS 186-4): y^2 = x^3 - 3x + B over the integers mod P.
const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;

const toBigInt = (bytes: Uint8Array): bigint => BigInt("0x" + Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join(""));

/**
 * Whether two coordinateOk coordinates are a point on P-256, each below P.
 * Checked here because not every runtime's importKey does: Deno's accepts a
 * point off the curve, and reduces a coordinate of P or more.
 */
function onCurve(x: string, y: string): boolean {
  const X = toBigInt(b64urlDecode(x));
  const Y = toBigInt(b64urlDecode(y));
  if (X >= P || Y >= P) return false;
  return (Y * Y) % P === (((X * X * X - 3n * X + B) % P) + P) % P;
}

/**
 * The usable ES256 keys in a JWKS, by `kid`. A key without a `kid`, of
 * another type or curve, with an `alg` other than ES256, marked for something
 * other than signing, carrying private material, or with coordinates that
 * aren't 32 bytes of strict base64url or a point on the curve is left out.
 * Two usable keys with the same `kid` are both left out.
 */
export async function parseJwks(document: unknown): Promise<Map<string, CryptoKey>> {
  if (!isObject(document) || !Array.isArray(document["keys"])) throw new TypeError("a JWKS is an object with a keys array");
  const found = new Map<string, CryptoKey>();
  const duplicates = new Set<string>();
  for (const entry of document["keys"]) {
    if (!isObject(entry)) continue;
    const kid = entry["kid"];
    if (typeof kid !== "string" || !kid) continue;
    if (hasOwn(entry, "d")) continue;
    if ((hasOwn(entry, "use") ? entry["use"] : "sig") !== "sig") continue;
    const alg = hasOwn(entry, "alg") ? entry["alg"] : null;
    if (alg !== null && alg !== ES256) continue;
    if (entry["kty"] !== "EC" || entry["crv"] !== "P-256") continue;
    const x = entry["x"];
    const y = entry["y"];
    if (!coordinateOk(x) || !coordinateOk(y) || !onCurve(x, y)) continue;
    let key: CryptoKey;
    try {
      key = await crypto.subtle.importKey("jwk", { kty: "EC", crv: "P-256", x, y, ext: true }, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    } catch {
      continue; // not a point on the curve, for one
    }
    if (found.has(kid)) duplicates.add(kid);
    found.set(kid, key);
  }
  for (const kid of duplicates) found.delete(kid);
  return found;
}

/** Keys known ahead of time: an inline JWKS, or tests. */
export class StaticKeys implements KeySource {
  private readonly keys: Promise<Map<string, CryptoKey>>;

  constructor(document: unknown) {
    if (!isObject(document) || !Array.isArray(document["keys"])) throw new TypeError("a JWKS is an object with a keys array");
    this.keys = parseJwks(document);
  }

  async get(kid: string): Promise<CryptoKey> {
    const key = (await this.keys).get(kid);
    if (key === undefined) throw new UnknownKey();
    return key;
  }
}

export interface JwksCacheOptions {
  ttl?: number;
  refetchInterval?: number;
  maxStale?: number;
  timeout?: number;
  maxBytes?: number;
  fetch?: Fetcher;
  clock?: Clock;
}

/** Keys fetched from a JWKS URL, parsed strictly. One instance per URL. */
export class JwksCache implements KeySource {
  readonly url: string;
  private readonly ttl: number;
  private readonly refetchInterval: number;
  private readonly maxStale: number;
  private readonly timeout: number;
  private readonly maxBytes: number;
  private readonly fetcher: Fetcher;
  private readonly clock: Clock;
  private keys = new Map<string, CryptoKey>();
  private fetchedAt: number | null = null;
  private lastAttempt: number | null = null;
  private inflight: Promise<void> | null = null;

  constructor(url: string, options: JwksCacheOptions = {}) {
    this.url = checkFetchUrl(url);
    this.ttl = positive("ttl", options.ttl ?? 300);
    this.refetchInterval = positive("refetchInterval", options.refetchInterval ?? 30, true);
    this.maxStale = positive("maxStale", options.maxStale ?? 86_400);
    this.timeout = positive("timeout", options.timeout ?? 5);
    this.maxBytes = positive("maxBytes", options.maxBytes ?? 64 * 1024);
    this.fetcher = options.fetch ?? defaultFetch;
    this.clock = options.clock ?? systemClock;
  }

  private refresh(now: number): Promise<void> {
    if (this.inflight === null) {
      this.lastAttempt = now;
      const fetching = (async () => {
        try {
          const body = await this.fetcher(this.url, this.timeout, this.maxBytes);
          this.keys = await parseJwks(parseStrict(body));
          this.fetchedAt = now;
        } catch {
          // A failure keeps the old keys.
        }
      })();
      this.inflight = fetching;
      void fetching.finally(() => {
        if (this.inflight === fetching) this.inflight = null;
      });
    }
    return this.inflight;
  }

  async get(kid: string): Promise<CryptoKey> {
    const now = this.clock();
    const fresh = this.fetchedAt !== null && now - this.fetchedAt < this.ttl;
    const mayTry = this.lastAttempt === null || now - this.lastAttempt >= this.refetchInterval;
    if (mayTry && (!fresh || !this.keys.has(kid))) await this.refresh(now);
    else if (this.inflight !== null) await this.inflight;
    if (this.fetchedAt === null || now - this.fetchedAt >= this.maxStale) throw new KeyUnavailable();
    const key = this.keys.get(kid);
    if (key === undefined) throw new UnknownKey();
    return key;
  }
}

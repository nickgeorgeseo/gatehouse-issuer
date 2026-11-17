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

import { type CryptoKey, Malformed, b64urlDecode, hasOwn, isObject, parseStrict } from "./jose.js";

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

/** `(url, timeoutSeconds, maxBytes) => body`. Throws for anything but a 200 within the limits. */
export type Fetcher = (url: string, timeoutSeconds: number, maxBytes: number) => Promise<Uint8Array>;
export type Clock = () => number;

export const systemClock: Clock = () => Date.now() / 1000;

/** A finite, positive number (or zero, with `zero`): NaN or Infinity would switch a check off. */
export function positive(name: string, value: number, zero = false): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0 || (!zero && value === 0)) {
    throw new RangeError(`${name} must be a finite${zero ? "" : ", positive"} number`);
  }
  return value;
}

export function isLoopback(host: string): boolean {
  const h = host.toLowerCase();
  if (h === "localhost" || h.endsWith(".localhost") || h === "[::1]" || h === "::1") return true;
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  return v4 !== null && v4.slice(1).every((part) => Number(part) <= 255) && v4[1] === "127";
}

/** https, or http to a loopback host for development. Anything else throws. */
export function checkFetchUrl(url: string): string {
  let parts: URL;
  try {
    parts = new URL(url);
  } catch {
    throw new TypeError("key URLs must be https (or http to localhost)");
  }
  if (parts.protocol === "https:" && parts.hostname) return url;
  if (parts.protocol === "http:" && parts.hostname && isLoopback(parts.hostname)) return url;
  throw new TypeError("key URLs must be https (or http to localhost)");
}

/** The default fetcher: no redirects, a size cap, and a deadline for the whole fetch. */
export async function defaultFetch(url: string, timeoutSeconds: number, maxBytes: number, accept = "application/json"): Promise<Uint8Array> {
  const response = await fetch(url, {
    redirect: "manual",
    signal: AbortSignal.timeout(timeoutSeconds * 1000),
    headers: { Accept: accept },
  });
  if (response.status !== 200 || response.body === null) {
    await response.body?.cancel().catch(() => undefined);
    throw new Error(`fetch returned ${response.status}`);
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined);
      throw new Error("response too large");
    }
    chunks.push(value);
  }
  const body = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.length;
  }
  return body;
}

function coordinateOk(value: unknown): value is string {
  try {
    return b64urlDecode(value).length === 32;
  } catch (error) {
    if (error instanceof Malformed) return false;
    throw error;
  }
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
    if (alg !== null && alg !== "ES256") continue;
    if (entry["kty"] !== "EC" || entry["crv"] !== "P-256") continue;
    const x = entry["x"];
    const y = entry["y"];
    if (!coordinateOk(x) || !coordinateOk(y)) continue;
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
          // Through a resolved promise, so a fetcher that throws synchronously is a failed fetch too.
          const body = await Promise.resolve().then(() => this.fetcher(this.url, this.timeout, this.maxBytes));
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
    if ((!fresh && mayTry) || (fresh && !this.keys.has(kid) && mayTry)) await this.refresh(now);
    else if (this.inflight !== null) await this.inflight;
    if (this.fetchedAt === null || now - this.fetchedAt >= this.maxStale) throw new KeyUnavailable();
    const key = this.keys.get(kid);
    if (key === undefined) throw new UnknownKey();
    return key;
  }
}

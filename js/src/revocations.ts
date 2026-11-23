/**
 * Strict mode by revocation list (spec/tokens.md section 4.6; design
 * decisions B32 to B35). The validator polls the issuer's signed list of
 * what was revoked recently, and refuses any token on it. The list is public
 * and signed with the issuer's own key, so the validator holds no secret.
 * It fails closed: with no list newer than `maxStale`, every token is refused.
 */

import { MAX_LEEWAY } from "./claims.js";
import { type Clock, type Fetcher, checkFetchUrl, defaultFetch, issuerUrl, positive, systemClock } from "./http.js";
import { ES256, FORBIDDEN_HEADERS, Malformed, b64urlDecode, es256Ok, hasOwn, isAscii, isObject, parseStrictObject } from "./jose.js";
import { JWKS_PATH, JwksCache, type KeySource } from "./jwks.js";

export const REVOCATIONS_PATH = "/revocations";
export const REVOCATIONS_TYP = "revocations+jwt";
const MAX_LIST = 2 * 1024 * 1024;
const MAX_STALE = 60;

/** A token the list refuses, or a list too stale to trust. `reason` is one of spec/tokens.md section 4.2's. */
export class Refused extends Error {
  constructor(readonly reason: string) {
    super(reason);
    this.name = "Refused";
  }
}

export interface Revocations {
  issuedAt: number;
  /** Everything revoked at or after this is listed; a token issued before it is refused. */
  since: number;
  sids: ReadonlySet<string>;
  /** Client or agent ID → when it was removed. */
  clients: ReadonlyMap<string, number>;
}

/** Check a list as spec/tokens.md section 4.6 says. Anything that doesn't check out throws. */
export async function parseRevocationList(text: string, options: { issuer: string; keys: KeySource; now: number; leeway?: number }): Promise<Revocations> {
  const leeway = options.leeway ?? 30;
  if (typeof text !== "string" || !isAscii(text) || text.split(".").length !== 3) throw new TypeError("not a compact JWS");
  const [head, body, sig] = text.split(".") as [string, string, string];
  let header, signature, payload;
  try {
    header = parseStrictObject(b64urlDecode(head));
    signature = b64urlDecode(sig);
    payload = b64urlDecode(body);
  } catch (error) {
    if (error instanceof Malformed) throw new TypeError("not strict base64url or JSON");
    throw error;
  }
  if (header["alg"] !== ES256 || header["typ"] !== REVOCATIONS_TYP) throw new TypeError("not a revocation list");
  if (FORBIDDEN_HEADERS.some((name) => hasOwn(header, name))) throw new TypeError("forbidden header parameter");
  const kid = header["kid"];
  if (typeof kid !== "string" || !kid) throw new TypeError("no kid");
  const key = await options.keys.get(kid).catch(() => {
    throw new TypeError("unknown kid");
  });
  if (!(await es256Ok(key, `${head}.${body}`, signature))) throw new TypeError("bad signature");
  let claims;
  try {
    claims = parseStrictObject(payload);
  } catch (error) {
    if (error instanceof Malformed) throw new TypeError("not strict JSON");
    throw error;
  }
  const names = Object.keys(claims);
  if (names.length !== 5 || !["iss", "iat", "since", "sids", "clients"].every((n) => hasOwn(claims, n)) || claims["iss"] !== options.issuer) {
    throw new TypeError("not this issuer's list");
  }
  const { iat, since, sids, clients } = claims as { iat: unknown; since: unknown; sids: unknown; clients: unknown };
  if (typeof iat !== "number" || !Number.isInteger(iat) || iat > options.now + leeway) throw new TypeError("issued in the future");
  if (typeof since !== "number" || !Number.isInteger(since) || since > iat) throw new TypeError("since is when the list begins, no later than iat");
  if (!Array.isArray(sids) || !sids.every((s) => typeof s === "string" && s.length > 0) || new Set(sids).size !== sids.length) {
    throw new TypeError("sids is an array of distinct session IDs");
  }
  if (!isObject(clients) || !Object.entries(clients).every(([c, at]) => c.length > 0 && typeof at === "number" && Number.isInteger(at))) {
    throw new TypeError("clients maps IDs to when they were removed");
  }
  return { issuedAt: iat, since, sids: new Set(sids as string[]), clients: new Map(Object.entries(clients) as [string, number][]) };
}

export interface RevocationListOptions {
  /** What the list's signature is checked with. Left out, a `TokenValidator` given this list lends it its own keys. */
  keys?: KeySource;
  url?: string;
  maxStale?: number;
  pollSeconds?: number;
  leeway?: number;
  timeout?: number;
  maxBytes?: number;
  fetch?: Fetcher;
  clock?: Clock;
}

/** The fields of a verified token the list checks. */
export interface Checkable {
  sessionId: string;
  clientId: string;
  claims: { readonly iat?: unknown };
}

/**
 * The issuer's revocation list, polled. One instance per issuer; every
 * validator of that issuer can share it. A list is fetched every
 * `pollSeconds` while the one in hand is usable, at most once a second while
 * it isn't; while a fetch is under way, checks go on with the list in hand,
 * or wait for the fetch if that list is too old to use.
 */
export class RevocationList {
  readonly issuer: string;
  readonly url: string;
  private ownKeys: KeySource | null;
  private readonly maxStale: number;
  private readonly poll: number;
  private readonly leeway: number;
  private readonly timeout: number;
  private readonly maxBytes: number;
  private readonly fetcher: Fetcher;
  private readonly clock: Clock;
  private list: Revocations | null = null;
  private lastAttempt: number | null = null;
  private inflight: Promise<void> | null = null;

  constructor(issuer: string, options: RevocationListOptions = {}) {
    const maxStale = options.maxStale ?? 30;
    const poll = options.pollSeconds ?? 5;
    if (!(maxStale > 0 && maxStale <= MAX_STALE)) {
      throw new RangeError(`maxStale must be more than 0 and at most ${MAX_STALE} seconds: a list older than that defeats strict mode`);
    }
    if (!(poll > 0 && poll < maxStale)) throw new RangeError("pollSeconds must be more than 0 and less than maxStale");
    // Left out means the issuer's own /revocations; an empty string is a mistake, not that.
    if (options.url === "") throw new TypeError("url is empty");
    this.issuer = issuer;
    this.url = checkFetchUrl(options.url ?? issuerUrl(issuer, REVOCATIONS_PATH));
    this.ownKeys = options.keys ?? null;
    this.maxStale = maxStale;
    this.poll = poll;
    const leeway = options.leeway ?? 30;
    if (!Number.isInteger(leeway) || leeway < 0 || leeway > MAX_LEEWAY) {
      throw new RangeError(`leeway must be whole seconds between 0 and ${MAX_LEEWAY}`);
    }
    this.leeway = leeway;
    this.timeout = positive("timeout", options.timeout ?? 5);
    this.maxBytes = positive("maxBytes", options.maxBytes ?? MAX_LIST);
    this.fetcher = options.fetch ?? ((url, timeout, maxBytes) => defaultFetch(url, timeout, maxBytes, "application/jwt"));
    this.clock = options.clock ?? systemClock;
  }

  /** The keys the list is checked with: its own, a validator's, or else the issuer's JWKS. */
  get keys(): KeySource {
    this.ownKeys ??= new JwksCache(issuerUrl(this.issuer, JWKS_PATH));
    return this.ownKeys;
  }

  /** Check the list with `keys` (a validator's), unless it already has its own. */
  lendKeys(keys: KeySource): void {
    this.ownKeys ??= keys;
  }

  private usable(now: number): boolean {
    return this.list !== null && now - this.list.issuedAt <= this.maxStale;
  }

  private async refresh(): Promise<void> {
    const now = this.clock();
    try {
      const body = await this.fetcher(this.url, this.timeout, this.maxBytes);
      // ignoreBOM keeps a byte-order mark, which the ASCII check then refuses (as Python's ASCII decode does).
      const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(body)
        .replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, "");
      const fetched = await parseRevocationList(text, { issuer: this.issuer, keys: this.keys, now: Math.floor(now), leeway: this.leeway });
      if (this.list === null || fetched.issuedAt >= this.list.issuedAt) this.list = fetched;
    } catch {
      // A list that doesn't check out is one never received.
    }
  }

  /** The newest good list, fetching one when it's due. Throws `Refused` when there's none fresh enough. */
  async current(): Promise<Revocations> {
    for (;;) {
      const now = this.clock();
      const usable = this.usable(now);
      if (this.inflight !== null) {
        if (usable) return this.list!;
        await this.inflight;
        continue;
      }
      const sinceAttempt = this.lastAttempt === null ? null : now - this.lastAttempt;
      if (sinceAttempt !== null && sinceAttempt < (usable ? this.poll : 1)) {
        if (usable) return this.list!;
        throw new Refused("revocation list unavailable");
      }
      this.lastAttempt = now;
      this.inflight = this.refresh().finally(() => {
        this.inflight = null;
      });
      await this.inflight;
      if (this.usable(this.clock())) return this.list!;
      throw new Refused("revocation list unavailable");
    }
  }

  /** Refuse a verified token whose session is listed, or whose client was removed since it was issued. */
  async check(verified: Checkable): Promise<void> {
    const list = await this.current();
    const iat = verified.claims.iat;
    // Revoked before the list begins would no longer be named: such a token can't be cleared.
    if (typeof iat !== "number" || iat < list.since) throw new Refused("older than the revocation list");
    if (list.sids.has(verified.sessionId)) throw new Refused("session revoked");
    const removed = list.clients.get(verified.clientId);
    if (removed !== undefined && iat <= removed) throw new Refused("client removed");
  }
}

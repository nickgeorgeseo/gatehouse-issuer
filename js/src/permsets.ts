/**
 * Permission sets carried by reference (spec/tokens.md section 4.5; design
 * decisions B36 to B39). A token whose permissions won't fit names its sets
 * in `perms_ref` and keeps only a ceiling in `perms`; it allows what both
 * allow. The document for a version is public at
 * `<issuer>/permission-sets/<v>`, and `v` is the SHA-256 of its bytes.
 */

import { type Clock, type Fetcher, checkFetchUrl, defaultFetch, issuerUrl, positive, systemClock } from "./http.js";
import { Malformed, b64urlDecode, codePoints, hasOwn, isObject, parseStrictObject, sha256b64url } from "./jose.js";
import { MalformedPermission, PERMS_VERSION, PermissionSet } from "./permissions.js";

export const PERMISSION_SETS_PATH = "/permission-sets/";
const MAX_DOCUMENT = 512 * 1024;
const VERSION = /^[A-Za-z0-9_-]{43}$/;
const MAX_SETS = 256;
const MAX_SET_NAME = 128;

export class SetsUnavailable extends Error {
  constructor(message = "the document couldn't be had") {
    super(message);
    this.name = "SetsUnavailable";
  }
}

export class UnknownSet extends Error {
  constructor() {
    super("a set the document doesn't have");
    this.name = "UnknownSet";
  }
}

/** A parsed `perms_ref` claim (spec/tokens.md section 4.5). */
export interface PermsRef {
  sets: string[];
  v: string;
}

export function parsePermsRef(value: unknown): PermsRef {
  if (!isObject(value)) throw new TypeError("perms_ref is an object");
  const keys = Object.keys(value);
  if (keys.length !== 2 || !hasOwn(value, "sets") || !hasOwn(value, "v")) throw new TypeError("perms_ref is an object with sets and v");
  const sets = value["sets"];
  const v = value["v"];
  if (
    !Array.isArray(sets) ||
    sets.length === 0 ||
    sets.length > MAX_SETS ||
    !sets.every((s) => typeof s === "string" && s.length > 0 && codePoints(s) <= MAX_SET_NAME) ||
    new Set(sets).size !== sets.length
  ) {
    throw new TypeError("perms_ref.sets is a non-empty array of distinct set names");
  }
  if (typeof v !== "string" || !VERSION.test(v)) throw new TypeError("perms_ref.v is a SHA-256 in base64url");
  try {
    if (b64urlDecode(v).length !== 32) throw new TypeError("perms_ref.v is a SHA-256 in base64url");
  } catch (error) {
    if (error instanceof Malformed) throw new TypeError("perms_ref.v is a SHA-256 in base64url");
    throw error;
  }
  return { sets: [...(sets as string[])], v };
}

export type PermissionSets = ReadonlyMap<string, PermissionSet>;

/** Where a validator gets the sets for a version. */
export interface PermissionSetSource {
  get(version: string): Promise<PermissionSets>;
}

/** The sets in a document, after checking it hashes to `version`. */
export async function parseDocument(body: Uint8Array, version: string): Promise<PermissionSets> {
  if ((await sha256b64url(body)) !== version) throw new SetsUnavailable("the document doesn't match its version");
  let document;
  try {
    document = parseStrictObject(body);
  } catch (error) {
    if (error instanceof Malformed) throw new SetsUnavailable("the document isn't strict JSON");
    throw error;
  }
  const keys = Object.keys(document);
  const sets = document["permission_sets"];
  if (keys.length !== 2 || document["perms_v"] !== PERMS_VERSION || !isObject(sets)) {
    throw new SetsUnavailable("the document isn't a permission-set document");
  }
  const out = new Map<string, PermissionSet>();
  for (const [name, patterns] of Object.entries(sets)) {
    try {
      out.set(name, PermissionSet.fromClaim(patterns));
    } catch (error) {
      if (error instanceof MalformedPermission) throw new SetsUnavailable("a set in the document doesn't parse");
      throw error;
    }
  }
  return out;
}

/** What a token with `perms_ref` allows: the named sets ∩ the ceiling (as the Python validator computes it). */
export function resolve(sets: PermissionSets, ref: PermsRef, ceiling: PermissionSet): PermissionSet {
  const named: PermissionSet[] = [];
  for (const name of ref.sets) {
    const set = sets.get(name);
    if (set === undefined) throw new UnknownSet();
    named.push(set);
  }
  return PermissionSet.merge(named).intersect(ceiling);
}

/** Documents known ahead of time, by version: tests, the token vectors. */
export class StaticPermissionSets implements PermissionSetSource {
  private readonly ready: Promise<Map<string, PermissionSets>>;

  constructor(documents: Record<string, string | Uint8Array> = {}) {
    this.ready = (async () => {
      const out = new Map<string, PermissionSets>();
      for (const [version, body] of Object.entries(documents)) {
        const bytes = typeof body === "string" ? new TextEncoder().encode(body) : body;
        try {
          out.set(version, await parseDocument(bytes, version));
        } catch (error) {
          if (!(error instanceof SetsUnavailable)) throw error; // as if it had never been published
        }
      }
      return out;
    })();
  }

  async get(version: string): Promise<PermissionSets> {
    const sets = (await this.ready).get(version);
    if (sets === undefined) throw new SetsUnavailable("no document has that version");
    return sets;
  }
}

export interface PermissionSetCacheOptions {
  baseUrl?: string;
  timeout?: number;
  maxBytes?: number;
  maxEntries?: number;
  retrySeconds?: number;
  fetch?: Fetcher;
  clock?: Clock;
}

/**
 * Documents fetched from `<issuer>/permission-sets/<v>` and kept: a version
 * never changes, so a good one is kept until it's the least recently used of
 * `maxEntries`. A failed fetch is retried for that version at most every
 * `retrySeconds`.
 */
export class PermissionSetCache implements PermissionSetSource {
  readonly baseUrl: string;
  private readonly timeout: number;
  private readonly maxBytes: number;
  private readonly maxEntries: number;
  private readonly retry: number;
  private readonly fetcher: Fetcher;
  private readonly clock: Clock;
  private readonly sets = new Map<string, PermissionSets>();
  private readonly failed = new Map<string, number>();
  private readonly inflight = new Map<string, Promise<PermissionSets>>();

  constructor(issuer: string, options: PermissionSetCacheOptions = {}) {
    // Left out means the issuer's own /permission-sets/; an empty string is a mistake, not that.
    if (options.baseUrl === "") throw new TypeError("baseUrl is empty");
    let base = checkFetchUrl(options.baseUrl ?? issuerUrl(issuer, PERMISSION_SETS_PATH));
    if (!base.endsWith("/")) base += "/";
    this.baseUrl = base;
    this.timeout = positive("timeout", options.timeout ?? 5);
    this.maxBytes = positive("maxBytes", options.maxBytes ?? MAX_DOCUMENT);
    this.maxEntries = positive("maxEntries", options.maxEntries ?? 64);
    this.retry = positive("retrySeconds", options.retrySeconds ?? 5, true);
    this.fetcher = options.fetch ?? defaultFetch;
    this.clock = options.clock ?? systemClock;
  }

  async get(version: string): Promise<PermissionSets> {
    if (!VERSION.test(version)) throw new SetsUnavailable("not a version");
    const kept = this.sets.get(version);
    if (kept !== undefined) {
      this.sets.delete(version);
      this.sets.set(version, kept); // most recently used
      return kept;
    }
    const pending = this.inflight.get(version);
    if (pending !== undefined) return pending;
    const now = this.clock();
    const failedAt = this.failed.get(version);
    if (failedAt !== undefined && now - failedAt < this.retry) throw new SetsUnavailable("the document couldn't be fetched");
    const fetching = (async () => {
      try {
        const body = await this.fetcher(this.baseUrl + version, this.timeout, this.maxBytes);
        const sets = await parseDocument(body, version);
        this.failed.delete(version);
        this.sets.set(version, sets);
        while (this.sets.size > this.maxEntries) this.sets.delete(this.sets.keys().next().value!);
        return sets;
      } catch {
        // Timed from when it failed, so a fetch that hung for its whole timeout still waits out the retry.
        this.failed.set(version, this.clock());
        while (this.failed.size > this.maxEntries) this.failed.delete(this.failed.keys().next().value!);
        throw new SetsUnavailable("the document couldn't be fetched");
      }
    })();
    this.inflight.set(version, fetching);
    void fetching.then(
      () => undefined,
      () => undefined,
    ).finally(() => {
      if (this.inflight.get(version) === fetching) this.inflight.delete(version);
    });
    return fetching;
  }
}

/**
 * Validate gatehouse-issuer access tokens, offline, from the public JWKS.
 *
 * `TokenValidator` makes the checks spec/tokens.md section 4.2 lists, in its
 * order, with its exact reasons, and passes every case in
 * spec/token-vectors.json, as the Python validator does. A validator with no
 * audience refuses to start: a token valid everywhere is exactly what the
 * audience is there to prevent.
 */

import { type AuthorizationDetail, KNOWN_CLAIMS, type PermsRef, REQUIRED_CLAIMS, parseAuthorizationDetails, parsePermsRef } from "./claims.js";
import { type CryptoKey, type JsonObject, Malformed, asciiLower, b64urlDecode, deepFreeze, es256Ok, hasOwn, isAscii, isObject, parseStrictObject } from "./jose.js";
import { type Clock, JwksCache, KeyUnavailable, type KeySource, isLoopback, systemClock } from "./jwks.js";
import { MalformedPermission, PERMS_VERSION, PermissionSet } from "./permissions.js";
import { PermissionSetCache, type PermissionSetSource, SetsUnavailable, UnknownSet, resolve } from "./permsets.js";
import { Refused, type RevocationList } from "./revocations.js";

const ALGORITHM = "ES256";
const TYPS = ["at+jwt", "application/at+jwt"];
const FORBIDDEN_HEADERS = ["crit", "jwk", "jku", "x5u", "x5c"];
const MAX_LEEWAY = 300;
const SCOPE_TOKEN = "[\\x21\\x23-\\x5b\\x5d-\\x7e]+"; // RFC 6749 §3.3
const SCOPE = new RegExp(`^${SCOPE_TOKEN}(?: ${SCOPE_TOKEN})*$`);

/** The validator was set up in a way that can't be safe; it won't start. */
export class ConfigurationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ConfigurationError";
  }
}

/** The token was refused. `reason` is spec/tokens.md's, safe to log: it never contains the token. */
export class InvalidToken extends Error {
  constructor(readonly reason: string) {
    super(reason);
    this.name = "InvalidToken";
  }
}

/** A token that passed every check (spec/tokens.md section 4.3). */
export interface VerifiedToken {
  /** The token's claims, frozen. */
  readonly claims: Readonly<JsonObject>;
  readonly issuer: string;
  readonly subject: string;
  readonly clientId: string;
  /** The configured audience the token matched. */
  readonly audience: string;
  readonly sessionId: string;
  readonly tokenId: string;
  readonly expiresAt: number;
  readonly scopes: readonly string[];
  readonly org: string | null;
  readonly act: Readonly<{ sub: string }> | null;
  /** `act.sub` when an agent or client acts for the subject. */
  readonly agent: string | null;
  readonly authorizationDetails: readonly AuthorizationDetail[] | null;
  /** What the token allows: `perms`, or with `perms_ref` the named sets ∩ `perms`. */
  readonly perms: PermissionSet;
  readonly permsRef: Readonly<PermsRef> | null;
  readonly dev: boolean;
}

export interface TokenValidatorOptions {
  /** The issuer URL: https, or http to a loopback host (or in dev mode). */
  issuer: string;
  /** This service's own resource URL, or a few. Required. */
  audience: string | readonly string[];
  keys?: KeySource;
  jwksUrl?: string;
  /** Clock skew, in whole seconds from 0 to 300. */
  leeway?: number;
  /** Accept tokens a `--dev` issuer minted. */
  dev?: boolean;
  maxTokenBytes?: number;
  clock?: Clock;
  /** Where to get the sets a token names in `perms_ref`. By default, fetched from the issuer and kept. */
  permissionSets?: PermissionSetSource;
  /** Strict mode without a key: refuse tokens whose session was revoked or whose client was removed. */
  revocations?: RevocationList;
}

function checkIssuer(issuer: unknown, dev: boolean): string {
  if (typeof issuer !== "string" || !issuer) throw new ConfigurationError("an issuer URL is required");
  let parts: URL | null = null;
  try {
    parts = new URL(issuer);
  } catch {
    parts = null;
  }
  if (parts !== null && parts.hostname) {
    if (parts.protocol === "https:") return issuer;
    if (parts.protocol === "http:" && (dev || isLoopback(parts.hostname))) return issuer;
  }
  throw new ConfigurationError("the issuer must be an https URL (http only to localhost, or in dev mode)");
}

function checkAudiences(audience: unknown): string[] {
  const values = typeof audience === "string" ? [audience] : Array.isArray(audience) ? [...audience] : [];
  if (values.length === 0 || !values.every((a) => typeof a === "string" && a.trim().length > 0)) {
    throw new ConfigurationError(
      "a validator needs the audience it accepts tokens for (its own resource URL). " +
        "Without one, a token minted for any service would be accepted here.",
    );
  }
  return values as string[];
}

/** Validates access tokens for one service (one audience, or a few). */
export class TokenValidator {
  readonly issuer: string;
  readonly audiences: readonly string[];
  readonly leeway: number;
  readonly dev: boolean;
  readonly maxTokenBytes: number;
  readonly keys: KeySource;
  readonly revocations: RevocationList | null;
  private readonly clock: Clock;
  private sets: PermissionSetSource | null;

  constructor(options: TokenValidatorOptions) {
    const dev = options.dev === true;
    this.issuer = checkIssuer(options.issuer, dev);
    this.audiences = Object.freeze(checkAudiences(options.audience));
    const leeway = options.leeway ?? 30;
    if (!Number.isInteger(leeway) || leeway < 0 || leeway > MAX_LEEWAY) {
      throw new ConfigurationError(`leeway must be whole seconds between 0 and ${MAX_LEEWAY}`);
    }
    this.leeway = leeway;
    this.dev = dev;
    const maxTokenBytes = options.maxTokenBytes ?? 16 * 1024;
    if (!Number.isSafeInteger(maxTokenBytes) || maxTokenBytes <= 0) throw new ConfigurationError("maxTokenBytes must be a positive whole number");
    this.maxTokenBytes = maxTokenBytes;
    this.clock = options.clock ?? systemClock;
    this.keys = options.keys ?? new JwksCache(options.jwksUrl ?? this.issuer.replace(/\/+$/, "") + "/.well-known/jwks.json", { clock: this.clock });
    this.sets = options.permissionSets ?? null;
    const revocations = options.revocations ?? null;
    if (revocations !== null && revocations.issuer.replace(/\/+$/, "") !== this.issuer.replace(/\/+$/, "")) {
      throw new ConfigurationError("the revocation list is another issuer's");
    }
    this.revocations = revocations;
  }

  /** Made the first time a token needs it, so a validator that never meets `perms_ref` needs no https issuer to fetch from. */
  private permissionSets(): PermissionSetSource {
    if (this.sets === null) {
      try {
        this.sets = new PermissionSetCache(this.issuer);
      } catch {
        throw new InvalidToken("permission sets unavailable");
      }
    }
    return this.sets;
  }

  async verify(token: unknown): Promise<VerifiedToken> {
    const header = this.checkShapeAndHeader(token);
    const tok = token as string;
    let key: CryptoKey;
    try {
      key = await this.keys.get(header["kid"] as string);
    } catch (error) {
      throw new InvalidToken(error instanceof KeyUnavailable ? "issuer keys unavailable" : "unknown kid");
    }
    let verified = await this.checkClaims(tok, key);
    if (verified.permsRef !== null) {
      let sets;
      try {
        sets = await this.permissionSets().get(verified.permsRef.v);
      } catch (error) {
        if (error instanceof InvalidToken) throw error;
        throw new InvalidToken("permission sets unavailable");
      }
      try {
        verified = { ...verified, perms: resolve(sets, verified.permsRef, verified.perms) };
      } catch (error) {
        if (error instanceof UnknownSet) throw new InvalidToken("unknown permission set");
        if (error instanceof SetsUnavailable) throw new InvalidToken("permission sets unavailable");
        throw error;
      }
    }
    if (this.revocations !== null) {
      try {
        await this.revocations.check(verified);
      } catch (error) {
        if (error instanceof Refused) throw new InvalidToken(error.reason);
        throw error;
      }
    }
    return Object.freeze(verified);
  }

  private checkShapeAndHeader(token: unknown): JsonObject {
    if (typeof token !== "string" || !token) throw new InvalidToken("not a token");
    if (!isAscii(token)) throw new InvalidToken("malformed token");
    if (token.length > this.maxTokenBytes) throw new InvalidToken("token too large");
    if (token.split(".").length !== 3) throw new InvalidToken("malformed token");
    let header: JsonObject;
    try {
      header = parseStrictObject(b64urlDecode(token.slice(0, token.indexOf("."))));
    } catch (error) {
      if (error instanceof Malformed) throw new InvalidToken("malformed header");
      throw error;
    }
    if (header["alg"] !== ALGORITHM) throw new InvalidToken("algorithm not allowed");
    const typ = header["typ"];
    if (typeof typ !== "string" || !TYPS.includes(asciiLower(typ) ?? "")) throw new InvalidToken("not an access token (typ)");
    if (FORBIDDEN_HEADERS.some((name) => hasOwn(header, name))) throw new InvalidToken("forbidden header parameter");
    const kid = header["kid"];
    if (typeof kid !== "string" || !kid) throw new InvalidToken("no kid");
    return header;
  }

  private async checkClaims(token: string, key: CryptoKey): Promise<VerifiedToken> {
    const now = Math.floor(this.clock());
    const lastDot = token.lastIndexOf(".");
    const signingInput = token.slice(0, lastDot);
    let signature: Uint8Array;
    try {
      signature = b64urlDecode(token.slice(lastDot + 1));
    } catch (error) {
      if (error instanceof Malformed) throw new InvalidToken("bad signature");
      throw error;
    }
    if (!(await es256Ok(key, signingInput, signature))) throw new InvalidToken("bad signature");
    let claims: JsonObject;
    try {
      claims = parseStrictObject(b64urlDecode(signingInput.slice(signingInput.indexOf(".") + 1)));
    } catch (error) {
      if (error instanceof Malformed) throw new InvalidToken("malformed token");
      throw error;
    }

    for (const name of Object.keys(claims)) if (!KNOWN_CLAIMS.has(name)) throw new InvalidToken("unknown claim");
    for (const name of REQUIRED_CLAIMS) if (!hasOwn(claims, name)) throw new InvalidToken(`missing claim ${name}`);
    for (const name of ["exp", "iat", "nbf"]) {
      const value = claims[name];
      if (typeof value !== "number" || !Number.isInteger(value)) throw new InvalidToken(`claim ${name} must be an integer`);
    }
    for (const name of ["sub", "jti", "client_id", "sid"]) {
      const value = claims[name];
      if (typeof value !== "string" || !value) throw new InvalidToken(`claim ${name} must be a non-empty string`);
    }
    const exp = claims["exp"] as number;
    const iat = claims["iat"] as number;
    const nbf = claims["nbf"] as number;

    if (claims["iss"] !== this.issuer) throw new InvalidToken("wrong issuer");
    const aud = claims["aud"];
    const tokenAudiences = typeof aud === "string" ? [aud] : aud;
    if (!Array.isArray(tokenAudiences) || !tokenAudiences.every((a) => typeof a === "string")) throw new InvalidToken("wrong audience");
    const matched = this.audiences.find((a) => tokenAudiences.includes(a));
    if (matched === undefined) throw new InvalidToken("wrong audience");

    if (nbf > now + this.leeway) throw new InvalidToken("not yet valid");
    if (exp <= now - this.leeway) throw new InvalidToken("expired");
    if (iat > now + this.leeway) throw new InvalidToken("issued in the future");
    if (exp <= iat || nbf > exp) throw new InvalidToken("inconsistent lifetime");

    if (claims["perms_v"] !== PERMS_VERSION) throw new InvalidToken("unsupported perms_v");
    let perms: PermissionSet;
    try {
      perms = PermissionSet.fromClaim(claims["perms"]);
    } catch (error) {
      if (error instanceof MalformedPermission) throw new InvalidToken("malformed permission");
      throw error;
    }
    let permsRef: PermsRef | null = null;
    if (hasOwn(claims, "perms_ref")) {
      try {
        permsRef = parsePermsRef(claims["perms_ref"]);
      } catch {
        throw new InvalidToken("malformed perms_ref");
      }
    }

    const scope = hasOwn(claims, "scope") ? claims["scope"] : null;
    if (scope !== null && (typeof scope !== "string" || !SCOPE.test(scope))) throw new InvalidToken("malformed scope");
    const org = hasOwn(claims, "org") ? claims["org"] : null;
    if (org !== null && (typeof org !== "string" || !org)) throw new InvalidToken("malformed org");
    const act = hasOwn(claims, "act") ? claims["act"] : null;
    if (act !== null) {
      // Only {"sub": ...}: a nested act (a delegation chain) is refused.
      if (!isObject(act) || Object.keys(act).length !== 1 || typeof act["sub"] !== "string" || !act["sub"]) {
        throw new InvalidToken("malformed act");
      }
    }
    let details: AuthorizationDetail[] | null = null;
    if (hasOwn(claims, "authorization_details")) {
      try {
        details = parseAuthorizationDetails(claims["authorization_details"]);
      } catch {
        throw new InvalidToken("malformed authorization_details");
      }
    }
    if (hasOwn(claims, "dev")) {
      if (claims["dev"] !== true) throw new InvalidToken("malformed dev claim");
      if (!this.dev) throw new InvalidToken("dev-mode token refused outside dev mode");
    }

    const frozen = deepFreeze(claims);
    const actSub = act !== null ? ((act as JsonObject)["sub"] as string) : null;
    return {
      claims: frozen,
      issuer: claims["iss"] as string,
      subject: claims["sub"] as string,
      clientId: claims["client_id"] as string,
      audience: matched,
      sessionId: claims["sid"] as string,
      tokenId: claims["jti"] as string,
      expiresAt: exp,
      scopes: Object.freeze(scope ? (scope as string).split(" ") : []),
      org: (org as string | null) ?? null,
      act: actSub !== null ? Object.freeze({ sub: actSub }) : null,
      agent: actSub,
      authorizationDetails: details === null ? null : deepFreeze(details),
      perms,
      permsRef: permsRef === null ? null : deepFreeze(permsRef),
      dev: hasOwn(claims, "dev"),
    };
  }
}

/** The access-token format (spec/tokens.md section 1). */

import { Malformed, b64urlDecode, codePoints, hasOwn, isObject } from "./jose.js";

export const ACCESS_TOKEN_TYP = "at+jwt";
export const REQUIRED_CLAIMS = ["iss", "sub", "aud", "exp", "iat", "nbf", "jti", "client_id", "sid", "perms", "perms_v"] as const;
export const OPTIONAL_CLAIMS = ["scope", "org", "act", "authorization_details", "dev", "perms_ref"] as const;
export const KNOWN_CLAIMS: ReadonlySet<string> = new Set([...REQUIRED_CLAIMS, ...OPTIONAL_CLAIMS]);

const NAME = /^[a-z0-9_]+$/;
const DETAIL_KEYS = new Set(["type", "identifier", "actions"]);
const MAX_IDENTIFIER = 256;
const MAX_DETAILS = 16;
const VERSION = /^[A-Za-z0-9_-]{43}$/;
const MAX_SETS = 256;
const MAX_SET_NAME = 128;

/** One RFC 9396 entry, in the shape this issuer accepts (spec/tokens.md section 4.4). */
export interface AuthorizationDetail {
  type: string;
  identifier?: string;
  actions?: string[];
}

/**
 * Validate `authorization_details`. Anything outside the accepted shape
 * throws: a field the issuer can't enforce is refused, never passed along as
 * if it were enforced. A member that is `null` counts as absent.
 */
export function parseAuthorizationDetails(value: unknown): AuthorizationDetail[] {
  if (!Array.isArray(value) || value.length === 0) throw new TypeError("authorization_details must be a non-empty array");
  if (value.length > MAX_DETAILS) throw new TypeError(`at most ${MAX_DETAILS} authorization_details entries`);
  return value.map((entry) => {
    if (!isObject(entry)) throw new TypeError("each authorization_details entry must be an object");
    for (const key of Object.keys(entry)) {
      if (!DETAIL_KEYS.has(key)) throw new TypeError("authorization_details field not supported");
    }
    const type = entry["type"];
    if (typeof type !== "string" || !NAME.test(type)) throw new TypeError("authorization_details type must be a resource name");
    const detail: AuthorizationDetail = { type };
    const identifier = hasOwn(entry, "identifier") ? entry["identifier"] : null;
    if (identifier !== null && identifier !== undefined) {
      if (typeof identifier !== "string" || identifier.length === 0 || codePoints(identifier) > MAX_IDENTIFIER) {
        throw new TypeError("authorization_details identifier must be a non-empty string");
      }
      detail.identifier = identifier;
    }
    const actions = hasOwn(entry, "actions") ? entry["actions"] : null;
    if (actions !== null && actions !== undefined) {
      if (
        !Array.isArray(actions) ||
        actions.length === 0 ||
        !actions.every((a) => typeof a === "string" && NAME.test(a)) ||
        new Set(actions).size !== actions.length
      ) {
        throw new TypeError("authorization_details actions must be a non-empty array of action names");
      }
      detail.actions = [...(actions as string[])];
    }
    return detail;
  });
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

export function isVersion(value: string): boolean {
  return VERSION.test(value);
}

/** The access-token format (spec/tokens.md section 1). */

import { codePoints, hasOwn, isObject } from "./jose.js";

export const ACCESS_TOKEN_TYP = "at+jwt";
export const REQUIRED_CLAIMS = ["iss", "sub", "aud", "exp", "iat", "nbf", "jti", "client_id", "sid", "perms", "perms_v"] as const;
const OPTIONAL_CLAIMS = ["scope", "org", "act", "authorization_details", "dev", "perms_ref"] as const;
export const KNOWN_CLAIMS: ReadonlySet<string> = new Set([...REQUIRED_CLAIMS, ...OPTIONAL_CLAIMS]);
/** The most clock skew a validator may allow on `exp`, `nbf` and `iat`. */
export const MAX_LEEWAY = 300;

const NAME = /^[a-z0-9_]+$/;
const DETAIL_KEYS = new Set(["type", "identifier", "actions"]);
const MAX_IDENTIFIER = 256;
const MAX_DETAILS = 16;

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

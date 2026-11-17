/**
 * gatehouse-issuer for JavaScript: validate the issuer's access tokens
 * offline, from its public JWKS, with the same checks, in the same order and
 * with the same reasons as the Python validator (spec/tokens.md), and the
 * permission language of spec/permissions.md. No runtime dependencies:
 * WebCrypto and `fetch`, so Node 22.12+, Workers, Deno and Bun.
 *
 * ```ts
 * import { TokenValidator } from "gatehouse-issuer";
 *
 * const validator = new TokenValidator({ issuer: "https://auth.example.com", audience: "https://mcp.example.com/mcp" });
 * const token = await validator.verify(bearer);
 * token.subject, token.clientId, token.perms.allows("order.own.cancel");
 * ```
 */

export { ACCESS_TOKEN_TYP, type AuthorizationDetail, type PermsRef, parseAuthorizationDetails, parsePermsRef } from "./claims.js";
export { type Getter, type RecordOptions, fieldsAllowed, recordScope, redact } from "./fields.js";
export { Malformed } from "./jose.js";
export {
  type Clock,
  type Fetcher,
  JwksCache,
  type JwksCacheOptions,
  KeyUnavailable,
  type KeySource,
  StaticKeys,
  UnknownKey,
  checkFetchUrl,
  parseJwks,
} from "./jwks.js";
export {
  AllOf,
  type Decision,
  MalformedPermission,
  MalformedRequest,
  PERMS_VERSION,
  Pattern,
  PermissionSet,
  type Permissions,
  SCOPES,
  type Scope,
  evaluate,
} from "./permissions.js";
export {
  PERMISSION_SETS_PATH,
  PermissionSetCache,
  type PermissionSetCacheOptions,
  type PermissionSetSource,
  type PermissionSets,
  SetsUnavailable,
  StaticPermissionSets,
  parseDocument,
} from "./permsets.js";
export {
  REVOCATIONS_PATH,
  REVOCATIONS_TYP,
  Refused,
  RevocationList,
  type RevocationListOptions,
  type Revocations,
  parseRevocationList,
} from "./revocations.js";
export { ConfigurationError, InvalidToken, TokenValidator, type TokenValidatorOptions, type VerifiedToken } from "./validator.js";

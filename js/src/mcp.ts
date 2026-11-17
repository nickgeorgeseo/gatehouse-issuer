/**
 * The MCP TypeScript SDK's bearer-token verifier for gatehouse-issuer tokens
 * (design decision B46): an `OAuthTokenVerifier` for `requireBearerAuth`,
 * from `@modelcontextprotocol/express` or, for `fetch(request)` hosts such
 * as Workers and Deno, from `@modelcontextprotocol/server`.
 *
 * ```ts
 * import { requireBearerAuth } from "@modelcontextprotocol/express";
 * import { IssuerTokenVerifier } from "gatehouse-issuer/mcp";
 *
 * const verifier = new IssuerTokenVerifier({ issuer: "https://auth.example.com", audience: "https://mcp.example.com/mcp" });
 * app.use("/mcp", requireBearerAuth({ verifier, expectedResource: new URL("https://mcp.example.com/mcp") }));
 * ```
 *
 * A refused token becomes the SDK's `invalid_token` error, so the client
 * gets a 401 with a `WWW-Authenticate` challenge; its description is the
 * validator's reason, which never holds token material. The verified token
 * rides along in `authInfo.extra.verified`, for `fieldsAllowed`, `redact`
 * and `perms.allows(...)` in a handler.
 */

import { type AuthInfo, OAuthError, OAuthErrorCode, type OAuthTokenVerifier } from "@modelcontextprotocol/server";

import { InvalidToken, TokenValidator, type TokenValidatorOptions, type VerifiedToken } from "./validator.js";

export class IssuerTokenVerifier implements OAuthTokenVerifier {
  readonly validator: TokenValidator;

  constructor(options: TokenValidatorOptions | { validator: TokenValidator }) {
    this.validator = "validator" in options ? options.validator : new TokenValidator(options);
  }

  async verifyAccessToken(token: string): Promise<AuthInfo> {
    let verified: VerifiedToken;
    try {
      verified = await this.validator.verify(token);
    } catch (error) {
      if (error instanceof InvalidToken) throw new OAuthError(OAuthErrorCode.InvalidToken, error.reason);
      throw error;
    }
    let resource: URL | undefined;
    try {
      resource = new URL(verified.audience);
    } catch {
      resource = undefined;
    }
    return {
      token,
      clientId: verified.clientId,
      scopes: [...verified.scopes],
      expiresAt: verified.expiresAt,
      ...(resource ? { resource } : {}),
      extra: { subject: verified.subject, claims: claimsFor(verified), verified },
    };
  }
}

/**
 * The claims a handler sees. A token naming its permission sets by reference
 * gets `perms` resolved (the sets ∩ the inline ceiling), with `perms_ref`
 * kept beside it, as the Python adapter does (decision B40): the raw `perms`
 * of such a token is only its ceiling, often `["*"]`.
 */
function claimsFor(verified: VerifiedToken): Readonly<Record<string, unknown>> {
  if (verified.permsRef === null) return verified.claims;
  return Object.freeze({ ...verified.claims, perms: Object.freeze(verified.perms.toClaim()) });
}

/** The verified token behind an `AuthInfo` this verifier made, or null. */
export function verifiedToken(authInfo: AuthInfo | undefined): VerifiedToken | null {
  const verified = authInfo?.extra?.["verified"];
  return verified !== undefined && verified !== null && typeof verified === "object" ? (verified as VerifiedToken) : null;
}

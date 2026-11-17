/**
 * The permission language, `[-]resource.scope.action[.field]`: a port of
 * `gatehouse_issuer/permissions.py`, held to `spec/permissions.md` and every
 * case in `spec/vectors.json`.
 *
 * Fail closed throughout: a pattern that doesn't parse rejects the whole set
 * (`MalformedPermission`), and a request that doesn't parse is an error
 * (`MalformedRequest`), never an allow.
 */

export const PERMS_VERSION = 1;

export type Scope = "own" | "org" | "any";
/** Request scopes, narrowest first. `any` ⊇ `org` ⊇ `own`. */
export const SCOPES: readonly Scope[] = ["own", "org", "any"];

const RANK = new Map<string, number>([["own", 0], ["org", 1], ["any", 2], ["*", 2]]);
const NAME = /^[a-z0-9_]+$/;
const STAR = "*";

export class MalformedPermission extends Error {
  constructor(message: string) {
    super(message);
    this.name = "MalformedPermission";
  }
}

export class MalformedRequest extends Error {
  constructor(message: string) {
    super(message);
    this.name = "MalformedRequest";
  }
}

function shown(value: string): string {
  const text = JSON.stringify(value);
  return text.length <= 80 ? text : text.slice(0, 77) + "...";
}

function segmentOk(segment: string): boolean {
  return segment === STAR || NAME.test(segment);
}

/** One parsed permission, in normal form (always four segments). */
export class Pattern {
  private constructor(
    readonly deny: boolean,
    readonly resource: string,
    readonly scope: string,
    readonly action: string,
    readonly field: string,
  ) {}

  static parse(text: unknown): Pattern {
    if (typeof text !== "string") throw new MalformedPermission("a permission must be a string");
    const deny = text.startsWith("-");
    const body = deny ? text.slice(1) : text;
    const segments = body.split(".");
    if (!body || segments.length < 1 || segments.length > 4) {
      throw new MalformedPermission(`${shown(text)}: expected one to four dot-separated segments`);
    }
    for (const segment of segments) {
      if (!segmentOk(segment)) throw new MalformedPermission(`${shown(text)}: segment ${shown(segment)} must be [a-z0-9_]+ or *`);
    }
    if (segments.length >= 2 && !RANK.has(segments[1]!)) {
      throw new MalformedPermission(`${shown(text)}: the scope must be own, org, any or *`);
    }
    if (segments.length <= 2 && segments[segments.length - 1] !== STAR) {
      throw new MalformedPermission(`${shown(text)}: a pattern of one or two segments must end in *`);
    }
    // A trailing * reaches below; a missing field means every field.
    while (segments.length < 4) segments.push(STAR);
    return new Pattern(deny, segments[0]!, segments[1]!, segments[2]!, segments[3]!);
  }

  get rank(): number {
    return RANK.get(this.scope)!;
  }

  /** Whether this pattern covers every field of its action. */
  get allFields(): boolean {
    return this.field === STAR;
  }

  matches(resource: string, scopeRank: number, action: string, field: string | null): boolean {
    return (
      (this.resource === STAR || this.resource === resource) &&
      this.rank >= scopeRank &&
      (this.action === STAR || this.action === action) &&
      (field === null || this.field === STAR || this.field === field)
    );
  }

  toString(): string {
    const segments = [this.resource, this.scope, this.action, ...(this.allFields ? [] : [this.field])];
    return (this.deny ? "-" : "") + segments.join(".");
  }
}

export interface Decision {
  allowed: boolean;
  /** A grant that matched, if any. */
  grant: Pattern | null;
  /** A denial that matched, if any. When set, `allowed` is false. */
  denial: Pattern | null;
}

function scopeRank(scope: unknown): number {
  if (typeof scope !== "string" || !(SCOPES as readonly string[]).includes(scope)) {
    throw new MalformedRequest("the request scope must be own, org or any");
  }
  return RANK.get(scope)!;
}

function name(value: unknown, what: string): string {
  if (typeof value !== "string" || !NAME.test(value)) throw new MalformedRequest(`the request ${what} must be [a-z0-9_]+`);
  return value;
}

function parseRequest(request: unknown): [string, number, string, string | null] {
  if (typeof request !== "string") throw new MalformedRequest("a request must be a string");
  const segments = request.split(".");
  if (segments.length !== 3 && segments.length !== 4) {
    throw new MalformedRequest(`${shown(request)}: a request has three or four segments`);
  }
  for (const segment of segments) {
    if (!NAME.test(segment)) throw new MalformedRequest(`${shown(request)}: segment ${shown(segment)} must be [a-z0-9_]+`);
  }
  return [segments[0]!, scopeRank(segments[1]), segments[2]!, segments.length === 4 ? segments[3]! : null];
}

/** What a verified token allows: a `PermissionSet`, or with `perms_ref` the named sets ∩ the ceiling. */
export interface Permissions {
  /** `order.own.cancel` (an action request) or `order.own.read.cost` (a field request). */
  allows(request: string): boolean;
  allowsAction(resource: string, scope: Scope, action: string): boolean;
  allowsField(resource: string, scope: Scope, action: string, field: string): boolean;
  /** The request scopes at which the action is allowed, narrowest first. */
  scopesFor(resource: string, action: string): Scope[];
  /** Of `fields`, those the caller may see, in the order given. */
  fieldsAllowed(resource: string, scope: Scope, action: string, fields: Iterable<string>): string[];
}

/** A parsed `perms` claim: grants and denials, wildcards intact. */
export class PermissionSet implements Permissions {
  readonly grants: readonly Pattern[];
  readonly denials: readonly Pattern[];

  constructor(patterns: Iterable<Pattern> = []) {
    const grants: Pattern[] = [];
    const denials: Pattern[] = [];
    for (const pattern of patterns) (pattern.deny ? denials : grants).push(pattern);
    this.grants = Object.freeze(grants);
    this.denials = Object.freeze(denials);
  }

  /** From a token's `perms` value, which must be a JSON array of strings. */
  static fromClaim(value: unknown): PermissionSet {
    if (!Array.isArray(value)) throw new MalformedPermission("perms must be an array");
    return new PermissionSet(value.map((entry) => Pattern.parse(entry)));
  }

  /** The union of several sets. Denials still win, so a denial in one set overrides a grant in another. */
  static merge(sets: Iterable<PermissionSet>): PermissionSet {
    const patterns: Pattern[] = [];
    for (const set of sets) patterns.push(...set.grants, ...set.denials);
    return new PermissionSet(patterns);
  }

  get size(): number {
    return this.grants.length + this.denials.length;
  }

  decideAction(resource: string, scope: Scope, action: string): Decision {
    return this.decide(name(resource, "resource"), scopeRank(scope), name(action, "action"), null);
  }

  decideField(resource: string, scope: Scope, action: string, field: string): Decision {
    return this.decide(name(resource, "resource"), scopeRank(scope), name(action, "action"), name(field, "field"));
  }

  private decide(resource: string, rank: number, action: string, field: string | null): Decision {
    const counts = (p: Pattern): boolean => (field !== null || p.allFields) && p.matches(resource, rank, action, field);
    const denial = this.denials.find(counts) ?? null;
    const grant = this.grants.find(counts) ?? null;
    return { allowed: grant !== null && denial === null, grant, denial };
  }

  allows(request: string): boolean {
    const [resource, rank, action, field] = parseRequest(request);
    return this.decide(resource, rank, action, field).allowed;
  }

  allowsAction(resource: string, scope: Scope, action: string): boolean {
    return this.decideAction(resource, scope, action).allowed;
  }

  allowsField(resource: string, scope: Scope, action: string, field: string): boolean {
    return this.decideField(resource, scope, action, field).allowed;
  }

  scopesFor(resource: string, action: string): Scope[] {
    return SCOPES.filter((scope) => this.allowsAction(resource, scope, action));
  }

  fieldsAllowed(resource: string, scope: Scope, action: string, fields: Iterable<string>): string[] {
    return [...fields].filter((field) => this.allowsField(resource, scope, action, field));
  }

  /** The set as a `perms` claim: canonical spellings, sorted, unique. */
  toClaim(): string[] {
    return [...new Set([...this.grants, ...this.denials].map(String))].sort();
  }
}

/** Allows exactly what every part allows: the named sets ∩ the inline ceiling (spec/tokens.md section 4.5). */
export class AllOf implements Permissions {
  constructor(readonly parts: readonly Permissions[]) {}

  allows(request: string): boolean {
    return this.parts.map((p) => p.allows(request)).every(Boolean);
  }

  allowsAction(resource: string, scope: Scope, action: string): boolean {
    return this.parts.map((p) => p.allowsAction(resource, scope, action)).every(Boolean);
  }

  allowsField(resource: string, scope: Scope, action: string, field: string): boolean {
    return this.parts.map((p) => p.allowsField(resource, scope, action, field)).every(Boolean);
  }

  scopesFor(resource: string, action: string): Scope[] {
    return SCOPES.filter((scope) => this.allowsAction(resource, scope, action));
  }

  fieldsAllowed(resource: string, scope: Scope, action: string, fields: Iterable<string>): string[] {
    return [...fields].filter((field) => this.allowsField(resource, scope, action, field));
  }
}

/** Decide one request against a raw `perms` value, as the test vectors do. */
export function evaluate(perms: unknown, request: string): "allow" | "deny" {
  return PermissionSet.fromClaim(perms).allows(request) ? "allow" : "deny";
}

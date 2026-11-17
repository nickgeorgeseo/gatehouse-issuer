/**
 * Field-level permissions on output: which fields of a record the caller may
 * see, and the record with only those (the Python `fields_allowed` and
 * `redact`). Opt-in per handler, so a handler that forgets leaks the fields
 * nobody denied on purpose; a field nobody granted never opens a call, since
 * a call needs a grant that covers every field (decision B1).
 */

import { MalformedRequest, type Scope } from "./permissions.js";
import type { VerifiedToken } from "./validator.js";

export type Getter<R> = string | ((record: R) => unknown);

export interface RecordOptions<R> {
  /** Who owns the record: a property name or a function. The record is `own` when it's the token's subject. */
  owner?: Getter<R>;
  /** Which org the record is in. The record is `org` when it's the token's `org`. */
  org?: Getter<R>;
}

function read<R>(getter: Getter<R> | undefined, record: R): unknown {
  if (getter === undefined) return undefined;
  if (typeof getter === "function") return getter(record);
  return record !== null && typeof record === "object" ? (record as Record<string, unknown>)[getter] : undefined;
}

/** The narrowest scope the record falls into for this caller (spec/permissions.md section 3.1). */
export function recordScope<R>(token: VerifiedToken, record: R, options: RecordOptions<R> = {}): Scope {
  if (options.owner !== undefined && read(options.owner, record) === token.subject) return "own";
  if (options.org !== undefined && typeof token.org === "string" && token.org && read(options.org, record) === token.org) return "org";
  return "any";
}

/** The fields of `record` the caller may see, in order. A field whose name can't be a permission segment is never allowed. */
export function fieldsAllowed<R>(
  token: VerifiedToken,
  resource: string,
  action: string,
  record: R,
  options: RecordOptions<R> & { fields?: Iterable<string> } = {},
): string[] {
  const scope = recordScope(token, record, options);
  const names = options.fields ?? (record !== null && typeof record === "object" ? Object.keys(record) : []);
  const allowed: string[] = [];
  for (const name of names) {
    try {
      if (token.perms.allowsField(resource, scope, action, name)) allowed.push(name);
    } catch (error) {
      if (!(error instanceof MalformedRequest)) throw error;
    }
  }
  return allowed;
}

/** A shallow copy of `record` holding only the fields the caller may see. */
export function redact<R extends object>(
  record: R,
  token: VerifiedToken,
  resource: string,
  action = "read",
  options: RecordOptions<R> = {},
): Partial<R> {
  const keep = new Set(fieldsAllowed(token, resource, action, record, options));
  const out: Record<string, unknown> = {};
  for (const [name, value] of Object.entries(record)) if (keep.has(name)) out[name] = value;
  return out as Partial<R>;
}

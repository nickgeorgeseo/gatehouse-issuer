/**
 * Strict parsing for the JWS parts this package reads (spec/tokens.md
 * section 2; design decisions B30, B31). The Python validator parses exactly
 * the same way, so a token one accepts, the other accepts too:
 *
 * - base64url as RFC 7515 §2 has it: the URL-safe alphabet, no padding, and
 *   canonical, with the unused bits zero (RFC 4648 §3.5);
 * - JSON as I-JSON (RFC 7493): UTF-8, no lone surrogates, no duplicate
 *   member names; every number an integer written without a fraction or
 *   exponent, within ±(2^53 − 1); nesting at most 16 deep.
 *
 * `JSON.parse` can't tell `1.0` from `1`, keeps the last of duplicate names,
 * and allows lone surrogates, so the JSON here has its own small parser.
 */

const MAX_DEPTH = 16;

export const ES256 = "ES256";
/** Header parameters that would let a token name its own key or extensions: refused in every JWS read here. */
export const FORBIDDEN_HEADERS = ["crit", "jwk", "jku", "x5u", "x5c"];

/** WebCrypto's key type, taken from the global `crypto` so it works with Node's, Workers' and the DOM's typings. */
export type CryptoKey = Awaited<ReturnType<typeof crypto.subtle.importKey>>;

export class Malformed extends Error {
  constructor(message: string) {
    super(message);
    this.name = "Malformed";
  }
}

const B64URL = /^[A-Za-z0-9_-]*$/;

export function b64urlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64urlDecode(segment: unknown): Uint8Array {
  if (typeof segment !== "string" || !B64URL.test(segment) || segment.length % 4 === 1) {
    throw new Malformed("not base64url");
  }
  const standard = segment.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (segment.length % 4)) % 4);
  let binary: string;
  try {
    binary = atob(standard);
  } catch {
    throw new Malformed("not base64url");
  }
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  if (b64urlEncode(out) !== segment) throw new Malformed("not canonical base64url");
  return out;
}

type Json = null | boolean | number | string | Json[] | { [name: string]: Json };
export type JsonObject = { [name: string]: Json };

export function isObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function hasOwn(value: object, name: string): boolean {
  return Object.prototype.hasOwnProperty.call(value, name);
}

/** Whether a string has no lone surrogates. */
function wellFormed(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = text.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return false;
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return false;
    }
  }
  return true;
}

/** A string's length in Unicode code points (spec/tokens.md section 2). */
export function codePoints(text: string): number {
  let n = 0;
  for (const _ of text) n++;
  return n;
}

export function parseStrict(bytes: Uint8Array): Json {
  let text: string;
  try {
    // ignoreBOM keeps a byte-order mark, so the parser refuses it.
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new Malformed("not UTF-8");
  }
  return new Parser(text).parse();
}

export function parseStrictObject(bytes: Uint8Array): JsonObject {
  const value = parseStrict(bytes);
  if (!isObject(value)) throw new Malformed("not a JSON object");
  return value;
}

/** ASCII lower case, or null for a string with anything outside ASCII (RFC 7515 §4.1.9). */
export function asciiLower(text: string): string | null {
  return isAscii(text) ? text.toLowerCase() : null;
}

export function isAscii(text: string): boolean {
  return /^[\x00-\x7f]*$/.test(text);
}

class Parser {
  private i = 0;
  private readonly number = /-?(?:0|[1-9][0-9]*)/y;
  private readonly hex = /^[0-9a-fA-F]{4}$/;

  constructor(private readonly s: string) {}

  parse(): Json {
    this.ws();
    const value = this.value(1);
    this.ws();
    if (this.i !== this.s.length) this.fail();
    return value;
  }

  private fail(): never {
    throw new Malformed("not JSON");
  }

  private ws(): void {
    while (this.i < this.s.length) {
      const c = this.s.charCodeAt(this.i);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) this.i++;
      else break;
    }
  }

  private value(depth: number): Json {
    const c = this.s[this.i];
    if (c === "{") return this.object(depth);
    if (c === "[") return this.array(depth);
    if (c === '"') return this.string();
    if (c === "t") return this.literal("true", true);
    if (c === "f") return this.literal("false", false);
    if (c === "n") return this.literal("null", null);
    if (c === "-" || (c !== undefined && c >= "0" && c <= "9")) return this.integer();
    this.fail();
  }

  private literal(word: string, value: Json): Json {
    if (!this.s.startsWith(word, this.i)) this.fail();
    this.i += word.length;
    return value;
  }

  private integer(): number {
    this.number.lastIndex = this.i;
    const match = this.number.exec(this.s);
    if (match === null) this.fail();
    this.i += match[0].length;
    const next = this.s[this.i];
    if (next === "." || next === "e" || next === "E") throw new Malformed("numbers must be integers");
    const value = Number(match[0]);
    if (!Number.isSafeInteger(value)) throw new Malformed("integer out of range");
    return value;
  }

  private string(): string {
    const s = this.s;
    this.i++;
    let out = "";
    let start = this.i;
    for (;;) {
      if (this.i >= s.length) this.fail();
      const c = s.charCodeAt(this.i);
      if (c === 0x22) {
        out += s.slice(start, this.i);
        this.i++;
        break;
      }
      if (c === 0x5c) {
        out += s.slice(start, this.i);
        const escape = s[this.i + 1];
        switch (escape) {
          case '"': out += '"'; break;
          case "\\": out += "\\"; break;
          case "/": out += "/"; break;
          case "b": out += "\b"; break;
          case "f": out += "\f"; break;
          case "n": out += "\n"; break;
          case "r": out += "\r"; break;
          case "t": out += "\t"; break;
          case "u": {
            const digits = s.slice(this.i + 2, this.i + 6);
            if (!this.hex.test(digits)) this.fail();
            out += String.fromCharCode(parseInt(digits, 16));
            this.i += 4;
            break;
          }
          default:
            this.fail();
        }
        this.i += 2;
        start = this.i;
        continue;
      }
      if (c < 0x20) this.fail();
      this.i++;
    }
    if (!wellFormed(out)) throw new Malformed("lone surrogate");
    return out;
  }

  private object(depth: number): JsonObject {
    if (depth > MAX_DEPTH) throw new Malformed("nested too deeply");
    this.i++;
    this.ws();
    // No prototype, so a member named __proto__ is just a member.
    const out = Object.create(null) as JsonObject;
    if (this.s[this.i] === "}") {
      this.i++;
      return out;
    }
    for (;;) {
      if (this.s[this.i] !== '"') this.fail();
      const name = this.string();
      if (hasOwn(out, name)) throw new Malformed("duplicate member name");
      this.ws();
      if (this.s[this.i] !== ":") this.fail();
      this.i++;
      this.ws();
      out[name] = this.value(depth + 1);
      this.ws();
      const c = this.s[this.i];
      if (c === ",") {
        this.i++;
        this.ws();
        continue;
      }
      if (c === "}") {
        this.i++;
        return out;
      }
      this.fail();
    }
  }

  private array(depth: number): Json[] {
    if (depth > MAX_DEPTH) throw new Malformed("nested too deeply");
    this.i++;
    this.ws();
    const out: Json[] = [];
    if (this.s[this.i] === "]") {
      this.i++;
      return out;
    }
    for (;;) {
      out.push(this.value(depth + 1));
      this.ws();
      const c = this.s[this.i];
      if (c === ",") {
        this.i++;
        this.ws();
        continue;
      }
      if (c === "]") {
        this.i++;
        return out;
      }
      this.fail();
    }
  }
}

/** ES256 over the raw `header.payload` text: exactly 64 bytes of R‖S (RFC 7518 §3.4). */
export async function es256Ok(key: CryptoKey, signingInput: string, signature: Uint8Array): Promise<boolean> {
  if (signature.length !== 64) return false;
  try {
    return await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      signature as Uint8Array<ArrayBuffer>,
      new TextEncoder().encode(signingInput),
    );
  } catch {
    return false;
  }
}

export async function sha256b64url(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes as Uint8Array<ArrayBuffer>);
  return b64urlEncode(new Uint8Array(digest));
}

/** Freeze `value` and everything in it, in place, so verified claims can't be changed after the checks. */
export function deepFreeze<T>(value: T): T {
  if (typeof value === "object" && value !== null) {
    for (const item of Object.values(value)) deepFreeze(item);
    Object.freeze(value);
  }
  return value;
}

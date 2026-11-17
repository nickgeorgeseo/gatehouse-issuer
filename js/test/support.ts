// Test helpers: ES256 keys and tokens, signed with WebCrypto.

import { b64urlEncode } from "../src/jose.js";

export const ISSUER = "https://auth.example.com";
export const MCP = "https://mcp.example.com/mcp";

export interface Signer {
  kid: string;
  jwk: Record<string, string>;
  privateKey: Awaited<ReturnType<typeof crypto.subtle.importKey>>;
}

export async function signer(kid = "k1"): Promise<Signer> {
  const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as {
    publicKey: Signer["privateKey"];
    privateKey: Signer["privateKey"];
  };
  const exported = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as Record<string, string>;
  return { kid, jwk: { kty: "EC", crv: "P-256", x: exported["x"]!, y: exported["y"]!, kid, alg: "ES256", use: "sig" }, privateKey: pair.privateKey };
}

const enc = (value: unknown): string => b64urlEncode(new TextEncoder().encode(JSON.stringify(value)));

export async function sign(s: Signer, header: Record<string, unknown>, payload: Record<string, unknown>): Promise<string> {
  const signingInput = `${enc({ alg: "ES256", kid: s.kid, ...header })}.${enc(payload)}`;
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, s.privateKey, new TextEncoder().encode(signingInput));
  return `${signingInput}.${b64urlEncode(new Uint8Array(signature))}`;
}

export function claims(now: number, overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    iss: ISSUER,
    sub: "alice",
    aud: MCP,
    exp: now + 290,
    iat: now - 10,
    nbf: now - 10,
    jti: "j-1",
    client_id: "web",
    sid: "s-1",
    perms: ["order.own.read", "-order.own.read.cost"],
    perms_v: 1,
    ...overrides,
  };
}

export async function accessToken(s: Signer, now: number, overrides: Record<string, unknown> = {}): Promise<string> {
  return sign(s, { typ: "at+jwt" }, claims(now, overrides));
}

export class FakeClock {
  constructor(public now = 1_767_225_600) {}
  readonly read = (): number => this.now;
}

export const body = (value: unknown): Uint8Array => new TextEncoder().encode(typeof value === "string" ? value : JSON.stringify(value));

// The revocation list's polling, staleness and concurrency (spec/tokens.md
// section 4.6). The token vectors pin what it refuses; these pin when it fetches.

import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";

import {
  InvalidToken,
  JwksCache,
  REVOCATIONS_PATH,
  REVOCATIONS_TYP,
  Refused,
  RevocationList,
  TokenValidator,
  parseRevocationList,
} from "../src/index.js";
import { FakeClock, ISSUER, MCP, type Signer, accessToken, body, keysFor, sign, signer } from "./support.js";

class Issuer {
  calls = 0;
  down = false;
  sids: string[] = [];
  gate: Promise<void> | null = null;
  constructor(readonly key: Signer, readonly clock: FakeClock) {}

  readonly fetch = async (): Promise<Uint8Array> => {
    this.calls++;
    if (this.gate) await this.gate;
    if (this.down) throw new Error("down");
    const iat = Math.floor(this.clock.now);
    return body(await sign(this.key, { typ: "revocations+jwt" }, { iss: ISSUER, iat, since: iat - 330, sids: this.sids, clients: {} }));
  };
}

async function setup(options: { maxStale?: number } = {}) {
  const key = await signer();
  const clock = new FakeClock();
  const issuer = new Issuer(key, clock);
  const list = new RevocationList(ISSUER, { keys: keysFor(key), fetch: issuer.fetch, clock: clock.read, ...options });
  return { key, clock, issuer, list };
}

test("the list is polled every 5 seconds", async () => {
  const { clock, issuer, list } = await setup();
  await list.current();
  await list.current();
  assert.equal(issuer.calls, 1);
  clock.now += 5;
  await list.current();
  assert.equal(issuer.calls, 2);
});

test("an outage keeps the last list until max_stale, then refuses everything, retrying once a second", async () => {
  const { clock, issuer, list } = await setup({ maxStale: 30 });
  await list.current();
  issuer.down = true;
  clock.now += 20;
  await list.current();
  clock.now += 11;
  await assert.rejects(list.current(), (e: unknown) => e instanceof Refused && e.reason === "revocation list unavailable");
  const calls = issuer.calls;
  await assert.rejects(list.current(), Refused);
  assert.equal(issuer.calls, calls);
  clock.now += 1;
  issuer.down = false;
  assert.equal((await list.current()).issuedAt, clock.now);
});

test("while a fetch is under way, a usable list is used at once, and an unusable one waits", async () => {
  const { clock, issuer, list } = await setup();
  let release!: () => void;
  issuer.gate = new Promise<void>((resolve) => (release = resolve));
  const first = list.current();
  const waiting = list.current();
  release();
  assert.equal(await first, await waiting, "both got the one fetch");
  assert.equal(issuer.calls, 1);
  issuer.gate = new Promise<void>((resolve) => (release = resolve));
  clock.now += 6;
  const polling = list.current();
  const meanwhile = await list.current();
  assert.equal(meanwhile.issuedAt, clock.now - 6, "the list in hand, without waiting");
  release();
  assert.equal((await polling).issuedAt, clock.now);
});

test("limits on max_stale and the poll interval", async () => {
  for (const options of [{ maxStale: 0 }, { maxStale: 61 }, { pollSeconds: 30 }, { pollSeconds: 0 }]) {
    assert.throws(() => new RevocationList(ISSUER, options), RangeError);
  }
  assert.throws(() => new RevocationList("http://auth.example.com"), TypeError);
});

test("a validator in strict mode refuses a revoked session, and checks the list's issuer", async () => {
  const { key, issuer, list, clock } = await setup();
  const validator = new TokenValidator({ issuer: ISSUER, audience: MCP, keys: keysFor(key), clock: clock.read, revocations: list });
  const token = await accessToken(key, clock.now);
  await validator.verify(token);
  issuer.sids = ["s-1"];
  clock.now += 5;
  await assert.rejects(validator.verify(token), (e: unknown) => e instanceof InvalidToken && e.reason === "session revoked");
  assert.throws(() => new TokenValidator({ issuer: ISSUER, audience: MCP, revocations: new RevocationList("https://other.example.com") }));
});

test("a revocation list that starts with a byte-order mark is refused", async () => {
  const key = await signer();
  const clock = new FakeClock();
  const list = await sign(key, { typ: "revocations+jwt" }, { iss: ISSUER, iat: clock.now, since: clock.now - 330, sids: [], clients: {} });
  const rl = new RevocationList(ISSUER, {
    keys: keysFor(key), clock: clock.read,
    fetch: async () => new Uint8Array([0xef, 0xbb, 0xbf, ...new TextEncoder().encode(list)]),
  });
  await assert.rejects(rl.current(), (e: unknown) => (e as { reason?: string }).reason === "revocation list unavailable");
});

test("a list with no keys of its own checks its signature with the validator's", async () => {
  const keys = keysFor(await signer());
  const list = new RevocationList(ISSUER);
  const validator = new TokenValidator({ issuer: ISSUER, audience: MCP, keys, revocations: list });
  assert.equal(list.keys, validator.keys, "one key source, so one JWKS cache");
  const own = keysFor(await signer());
  const separate = new RevocationList(ISSUER, { keys: own });
  new TokenValidator({ issuer: ISSUER, audience: MCP, keys, revocations: separate });
  assert.equal(separate.keys, own, "keys given to the list are kept");
});

const list = (key: Signer, payload: Record<string, unknown>, header: Record<string, unknown> = { typ: "revocations+jwt" }) =>
  sign(key, header, { iss: ISSUER, sids: [], clients: {}, ...payload });

test("parseRevocationList allows 30 s of clock skew on iat by default", async () => {
  const key = await signer();
  const keys = keysFor(key);
  const now = 1_767_225_600;
  const ok = await parseRevocationList(await list(key, { iat: now + 30, since: now - 300, sids: ["s-1"], clients: { bot: now - 5 } }), { issuer: ISSUER, keys, now });
  assert.equal(ok.issuedAt, now + 30);
  assert.equal(ok.since, now - 300);
  assert.deepEqual([...ok.sids], ["s-1"]);
  assert.deepEqual([...ok.clients], [["bot", now - 5]]);
  await assert.rejects(parseRevocationList(await list(key, { iat: now + 31, since: now }), { issuer: ISSUER, keys, now }), /issued in the future/);
  await parseRevocationList(await list(key, { iat: now + 31, since: now }), { issuer: ISSUER, keys, now, leeway: 31 });
});

test("parseRevocationList wants a kid, and refuses a list it can't find the key for", async () => {
  const key = await signer();
  const keys = keysFor(key);
  const now = 1_767_225_600;
  const payload = { iat: now, since: now - 300 };
  for (const header of [{ typ: "revocations+jwt", kid: undefined }, { typ: "revocations+jwt", kid: "" }, { typ: "revocations+jwt", kid: 7 }]) {
    await assert.rejects(parseRevocationList(await list(key, payload, header), { issuer: ISSUER, keys, now }), /no kid/, JSON.stringify(header));
  }
  await assert.rejects(parseRevocationList(await list(key, payload, { typ: "revocations+jwt", kid: "other" }), { issuer: ISSUER, keys, now }), /unknown kid/);
  await assert.rejects(parseRevocationList(await list(await signer(), payload), { issuer: ISSUER, keys, now }), /bad signature/);
  await assert.rejects(parseRevocationList(42 as unknown as string, { issuer: ISSUER, keys, now }), /not a compact JWS/);
  await assert.rejects(parseRevocationList("a.b", { issuer: ISSUER, keys, now }), /not a compact JWS/);
});

test("the list's default fetcher asks the issuer's /revocations for a JWT", async () => {
  const key = await signer();
  const seen: string[] = [];
  let issuer = "";
  const server = createServer(async (req, res) => {
    seen.push(`${req.url} ${req.headers["accept"]}`);
    const iat = Math.floor(Date.now() / 1000);
    res.setHeader("content-type", "application/jwt").end(`${await list(key, { iss: issuer, iat, since: iat - 330 })}\n`);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  try {
    const rl = new RevocationList(issuer, { keys: keysFor(key) });
    assert.equal(rl.url, `${issuer}${REVOCATIONS_PATH}`);
    await rl.current();
    assert.deepEqual(seen, ["/revocations application/jwt"], "a trailing newline is fine");
  } finally {
    server.close();
  }
});

test("the list's URL can be set, and must be https or loopback", () => {
  assert.equal(new RevocationList(ISSUER, { url: "https://cdn.example.com/rl" }).url, "https://cdn.example.com/rl");
  assert.equal(new RevocationList(`${ISSUER}/`).url, `${ISSUER}/revocations`);
  assert.throws(() => new RevocationList(ISSUER, { url: "http://cdn.example.com/rl" }), TypeError);
  assert.throws(() => new RevocationList(ISSUER, { url: "" }), (e: unknown) => e instanceof TypeError && e.message === "url is empty");
  assert.equal(new RevocationList(ISSUER, { url: undefined }).url, `${ISSUER}/revocations`);
  assert.equal(REVOCATIONS_TYP, "revocations+jwt");
});

test("a list with no keys, never lent any, fetches the issuer's JWKS", () => {
  const rl = new RevocationList(ISSUER);
  const keys = rl.keys;
  assert.ok(keys instanceof JwksCache);
  assert.equal(keys.url, `${ISSUER}/.well-known/jwks.json`);
  assert.equal(rl.keys, keys, "made once");
  rl.lendKeys(keysFor());
  assert.equal(rl.keys, keys, "and kept once made");
});

test("check refuses a token issued before the list begins or with no iat, and a revoked session", async () => {
  const { clock, issuer, list: rl } = await setup();
  const now = clock.now;
  const token = (iat: unknown, sessionId = "s-1", clientId = "web") => ({ sessionId, clientId, claims: { iat } });
  issuer.sids = ["s-2"];
  await rl.check(token(now));
  await assert.rejects(rl.check(token(now - 331)), (e: unknown) => e instanceof Refused && e.reason === "older than the revocation list");
  await assert.rejects(rl.check(token(undefined)), (e: unknown) => e instanceof Refused && e.reason === "older than the revocation list");
  await assert.rejects(rl.check(token(now, "s-2")), (e: unknown) => e instanceof Refused && e.reason === "session revoked");
});

test("a list older than the one in hand is ignored", async () => {
  const key = await signer();
  const clock = new FakeClock();
  const lists = [clock.now, clock.now - 3];
  const rl = new RevocationList(ISSUER, {
    keys: keysFor(key), clock: clock.read,
    fetch: async () => body(await list(key, { iat: lists.shift()!, since: clock.now - 330 })),
  });
  assert.equal((await rl.current()).issuedAt, clock.now);
  clock.now += 5;
  assert.equal((await rl.current()).issuedAt, clock.now - 5, "the older list fetched second didn't replace the first");
});

test("a fetcher that throws synchronously doesn't stop the list for good", async () => {
  const key = await signer();
  const clock = new FakeClock();
  let throwNow = true;
  const rl = new RevocationList(ISSUER, {
    keys: keysFor(key), clock: clock.read,
    fetch: (() => {
      if (throwNow) throw new Error("down");
      return list(key, { iat: clock.now, since: clock.now - 330 }).then(body);
    }) as never,
  });
  await assert.rejects(rl.current(), Refused);
  throwNow = false;
  clock.now += 1;
  assert.equal((await rl.current()).issuedAt, clock.now);
});

test("the list's numeric settings", () => {
  for (const options of [{ leeway: -1 }, { leeway: 301 }, { leeway: 1.5 }, { timeout: 0 }, { maxBytes: NaN }, { maxStale: NaN }, { pollSeconds: NaN }, { maxStale: 10, pollSeconds: 10 }]) {
    assert.throws(() => new RevocationList(ISSUER, options), RangeError, JSON.stringify(options));
  }
  new RevocationList(ISSUER, { maxStale: 60, pollSeconds: 59, leeway: 0 });
  new RevocationList(ISSUER, { maxStale: 0.5, pollSeconds: 0.25, leeway: 300 });
});

test("the list passes its timeout and size cap to the fetcher: by default 5 s and 2 MiB", async () => {
  const key = await signer();
  const clock = new FakeClock();
  const asked: unknown[][] = [];
  const fetch = async (...args: [string, number, number]) => (asked.push(args), body(await list(key, { iat: clock.now, since: clock.now - 330 })));
  await new RevocationList(ISSUER, { keys: keysFor(key), clock: clock.read, fetch }).current();
  await new RevocationList(ISSUER, { keys: keysFor(key), clock: clock.read, fetch, timeout: 1, maxBytes: 77 }).current();
  assert.deepEqual(asked, [[`${ISSUER}/revocations`, 5, 2 * 1024 * 1024], [`${ISSUER}/revocations`, 1, 77]]);
});

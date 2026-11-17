// The revocation list's polling, staleness and concurrency (spec/tokens.md
// section 4.6). The token vectors pin what it refuses; these pin when it fetches.

import assert from "node:assert/strict";
import { test } from "node:test";

import { InvalidToken, Refused, RevocationList, TokenValidator } from "../src/index.js";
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

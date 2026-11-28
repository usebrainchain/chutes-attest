import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { examine, type Checked } from "./attest.js";
import type { Auth } from "./auth.js";
import { hotkey } from "./btauth.js";
import { call, chuteOf, listInstances, send, type CallOptions } from "./client.js";
import { ANSWER, CHUTE, instance, MODEL, refusal, sealReply, world, type Bend } from "./fixtures/world.js";

const KEY = { key: "cpk-test" };
const ASKED = { model: MODEL, messages: [{ role: "user", content: "Reply with the single word: ok" }], max_tokens: 64 };

/** A world with its instances, inst-a checked under the key the listing names, and a call on the world's clock. */
async function ready(ids = ["inst-a", "inst-b"], bend: Bend = {}, auth: Auth = KEY) {
  const chutes = world(ids, bend);
  const { fetch, quote, now } = chutes;
  const checked = await examine({ auth, instance: "inst-a", e2eKey: chutes.state.instances.get("inst-a")!.e2eKey, fetch }, { quote, now });
  const options: CallOptions = { auth, chute: CHUTE, checked, body: ASKED, fetch };
  return { chutes, checked, options, calls: (changed: Partial<CallOptions> = {}) => send({ ...options, ...changed }, now) };
}

describe("a model's chute", () => {
  it("is read from Chutes' model list, and only for a model it serves from an enclave", async () => {
    const { fetch } = world();
    expect(await chuteOf(MODEL, { fetch })).toBe(CHUTE);
    await expect(chuteOf("lab/plain", { fetch })).rejects.toThrow("Chutes does not serve lab/plain from an enclave, so it cannot be checked.");
    await expect(chuteOf("lab/absent", { fetch })).rejects.toThrow("Chutes' model list does not include lab/absent: check the id, which is case-sensitive.");
  });
});

describe("a listing", () => {
  it("names each instance with its key and the nonces Chutes issued for it, and skips malformed keys and nonces", async () => {
    const chutes = world(["inst-a", "inst-b", "inst-c"]);
    // A coefficient at 0xfff, above the modulus FIPS 203 has the sender check.
    const high = Buffer.from(chutes.state.instances.get("inst-b")!.e2eKey, "base64");
    high.fill(0xff, 0, 2);
    chutes.state.listedKeys.set("inst-b", high.toString("base64"));
    chutes.state.listedKeys.set("inst-c", "not a key");
    const listing = await listInstances({ auth: KEY, chute: CHUTE, fetch: chutes.fetch, now: chutes.now });
    expect(listing.instances.map(({ instance: id, e2eKey, nonces }) => [id, e2eKey, nonces.length])).toEqual([["inst-a", chutes.state.instances.get("inst-a")!.e2eKey, 10]]);
  });

  it("sets until ten seconds before the earlier of Chutes' two expiry times, counted from the request", async () => {
    const chutes = world();
    const listed = () => listInstances({ auth: KEY, chute: CHUTE, fetch: chutes.fetch, now: chutes.now });
    const asked = chutes.state.clock;
    chutes.state.listingTakes = 15_000;
    expect((await listed()).until).toBe(asked + 50_000);
    chutes.state.listingTakes = 0;
    chutes.state.expiry = (issued) => ({ nonce_expires_at: Math.floor(issued / 1000) + 30 });
    expect((await listed()).until).toBe(chutes.state.clock + 20_000);
    chutes.state.expiry = () => ({ nonce_expires_in: 5 });
    expect((await listed()).until).toBeLessThan(chutes.state.clock);
  });

  it("is refused for a chute id Chutes would not issue, or a key that is not a string, before any request, and says when the account has no balance", async () => {
    const chutes = world();
    for (const chute of ["../users/me", "a b", ""]) await expect(listInstances({ auth: KEY, chute, fetch: chutes.fetch })).rejects.toThrow(TypeError);
    for (const key of [undefined, 1234, null]) await expect(listInstances({ auth: { key } as unknown as Auth, chute: CHUTE, fetch: chutes.fetch }), String(key)).rejects.toThrow(new TypeError("The API key in auth.key is not a string: check that the variable holding it is set."));
    await expect(listInstances({ auth: { key: "" }, chute: CHUTE, fetch: chutes.fetch })).rejects.toThrow(new TypeError("The API key in auth.key is empty: check that the variable holding it is set."));
    expect(chutes.state.listings).toBe(0);
    chutes.state.broke = true;
    await expect(listInstances({ auth: KEY, chute: CHUTE, fetch: chutes.fetch })).rejects.toThrow("the account has no balance. Fund the Chutes account the API key belongs to.");
    expect(chutes.state.cancelled).toBe(1);
  });
});

describe("a call", () => {
  it("seals the request to the checked instance's key, sends it over the encrypted route and opens the answer", async () => {
    const { chutes, calls } = await ready();
    expect((await calls()).toString("utf8")).toBe(ANSWER);
    expect(chutes.state.invoked).toHaveLength(1);
    expect(chutes.state.invoked[0]!.headers).toMatchObject({ authorization: "Bearer cpk-test", "x-chute-id": CHUTE, "x-instance-id": "inst-a", "x-e2e-stream": "false", "x-e2e-path": "/v1/chat/completions", "content-type": "application/octet-stream" });
  });

  it("takes a nonce from the listing it is given and spends it, and asks for a new listing when that one has expired", async () => {
    const { chutes, calls } = await ready();
    const listing = await listInstances({ auth: KEY, chute: CHUTE, fetch: chutes.fetch, now: chutes.now });
    const nonces = [...listing.instances.find(({ instance: id }) => id === "inst-a")!.nonces];
    await calls({ listing });
    await calls({ listing });
    expect(chutes.state.invoked.map(({ nonce }) => nonce)).toEqual(nonces.slice(0, 2));
    expect(chutes.state.listings).toBe(1);
    chutes.state.clock += 50_000;
    await calls({ listing });
    expect(chutes.state.listings).toBe(2);
  });

  it("refuses an instance listed under a key other than the one checked, and sends it nothing", async () => {
    const { chutes, calls } = await ready();
    chutes.state.listedKeys.set("inst-a", instance("inst-a").e2eKey);
    await expect(calls()).rejects.toThrow("Chutes lists instance inst-a under a key other than the one checked: check it again.");
    expect(chutes.state.invoked).toEqual([]);
  });

  it("takes only an object checkInstance returned, so neither a copy with another key nor a hand-made check is sent", async () => {
    const { chutes, checked, calls } = await ready();
    const relisted = instance("inst-a").e2eKey;
    chutes.state.listedKeys.set("inst-a", relisted);
    expect(Object.isFrozen(checked)).toBe(true);
    expect(() => ((checked as { e2eKey: string }).e2eKey = relisted)).toThrow(TypeError);
    const made = { instance: "inst-a", e2eKey: relisted, passed: true, at: chutes.state.clock, checks: [], record: checked.record } as Checked;
    for (const forged of [{ ...checked, e2eKey: relisted }, made, JSON.parse(JSON.stringify(checked)) as Checked]) await expect(calls({ checked: forged })).rejects.toThrow(new TypeError("The checked option is not an object checkInstance returned: pass that object, not a copy."));
    expect(chutes.state.invoked).toEqual([]);
  });

  it("sends no body that is not a plain object with messages, each an object with a role, and spends no nonce on one", async () => {
    const { chutes, calls } = await ready();
    const listing = await listInstances({ auth: KEY, chute: CHUTE, fetch: chutes.fetch, now: chutes.now });
    const bodies: unknown[] = [undefined, null, JSON.stringify(ASKED), [ASKED], new Map(), { model: MODEL, max_tokens: 64 }, { ...ASKED, messages: [] }, { ...ASKED, messages: "hi" }, { ...ASKED, messages: ["hi"] }, { ...ASKED, messages: [{ content: "hi" }] }, { ...ASKED, messages: [{ role: 1, content: "hi" }] }];
    for (const body of bodies) await expect(calls({ listing, body: body as object }), JSON.stringify(body) ?? String(body)).rejects.toThrow(TypeError);
    expect(listing.instances.find(({ instance: id }) => id === "inst-a")!.nonces).toHaveLength(10);
    expect([chutes.state.listings, chutes.state.invoked.length]).toEqual([1, 0]);
    expect((await calls({ listing, body: Object.assign(Object.create(null), ASKED) as object })).toString("utf8")).toBe(ANSWER);
  });

  it("calls no instance that failed its checks or was checked more than an hour ago, and no streamed answer", async () => {
    const failed = await ready(["inst-a"], { quote: (quote) => (quote.debug = true) });
    await expect(failed.calls()).rejects.toThrow("Instance inst-a did not pass its checks: see checked.checks for the ones that failed.");
    const { chutes, calls } = await ready();
    for (const stream of [true, "true", 1, "yes", null]) await expect(calls({ body: { ...ASKED, stream } }), String(stream)).rejects.toThrow(TypeError);
    expect((await calls({ body: { ...ASKED, stream: false } })).toString("utf8")).toBe(ANSWER);
    chutes.state.clock += 3_600_001;
    await expect(calls()).rejects.toThrow("Instance inst-a was checked more than an hour ago: check it again.");
    await expect(call({ ...failed.options })).rejects.toThrow("Instance inst-a did not pass its checks: see checked.checks for the ones that failed.");
    expect(chutes.state.invoked).toHaveLength(1);
    expect(failed.chutes.state.listings + failed.chutes.state.invoked.length).toBe(0);
  });

  it("takes no chute id or nonce Chutes would not issue, and no listing of another chute", async () => {
    const { chutes, calls } = await ready();
    const listing = await listInstances({ auth: KEY, chute: CHUTE, fetch: chutes.fetch, now: chutes.now });
    await expect(calls({ chute: "../../users/me x", listing })).rejects.toThrow(TypeError);
    await expect(calls({ chute: "chute-2", listing })).rejects.toThrow(new TypeError(`The listing is for chute ${CHUTE}, not chute-2: pass the listing fetched for chute-2.`));
    listing.instances.find(({ instance: id }) => id === "inst-a")!.nonces.unshift("a nonce\r\nx-injected: 1");
    await expect(calls({ listing })).rejects.toThrow(new TypeError("The listing holds a malformed nonce: pass the listing as listInstances returned it."));
    expect(chutes.state.invoked).toEqual([]);
  });

  it("says, before anything is sent, when the checked instance was listed for another chute than the one it is called with", async () => {
    const { chutes, calls } = await ready();
    await listInstances({ auth: KEY, chute: CHUTE, fetch: chutes.fetch, now: chutes.now });
    const listings = chutes.state.listings;
    const wrong = new TypeError(`Instance inst-a was listed for chute ${CHUTE}, not chute-2: call it with the chute it was listed for.`);
    await expect(calls({ chute: "chute-2" })).rejects.toThrow(wrong);
    await expect(calls({ chute: "chute-2", listing: { chute: "chute-2", instances: [], until: chutes.state.clock + 30_000 } })).rejects.toThrow(wrong);
    expect([chutes.state.listings, chutes.state.invoked.length]).toEqual([listings, 0]);
  });

  it("writes a listing it asked for back into the one it was given, so ten nonces cost one listing", async () => {
    const { chutes, calls } = await ready();
    const listing = await listInstances({ auth: KEY, chute: CHUTE, fetch: chutes.fetch, now: chutes.now });
    for (let i = 0; i < 15; i += 1) await calls({ listing });
    expect(chutes.state.listings).toBe(2);
    expect(new Set(chutes.state.invoked.map(({ nonce }) => nonce)).size).toBe(15);
    expect(listing.instances.find(({ instance: id }) => id === "inst-a")!.nonces).toHaveLength(5);
  });

  it("lists again until a listing names the checked instance, three listings in all, and keeps each in the caller's listing", async () => {
    const { chutes, calls } = await ready();
    const spent = { chute: CHUTE, instances: [], until: chutes.state.clock + 30_000 };
    chutes.state.namedNext = [["inst-b"], ["inst-b"], ["inst-a", "inst-b"]];
    expect((await calls({ listing: spent })).toString("utf8")).toBe(ANSWER);
    expect(chutes.state.listings).toBe(3);
    expect(spent.instances.map(({ instance: id }) => id)).toEqual(["inst-a", "inst-b"]);
    chutes.state.namedNext = [["inst-b"], [], ["inst-a"]];
    await expect(calls()).rejects.toThrow(`Chutes lists no instance of chute ${CHUTE} now: try again later.`);
  });

  it("says, after three listings that leave out the checked instance, that a check stands for an hour and what to do", async () => {
    const { chutes, calls } = await ready();
    chutes.state.named = ["inst-b"];
    await expect(calls()).rejects.toThrow(`Chutes did not name instance inst-a in 3 listings for chute ${CHUTE}. A check stands for an hour, but Chutes names a few instances at random in each listing: list again, check an instance that listing names, and pass the listing to call.`);
    expect(chutes.state.listings).toBe(3);
    const spent = { chute: CHUTE, instances: [], until: chutes.state.clock + 30_000 };
    await expect(calls({ listing: spent })).rejects.toThrow(`Chutes did not name instance inst-a in 3 listings for chute ${CHUTE}. A check stands for an hour, but Chutes names a few instances at random in each listing: check an instance the latest listing names; the listing passed to call now holds it.`);
    expect(chutes.state.listings).toBe(6);
    expect(spent.instances.map(({ instance: id }) => id)).toEqual(["inst-b"]);
    expect(chutes.state.invoked).toEqual([]);
  });

  it("tells apart an empty listing and nonces that expire before use", async () => {
    const { chutes, calls } = await ready();
    chutes.state.named = [];
    await expect(calls()).rejects.toThrow(`Chutes lists no instance of chute ${CHUTE} now: try again later.`);
    chutes.state.named = undefined;
    chutes.state.expiry = () => ({ nonce_expires_in: 5 });
    await expect(calls()).rejects.toThrow("Chutes' nonces expire before they can be used: check that this machine's clock matches Chutes'.");
    expect(chutes.state.invoked).toEqual([]);
  });

  it("says why when Chutes refuses the call or has no balance", async () => {
    const second = await ready();
    second.chutes.state.answers.set("inst-a", refusal(429, "Too many requests"));
    await expect(second.calls()).rejects.toThrow("Chutes answered 429 for the call to instance inst-a: Too many requests.");
    // A call with nonces at hand meets the refusal on the call itself, and one without on the listing: both let the body go.
    const listing = await listInstances({ auth: KEY, chute: CHUTE, fetch: second.chutes.fetch, now: second.chutes.now });
    second.chutes.state.broke = true;
    await expect(second.calls({ listing })).rejects.toThrow("the account has no balance. Fund the Chutes account the API key belongs to.");
    await expect(second.calls()).rejects.toThrow("the account has no balance. Fund the Chutes account the API key belongs to.");
    expect(second.chutes.state.cancelled).toBe(2);
  });

  it("spends no nonce on a body that does not serialize or an invalid timeout, and keeps a refusal's detail when it is a list", async () => {
    const { chutes, calls } = await ready();
    const listing = await listInstances({ auth: KEY, chute: CHUTE, fetch: chutes.fetch, now: chutes.now });
    const nonces = listing.instances.find(({ instance: id }) => id === "inst-a")!.nonces;
    await expect(calls({ listing, body: { ...ASKED, seed: 7n } })).rejects.toThrow(TypeError);
    const timeout = new TypeError("The timeoutMs option must be a positive number of milliseconds, at most 4294967295.");
    for (const timeoutMs of [-1, 0, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 32, "1000"]) await expect(calls({ listing, timeoutMs: timeoutMs as number }), String(timeoutMs)).rejects.toThrow(timeout);
    expect(nonces).toHaveLength(10);
    chutes.state.answers.set("inst-a", () => Response.json({ detail: [{ loc: ["body", "messages"], msg: "Field required", type: "missing" }] }, { status: 422 }));
    await expect(calls({ listing })).rejects.toThrow('Chutes answered 422 for the call to instance inst-a: [{"loc":["body","messages"],"msg":"Field required","type":"missing"}].');
    expect(nonces).toHaveLength(9);
  });

  it("names the instance and keeps the cause when no reply came, and says Chutes may have billed", async () => {
    const { chutes, calls } = await ready();
    const lost = new TypeError("fetch failed");
    chutes.state.answers.set("inst-a", () => {
      throw lost;
    });
    const thrown = (await calls().catch((error: unknown) => error)) as Error;
    expect(thrown.message).toBe("Chutes did not answer the call to instance inst-a: fetch failed. If the request reached the instance, Chutes may have billed it.");
    expect(thrown.cause).toBe(lost);
    chutes.state.answers.set("inst-a", () => new Response(new ReadableStream({ pull: (controller) => controller.error(new Error("socket hang up")) })));
    const cut = (await calls().catch((error: unknown) => error)) as Error;
    expect(cut.message).toBe("The answer from instance inst-a could not be read: socket hang up. Chutes has billed it.");
    chutes.state.override = (input) => (input.includes("/e2e/instances/") ? Promise.reject(new TypeError("fetch failed")) : undefined);
    chutes.state.clock += 60_000;
    const unlisted = (await calls().catch((error: unknown) => error)) as Error;
    expect(unlisted.message).toBe("Chutes did not answer the request for the instance listing: fetch failed.");
    expect(unlisted.cause).toBeInstanceOf(TypeError);
  });

  it("says when Chutes passed on an instance's refusal, which cannot be read, without its ciphertext", async () => {
    const recorded = JSON.parse(readFileSync(new URL("./fixtures/instance-refusal.json", import.meta.url), "utf8")) as { status: number; contentType: string; body: string };
    const { chutes, calls } = await ready();
    chutes.state.answers.set("inst-a", () => new Response(recorded.body, { status: recorded.status, headers: { "content-type": recorded.contentType } }));
    const unread = (await calls().catch((error: unknown) => error)) as Error;
    expect(unread.message).toBe("Instance inst-a refused the request (400) with a reason encrypted for Chutes, which cannot be read here. Check the request body.");
    const sealed = (JSON.parse(recorded.body) as { detail: string }).detail;
    expect(unread.message).not.toContain(sealed.slice(0, 16));
  });

  it("does not hand back an answer that does not open under the reply key", async () => {
    const answers: [string, (request: Record<string, unknown>) => Response][] = [
      ["plain JSON", () => new Response(ANSWER)],
      ["sealed to another key", () => new Response(sealReply(ANSWER, instance("other").secretKey.subarray(0, 1184)))],
      ["changed on the way", (request) => {
        const reply = sealReply(ANSWER, Buffer.from(request.e2e_response_pk as string, "base64"));
        reply[reply.length - 20]! ^= 1;
        return new Response(reply);
      }],
    ];
    for (const [name, answer] of answers) {
      const { chutes, calls } = await ready();
      chutes.state.answers.set("inst-a", answer);
      const thrown = (await calls().catch((error: unknown) => error)) as Error;
      expect(thrown.message, name).toMatch(/^The answer from instance inst-a could not be decrypted: /);
      expect(thrown.cause, name).toBeInstanceOf(Error);
    }
  });
});

describe("an auth that is neither form", () => {
  it("is refused before any request, in words that do not repeat it, by every function that takes one", async () => {
    const { chutes, checked, options } = await ready();
    const key = "cpk_FAKE.not.real.key.123";
    const forms = new TypeError('The auth option is neither form: pass { key: "<the API key>" }, or { hotkey } with a hotkey made by hotkey(seed).');
    const before = { listings: chutes.state.listings, evidence: chutes.state.evidence.length };
    for (const auth of [key, undefined, null, {}, { hotkey: key }, { hotkey: { address: key } }]) {
      const refusals = [
        listInstances({ auth: auth as Auth, chute: CHUTE, fetch: chutes.fetch }),
        examine({ auth: auth as Auth, instance: "inst-a", e2eKey: checked.e2eKey, fetch: chutes.fetch }),
        send({ ...options, auth: auth as Auth }, chutes.now),
      ];
      for (const refused of refusals) {
        const thrown = (await refused.catch((error: unknown) => error)) as Error;
        expect(thrown, JSON.stringify(auth)).toEqual(forms);
        expect(thrown.message).not.toContain(key);
      }
    }
    expect({ listings: chutes.state.listings, evidence: chutes.state.evidence.length, invoked: chutes.state.invoked.length }).toEqual({ ...before, invoked: 0 });
  });
});

describe("a 401 from Chutes", () => {
  it("says to check the API key, on the listing, the evidence and the call", async () => {
    const { chutes, checked, calls } = await ready();
    const listing = await listInstances({ auth: KEY, chute: CHUTE, fetch: chutes.fetch, now: chutes.now });
    chutes.state.key = "cpk-revoked";
    await expect(listInstances({ auth: KEY, chute: CHUTE, fetch: chutes.fetch })).rejects.toThrow(new Error("Chutes answered 401 for the instance listing: Invalid API key. Check the API key."));
    await expect(examine({ auth: KEY, instance: "inst-a", e2eKey: checked.e2eKey, fetch: chutes.fetch }, { quote: chutes.quote, now: chutes.now })).rejects.toThrow(new Error("Chutes answered 401 for the evidence of instance inst-a: Invalid API key. Check the API key."));
    await expect(calls({ listing })).rejects.toThrow(new Error("Chutes answered 401 for the call to instance inst-a: Invalid API key. Check the API key."));
  });
});

describe("an auth with both a key and a hotkey", () => {
  it("is refused as ambiguous before any request, without repeating either", async () => {
    const { chutes, checked, options } = await ready();
    const key = "cpk_FAKE.not.real.key.123";
    const auth = { key, hotkey: hotkey(randomBytes(32)) } as unknown as Auth;
    const both = new TypeError("The auth option holds both a key and a hotkey: pass one of them.");
    const before = chutes.state.listings;
    for (const refused of [listInstances({ auth, chute: CHUTE, fetch: chutes.fetch }), examine({ auth, instance: "inst-a", e2eKey: checked.e2eKey, fetch: chutes.fetch }), send({ ...options, auth }, chutes.now)]) {
      const thrown = (await refused.catch((error: unknown) => error)) as Error;
      expect(thrown).toEqual(both);
      expect(thrown.message).not.toContain(key);
    }
    expect([chutes.state.listings, chutes.state.invoked.length]).toEqual([before, 0]);
  });
});

describe("a Gamma hotkey in place of the key", () => {
  it("signs the evidence request, the listing and the call for Chutes' service hotkey, each with a fresh nonce, and sends no key", async () => {
    const key = hotkey(randomBytes(32));
    const chutes = world(["inst-a"]);
    // A signature's nonce is the time it was made, which Chutes holds against its own clock.
    chutes.state.clock = Date.now();
    chutes.state.hotkeys.add(key.address);
    const auth = { hotkey: key };
    const { fetch, quote, now } = chutes;
    const checked = await examine({ auth, instance: "inst-a", e2eKey: chutes.state.instances.get("inst-a")!.e2eKey, fetch }, { quote, now });
    expect((await send({ auth, chute: CHUTE, checked, body: ASKED, fetch }, now)).toString("utf8")).toBe(ANSWER);
    expect(chutes.state.unauthorized).toEqual([]);
    expect(chutes.state.signed).toHaveLength(3);
    expect(new Set(chutes.state.signed).size).toBe(3);
    expect(chutes.state.invoked[0]!.headers).not.toHaveProperty("authorization");
  });

  it("gets nothing from Chutes when it signs for another receiver", async () => {
    const key = hotkey(randomBytes(32));
    const chutes = world(["inst-a"]);
    chutes.state.clock = Date.now();
    chutes.state.hotkeys.add(key.address);
    const auth = { hotkey: key, receiver: hotkey(randomBytes(32)).address };
    await expect(listInstances({ auth, chute: CHUTE, fetch: chutes.fetch, now: chutes.now })).rejects.toThrow(new Error("Chutes answered 401 for the instance listing: btauth/1 receiver must be a Chutes gamma service hotkey. Check that this machine's clock is right and that the receiver is Chutes' service hotkey."));
    await expect(listInstances({ auth: { hotkey: key, receiver: "not ss58" }, chute: CHUTE, fetch: chutes.fetch })).rejects.toThrow(TypeError);
    chutes.state.broke = true;
    await expect(listInstances({ auth: { hotkey: key }, chute: CHUTE, fetch: chutes.fetch, now: chutes.now })).rejects.toThrow("Chutes answered 402 for the instance listing: the account has no balance. Spend gamma at Chutes' service hotkey from this hotkey.");
  });
});

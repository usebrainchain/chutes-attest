import { generateKeyPairSync, sign, X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";

import type { Collateral } from "@phala/dcap-qvl";
import { afterEach, describe, expect, it, vi } from "vitest";

import { checkInstance, CHUTES_API, examine, NVIDIA_ATTESTATION, verifyQuote, type Check, type Quote } from "./attest.js";
import type { Collateral as Exported } from "./index.js";
import { certificate, forger, host, instance, MEASUREMENT, NOON, OLDER, sha256, stranger, world, type Bend } from "./fixtures/world.js";

const KEY = { key: "cpk-test" };
const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
const p256 = generateKeyPairSync("ec", { namedCurve: "P-256" });
const fixture = <T>(name: string): T => JSON.parse(readFileSync(new URL(`./fixtures/${name}`, import.meta.url), "utf8")) as T;
const ALL = [["quote", true], ["tcb", true], ["debug", true], ["measurements", true], ["binding", true], ["sender", true], ["gpu", true]];
const outcome = (checks: readonly Check[]) => checks.map(({ id, passed }) => [id, passed]);

describe("a quote against Intel's root", () => {
  const kept = fixture<{ at: number; nonce: string; e2eKey: string; quote: string; mrtd: string; rtmrs: string[]; collateral: Exported }>("quote.json");
  const quote = Buffer.from(kept.quote, "base64");
  const at = kept.at * 1000;

  it("verifies a quote Chutes served and reads from it what the checks compare", async () => {
    const verified = (await verifyQuote(quote, { collateral: kept.collateral, now: () => at })) as Quote;
    expect(verified).toMatchObject({ status: "UpToDate", advisories: [], debug: false, mrtd: kept.mrtd, rtmrs: kept.rtmrs });
    expect(verified.reportData.subarray(0, 32).equals(sha256(kept.nonce + kept.e2eKey))).toBe(true);
  });

  afterEach(() => void vi.unstubAllGlobals());

  it("throws with both reasons when neither Intel's service nor Phala's cache gives the collateral", async () => {
    // dcap-qvl fetches the collateral with the global fetch.
    const asked: string[] = [];
    vi.stubGlobal("fetch", async (input: string | URL) => {
      asked.push(new URL(String(input)).host);
      throw new TypeError("fetch failed");
    });
    const thrown = (await verifyQuote(quote).catch((error: unknown) => error)) as AggregateError;
    expect(thrown).toBeInstanceOf(AggregateError);
    expect(thrown.message).toBe("Intel's service and Phala's cache both failed to send the collateral for the quote: error.errors holds each reason.");
    expect(thrown.errors).toHaveLength(2);
    expect(new Set(asked).size).toBe(2);
  });

  it("reports a quote that does not parse without fetching collateral", async () => {
    const asked: string[] = [];
    vi.stubGlobal("fetch", async (input: string | URL) => {
      asked.push(String(input));
      throw new TypeError("fetch failed");
    });
    for (const bad of [Buffer.alloc(16), new Uint8Array(0), Buffer.from(kept.quote, "hex"), quote.subarray(0, 600)]) expect(await verifyQuote(bad)).toBe("the quote does not parse as a TDX quote (Not enough data to fill buffer); Chutes sends it in base64");
    await expect(verifyQuote(kept.quote as never)).rejects.toThrow(TypeError);
    expect(asked).toEqual([]);
  });

  it("rejects a quote with a byte changed in the report or signature, or on expired collateral", async () => {
    // The debug bit, the MRTD, the report data and the signature over them.
    for (const offset of [48 + 120, 48 + 136, 48 + 520, 640]) {
      const changed = Buffer.from(quote);
      changed[offset]! ^= 1;
      expect(typeof (await verifyQuote(changed, { collateral: kept.collateral, now: () => at })), String(offset)).toBe("string");
    }
    expect(await verifyQuote(quote, { collateral: kept.collateral, now: () => at + 40 * 86_400_000 })).toMatch(/expired/i);
  });
});

describe("evidence Chutes served, replayed", () => {
  const kept = fixture<{ at: number; instance: string; e2eKey: string; nonce: string; evidence: Record<string, unknown> & { gpu_evidence: { evidence: string; certificate: string; arch: string }[] }; nvidia: [[string, string], Record<string, string>]; jwks: object; measurements: object[]; collateral: Collateral }>("evidence.json");
  type Change = (evidence: Record<string, unknown>, nvidia: typeof kept.nvidia) => void;

  /** The checks against what Chutes, NVIDIA and Intel answered then, with the clock where it stood and the nonce it asked with. */
  async function check(change: Change = () => {}, asked: { e2eKey?: string; nonce?: string; measurements?: object[] } = {}) {
    const evidence = structuredClone(kept.evidence);
    const nvidia = structuredClone(kept.nvidia);
    change(evidence, nvidia);
    let judged: unknown;
    const replies: Record<string, () => unknown> = {
      [`${CHUTES_API}/instances/${kept.instance}/evidence?nonce=${kept.nonce}`]: () => evidence,
      [`${NVIDIA_ATTESTATION}/v3/attest/gpu`]: () => nvidia,
      [`${NVIDIA_ATTESTATION}/.well-known/jwks.json`]: () => kept.jwks,
    };
    const get = (async (input: string, init: RequestInit = {}) => {
      if (!(init.signal instanceof AbortSignal)) throw new Error(`no timeout on ${input}`);
      if (input === `${NVIDIA_ATTESTATION}/v3/attest/gpu`) judged = JSON.parse(init.body as string);
      // The evidence as it was recorded, whatever nonce it is asked for with.
      const reply = replies[input.startsWith(`${CHUTES_API}/instances/${kept.instance}/evidence?nonce=`) ? `${CHUTES_API}/instances/${kept.instance}/evidence?nonce=${kept.nonce}` : input];
      if (!reply) throw new Error(`no stand-in for ${input}`);
      return Response.json(reply());
    }) as typeof fetch;
    const checked = await examine({ auth: KEY, instance: kept.instance, e2eKey: asked.e2eKey ?? kept.e2eKey, measurements: asked.measurements ?? kept.measurements, collateral: kept.collateral, fetch: get }, { nonce: asked.nonce ?? kept.nonce, now: () => kept.at });
    return { checked, judged };
  }

  it("passes all seven checks, with NVIDIA asked what it answered then", async () => {
    const { checked, judged } = await check();
    expect(outcome(checked.checks)).toEqual(ALL);
    expect(checked.passed).toBe(true);
    expect(judged).toEqual({ nonce: sha256(kept.nonce + kept.e2eKey).toString("hex"), arch: kept.evidence.gpu_evidence[0]!.arch, evidence_list: kept.evidence.gpu_evidence.map(({ evidence, certificate }) => ({ evidence, certificate })), claims_version: "3.0" });
    const recordedQuote: string = checked.record.quote;
    expect(Buffer.from(recordedQuote, "base64").equals(Buffer.from(kept.evidence.quote as string, "base64"))).toBe(true);
    expect(checked.record).toMatchObject({ instance: kept.instance, nonce: kept.nonce, e2eKey: kept.e2eKey, quote: kept.evidence.quote, nvidia: kept.nvidia, tcb: { status: "UpToDate", advisories: [] }, verdict: { verified: true }, fetchedAt: new Date(kept.at).toISOString() });
  });

  const flipped = (base64: string, at: (bytes: Buffer) => number): string => {
    const bytes = Buffer.from(base64, "base64");
    bytes[at(bytes)]! ^= 1;
    return bytes.toString("base64");
  };
  const changed: [string, Change, RegExp][] = [
    ["a byte of the body the enclave signed", (evidence) => (evidence.attested_body = flipped(evidence.attested_body as string, (body) => body.length >> 1)), /^the signature does not verify under the certificate's key$/],
    [
      "a byte of the certificate's key",
      (evidence) =>
        (evidence.certificate = flipped(evidence.certificate as string, (der) => {
          const key = new X509Certificate(der).publicKey.export({ type: "spki", format: "der" });
          return der.indexOf(key) + key.length - 8;
        })),
      /^the quote's report data does not hold the hash of the certificate's key$/,
    ],
    [
      "a character of the GPU's result",
      (_evidence, nvidia) => {
        const result = nvidia[1]["GPU-0"]!;
        const at = result.length >> 1;
        nvidia[1]["GPU-0"] = `${result.slice(0, at)}${result[at] === "A" ? "B" : "A"}${result.slice(at + 1)}`;
      },
      /^GPU-0's result is not the one NVIDIA signed$/,
    ],
  ];
  it("fails binding for a key or nonce with one byte changed, and measurements without the entry the quote matched", async () => {
    const key = Buffer.from(kept.e2eKey, "base64");
    // A byte of the key's seed, past its coefficients, so the key stays one ML-KEM takes.
    key[1180]! ^= 1;
    const nonce = `${kept.nonce.slice(0, 63)}${kept.nonce[63] === "0" ? "1" : "0"}`;
    const failed = async (asked: Parameters<typeof check>[1]) => (await check(undefined, asked)).checked.checks.filter((one) => !one.passed).map(({ id }) => id);
    expect(await failed({ e2eKey: key.toString("base64") })).toEqual(["binding"]);
    const unbound = (await check(undefined, { e2eKey: key.toString("base64") })).checked.checks.find(({ id }) => id === "binding")!;
    expect(unbound.detail).toMatch(/^the quote's report data begins [0-9a-f]{8}, but the hash of the nonce and this key begins [0-9a-f]{8}: the key may belong to another instance$/);
    expect(await failed({ nonce })).toEqual(["binding", "sender"]);
    const matched = (await check()).checked.record.measurement!;
    expect(await failed({ measurements: kept.measurements.filter((entry) => (entry as { name?: unknown }).name !== matched.name) })).toEqual(["measurements"]);
  });

  it.each(changed)("fails with %s changed", async (_name, change, failed) => {
    const { checked } = await check(change);
    expect(checked.passed).toBe(false);
    expect(checked.checks.filter((one) => !one.passed).map(({ detail }) => detail)).toEqual([expect.stringMatching(failed)]);
  });
});

describe("an instance's checks", () => {
  const run = async (ids: string[], bend: Bend = {}, e2eKey?: string) => {
    const chutes = world(ids, bend);
    const listed = chutes.state.instances.get(ids[0]!)!;
    const checked = await examine({ auth: KEY, instance: listed.id, e2eKey: e2eKey ?? listed.e2eKey, fetch: chutes.fetch }, { quote: chutes.quote, now: chutes.now });
    return { chutes, checked };
  };

  it("pass for an instance whose quote, measurements, key binding, sender and GPUs check out, each asked with a fresh nonce", async () => {
    const first = await run(["inst-a"]);
    const second = await run(["inst-b"]);
    for (const { checked } of [first, second]) expect(outcome(checked.checks)).toEqual(ALL);
    expect(first.checked).toMatchObject({ instance: "inst-a", passed: true, at: NOON, record: { measurement: { name: MEASUREMENT.name, version: "1.5.0" }, verdict: { verified: true }, fetchedAt: "2026-11-27T12:00:00.000Z" } });
    const nonces = [first, second].map(({ chutes }) => chutes.state.evidence[0]!.nonce);
    for (const nonce of nonces) expect(nonce).toMatch(/^[0-9a-f]{64}$/);
    expect(nonces[0]).not.toBe(nonces[1]);
  });

  // The enclave's proxy signing a body other than the one it would.
  const resigned = (evidence: Record<string, unknown>, change: (signed: { nonce: string; evidence: Record<string, string> }) => void): void => {
    const signed = JSON.parse(Buffer.from(evidence.attested_body as string, "base64").toString("utf8")) as { nonce: string; evidence: Record<string, string> };
    change(signed);
    const text = Buffer.from(JSON.stringify(signed));
    evidence.attested_body = text.toString("base64");
    evidence.signature = sign("sha256", text, host.privateKey).toString("base64");
  };
  const failing: [string, Bend, RegExp, string?][] = [
    ["whose quote does not verify to Intel's root", { quote: (quote) => (quote.invalid = "PCK certificate chain is not Intel's") }, /^quote: PCK certificate chain is not Intel's$/],
    ["whose platform is out of date", { quote: (quote) => (quote.status = "OutOfDate") }, /^tcb: OutOfDate$/],
    ["whose platform needs a configuration change", { quote: (quote) => (quote.status = "ConfigurationNeeded") }, /^tcb: ConfigurationNeeded$/],
    ["whose up-to-date platform has an advisory against it", { quote: (quote) => (quote.advisories = ["INTEL-SA-01234"]) }, /^tcb: UpToDate, advisories INTEL-SA-01234$/],
    ["that runs in debug mode", { quote: (quote) => (quote.debug = true) }, /^debug: the enclave runs in debug mode$/],
    ["whose MRTD Chutes does not publish", { quote: (quote) => (quote.mrtd = "DD".repeat(48)) }, /^measurements: MRTD and RTMRs match none/],
    ["with one RTMR off a published measurement", { quote: (quote) => (quote.rtmrs[3] = "00".repeat(48)) }, /^measurements: /],
    ["whose MRTD and RTMRs come from two published measurements", { quote: (quote) => (quote.mrtd = "CC".repeat(48)) }, /^measurements: /],
    ["whose quote answers another nonce", { quote: (quote) => (quote.reportData = sha256("replayed").toString("hex") + quote.reportData.slice(64)) }, /^binding: /],
    ["listed under a key its quote does not cover", {}, /^binding: /, instance("swapped").e2eKey],
    ["whose evidence is signed by a key the quote does not cover", { signer: stranger.privateKey, evidence: (evidence) => (evidence.certificate = certificate(stranger)) }, /^sender: the quote's report data does not hold the hash of the certificate's key$/],
    ["whose evidence carries the covered certificate and another key's signature", { signer: stranger.privateKey }, /^sender: the signature does not verify under the certificate's key$/],
    ["whose evidence comes without a signature", { evidence: (evidence) => delete evidence.signature }, /^sender: the evidence came without a signature$/],
    ["whose signed body is for another quote", { evidence: (evidence) => resigned(evidence, (signed) => (signed.evidence.quote = "AAAA")) }, /^sender: the signed body is for another nonce or quote$/],
    ["whose signed body is for another nonce", { evidence: (evidence) => resigned(evidence, (signed) => (signed.nonce = "00".repeat(32))) }, /^sender: the signed body is for another nonce or quote$/],
    ["whose GPU evidence was swapped after the enclave signed it", { evidence: (evidence) => (evidence.gpu_evidence = [{ certificate: "Y2VydA==", evidence: "b3RoZXI=", arch: "HOPPER" }]) }, /^sender: the signed body holds different GPU evidence$/],
    ["whose GPUs NVIDIA does not pass", { nvidia: (claims) => (claims["x-nvidia-overall-att-result"] = false) }, /^gpu: NVIDIA did not pass the evidence$/],
    ["whose GPU result NVIDIA signed for another nonce", { nvidia: (claims) => (claims.eat_nonce = "11".repeat(32)) }, /^gpu: NVIDIA's token is for another nonce$/],
    ["whose GPU result is signed by a key NVIDIA does not publish", { nvidiaKey: forger.privateKey }, /^gpu: NVIDIA's token is not signed by a key NVIDIA publishes$/],
    ["whose GPU result names an algorithm other than ES384", { alg: "none" }, /^gpu: NVIDIA's token is not signed by a key NVIDIA publishes$/],
    ["whose GPU result is signed by an RSA key in NVIDIA's key set", { nvidiaKey: rsa.privateKey, keySet: { kid: "rsa-1", keys: [{ ...rsa.publicKey.export({ format: "jwk" }), kid: "rsa-1" }] } }, /^gpu: NVIDIA's token is not signed by a key NVIDIA publishes$/],
    ["whose GPU result is signed by a P-256 key in NVIDIA's key set", { nvidiaKey: p256.privateKey, keySet: { kid: "p256-1", keys: [{ ...p256.publicKey.export({ format: "jwk" }), kid: "p256-1" }] } }, /^gpu: NVIDIA's token is not signed by a key NVIDIA publishes$/],
    ["whose GPU result names a key NVIDIA's set holds in a form no key has", { keySet: { kid: "broken-1", keys: [{ kty: "EC", crv: "P-384", x: "AA", y: "AA", kid: "broken-1" }] } }, /^gpu: NVIDIA's token is not signed by a key NVIDIA publishes$/],
    ["whose GPU result was issued by another than NVIDIA's attestation service", { nvidia: (claims) => (claims.iss = "https://nras.attestation.example.com") }, /^gpu: NVIDIA's token has expired or was not issued by its attestation service$/],
    ["whose GPU result has expired", { nvidia: (claims) => (claims.exp = NOON / 1000 - 1) }, /^gpu: NVIDIA's token has expired or was not issued by its attestation service$/],
    ["with a GPU NVIDIA's result leaves out", { nvidia: (_claims, devices) => void devices.pop() }, /^gpu: NVIDIA's token covers 1 GPU, the evidence names 2$/],
    ["with a GPU more in NVIDIA's result than in the evidence", { nvidia: (_claims, devices) => void devices.push({ ...devices[0]! }) }, /^gpu: NVIDIA's token covers 3 GPUs, the evidence names 2$/],
    ["with a GPU's result swapped for another's", { tokens: (devices) => (devices["GPU-0"] = devices["GPU-1"]!) }, /^gpu: GPU-0's result is not the one NVIDIA signed$/],
    ["with a GPU whose result is not the digest NVIDIA signed", { digests: (submods) => (submods["GPU-0"]![1][1] = "00".repeat(32)) }, /^gpu: GPU-0's result is not the one NVIDIA signed$/],
    ["with a GPU whose result NVIDIA digested with another algorithm", { digests: (submods) => (submods["GPU-1"]![1][0] = "SHA-384") }, /^gpu: GPU-1's result is not the one NVIDIA signed$/],
    ["with a GPU whose measurements NVIDIA does not match", { nvidia: (_claims, devices) => (devices[1]!.measres = "fail") }, /^gpu: GPU-1 did not pass: measurements fail/],
    ["with a GPU in debug mode", { nvidia: (_claims, devices) => (devices[0]!.dbgstat = "enabled") }, /^gpu: GPU-0 did not pass: .*debug enabled$/],
    ["with a GPU whose secure boot is off", { nvidia: (_claims, devices) => (devices[0]!.secboot = false) }, /^gpu: GPU-0 did not pass: .*secure boot false/],
    ["with a GPU whose report answers another nonce", { nvidia: (_claims, devices) => (devices[1]!["x-nvidia-gpu-attestation-report-nonce-match"] = false) }, /^gpu: GPU-1 did not pass: .*nonce match false/],
    ["whose NVIDIA reply is not the list NVIDIA documents", { nvidiaReply: { "GPU-0": "not a token" } }, /^gpu: NVIDIA's reply holds no token$/],
  ];
  it.each(failing)("fail for an instance %s", async (_name, bend, failed, e2eKey) => {
    const { checked } = await run(["inst-a"], bend, e2eKey);
    expect(checked.passed).toBe(false);
    expect(checked.record.verdict.verified).toBe(false);
    expect(checked.checks.filter((one) => !one.passed).map(({ id, detail }) => `${id}: ${detail}`)).toEqual([expect.stringMatching(failed)]);
  });

  it("fail measurements against a given list that holds no match, and say the list was the one given", async () => {
    const chutes = world(["inst-a"]);
    const { e2eKey } = chutes.state.instances.get("inst-a")!;
    for (const measurements of [[], [OLDER]]) {
      const checked = await examine({ auth: KEY, instance: "inst-a", e2eKey, measurements, fetch: chutes.fetch }, { quote: chutes.quote, now: chutes.now });
      expect(checked.checks.find(({ id }) => id === "measurements")).toEqual({ id: "measurements", passed: false, detail: "MRTD and RTMRs match none of the measurements given" });
    }
  });

  it("return a result frozen all the way down, the record included", async () => {
    const { checked } = await run(["inst-a"]);
    const parts = [checked, checked.checks, checked.checks[0], checked.record, checked.record.verdict, checked.record.verdict.checks, checked.record.tcb, checked.record.tcb!.advisories, checked.record.measurement, checked.record.gpuEvidence, checked.record.nvidia];
    for (const part of parts) expect(Object.isFrozen(part)).toBe(true);
    expect(() => ((checked.checks[0] as { passed: boolean }).passed = false)).toThrow(TypeError);
    expect(() => ((checked.record as { e2eKey: string }).e2eKey = "another key")).toThrow(TypeError);
    expect(() => (checked.record.tcb!.advisories as string[]).push("INTEL-SA-00000")).toThrow(TypeError);
  });

  it("fail when NVIDIA refuses the GPU evidence, and throw when NVIDIA times out, is busy or fails", async () => {
    const chutes = world(["inst-a"]);
    const { e2eKey } = chutes.state.instances.get("inst-a")!;
    const asked = () => examine({ auth: KEY, instance: "inst-a", e2eKey, fetch: chutes.fetch }, { quote: chutes.quote, now: chutes.now });
    const nvidia = (status: number) => (chutes.state.override = (input) => (input.endsWith("/v3/attest/gpu") ? Response.json({ detail: "evidence does not parse" }, { status }) : undefined));
    nvidia(400);
    const checked = await asked();
    expect(checked.passed).toBe(false);
    expect(checked.checks.at(-1)).toEqual({ id: "gpu", passed: false, detail: "NVIDIA answered 400 for the GPU evidence: evidence does not parse" });
    for (const status of [408, 429, 500, 503]) {
      nvidia(status);
      await expect(asked(), String(status)).rejects.toThrow(`NVIDIA answered ${status} for the GPU attestation: try again later.`);
    }
  });

  it("ask NVIDIA nothing about evidence that failed an earlier check", async () => {
    const { chutes, checked } = await run(["inst-a"], { quote: (quote) => (quote.debug = true) });
    expect(outcome(checked.checks)).toEqual(ALL.slice(0, 6).map(([id]) => [id, id !== "debug"]));
    expect(chutes.state.nvidiaAsked).toBe(0);
    expect(checked.record).not.toHaveProperty("nvidia");
  });

  it("throw when a check cannot be made, and cancel reply bodies they do not read", async () => {
    const chutes = world(["inst-a"]);
    const { e2eKey } = chutes.state.instances.get("inst-a")!;
    const asked = (id = "inst-a") => examine({ auth: KEY, instance: id, e2eKey, fetch: chutes.fetch }, { quote: chutes.quote, now: chutes.now });
    chutes.state.down.measurements = true;
    await expect(asked()).rejects.toThrow("Chutes answered 503 for the measurements.");
    expect(chutes.state.cancelled).toBe(1);
    chutes.state.down.measurements = false;
    chutes.state.down.evidence = true;
    await expect(asked()).rejects.toThrow("Chutes answered 503 for the evidence of instance inst-a: down.");
    await expect(asked("inst-gone")).rejects.toThrow("Chutes answered 404 for the evidence of instance inst-gone: Instance not found.");
    chutes.state.down.evidence = false;
    chutes.state.override = (input) => (input.includes("/evidence?") ? Promise.reject(new TypeError("fetch failed")) : undefined);
    const thrown = (await asked().catch((error: unknown) => error)) as Error;
    expect(thrown.message).toBe("Chutes did not answer the request for the evidence of instance inst-a: fetch failed.");
    expect(thrown.cause).toBeInstanceOf(TypeError);
  });

  it("throw naming the service when a reply is not JSON or holds no object, and skip measurement entries that are not objects", async () => {
    // NVIDIA's token names a key id no earlier test used, so its key set is read again whatever the process holds.
    const chutes = world(["inst-a"], { keySet: { kid: "unseen-1", keys: [] } });
    const { e2eKey } = chutes.state.instances.get("inst-a")!;
    const asked = () => examine({ auth: KEY, instance: "inst-a", e2eKey, fetch: chutes.fetch }, { quote: chutes.quote, now: chutes.now });
    const replies: [string, string, string][] = [
      ["/evidence?", "<html>bad gateway</html>", "Chutes' reply for the evidence of instance inst-a is not JSON."],
      ["/evidence?", "null", "Chutes' reply for the evidence of instance inst-a holds no JSON object."],
      ["/servers/tdx/measurements", "<html>", "Chutes' reply for the measurements is not JSON."],
      ["/.well-known/jwks.json", JSON.stringify({ keys: null }), "NVIDIA sent a key set that holds no list of keys."],
      ["/v3/attest/gpu", "not json", "NVIDIA's reply for the GPU attestation is not JSON."],
    ];
    for (const [path, body, message] of replies) {
      chutes.state.override = (input) => (input.includes(path) ? new Response(body) : undefined);
      const thrown = await asked().catch((error: unknown) => error as Error);
      expect(thrown, path).toBeInstanceOf(Error);
      expect((thrown as Error).message).toBe(message);
    }
    chutes.state.bend.keySet = undefined;
    chutes.state.override = (input) => (input.endsWith("/servers/tdx/measurements") ? Response.json([null, 7, MEASUREMENT]) : undefined);
    expect((await asked()).passed).toBe(true);
  });

  it("ignore a nonce, quote verifier or clock passed to checkInstance", async () => {
    const chutes = world(["inst-a"]);
    const { e2eKey } = chutes.state.instances.get("inst-a")!;
    const kept = JSON.parse(readFileSync(new URL("./fixtures/quote.json", import.meta.url), "utf8")) as { collateral: Collateral };
    const seams = { nonce: "11".repeat(32), quote: chutes.quote, now: chutes.now };
    const checked = await checkInstance({ auth: KEY, instance: "inst-a", e2eKey, collateral: kept.collateral, fetch: chutes.fetch, ...seams } as Parameters<typeof checkInstance>[0]);
    expect(chutes.state.evidence[0]!.nonce).not.toBe(seams.nonce);
    expect(checked.passed).toBe(false);
    expect(checked.checks.map(({ id }) => id)).toEqual(["quote"]);
    expect(checked.at).toBeGreaterThan(NOON + 86_400_000);
  });

  it("refuse a malformed instance id, key or nonce before any request", async () => {
    const chutes = world(["inst-a"]);
    const { e2eKey } = chutes.state.instances.get("inst-a")!;
    const options = { auth: KEY, instance: "inst-a", e2eKey, fetch: chutes.fetch };
    const seams = { quote: chutes.quote, now: chutes.now };
    for (const change of [{ instance: "../users/me" }, { instance: "inst a" }, { e2eKey: Buffer.alloc(1184, 0xff).toString("base64") }]) await expect(examine({ ...options, ...change }, seams), JSON.stringify(change).slice(0, 40)).rejects.toThrow(TypeError);
    for (const nonce of ["00", "AB".repeat(32)]) await expect(examine(options, { ...seams, nonce })).rejects.toThrow(TypeError);
    expect(chutes.state.evidence).toEqual([]);
  });

  it("refuse an API key that would put a line break in a header, without repeating it", async () => {
    const chutes = world(["inst-a"]);
    const { e2eKey } = chutes.state.instances.get("inst-a")!;
    const refused = examine({ auth: { key: "cpk-secret\n" }, instance: "inst-a", e2eKey, fetch: chutes.fetch }, { quote: chutes.quote, now: chutes.now });
    await expect(refused).rejects.toThrow(new TypeError("The API key in auth.key holds a space, a line break or a character outside printable ASCII: trim it."));
    expect(chutes.state.evidence).toEqual([]);
  });
});

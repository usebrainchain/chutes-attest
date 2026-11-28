// The checks an instance's evidence has to pass before a request is sealed to its key.
import { createHash, createPublicKey, randomBytes, verify as verifySignature, X509Certificate, type JsonWebKey } from "node:crypto";
import { isDeepStrictEqual } from "node:util";

import { getCollateral, getCollateralFromPcs, PHALA_PCCS_URL, Quote as DcapQuote, verify as dcapVerify, type Collateral } from "@phala/dcap-qvl";

import { authorize, checkAuth, recheck, type Auth } from "./auth.js";
import { ask, ID, json, read, reason, refusal, said } from "./http.js";
import { isE2eKey } from "./seal.js";

export const CHUTES_API = "https://api.chutes.ai";
export const NVIDIA_ATTESTATION = "https://nras.attestation.nvidia.com";
// Evidence has taken from 3 to 31 seconds to arrive.
const EVIDENCE_MS = 60_000;
const READ_MS = 30_000;

export interface Check {
  id: "quote" | "tcb" | "debug" | "measurements" | "binding" | "sender" | "gpu";
  passed: boolean;
  detail: string;
}

/** The fields of a verified TDX quote that the checks read. */
export interface Quote {
  status: string;
  advisories: string[];
  debug: boolean;
  mrtd: string;
  rtmrs: string[];
  reportData: Buffer;
}

/** One entry of the measurements Chutes publishes at `https://api.chutes.ai/servers/tdx/measurements`. */
export interface Measurement {
  version?: unknown;
  name?: unknown;
  mrtd?: unknown;
  rtmr0?: unknown;
  rtmr1?: unknown;
  rtmr2?: unknown;
  rtmr3?: unknown;
}

/** The evidence an instance was checked against, as Chutes and NVIDIA sent it, and the verdict. It holds none of the caller's credentials. */
export interface EvidenceRecord {
  instance: string;
  nonce: string;
  e2eKey: string;
  /** The TDX quote in base64, as Chutes sent it. */
  quote: string;
  gpuEvidence: unknown;
  certificate: unknown;
  signature: unknown;
  attestedBody: unknown;
  /** NVIDIA's reply. Absent when an earlier check failed and NVIDIA was not asked. */
  nvidia?: unknown;
  measurement?: { name: unknown; version: unknown };
  tcb?: { status: string; advisories: string[] };
  verdict: { verified: boolean; checks: Check[] };
  fetchedAt: string;
}

/**
 * An instance put through the checks in order, as `checkInstance` returns it, frozen. `call` takes only an object
 * `checkInstance` returned, and reads what was checked from its own record of it, so a copy or an edited one is refused.
 */
export interface Checked {
  readonly instance: string;
  /** The key the instance was checked under: the one its answers are sealed to. */
  readonly e2eKey: string;
  readonly passed: boolean;
  /** The checks made, in order. A failed quote ends them, and any other failure leaves NVIDIA unasked, so there are 1, 6 or 7. */
  readonly checks: readonly Check[];
  readonly record: EvidenceRecord;
  /** When the evidence was requested, in milliseconds since the epoch. */
  readonly at: number;
}

export interface CheckOptions {
  auth: Auth;
  instance: string;
  /** The instance's `e2eKey` from `listInstances`. */
  e2eKey: string;
  /** Chutes' published measurements. Fetched when left out. */
  measurements?: Measurement[];
  /** Intel's collateral for the quote. Fetched from Intel's service, or Phala's cache of it, when left out. */
  collateral?: Collateral;
  /** Carries the requests to Chutes and NVIDIA. Intel's collateral is fetched with the global fetch. */
  fetch?: typeof fetch;
}

/** What the tests put in place of the parts that make a check fresh: a pinned nonce, a stand-in for Intel's verification, a clock. */
export interface Seams {
  nonce?: string;
  quote?: (quote: Buffer) => Promise<Quote | string>;
  now?: () => number;
}

// What each result of `checkInstance` was checked on, so `call` relies on nothing a caller can change.
const issued = new WeakMap<object, { instance: string; e2eKey: string; passed: boolean; at: number }>();

/** What `checkInstance` checked when it returned `checked`, or undefined for any object it did not return. */
export const checkOf = (checked: unknown): { instance: string; e2eKey: string; passed: boolean; at: number } | undefined => (typeof checked === "object" && checked !== null ? issued.get(checked) : undefined);

const sha256 = (data: string | Uint8Array): Buffer => createHash("sha256").update(data).digest();

// A result is frozen all the way down, so the record a caller keeps reads as it was checked. A value is frozen before
// what it holds, so a value met twice is passed over the second time.
function frozen<T>(value: T): T {
  if (typeof value !== "object" || value === null || Object.isFrozen(value)) return value;
  Object.freeze(value);
  for (const inner of Object.values(value)) frozen(inner);
  return value;
}

/**
 * Verifies a TDX quote to Intel's root. Returns its fields, or a string saying why it does not verify (expired
 * collateral included). Throws when the collateral cannot be fetched, which says nothing about the quote. Fetches the
 * collateral unless it is passed.
 */
export async function verifyQuote(quote: Uint8Array, { collateral, now = Date.now }: { collateral?: Collateral; now?: () => number } = {}): Promise<Quote | string> {
  if (!(quote instanceof Uint8Array)) throw new TypeError('The quote must be bytes, not a string: Chutes sends it in base64, so pass Buffer.from(text, "base64").');
  // No collateral helps a quote that does not parse, so nothing is fetched for one.
  try {
    DcapQuote.parse(quote);
  } catch (error) {
    return `the quote does not parse as a TDX quote (${reason(error)}); Chutes sends it in base64`;
  }
  // Intel signs the collateral whoever serves it, so Phala's cache of it stands in when Intel's own service does not answer.
  collateral ??= await getCollateralFromPcs(quote).catch((intel: unknown) =>
    getCollateral(PHALA_PCCS_URL, quote).catch((phala: unknown) => {
      throw new AggregateError([intel, phala], "Intel's service and Phala's cache both failed to send the collateral for the quote: error.errors holds each reason.");
    }),
  );
  let verified: ReturnType<typeof dcapVerify>;
  try {
    verified = dcapVerify(quote, collateral, Math.floor(now() / 1000));
  } catch (error) {
    return reason(error);
  }
  const td = verified.report.asTd10();
  if (!td) return `the quote is ${verified.report.type}, not a TDX report`;
  const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex").toUpperCase();
  return { status: verified.status, advisories: verified.advisory_ids, debug: (td.tdAttributes[0]! & 1) === 1, mrtd: hex(td.mrTd), rtmrs: [td.rtMr0, td.rtMr1, td.rtMr2, td.rtMr3].map(hex), reportData: Buffer.from(td.reportData) };
}

function jwt(token: string): { signed: Buffer; head: Record<string, unknown>; claims: Record<string, unknown>; signature: Buffer } {
  const [head, claims, signature] = token.split(".");
  const part = (text: string): Record<string, unknown> => JSON.parse(Buffer.from(text, "base64url").toString("utf8")) as Record<string, unknown>;
  return { signed: Buffer.from(`${head}.${claims}`), head: part(head!), claims: part(claims!), signature: Buffer.from(signature!, "base64url") };
}

/** Why the evidence was not sent by the key the quote covers, or null when it was: the proxy inside the enclave signs the quote and the GPU evidence it hands out. */
function unsigned(evidence: Record<string, unknown>, nonce: string, reportData: Buffer): string | null {
  const { certificate, signature, attested_body: attested } = evidence;
  if (typeof certificate !== "string" || typeof signature !== "string" || typeof attested !== "string") return "the evidence came without a signature";
  const key = new X509Certificate(Buffer.from(certificate, "base64")).publicKey;
  if (!sha256(key.export({ type: "spki", format: "der" })).equals(reportData.subarray(32))) return "the quote's report data does not hold the hash of the certificate's key";
  const body = Buffer.from(attested, "base64");
  if (!verifySignature("sha256", body, key, Buffer.from(signature, "base64"))) return "the signature does not verify under the certificate's key";
  const signed = JSON.parse(body.toString("utf8")) as { nonce?: unknown; evidence?: { quote?: unknown; tdx_quote?: unknown; nvtrust_evidence?: unknown } };
  // The proxy names the quote `tdx_quote` up to VM version 1.4 and `quote` from 1.5.
  if (signed.nonce !== nonce || (signed.evidence?.quote ?? signed.evidence?.tdx_quote) !== evidence.quote) return "the signed body is for another nonce or quote";
  if (typeof signed.evidence?.nvtrust_evidence !== "string" || !isDeepStrictEqual(JSON.parse(signed.evidence.nvtrust_evidence), evidence.gpu_evidence)) return "the signed body holds different GPU evidence";
  return null;
}

// NVIDIA renews its signing keys several times a day, so a key id not seen before means the set is read again. The set
// is kept for the process.
const nvidiaKeys = new Map<string, JsonWebKey>();
async function nvidiaKey(get: typeof fetch, kid: unknown): Promise<JsonWebKey | undefined> {
  if (typeof kid !== "string") return undefined;
  if (!nvidiaKeys.has(kid)) {
    const { keys } = await read<{ keys?: unknown }>(get, `${NVIDIA_ATTESTATION}/.well-known/jwks.json`, {}, { service: "NVIDIA", resource: "its key set" }, READ_MS);
    if (!Array.isArray(keys)) throw new Error("NVIDIA sent a key set that holds no list of keys.");
    nvidiaKeys.clear();
    for (const jwk of keys as (JsonWebKey & { kid?: unknown })[]) if (typeof jwk === "object" && jwk !== null && typeof jwk.kid === "string") nvidiaKeys.set(jwk.kid, jwk);
  }
  return nvidiaKeys.get(kid);
}

/**
 * NVIDIA's verdict on the GPU evidence. Its attestation service checks each GPU's report against NVIDIA's reference
 * values and signs the result for the nonce; what is checked here is that signature, the nonce and every GPU's result.
 */
async function gpu(get: typeof fetch, evidence: unknown, nonce: string, now: number): Promise<Check & { tokens?: unknown }> {
  const refused = (detail: string): Check => ({ id: "gpu", passed: false, detail });
  const isGpu = (entry: unknown): entry is { certificate: string; evidence: string; arch: string } => {
    const { certificate, evidence: report, arch } = (entry ?? {}) as Record<string, unknown>;
    return typeof certificate === "string" && typeof report === "string" && typeof arch === "string";
  };
  if (!Array.isArray(evidence) || evidence.length === 0 || !evidence.every(isGpu)) return refused("the evidence names no GPU");
  const body = JSON.stringify({ nonce, arch: evidence[0]!.arch, evidence_list: evidence.map(({ evidence: report, certificate }) => ({ evidence: report, certificate })), claims_version: "3.0" });
  const asked = { service: "NVIDIA", resource: "the GPU attestation" };
  const response = await ask(get, `${NVIDIA_ATTESTATION}/v3/attest/gpu`, { method: "POST", headers: { "content-type": "application/json" }, body, signal: AbortSignal.timeout(READ_MS) }, asked);
  // NVIDIA refusing the evidence the enclave signed is about the instance. A timeout, a rate limit or a failure of
  // NVIDIA's own is not, and is thrown.
  if (response.status >= 400 && response.status < 500 && response.status !== 408 && response.status !== 429) return refused(`NVIDIA answered ${response.status} for the GPU evidence${said(await response.text().catch(() => ""))}`);
  if (!response.ok) {
    await response.body?.cancel().catch(() => undefined);
    throw new Error(`NVIDIA answered ${response.status} for the GPU attestation: try again later.`);
  }
  const tokens = await json<[[string, string], Record<string, string>]>(response, asked);
  let overall: ReturnType<typeof jwt>;
  try {
    overall = jwt(tokens[0][1]);
  } catch {
    return refused("NVIDIA's reply holds no token");
  }
  const jwk = overall.head.alg === "ES384" ? await nvidiaKey(get, overall.head.kid) : undefined;
  // ES384 is ECDSA on P-384, so a key of any other type or curve is not used, whatever the key set holds.
  const signedByNvidia = (): boolean => {
    try {
      return jwk?.kty === "EC" && jwk.crv === "P-384" && verifySignature("sha384", overall.signed, { key: createPublicKey({ key: jwk, format: "jwk" }), dsaEncoding: "ieee-p1363" }, overall.signature);
    } catch {
      return false;
    }
  };
  if (!signedByNvidia()) return refused("NVIDIA's token is not signed by a key NVIDIA publishes");
  const { iss, exp, eat_nonce: answered, submods } = overall.claims;
  if (iss !== NVIDIA_ATTESTATION || typeof exp !== "number" || exp * 1000 < now) return refused("NVIDIA's token has expired or was not issued by its attestation service");
  if (overall.claims["x-nvidia-overall-att-result"] !== true) return refused("NVIDIA did not pass the evidence");
  if (answered !== nonce) return refused("NVIDIA's token is for another nonce");
  const names = Object.keys((submods ?? {}) as object);
  if (names.length !== evidence.length) return refused(`NVIDIA's token covers ${names.length} GPU${names.length === 1 ? "" : "s"}, the evidence names ${evidence.length}`);
  try {
    for (const name of names) {
      const [kind, [algorithm, digest]] = (submods as Record<string, [string, [string, string]]>)[name]!;
      const token = tokens[1][name]!;
      if (kind !== "DIGEST" || algorithm !== "SHA-256" || sha256(token).toString("hex") !== digest) return refused(`${name}'s result is not the one NVIDIA signed`);
      const { measres, secboot, dbgstat, "x-nvidia-gpu-attestation-report-nonce-match": matched } = jwt(token).claims;
      if (measres !== "success" || matched !== true || secboot !== true || dbgstat !== "disabled") return refused(`${name} did not pass: measurements ${String(measres)}, nonce match ${String(matched)}, secure boot ${String(secboot)}, debug ${String(dbgstat)}`);
    }
  } catch {
    return refused("NVIDIA's reply is not in its documented format");
  }
  return { id: "gpu", passed: true, detail: `NVIDIA passed ${names.length} ${evidence[0]!.arch} GPU${names.length === 1 ? "" : "s"}`, tokens };
}

/**
 * An instance's evidence, fetched with a fresh nonce, put through the checks in order. Throws when a check could not be
 * made (Chutes, Intel or NVIDIA did not answer), which says nothing about the instance.
 */
export function checkInstance({ auth, instance, e2eKey, measurements, collateral, fetch }: CheckOptions): Promise<Checked> {
  return examine({ auth, instance, e2eKey, measurements, collateral, fetch });
}

/** `checkInstance` with the seams the tests set. */
export async function examine({ auth, instance, e2eKey, measurements, collateral, fetch: get = fetch }: CheckOptions, { nonce = randomBytes(32).toString("hex"), now = Date.now, quote: verified = (bytes) => verifyQuote(bytes, { collateral, now }) }: Seams = {}): Promise<Checked> {
  checkAuth(auth);
  if (!ID.test(instance)) throw new TypeError(`The instance id "${instance}" is not valid: Chutes ids are letters, digits, _ and -, at most 64 of them.`);
  if (!isE2eKey(e2eKey)) throw new TypeError("The instance's key is not an ML-KEM-768 key in base64: pass the e2eKey listInstances gave for it.");
  if (!/^[0-9a-f]{64}$/.test(nonce)) throw new TypeError("The nonce must be 32 bytes in lowercase hex.");
  const given = measurements !== undefined;
  measurements ??= await read<Measurement[]>(get, `${CHUTES_API}/servers/tdx/measurements`, {}, { service: "Chutes", resource: "the measurements" }, READ_MS);
  if (!Array.isArray(measurements)) throw new Error("Chutes' reply for the measurements is not a list.");
  const at = now();
  const url = `${CHUTES_API}/instances/${instance}/evidence?nonce=${nonce}`;
  const asked = { service: "Chutes", resource: `the evidence of instance ${instance}` };
  const response = await ask(get, url, { headers: authorize(auth, "GET", url), signal: AbortSignal.timeout(EVIDENCE_MS) }, asked);
  if (!response.ok) throw new Error(await refusal(response, asked, response.status === 401 ? recheck(auth) : undefined));
  const evidence = await json<Record<string, unknown>>(response, asked);
  const { quote: sent } = evidence;
  if (typeof sent !== "string") throw new Error(`Chutes sent the evidence of instance ${instance} without a quote.`);

  const done = (checks: Check[], more: Partial<EvidenceRecord> = {}): Checked => {
    const passed = checks.length === 7 && checks.every((check) => check.passed);
    const { gpu_evidence: gpuEvidence, certificate, signature, attested_body: attestedBody } = evidence;
    const record: EvidenceRecord = { instance, nonce, e2eKey, quote: sent, gpuEvidence, certificate, signature, attestedBody, ...more, verdict: { verified: passed, checks }, fetchedAt: new Date(at).toISOString() };
    const checked: Checked = frozen({ instance, e2eKey, passed, checks, record, at });
    issued.set(checked, { instance, e2eKey, passed, at });
    return checked;
  };
  const report = await verified(Buffer.from(sent, "base64"));
  if (typeof report === "string") return done([{ id: "quote", passed: false, detail: report }]);

  const { status, advisories, mrtd, rtmrs, reportData } = report;
  const same = (published: unknown, measured: string): boolean => typeof published === "string" && published.toUpperCase() === measured;
  // Entries that are not objects are skipped.
  const measurement = measurements.find((entry) => typeof entry === "object" && entry !== null && same(entry.mrtd, mrtd) && rtmrs.every((rtmr, i) => same(entry[`rtmr${i}` as "rtmr0"], rtmr)));
  // The instance hashes the nonce and its key as the texts they travel as: hex and base64.
  const bound = sha256(nonce + e2eKey);
  const binds = reportData.subarray(0, 32).equals(bound);
  let sender: string | null;
  try {
    sender = unsigned(evidence, nonce, reportData);
  } catch (error) {
    sender = reason(error);
  }
  const checks: Check[] = [
    { id: "quote", passed: true, detail: "signed to Intel's root" },
    { id: "tcb", passed: status === "UpToDate" && advisories.length === 0, detail: `${status}${advisories.length > 0 ? `, advisories ${advisories.join(", ")}` : ""}` },
    { id: "debug", passed: !report.debug, detail: report.debug ? "the enclave runs in debug mode" : "off" },
    { id: "measurements", passed: Boolean(measurement), detail: measurement ? `${String(measurement.name)}, version ${String(measurement.version)}` : `MRTD and RTMRs match none of the measurements ${given ? "given" : "Chutes publishes"}` },
    binds
      ? { id: "binding", passed: true, detail: "report data matches the hash of the nonce and the instance's key" }
      : { id: "binding", passed: false, detail: `the quote's report data begins ${reportData.subarray(0, 4).toString("hex")}, but the hash of the nonce and this key begins ${bound.subarray(0, 4).toString("hex")}: the key may belong to another instance` },
    { id: "sender", passed: sender === null, detail: sender ?? "signed by the key named in the quote's report data" },
  ];
  const more = { tcb: { status, advisories }, ...(measurement ? { measurement: { name: measurement.name, version: measurement.version } } : {}) };
  // NVIDIA is asked only about evidence the enclave's key signed.
  if (!checks.every((check) => check.passed)) return done(checks, more);
  const { tokens, ...verdict } = await gpu(get, evidence.gpu_evidence, bound.toString("hex"), now());
  return done([...checks, verdict], { ...more, ...(tokens === undefined ? {} : { nvidia: tokens }) });
}

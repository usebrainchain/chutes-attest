// Calls to a checked instance over Chutes' end-to-end encrypted route. Chutes' standard route does not say which machine
// answered; this one does, since only the instance holding the key a request is sealed to can open it, and only the
// holder of the one-time key inside the request can open the answer.
import { CHUTES_API, checkOf, type Checked } from "./attest.js";
import { authorize, checkAuth, recheck, type Auth } from "./auth.js";
import { ask, clause, ID, json, read, reason, refusal, refusalOf, type Asked } from "./http.js";
import { isE2eKey, open, seal } from "./seal.js";

export const CHUTES_MODELS = "https://llm.chutes.ai/v1/models";
// The chute each instance was last listed for, so a call to one under another chute is told so before it is sent.
// Instance ids come and go, so only the latest are kept.
const listedFor = new Map<string, string>();
const LISTED_KEPT = 4096;
const invalidId = (what: string, id: string): string => `The ${what} id "${id}" is not valid: Chutes ids are letters, digits, _ and -, at most 64 of them.`;
/** The error for a 402: what failed, and what funds the account. */
const unfunded = (auth: Auth, asked: Asked): Error => new Error(`Chutes answered 402 for ${asked.resource}: the account has no balance. ${"key" in auth ? "Fund the Chutes account the API key belongs to." : "Spend gamma at Chutes' service hotkey from this hotkey."}`);
const isPlain = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && [Object.prototype, null].includes(Object.getPrototypeOf(value));
const READ_MS = 30_000;
const LISTING_MS = 15_000;
const CALL_MS = 120_000;
// Chutes' nonces last a minute from their issue. One is spent when the call reaches Chutes, so it is not used in the
// last seconds of its minute.
const NONCE_LIFE_S = 60;
const NONCE_MARGIN_MS = 10_000;
// A check is good for an hour: Chutes moves and restarts instances.
// Chutes names a few instances at random in each listing, so one that leaves out the checked instance is asked for
// again, three in all for a call: Chutes allows ten listings a minute.
const LISTINGS_PER_CALL = 3;
const CHECK_LIFE_MS = 3_600_000;

export interface Listing {
  /** The chute the instances serve. A call for another chute does not take this listing. */
  chute: string;
  /** The instances Chutes listed with a well-formed key, each with the single-use nonces it issued for calls to it. */
  instances: { instance: string; e2eKey: string; nonces: string[] }[];
  /** When the nonces stop being used, in milliseconds since the epoch: ten seconds before the earlier of Chutes' two expiry times. */
  until: number;
}

export interface ChuteOptions {
  fetch?: typeof fetch;
}

/** The chute that serves a model on Chutes' public model list. Throws when Chutes does not list the model or does not serve it from an enclave. */
export async function chuteOf(model: string, { fetch: get = fetch }: ChuteOptions = {}): Promise<string> {
  const { data } = await read<{ data?: { id?: unknown; chute_id?: unknown; confidential_compute?: unknown }[] }>(get, CHUTES_MODELS, {}, { service: "Chutes", resource: "the model list" }, READ_MS);
  const entry = Array.isArray(data) ? data.find((listed) => listed?.id === model) : undefined;
  if (!entry) throw new Error(`Chutes' model list does not include ${model}: check the id, which is case-sensitive.`);
  if (entry.confidential_compute !== true) throw new Error(`Chutes does not serve ${model} from an enclave, so it cannot be checked.`);
  if (typeof entry.chute_id !== "string" || !ID.test(entry.chute_id)) throw new Error(`Chutes' model list gives no valid chute id for ${model}.`);
  return entry.chute_id;
}

export interface ListOptions {
  auth: Auth;
  chute: string;
  fetch?: typeof fetch;
  now?: () => number;
}

/** The instances Chutes says serve the chute, a few picked at random, each with its key and the nonces for calls to it. */
export async function listInstances({ auth, chute, fetch: get = fetch, now = Date.now }: ListOptions): Promise<Listing> {
  checkAuth(auth);
  if (!ID.test(chute)) throw new TypeError(invalidId("chute", chute));
  const url = `${CHUTES_API}/e2e/instances/${chute}`;
  const asked = { service: "Chutes", resource: "the instance listing" };
  // A nonce's minute runs from when Chutes issued it, which is before the listing arrives.
  const sent = now();
  const response = await ask(get, url, { headers: authorize(auth, "GET", url), signal: AbortSignal.timeout(LISTING_MS) }, asked);
  if (response.status === 402) {
    await response.body?.cancel().catch(() => undefined);
    throw unfunded(auth, asked);
  }
  if (!response.ok) throw new Error(await refusal(response, asked, response.status === 401 ? recheck(auth) : undefined));
  const { instances, nonce_expires_in: lasts, nonce_expires_at: lapses } = await json<{ instances?: unknown; nonce_expires_in?: unknown; nonce_expires_at?: unknown }>(response, asked);
  // Chutes says how long the nonces last and, by its own clock, when they expire: they are used until the earlier.
  const until = Math.min(sent + Math.min(typeof lasts === "number" ? lasts : NONCE_LIFE_S, NONCE_LIFE_S) * 1000, typeof lapses === "number" ? lapses * 1000 : Infinity) - NONCE_MARGIN_MS;
  // Instances without a valid key are skipped, and so are malformed nonces.
  const listed = (Array.isArray(instances) ? (instances as unknown[]) : []).flatMap((entry) => {
    const { instance_id: instance, e2e_pubkey: e2eKey, nonces } = (typeof entry === "object" && entry !== null ? entry : {}) as { instance_id?: unknown; e2e_pubkey?: unknown; nonces?: unknown };
    return typeof instance === "string" && ID.test(instance) && isE2eKey(e2eKey) && Array.isArray(nonces) ? [{ instance, e2eKey, nonces: nonces.filter((nonce): nonce is string => typeof nonce === "string" && ID.test(nonce)) }] : [];
  });
  for (const { instance } of listed) {
    listedFor.delete(instance);
    listedFor.set(instance, chute);
  }
  while (listedFor.size > LISTED_KEPT) listedFor.delete(listedFor.keys().next().value!);
  return { chute, instances: listed, until };
}

/**
 * Why a call was refused. An instance's own refusal is not opened: Chutes re-encrypts the request on its own channel to
 * the instance and forwards the instance's refusal still sealed for that channel, so no reply key opens it; the message
 * says so and leaves the ciphertext out. Chutes' own refusals are plain text.
 */
async function refused(response: Response, instance: string, auth: Auth): Promise<string> {
  const text = await response.text().catch(() => "");
  let detail: unknown;
  try {
    ({ detail } = JSON.parse(text) as { detail?: unknown });
  } catch {
    // Not JSON: a proxy's page, which refusalOf shortens.
  }
  if (typeof detail === "string" && /^[A-Za-z0-9+/=_-]{64,}$/.test(detail)) return `Instance ${instance} refused the request (${response.status}) with a reason encrypted for Chutes, which cannot be read here. Check the request body.`;
  return refusalOf(response.status, text, { service: "Chutes", resource: `the call to instance ${instance}` }, response.status === 401 ? recheck(auth) : undefined);
}

export interface CallOptions {
  auth: Auth;
  chute: string;
  /** The object `checkInstance` returned. One that did not pass, was checked more than an hour ago, or did not come from `checkInstance` is not called. */
  checked: Checked;
  /** The request, as OpenAI's chat completions take it, with the model's id on Chutes. The answer comes whole: `stream` is refused. */
  body: object;
  /** The listing the instance was checked from. Its nonces are spent; when none is left for the instance, a new listing is fetched and written into this object. */
  listing?: Listing;
  /** How long the call may take. Two minutes unless it is given. */
  timeoutMs?: number;
  fetch?: typeof fetch;
}

/**
 * Calls a checked instance and returns its decrypted answer. Chutes bills a call once its instance has answered, so an
 * answer that does not open has been paid for; a refusal before that costs nothing.
 */
export function call(options: CallOptions): Promise<Buffer> {
  return send(options, Date.now);
}

/** `call` on the tests' clock. */
export async function send({ auth, chute, checked, body, listing, timeoutMs = CALL_MS, fetch: get = fetch }: CallOptions, now: () => number): Promise<Buffer> {
  checkAuth(auth);
  // AbortSignal.timeout takes at most 2^32 - 1 milliseconds.
  if (typeof timeoutMs !== "number" || !(timeoutMs > 0 && timeoutMs <= 4_294_967_295)) throw new TypeError("The timeoutMs option must be a positive number of milliseconds, at most 4294967295.");
  const kept = checkOf(checked);
  if (!kept) throw new TypeError("The checked option is not an object checkInstance returned: pass that object, not a copy.");
  const { instance, e2eKey } = kept;
  // The instance comes from a check, which took only a valid id, so only the chute can be malformed here.
  if (!ID.test(chute)) throw new TypeError(invalidId("chute", chute));
  if (listing && listing.chute !== chute) throw new TypeError(`The listing is for chute ${String(listing.chute)}, not ${chute}: pass the listing fetched for ${chute}.`);
  const ownChute = listedFor.get(instance);
  if (ownChute && ownChute !== chute) throw new TypeError(`Instance ${instance} was listed for chute ${ownChute}, not ${chute}: call it with the chute it was listed for.`);
  if (!kept.passed) throw new Error(`Instance ${instance} did not pass its checks: see checked.checks for the ones that failed.`);
  if (now() - kept.at > CHECK_LIFE_MS) throw new Error(`Instance ${instance} was checked more than an hour ago: check it again.`);
  // A body the instance cannot use is refused here: there, it would come back as a refusal nobody can read.
  if (!isPlain(body)) throw new TypeError("The body must be a plain object, as OpenAI's chat completions take it.");
  const { messages, stream } = body;
  if (!Array.isArray(messages) || messages.length === 0 || !messages.every((message) => isPlain(message) && typeof message.role === "string")) throw new TypeError("The body's messages must list at least one message, each an object with a string role.");
  // The servers behind Chutes read "true", 1 and "yes" as true too, and a streamed answer would not open here.
  if (stream !== undefined && stream !== false) throw new TypeError("Streaming is not supported: leave stream out or set it to false.");
  const entry = (from: Listing | undefined) => (from && from.until > now() ? from.instances.find((listed) => listed.instance === instance) : undefined);
  let listed = entry(listing);
  for (let listings = 0; !listed?.nonces.length; listings += 1) {
    if (listings === LISTINGS_PER_CALL) {
      const next = listing ? "check an instance the latest listing names; the listing passed to call now holds it" : "list again, check an instance that listing names, and pass the listing to call";
      throw new Error(`Chutes did not name instance ${instance} in ${LISTINGS_PER_CALL} listings for chute ${chute}. A check stands for an hour, but Chutes names a few instances at random in each listing: ${next}.`);
    }
    const fresh = await listInstances({ auth, chute, fetch: get, now });
    // The caller's listing takes the new nonces, so the calls after this one use them too.
    if (listing) Object.assign(listing, fresh);
    if (fresh.until <= now()) throw new Error("Chutes' nonces expire before they can be used: check that this machine's clock matches Chutes'.");
    if (fresh.instances.length === 0) throw new Error(`Chutes lists no instance of chute ${chute} now: try again later.`);
    listed = fresh.instances.find((one) => one.instance === instance);
  }
  // A new key is a new enclave under the old name: what was checked is gone, and a request sealed to it would not open.
  if (listed.e2eKey !== e2eKey) throw new Error(`Chutes lists instance ${instance} under a key other than the one checked: check it again.`);
  const [token] = listed.nonces;
  if (!token) throw new Error(`Chutes issued no nonce for instance ${instance}: list again.`);
  if (!ID.test(token)) throw new TypeError("The listing holds a malformed nonce: pass the listing as listInstances returned it.");

  // A body that does not serialize, or an invalid timeout, throws before the nonce is spent.
  const sealed = seal(e2eKey, body);
  const signal = AbortSignal.timeout(timeoutMs);
  const url = `${CHUTES_API}/e2e/invoke`;
  const headers = { ...authorize(auth, "POST", url, sealed.blob), "x-chute-id": chute, "x-instance-id": instance, "x-e2e-nonce": token, "x-e2e-stream": "false", "x-e2e-path": "/v1/chat/completions", "content-type": "application/octet-stream" };
  listed.nonces.shift();
  let response: Response;
  try {
    // Buffer.concat makes the blob on an ArrayBuffer of its own, which is what fetch takes.
    response = await get(url, { method: "POST", headers, body: sealed.blob as Buffer<ArrayBuffer>, signal });
  } catch (error) {
    throw new Error(`Chutes did not answer the call to instance ${instance}: ${clause(reason(error))}. If the request reached the instance, Chutes may have billed it.`, { cause: error });
  }
  if (response.status === 402) {
    await response.body?.cancel().catch(() => undefined);
    throw unfunded(auth, { service: "Chutes", resource: `the call to instance ${instance}` });
  }
  if (!response.ok) throw new Error(await refused(response, instance, auth));
  let blob: Buffer;
  try {
    blob = Buffer.from(await response.arrayBuffer());
  } catch (error) {
    throw new Error(`The answer from instance ${instance} could not be read: ${clause(reason(error))}. Chutes has billed it.`, { cause: error });
  }
  try {
    return open(blob, sealed.replyKey);
  } catch (error) {
    throw new Error(`The answer from instance ${instance} could not be decrypted: ${clause(reason(error))}. Chutes has billed it.`, { cause: error });
  }
}

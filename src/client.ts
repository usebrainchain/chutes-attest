// Calls to a checked instance over Chutes' end-to-end encrypted route. Chutes' standard route does not say which machine
// answered; this one does, since only the instance holding the key a request is sealed to can open it, and only the
// holder of the one-time key inside the request can open the answer.
import { CHUTES_API, checkOf, type Checked } from "./attest.js";
import { authorize, checkAuth, type Auth } from "./auth.js";
import { ask, ID, json, read, reason, refusal, refusalOf } from "./http.js";
import { isKey, open, seal } from "./seal.js";

export const CHUTES_MODELS = "https://llm.chutes.ai/v1/models";
// The chute each instance was last listed for, so a call to one under another chute is told so before it is sent.
// Instance ids come and go, so only the latest are kept.
const listedFor = new Map<string, string>();
const LISTED_KEPT = 4096;
const isPlain = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && [Object.prototype, null].includes(Object.getPrototypeOf(value));
const READ_MS = 30_000;
const LISTING_MS = 15_000;
const CALL_MS = 120_000;
// Chutes' nonces last a minute from their issue. One is spent when the call reaches Chutes, so it is not used in the
// last seconds of its minute.
const NONCE_LIFE_S = 60;
const NONCE_MARGIN_MS = 10_000;
// An instance is called on a check of the last hour. Chutes moves and restarts instances, and an older check is made again.
const CHECK_LIFE_MS = 3_600_000;

export interface Listing {
  /** The chute the instances serve. A call for another chute does not take this listing. */
  chute: string;
  /** The instances Chutes listed with a well-formed key, each with the single-use nonces it issued for calls to it. */
  instances: { instance: string; e2eKey: string; nonces: string[] }[];
  /** When the nonces stop being used: ten seconds before the earlier of the two times Chutes gives, counted from the asking. */
  until: number;
}

export interface ChuteOptions {
  fetch?: typeof fetch;
}

/** The chute that serves a model on Chutes' public model list. Throws when Chutes does not list the model or does not serve it from an enclave. */
export async function chuteOf(model: string, { fetch: get = fetch }: ChuteOptions = {}): Promise<string> {
  const { data } = await read<{ data?: { id?: unknown; chute_id?: unknown; confidential_compute?: unknown }[] }>(get, CHUTES_MODELS, {}, "Chutes' model list", READ_MS);
  const entry = Array.isArray(data) ? data.find((listed) => listed?.id === model) : undefined;
  if (!entry) throw new Error(`Chutes does not list ${model}`);
  if (entry.confidential_compute !== true) throw new Error(`Chutes does not serve ${model} from an enclave`);
  if (typeof entry.chute_id !== "string" || !ID.test(entry.chute_id)) throw new Error(`Chutes lists ${model} under no chute id it issues`);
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
  if (!ID.test(chute)) throw new TypeError(`"${chute}" is not a chute id as Chutes issues them.`);
  const url = `${CHUTES_API}/e2e/instances/${chute}`;
  // A nonce's minute runs from when Chutes issued it, which is before the listing arrives.
  const asked = now();
  const response = await ask(get, url, { headers: authorize(auth, "GET", url), signal: AbortSignal.timeout(LISTING_MS) }, "the instance listing");
  if (response.status === 402) {
    await response.body?.cancel().catch(() => undefined);
    throw new Error("Chutes refuses for lack of balance");
  }
  if (!response.ok) throw new Error(`the instance listing ${await refusal(response)}`);
  const { instances, nonce_expires_in: lasts, nonce_expires_at: lapses } = await json<{ instances?: unknown; nonce_expires_in?: unknown; nonce_expires_at?: unknown }>(response, "the instance listing");
  // Chutes says how long the nonces last and, by its own clock, when they lapse: they are used until the earlier.
  const until = Math.min(asked + Math.min(typeof lasts === "number" ? lasts : NONCE_LIFE_S, NONCE_LIFE_S) * 1000, typeof lapses === "number" ? lapses * 1000 : Infinity) - NONCE_MARGIN_MS;
  // An instance listed with anything but a well-formed key is passed over, as is a nonce that is not one Chutes issues.
  const listed = (Array.isArray(instances) ? (instances as unknown[]) : []).flatMap((entry) => {
    const { instance_id: instance, e2e_pubkey: e2eKey, nonces } = (typeof entry === "object" && entry !== null ? entry : {}) as { instance_id?: unknown; e2e_pubkey?: unknown; nonces?: unknown };
    return typeof instance === "string" && ID.test(instance) && isKey(e2eKey) && Array.isArray(nonces) ? [{ instance, e2eKey, nonces: nonces.filter((nonce): nonce is string => typeof nonce === "string" && ID.test(nonce)) }] : [];
  });
  for (const { instance } of listed) {
    listedFor.delete(instance);
    listedFor.set(instance, chute);
  }
  while (listedFor.size > LISTED_KEPT) listedFor.delete(listedFor.keys().next().value!);
  return { chute, instances: listed, until };
}

/**
 * Why a call was refused. An instance's refusal sealed to the reply key is opened and read. Chutes passes an instance's
 * own refusal on as it came, sealed for Chutes' channel to the instance, which nobody else can open: that is said,
 * without the ciphertext. Chutes' own refusals are plain text.
 */
async function refused(response: Response, instance: string, replyKey: Uint8Array): Promise<string> {
  const bytes = Buffer.from(await response.arrayBuffer().catch(() => new ArrayBuffer(0)));
  const text = bytes.toString("utf8");
  let detail: unknown;
  try {
    ({ detail } = JSON.parse(text) as { detail?: unknown });
  } catch {
    // Not JSON: the body itself may be the sealed refusal.
  }
  for (const blob of [bytes, typeof detail === "string" ? Buffer.from(detail, "base64") : undefined]) {
    let opened: string;
    try {
      opened = open(blob ?? Buffer.alloc(0), replyKey).toString("utf8");
    } catch {
      continue;
    }
    return `instance ${instance} ${refusalOf(response.status, opened)}. The instance answered, so Chutes may have billed the call.`;
  }
  if (typeof detail === "string" && /^[A-Za-z0-9+/=_-]{64,}$/.test(detail)) return `instance ${instance} refused the request (${response.status}) in a reply sealed for Chutes' own channel to the instance, which cannot be read here: check the request body`;
  return `instance ${instance} ${refusalOf(response.status, text)}`;
}

export interface CallOptions {
  auth: Auth;
  chute: string;
  /** The object `checkInstance` returned. One that did not pass, was checked more than an hour ago, or did not come from `checkInstance` is not called. */
  checked: Checked;
  /** The request, as OpenAI's chat completions take it, with the model's id on Chutes. The answer comes whole: `stream` is refused. */
  body: object;
  /** A listing to take the nonce from. A new one is asked for when it holds no nonce still good for the instance. Its nonce is spent. */
  listing?: Listing;
  /** How long the call may take. Two minutes unless it is given. */
  timeoutMs?: number;
  fetch?: typeof fetch;
}

/**
 * The answer of a checked instance, as the bytes it sealed. Chutes bills a call once its instance has answered, so an
 * answer that does not open has been paid for; a refusal before that costs nothing.
 */
export function call(options: CallOptions): Promise<Buffer> {
  return send(options, Date.now);
}

/** `call` on the tests' clock. */
export async function send({ auth, chute, checked, body, listing, timeoutMs = CALL_MS, fetch: get = fetch }: CallOptions, now: () => number): Promise<Buffer> {
  checkAuth(auth);
  const kept = checkOf(checked);
  if (!kept) throw new TypeError("checked is not a result of checkInstance: pass the object it returned");
  const { instance, e2eKey } = kept;
  if (!ID.test(chute) || !ID.test(instance)) throw new TypeError(`"${ID.test(chute) ? instance : chute}" is not an id as Chutes issues them.`);
  if (listing && listing.chute !== chute) throw new TypeError(`The listing is for chute ${String(listing.chute)}, not ${chute}.`);
  const ownChute = listedFor.get(instance);
  if (ownChute && ownChute !== chute) throw new TypeError(`Instance ${instance} was listed for chute ${ownChute}, not ${chute}: call it with the chute it was listed for.`);
  if (!kept.passed) throw new Error(`instance ${instance} did not pass its checks`);
  if (now() - kept.at > CHECK_LIFE_MS) throw new Error(`instance ${instance} was checked more than an hour ago: check it again`);
  // A body the instance cannot use is refused here: there, it would come back as a refusal nobody can read.
  if (!isPlain(body)) throw new TypeError("body must be a plain object, as OpenAI's chat completions take it.");
  const { messages, stream } = body;
  if (!Array.isArray(messages) || messages.length === 0 || !messages.every((message) => isPlain(message) && typeof message.role === "string")) throw new TypeError("body.messages must list at least one message, each an object with a string role.");
  // The servers behind Chutes read "true", 1 and "yes" as true too, and a streamed answer would not open here.
  if (stream !== undefined && stream !== false) throw new TypeError("The encrypted route is called for a whole answer here: leave stream out or send false.");
  const entry = (from: Listing | undefined) => (from && from.until > now() ? from.instances.find((listed) => listed.instance === instance) : undefined);
  let listed = entry(listing);
  if (!listed?.nonces.length) {
    const fresh = await listInstances({ auth, chute, fetch: get, now });
    // The caller's listing takes the new nonces, so the calls after this one use them too.
    if (listing) Object.assign(listing, fresh);
    if (fresh.until <= now()) throw new Error("Chutes' nonces lapse before they can be used: check this machine's clock against Chutes'");
    if (fresh.instances.length === 0) throw new Error(`Chutes lists no instance for chute ${chute} now`);
    listed = fresh.instances.find((one) => one.instance === instance);
    if (!listed && listing) throw new Error(`Chutes names a few instances at random, and the new list for chute ${chute} does not name instance ${instance}: list again, or check an instance it names`);
    if (!listed) throw new Error(`Chutes names a few instances at random, and the list call asked for, for chute ${chute}, does not name instance ${instance}: pass the listing the instance was checked from`);
  }
  // A new key is a new enclave under the old name: what was checked is gone, and a request sealed to it would not open.
  if (listed.e2eKey !== e2eKey) throw new Error(`Chutes lists instance ${instance} under a key other than the one checked: check it again`);
  const [token] = listed.nonces;
  if (!token) throw new Error(`Chutes issued no nonce for instance ${instance}`);
  if (!ID.test(token)) throw new TypeError("The listing holds a nonce Chutes would not issue.");

  // A body that does not serialize, or a timeout that is no time, throws before the nonce is spent.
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
    throw new Error(`the call to instance ${instance} got no reply: ${reason(error)}. If the request reached the instance, Chutes may have billed it.`, { cause: error });
  }
  if (response.status === 402) {
    await response.body?.cancel().catch(() => undefined);
    throw new Error("Chutes refuses for lack of balance");
  }
  if (!response.ok) throw new Error(await refused(response, instance, sealed.replyKey));
  let blob: Buffer;
  try {
    blob = Buffer.from(await response.arrayBuffer());
  } catch (error) {
    throw new Error(`the answer from instance ${instance} could not be read: ${reason(error)}. Chutes has billed it.`, { cause: error });
  }
  try {
    return open(blob, sealed.replyKey);
  } catch (error) {
    throw new Error(`the answer from instance ${instance} did not open: ${reason(error)}`, { cause: error });
  }
}

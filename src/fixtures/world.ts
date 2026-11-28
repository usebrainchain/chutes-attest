// Stand-ins for Chutes, Intel and NVIDIA, written from the layouts their documentation and clients use and not with
// this package's own functions, so a misreading on one side does not hide in both. Tests only; not part of the build.
import { createCipheriv, createDecipheriv, createHash, generateKeyPairSync, hkdfSync, randomBytes, sign, type KeyObject } from "node:crypto";
import { gunzipSync, gzipSync } from "node:zlib";

import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { base58 } from "@scure/base";
import { verify } from "@scure/sr25519";

import { CHUTES_API, NVIDIA_ATTESTATION, type Quote } from "../attest.js";
import { CHUTES_SERVICE_HOTKEY } from "../auth.js";
import { payload } from "../btauth.js";
import { CHUTES_MODELS } from "../client.js";

export const CHUTE = "aac09863-35b4-5d9b-9b67-6e6a9d54273a";
export const MODEL = "moonshotai/Kimi-K2.6-TEE";
export const NOON = Date.parse("2026-11-27T12:00:00.000Z");
export const MEASUREMENT = { version: "1.5.0", name: "8xh200 [10.2.1]", mrtd: "AA".repeat(48), rtmr0: "B0".repeat(48), rtmr1: "B1".repeat(48), rtmr2: "B2".repeat(48), rtmr3: "B3".repeat(48) };
export const OLDER = { version: "1.4.1", name: "8xh200 [10.2.1]", mrtd: "CC".repeat(48), rtmr0: "C0".repeat(48), rtmr1: "C1".repeat(48), rtmr2: "C2".repeat(48), rtmr3: "C3".repeat(48) };
export const ANSWER = JSON.stringify({ id: "chat-1", choices: [{ message: { role: "assistant", content: "ok" } }], usage: { prompt_tokens: 59, completion_tokens: 30 } });
const KID = "nv-eat-kid-test";

export const sha256 = (data: string | Uint8Array): Buffer => createHash("sha256").update(data).digest();
const spki = (key: KeyObject): Buffer => key.export({ type: "spki", format: "der" });
export const refusal = (status: number, detail = "refused") => (): Response => Response.json({ detail }, { status });

export const host = generateKeyPairSync("rsa", { modulusLength: 2048 });
export const stranger = generateKeyPairSync("rsa", { modulusLength: 2048 });
const nvidia = generateKeyPairSync("ec", { namedCurve: "P-384" });
export const forger = generateKeyPairSync("ec", { namedCurve: "P-384" });

/** A certificate for `keys` that Node parses: the checks read its key and nothing else. */
export function certificate(keys: { publicKey: KeyObject; privateKey: KeyObject }): string {
  const der = (tag: number, ...parts: Uint8Array[]): Buffer => {
    const body = Buffer.concat(parts);
    const length = body.length < 0x80 ? [body.length] : body.length < 0x100 ? [0x81, body.length] : [0x82, body.length >> 8, body.length & 0xff];
    return Buffer.concat([Buffer.from([tag, ...length]), body]);
  };
  const algorithm = der(0x30, der(0x06, Buffer.from("2a864886f70d01010b", "hex")), der(0x05));
  const name = der(0x30, der(0x31, der(0x30, der(0x06, Buffer.from("550403", "hex")), der(0x0c, Buffer.from("instance")))));
  const validity = der(0x30, der(0x17, Buffer.from("260101000000Z")), der(0x17, Buffer.from("360101000000Z")));
  const tbs = der(0x30, der(0xa0, der(0x02, Buffer.from([2]))), der(0x02, Buffer.from([1])), algorithm, name, validity, name, spki(keys.publicKey));
  return der(0x30, tbs, algorithm, der(0x03, Buffer.from([0]), sign("sha256", tbs, keys.privateKey))).toString("base64");
}

function token(claims: object, key = nvidia.privateKey, alg = "ES384", kid = KID): string {
  const part = (value: object): string => Buffer.from(JSON.stringify(value)).toString("base64url");
  const signed = `${part({ alg, kid })}.${part(claims)}`;
  return `${signed}.${sign("sha384", Buffer.from(signed), key.asymmetricKeyType === "ec" ? { key, dsaEncoding: "ieee-p1363" } : key).toString("base64url")}`;
}

/** The instance's side of the encrypted route: ML-KEM ciphertext, 12-byte IV, ciphertext, 16-byte tag. */
export function unseal(blob: Buffer, secretKey: Uint8Array): Record<string, unknown> {
  const kem = blob.subarray(0, 1088);
  const key = Buffer.from(hkdfSync("sha256", ml_kem768.decapsulate(kem, secretKey), kem.subarray(0, 16), "e2e-req-v1", 32));
  const decipher = createDecipheriv("chacha20-poly1305", key, blob.subarray(1088, 1100), { authTagLength: 16 });
  decipher.setAuthTag(blob.subarray(blob.length - 16));
  return JSON.parse(gunzipSync(Buffer.concat([decipher.update(blob.subarray(1100, blob.length - 16)), decipher.final()])).toString("utf8")) as Record<string, unknown>;
}

export function sealReply(answer: string | Buffer, replyKey: Uint8Array, info = "e2e-resp-v1"): Buffer<ArrayBuffer> {
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(replyKey);
  const iv = randomBytes(12);
  const cipher = createCipheriv("chacha20-poly1305", Buffer.from(hkdfSync("sha256", sharedSecret, cipherText.subarray(0, 16), info, 32)), iv, { authTagLength: 16 });
  const sealed = Buffer.concat([cipher.update(gzipSync(answer)), cipher.final()]);
  return Buffer.concat([cipherText, iv, sealed, cipher.getAuthTag()]);
}

export interface Instance {
  id: string;
  secretKey: Uint8Array;
  e2eKey: string;
}

export function instance(id: string): Instance {
  const { publicKey, secretKey } = ml_kem768.keygen();
  return { id, secretKey, e2eKey: Buffer.from(publicKey).toString("base64") };
}

/** What a quote says, as the stand-in for Intel's verification reads it back. */
export type Stated = Omit<Quote, "reportData"> & { reportData: string; invalid?: string };

/** Where a test bends what the enclave, Chutes or NVIDIA says. */
export interface Bend {
  quote?: (quote: Stated) => void;
  /** Who signs the body the enclave's proxy hands out. */
  signer?: KeyObject;
  /** Changes the evidence on its way through Chutes' API. */
  evidence?: (evidence: Record<string, unknown>) => void;
  /** Changes NVIDIA's result before it is signed. */
  nvidia?: (claims: Record<string, unknown>, devices: Record<string, unknown>[]) => void;
  nvidiaKey?: KeyObject;
  /** The algorithm NVIDIA's token names. */
  alg?: string;
  /** NVIDIA's key set and the key id its token names, where they are not NVIDIA's P-384 key. */
  keySet?: { kid: string; keys: object[] };
  /** Changes the digests NVIDIA's token holds of each GPU's result before it is signed. */
  digests?: (submods: Record<string, [string, [string, string]]>) => void;
  /** Changes NVIDIA's reply after it is signed. */
  tokens?: (devices: Record<string, string>) => void;
  /** What NVIDIA replies in place of its verdict. */
  nvidiaReply?: unknown;
}

/** Chutes, Intel and NVIDIA as a test sees them, with what each was asked. */
export function world(ids = ["inst-a"], bend: Bend = {}) {
  const state = {
    clock: NOON,
    bend,
    /** The key Chutes takes from an account, and the hotkey whose signature it takes in Gamma. */
    key: "cpk-test",
    hotkeys: new Set<string>(),
    broke: false,
    instances: new Map(ids.map((id) => [id, instance(id)])),
    /** The instances a listing names, where it is not the first five. */
    named: undefined as string[] | undefined,
    /** What the next listings name, one entry each, ahead of `named`. */
    namedNext: [] as string[][],
    /** The key a listing names an instance with, where it is not the enclave's own. */
    listedKeys: new Map<string, string>(),
    /** What an instance answers a call with, where it is not the answer sealed to the reply key. */
    answers: new Map<string, (request: Record<string, unknown>) => Response>(),
    /** How long a listing takes to come back after Chutes issued its nonces, and what it says of their lives. */
    listingTakes: 0,
    expiry: undefined as ((issued: number) => object) | undefined,
    down: { measurements: false, evidence: false },
    nonces: new Map<string, { instance: string; at: number }>(),
    signed: [] as string[],
    unauthorized: [] as string[],
    listings: 0,
    evidence: [] as { instance: string; nonce: string }[],
    nvidiaAsked: 0,
    invoked: [] as { instance: string; nonce: string; headers: Record<string, string> }[],
    cancelled: 0,
    /** What Chutes or NVIDIA answer a request with, where the test puts something else in place of the reply. */
    override: undefined as ((input: string) => Response | Promise<Response> | undefined) | undefined,
  };

  const listing = () => {
    const issued = state.clock;
    state.clock += state.listingTakes;
    return {
      nonce_expires_in: 60,
      nonce_expires_at: Math.floor(issued / 1000) + 60,
      ...state.expiry?.(issued),
      instances: (state.namedNext.shift() ?? state.named ?? [...state.instances.keys()].slice(0, 5)).map((id) => {
        const nonces = Array.from({ length: 10 }, () => randomBytes(24).toString("base64url"));
        for (const nonce of nonces) state.nonces.set(nonce, { instance: id, at: issued });
        return { instance_id: id, e2e_pubkey: state.listedKeys.get(id) ?? state.instances.get(id)!.e2eKey, nonces };
      }),
    };
  };

  const evidenceOf = ({ id, e2eKey }: Instance, nonce: string): Record<string, unknown> => {
    const stated: Stated = { status: "UpToDate", advisories: [], debug: false, mrtd: MEASUREMENT.mrtd, rtmrs: [MEASUREMENT.rtmr0, MEASUREMENT.rtmr1, MEASUREMENT.rtmr2, MEASUREMENT.rtmr3], reportData: Buffer.concat([sha256(nonce + e2eKey), sha256(spki(host.publicKey))]).toString("hex") };
    state.bend.quote?.(stated);
    const quote = Buffer.from(JSON.stringify(stated)).toString("base64");
    const gpus = [0, 1].map((i) => ({ certificate: "Y2VydA==", evidence: Buffer.from(`report ${id} ${i}`).toString("base64"), arch: "HOPPER" }));
    // inst-b runs the older proxy, which names the quote differently.
    const body = Buffer.from(JSON.stringify({ evidence: { [id === "inst-b" ? "tdx_quote" : "quote"]: quote, nvtrust_evidence: JSON.stringify(gpus) }, nonce }));
    const evidence: Record<string, unknown> = { tee_type: "tdx", quote, gpu_evidence: gpus, instance_id: null, certificate: certificate(host), signature: sign("sha256", body, state.bend.signer ?? host.privateKey).toString("base64"), attested_body: body.toString("base64") };
    state.bend.evidence?.(evidence);
    return evidence;
  };

  const judged = ({ nonce, evidence_list: gpus }: { nonce: string; evidence_list: unknown[] }) => {
    state.nvidiaAsked += 1;
    const devices: Record<string, unknown>[] = gpus.map(() => ({ measres: "success", secboot: true, dbgstat: "disabled", "x-nvidia-gpu-attestation-report-nonce-match": true }));
    const claims: Record<string, unknown> = { iss: NVIDIA_ATTESTATION, exp: Math.floor(state.clock / 1000) + 3600, "x-nvidia-overall-att-result": true, eat_nonce: nonce };
    state.bend.nvidia?.(claims, devices);
    const results = Object.fromEntries(devices.map((device, i) => [`GPU-${i}`, token(device)]));
    const submods = Object.fromEntries(Object.entries(results).map(([name, result]): [string, [string, [string, string]]] => [name, ["DIGEST", ["SHA-256", sha256(result).toString("hex")]]]));
    state.bend.digests?.(submods);
    claims.submods = submods;
    const overall = token(claims, state.bend.nvidiaKey, state.bend.alg, state.bend.keySet?.kid);
    state.bend.tokens?.(results);
    return [["JWT", overall], results];
  };

  // What Chutes holds against a request's authorization, as it words it: the key for an account, btauth/1 for a hotkey,
  // with a nonce of the last ten seconds that it has not seen.
  const unauthorized = (method: string, target: string, headers: Record<string, string>, body: Uint8Array): string | undefined => {
    const { "x-bittensor-hotkey": sender, "x-bittensor-receiver": receiver, "x-bittensor-nonce": nonce = "", "x-bittensor-signature": signature = "" } = headers;
    if (!sender) return headers.authorization === `Bearer ${state.key}` ? undefined : "Invalid API key.";
    if (headers.authorization || headers["x-bittensor-version"] !== "1" || !state.hotkeys.has(sender) || !/^\d+$/.test(nonce)) return "Malformed btauth/1 request.";
    if (receiver !== CHUTES_SERVICE_HOTKEY) return "btauth/1 receiver must be a Chutes gamma service hotkey.";
    const age = BigInt(state.clock) * 1_000_000n - BigInt(nonce);
    if (age > 10_000_000_000n || age < -2_000_000_000n) return "Stale btauth/1 request.";
    const lines = payload({ method, target, body, receiver, nonce: BigInt(nonce) }, sender);
    if (!verify(Buffer.from(lines), Buffer.from(signature.slice(2), "hex"), base58.decode(sender).subarray(1, 33))) return "Invalid btauth/1 signature.";
    if (state.signed.includes(nonce)) return "Replayed btauth/1 request.";
    state.signed.push(nonce);
    return undefined;
  };

  const invoke = (headers: Record<string, string>, blob: Buffer): Response => {
    const { "x-instance-id": id, "x-e2e-nonce": nonce } = headers as { "x-instance-id": string; "x-e2e-nonce": string };
    state.invoked.push({ instance: id, nonce, headers });
    const issued = state.nonces.get(nonce);
    state.nonces.delete(nonce);
    if (issued?.instance !== id || state.clock - issued.at >= 60_000) return refusal(403, "Invalid, expired, or already-used nonce")();
    const served = state.instances.get(id);
    if (!served) return refusal(404, "Instance not found")();
    const request = unseal(blob, served.secretKey);
    return state.answers.get(id)?.(request) ?? new Response(sealReply(ANSWER, Buffer.from(request.e2e_response_pk as string, "base64")));
  };

  // A refusal whose body never ends unless it is cancelled, for the replies that are not read.
  const unread = (status = 503): Response => new Response(new ReadableStream({ start: (controller) => controller.enqueue(new TextEncoder().encode("down")), cancel: () => void (state.cancelled += 1) }), { status });

  const fetch = (async (input: string, init: RequestInit = {}) => {
    const headers = (init.headers ?? {}) as Record<string, string>;
    // Every request runs under a timeout.
    if (!(init.signal instanceof AbortSignal)) throw new Error(`no timeout on ${input}`);
    const replaced = state.override?.(input);
    if (replaced) return replaced;
    if (input === CHUTES_MODELS) return Response.json({ object: "list", data: [{ id: MODEL, chute_id: CHUTE, confidential_compute: true }, { id: "lab/plain", chute_id: "chute-plain", confidential_compute: false }] });
    if (input === `${NVIDIA_ATTESTATION}/.well-known/jwks.json`) return Response.json({ keys: state.bend.keySet?.keys ?? [{ ...nvidia.publicKey.export({ format: "jwk" }), kid: KID }] });
    if (input === `${NVIDIA_ATTESTATION}/v3/attest/gpu`) return Response.json(state.bend.nvidiaReply ?? judged(JSON.parse(init.body as string) as never));
    if (input === `${CHUTES_API}/servers/tdx/measurements`) return state.down.measurements ? unread() : Response.json([OLDER, MEASUREMENT]);
    const method = init.method ?? "GET";
    const target = input.slice(CHUTES_API.length);
    const body = Buffer.from((init.body ?? new Uint8Array()) as Uint8Array);
    const why = unauthorized(method, target, headers, body);
    if (why) {
      state.unauthorized.push(`${method} ${target}: ${why}`);
      return Response.json({ detail: why }, { status: 401 });
    }
    if (state.broke) return unread(402);
    if (input === `${CHUTES_API}/e2e/invoke`) return invoke(headers, body);
    if (input === `${CHUTES_API}/e2e/instances/${CHUTE}`) {
      state.listings += 1;
      return Response.json(listing());
    }
    const [, id, nonce] = /^https:\/\/api\.chutes\.ai\/instances\/([^/]+)\/evidence\?nonce=(.+)$/.exec(input) ?? [];
    if (!id || !nonce) throw new Error(`no stand-in for ${input}`);
    state.evidence.push({ instance: id, nonce });
    const asked = state.instances.get(id);
    if (!asked) return refusal(404, "Instance not found")();
    return state.down.evidence ? new Response("down", { status: 503 }) : Response.json(evidenceOf(asked, nonce));
  }) as typeof globalThis.fetch;

  // The stand-in for Intel's verification reads back what the stand-in enclave stated.
  const quote = async (bytes: Buffer): Promise<Quote | string> => {
    const { invalid, reportData, ...stated } = JSON.parse(bytes.toString("utf8")) as Stated;
    return invalid ?? { ...stated, reportData: Buffer.from(reportData, "hex") };
  };

  return { state, fetch, quote, now: () => state.clock };
}

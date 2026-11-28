// Every public name, used as a consumer would, so the shipped types are checked as they are read.
import { call, checkInstance, chuteOf, CHUTES_API, CHUTES_MODELS, CHUTES_SERVICE_HOTKEY, hotkey, isE2eKey, isSs58, listInstances, NVIDIA_ATTESTATION, open, payload, seal, signed, verifyQuote, type Auth, type CallOptions, type Check, type CheckOptions, type Checked, type ChuteOptions, type Collateral, type EvidenceRecord, type Hotkey, type Listing, type ListOptions, type Measurement, type Quote, type SignedRequest } from "@brainchain/chutes-attest";

const auth: Auth = { key: "cpk" };
const gamma: Auth = { hotkey: hotkey(new Uint8Array(32)), receiver: CHUTES_SERVICE_HOTKEY };

export async function run(collateral?: Collateral): Promise<string> {
  const chute: string = await chuteOf("model", { fetch });
  const listing: Listing = await listInstances({ auth, chute });
  const first = listing.instances[0];
  if (!first) throw new Error("none listed");
  const options: CheckOptions = { auth: gamma, instance: first.instance, e2eKey: first.e2eKey, ...(collateral ? { collateral } : {}) };
  const checked: Checked = await checkInstance(options);
  const failed: Check[] = checked.checks.filter((check) => !check.passed);
  const record: EvidenceRecord = checked.record;
  const bytes: Buffer = await call({ auth, chute, checked, listing, body: { model: "model" }, timeoutMs: 60_000 });
  const quote: Quote | string = await verifyQuote(new Uint8Array(0), { now: () => 0 });
  const { blob, replyKey } = seal(first.e2eKey, {});
  const opened: Buffer = open(blob, replyKey);
  const key: Hotkey = hotkey(new Uint8Array(32));
  const request: SignedRequest = { method: "GET", target: "/", body: new Uint8Array(), receiver: CHUTES_SERVICE_HOTKEY, nonce: 1n };
  const headers: Record<string, string> = signed(key, request);
  const measurements: Measurement[] = [];
  const shapes: CallOptions | ListOptions | ChuteOptions | undefined = undefined;
  // @ts-expect-error check ids are a closed set
  const unknown: Check["id"] = "nope";
  return [failed.length, record.fetchedAt, bytes.length, typeof quote, opened.length, headers["x-bittensor-signature"], measurements.length, shapes, unknown, isE2eKey("x"), isSs58("x"), payload(request, key.address), listing.chute, CHUTES_API, CHUTES_MODELS, NVIDIA_ATTESTATION].join(" ");
}

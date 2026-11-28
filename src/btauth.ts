// btauth/1, Bittensor's hotkey-signed HTTP requests: the headers prove which hotkey sent a request, to which hotkey,
// with exactly this body, just now. Chutes charges a Gamma customer by the hotkey that signs, so there is no API key.
// The format is the one at bittensor.com/docs/guides/signed-requests, with sr25519 in Substrate's signing context.
import { createHash, randomInt } from "node:crypto";

import { base58 } from "@scure/base";
import { getPublicKey, secretFromSeed, sign } from "@scure/sr25519";

// Bittensor's address format: the generic Substrate one.
const SS58_PREFIX = 42;

export interface Hotkey {
  /** The hotkey's ss58 address: what the receiver credits and charges. */
  address: string;
  sign(message: Uint8Array): Uint8Array;
}

export interface SignedRequest {
  method: string;
  /** The path and query exactly as they are sent. */
  target: string;
  body: Uint8Array;
  /** The hotkey the request is for. A request signed for another receiver is refused. */
  receiver: string;
  /** The time in nanoseconds, new for every attempt. A bigint, since it exceeds Number.MAX_SAFE_INTEGER. */
  nonce: bigint;
}

const checksum = (address: Uint8Array): Buffer => createHash("blake2b512").update("SS58PRE").update(address).digest().subarray(0, 2);

/** The ss58 address of a 32-byte public key. */
export function ss58(publicKey: Uint8Array): string {
  const address = Buffer.concat([Buffer.from([SS58_PREFIX]), publicKey]);
  return base58.encode(Buffer.concat([address, checksum(address)]));
}

/** Whether the text is a Bittensor ss58 address with a valid checksum. A request signed for a mistyped receiver is refused by everyone. */
export function isSs58(text: string): boolean {
  let bytes: Uint8Array;
  try {
    bytes = base58.decode(text);
  } catch {
    return false;
  }
  return bytes.length === 35 && bytes[0] === SS58_PREFIX && checksum(bytes.subarray(0, 33)).equals(bytes.subarray(33));
}

/** The likely mistake behind bytes that are not a seed, as a sentence to append. Never repeats the seed. */
function notSeed(seed: Uint8Array): string {
  const text = Buffer.from(seed).toString("latin1").trim();
  if (seed.length === 0) return ' Buffer.from(text, "hex") gives no bytes for a text that starts with 0x: slice the 0x off first.';
  if (/^(0x)?[0-9a-fA-F]{64}$/.test(text)) return ' These are the seed\'s hex digits as text: decode them with Buffer.from(text.replace(/^0x/, ""), "hex").';
  if (text.startsWith("{")) return " A Bittensor hotkey file is JSON, and the seed is its secretSeed.";
  return "";
}

/** The hotkey of a 32-byte sr25519 seed, as the Bittensor SDK's `Keypair.create_from_seed` derives it. */
export function hotkey(seed: Uint8Array): Hotkey {
  if (typeof seed === "string") throw new TypeError(`The seed passed to hotkey is text, not its 32 bytes${/^0x[0-9a-fA-F]{64}$/.test((seed as string).trim()) ? ': for 0x and 64 hex digits, pass Buffer.from(text.trim().slice(2), "hex")' : ""}.`);
  if (!(seed instanceof Uint8Array)) throw new TypeError("The seed passed to hotkey is not bytes: pass its 32 bytes as a Uint8Array.");
  if (seed.length !== 32) throw new RangeError(`The seed passed to hotkey is ${seed.length} bytes, not 32.${notSeed(seed)}`);
  const secret = secretFromSeed(seed);
  return { address: ss58(getPublicKey(secret)), sign: (message) => sign(secret, message) };
}

/** What is signed: eight lines joined by newlines, with none after the last. */
export function payload({ method, target, body, receiver, nonce }: SignedRequest, sender: string): string {
  return ["btauth/1", "sr25519", method.toUpperCase(), target, createHash("sha256").update(body).digest("hex"), nonce.toString(), sender, receiver].join("\n");
}

/** The headers that sign one request. sr25519 is the default scheme, so no header names it. */
export function signed(key: Hotkey, request: SignedRequest): Record<string, string> {
  const signature = key.sign(Buffer.from(payload(request, key.address)));
  return {
    "x-bittensor-version": "1",
    "x-bittensor-hotkey": key.address,
    "x-bittensor-receiver": request.receiver,
    "x-bittensor-nonce": request.nonce.toString(),
    "x-bittensor-signature": `0x${Buffer.from(signature).toString("hex")}`,
  };
}

/**
 * Nonces for one signer: the time in nanoseconds, never the same twice, since a receiver takes a repeated nonce for a
 * replay. Date.now() counts milliseconds, so the sub-millisecond digits are random, which keeps two processes signing
 * with one hotkey apart. When a draw would not rise above the last nonce, the last one plus one is used.
 */
export function nonces(now: () => number = Date.now): () => bigint {
  let last = 0n;
  return () => {
    const at = BigInt(now()) * 1_000_000n + BigInt(randomInt(1_000_000));
    last = at > last ? at : last + 1n;
    return last;
  };
}

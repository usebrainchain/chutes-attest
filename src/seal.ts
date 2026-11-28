// Chutes' end-to-end encrypted route: the request is sealed to one instance's ML-KEM-768 key and the answer comes back
// sealed to a one-time key inside the request. The layout is the one Chutes' own clients use: KEM ciphertext, a 12-byte
// IV, ChaCha20-Poly1305 ciphertext and its 16-byte tag, the key from HKDF-SHA256 salted with the ciphertext's first 16
// bytes, gzip inside.
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "node:crypto";
import { gunzipSync, gzipSync } from "node:zlib";

import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";

const KEM_CIPHERTEXT = 1088;
const KEM_MODULUS = 3329;
// An answer is gzip inside the seal, so its size is bounded before it is unpacked.
const ANSWER_MAX = 32 * 1024 * 1024;

const derive = (secret: Uint8Array, kem: Uint8Array, info: string): Buffer => Buffer.from(hkdfSync("sha256", secret, kem.subarray(0, 16), info, 32));

/**
 * Whether the text is an ML-KEM-768 key as FIPS 203 has the sender check it: 1,184 bytes whose 12-bit coefficients are
 * all below the modulus. `@noble/post-quantum` makes the same check when it encapsulates from 0.7 on, and let larger
 * coefficients through before; this one refuses such a key before anything is sealed to it, whatever version is installed.
 */
export function isE2eKey(text: unknown): text is string {
  if (typeof text !== "string") return false;
  const key = Buffer.from(text, "base64");
  if (key.length !== ml_kem768.lengths.publicKey) return false;
  for (let i = 0; i < key.length - 32; i += 3) {
    if ((key[i]! | ((key[i + 1]! & 0x0f) << 8)) >= KEM_MODULUS || ((key[i + 1]! >> 4) | (key[i + 2]! << 4)) >= KEM_MODULUS) return false;
  }
  return true;
}

/** The request as the encrypted route takes it, sealed to an instance's key, and the one-time key its answer comes back under. */
export function seal(e2eKey: string, body: object): { blob: Buffer; replyKey: Uint8Array } {
  if (!isE2eKey(e2eKey)) throw new TypeError("The key is not an ML-KEM-768 key in base64: pass an instance's e2eKey as listInstances gave it.");
  const reply = ml_kem768.keygen();
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(Buffer.from(e2eKey, "base64"));
  const iv = randomBytes(12);
  const cipher = createCipheriv("chacha20-poly1305", derive(sharedSecret, cipherText, "e2e-req-v1"), iv, { authTagLength: 16 });
  // The reply key goes last, so a body that names one of its own cannot redirect the answer.
  const text = JSON.stringify({ ...body, e2e_response_pk: Buffer.from(reply.publicKey).toString("base64") });
  const sealed = Buffer.concat([cipher.update(gzipSync(text)), cipher.final()]);
  return { blob: Buffer.concat([cipherText, iv, sealed, cipher.getAuthTag()]), replyKey: reply.secretKey };
}

/** The answer inside a reply. Throws when it was not sealed to `replyKey`, was changed on the way, or unpacks past 32 MiB. */
export function open(blob: Buffer, replyKey: Uint8Array): Buffer {
  if (blob.length < KEM_CIPHERTEXT + 12 + 16) throw new Error("The reply is too short to hold a sealed answer.");
  const kem = blob.subarray(0, KEM_CIPHERTEXT);
  const key = derive(ml_kem768.decapsulate(kem, replyKey), kem, "e2e-resp-v1");
  const decipher = createDecipheriv("chacha20-poly1305", key, blob.subarray(KEM_CIPHERTEXT, KEM_CIPHERTEXT + 12), { authTagLength: 16 });
  decipher.setAuthTag(blob.subarray(blob.length - 16));
  const packed = Buffer.concat([decipher.update(blob.subarray(KEM_CIPHERTEXT + 12, blob.length - 16)), decipher.final()]);
  return gunzipSync(packed, { maxOutputLength: ANSWER_MAX });
}

# @brainchain/chutes-attest

Chutes (Bittensor subnet 64) runs models in Intel TDX enclaves with NVIDIA GPUs, and its end-to-end encrypted route seals each request to the key of one instance. A sealed request is only as private as the machine holding that key, so a client should check the instance's attestation before it seals anything to it. This package does that in Node: it fetches an instance's evidence with a fresh nonce, puts it through seven checks against Intel's root, Chutes' published measurements and NVIDIA's attestation service, and then calls the instance it checked over the encrypted route, refusing one that Chutes lists under any other key.

This package is independent. It is not made or endorsed by Chutes.

## Install

    npm i @brainchain/chutes-attest

Node 22 or later. The package is ESM; CommonJS can `require()` it on Node 22.12 or later.

## Use

With the API key of a Chutes account:

```js
import { call, checkInstance, chuteOf, listInstances } from "@brainchain/chutes-attest";

const model = "Qwen/Qwen3.8-27B-TEE";
const auth = { key: process.env.CHUTES_API_KEY };
const chute = await chuteOf(model);
const listing = await listInstances({ auth, chute });
const { instance, e2eKey } = listing.instances[0];
const checked = await checkInstance({ auth, instance, e2eKey });
if (!checked.passed) throw new Error(checked.checks.filter((check) => !check.passed).map((check) => `${check.id}: ${check.detail}`).join("; "));
const bytes = await call({ auth, chute, checked, listing, body: { model, messages: [{ role: "user", content: "Name a prime number." }], max_tokens: 64 } });
console.log(JSON.parse(bytes.toString("utf8")).choices[0].message);
```

Paid in Gamma by a Bittensor hotkey, from its 32-byte seed, every request is signed with btauth/1 for Chutes' service hotkey and no key is sent:

```js
import { readFileSync } from "node:fs";
import { call, checkInstance, chuteOf, hotkey, listInstances } from "@brainchain/chutes-attest";

const seed = Buffer.from(readFileSync(process.env.HOTKEY_SEED_FILE, "utf8").trim().slice(2), "hex");
const auth = { hotkey: hotkey(seed) };
// From here on, the same calls as above.
```

`examples/api-key.mjs` and `examples/gamma.mjs` run these against Chutes and print every check.

## What each check proves

`checkInstance` fetches `https://api.chutes.ai/instances/<id>/evidence` with 32 random bytes of its own as the nonce. The instance passes only when all seven hold:

| Check | What has to hold |
| --- | --- |
| `quote` | The TDX quote verifies to Intel's root. [`@phala/dcap-qvl`](https://www.npmjs.com/package/@phala/dcap-qvl) does it, with collateral from Intel's service, or from Phala's cache of it when Intel's does not answer, or the collateral passed in. Intel signs the collateral either way. |
| `tcb` | Intel rates the platform's firmware and microcode level (its TCB) `UpToDate`, with no advisory against it. Every other rating is refused. |
| `debug` | The enclave's debug bit is off. |
| `measurements` | MRTD and RTMR0 to RTMR3, the quote's hashes of the firmware, kernel and software the enclave booted, equal one entry of the measurements Chutes publishes at `https://api.chutes.ai/servers/tdx/measurements`. |
| `binding` | The first 32 bytes of the quote's report data are the SHA-256 of the nonce and the instance's key, so the quote was made now, for that key. |
| `sender` | The evidence is signed by a key whose hash is the second 32 bytes of the report data, and the signed body holds the same nonce, quote and GPU evidence. |
| `gpu` | NVIDIA's attestation service passes the GPU evidence for the same nonce. Its token is ES384, signed by a key NVIDIA publishes, current, and covers every GPU the evidence names; each GPU's result says its measurements match, its report answers the nonce, secure boot is on and debug is off. |

The checks run in that order, and NVIDIA is asked only about evidence the enclave's key signed. `checkInstance` throws when a check could not be made because Chutes, Intel or NVIDIA did not answer, which says nothing about the instance. It returns the checks and the evidence record: the nonce, the instance and its key, the quote, GPU evidence, certificate, signature and signed body as Chutes sent them, NVIDIA's reply, the matched measurement, the TCB status, the verdict and when the evidence was fetched.

A measurement names a server profile, such as `8xpro_6000`, and an instance may use only some of that server's GPUs: NVIDIA judges the ones the instance has.

Collateral past its date fails the `quote` check. While Intel's service and Phala's cache can give only stale collateral, every instance is refused.

## A call

`listInstances` asks Chutes which instances serve a chute. It names a few, picked at random, each with its key and ten single-use nonces. An instance listed with anything but a well-formed ML-KEM-768 key is passed over. The nonces are used until ten seconds before the earlier of the two times Chutes gives for them, `nonce_expires_in` counted from the asking and `nonce_expires_at`.

`call` takes a nonce for the checked instance, seals the request (ML-KEM-768, HKDF-SHA256, ChaCha20-Poly1305), sends it to `https://api.chutes.ai/e2e/invoke` and opens the reply under the one-time key it sent inside the request. It refuses:

- an instance that did not pass its checks, or was checked more than an hour ago;
- an instance Chutes now lists under a key other than the one checked, since a new key is a new enclave under the old name;
- `stream: true`. The answer comes whole.

Chutes bills a call once its instance has answered. An answer that does not open has been billed, and a refusal before that costs nothing.

## What is not checked

- That the answer came from the instance by a signature over its bytes. It is tied to the instance by decryption: only the holder of the instance's key could read the request and the one-time key inside it, and only the holder of that one-time key can open the answer. The caller knows this; a third party cannot check it afterwards from the bytes.
- That the measurements stand for a reviewed image. They are the list Chutes publishes, and nobody here has rebuilt the image.
- That the model ran on the GPUs NVIDIA passed. The enclave's key signs the GPU evidence, and using those GPUs is the measured software's doing.
- That NVIDIA's signing keys chain to a pinned root. They come from its key set over TLS.
- Which weights the instance loaded. The request names the model, and the instance's software decides what answers.

## Limits it keeps

- An instance key is taken only as FIPS 203 has the sender check it: 1,184 bytes whose coefficients are all below the modulus. `@noble/post-quantum` 0.7 checks this too when it encapsulates, and versions before it let larger coefficients through, so the package checks before it seals anything, whichever version is installed.
- An answer is unpacked to at most 32 MiB.
- Every request has a timeout: 15 seconds for the instance list, 60 for evidence, 30 for every other read and two minutes for a call unless `timeoutMs` says otherwise. A refused reply's body that is not read is cancelled.
- Chute ids, instance ids and nonces are taken only as the plain ones Chutes issues before they go into a path or a header. An API key that would put a space or a line break into a header is refused without being repeated.
- A btauth/1 nonce is the time in nanoseconds, new for every request and above the last one the process signed. Chutes takes one up to 10 seconds old and 2 seconds ahead, so the clock has to be right.

## API

- `checkInstance({ auth, instance, e2eKey, measurements?, collateral?, nonce?, fetch?, now? })`: the checks and the evidence record.
- `verifyQuote(quote, { collateral?, now? })`: a TDX quote verified to Intel's root, or why it does not verify.
- `listInstances({ auth, chute, fetch?, now? })`, `call({ auth, chute, checked, body, listing?, timeoutMs?, fetch?, now? })` and `chuteOf(model)`, which reads the chute behind a model from `https://llm.chutes.ai/v1/models` and refuses one Chutes does not serve from an enclave.
- `seal(e2eKey, body)` and `open(blob, replyKey)`: the encrypted route's framing. `isKey(text)`: the FIPS 203 key check.
- `hotkey(seed)`, `signed(hotkey, request)` and `payload(request, sender)`: btauth/1, as at bittensor.com/docs/guides/signed-requests, with sr25519 in Substrate's signing context. `auth` is `{ key }` or `{ hotkey, receiver? }`; the receiver is Chutes' service hotkey, `CHUTES_SERVICE_HOTKEY`, unless it is given.

## Test

    npm ci
    npm test

The tests make no request. They replay a quote with Intel's collateral, and one instance's evidence with NVIDIA's reply and key, as Chutes, Intel and NVIDIA served them on 27 and 28 Nov 2026, with the clock where it stood; stand-ins for Chutes, Intel and NVIDIA cover each check's refusals. A btauth/1 signature made by the Bittensor SDK is verified against the payload of the specification's example.

## License

MIT

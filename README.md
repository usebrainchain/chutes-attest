# @brainchain/chutes-attest

Check a Chutes TEE instance's attestation, then call it over Chutes' end-to-end encrypted route.

Chutes (Bittensor subnet 64) runs models in Intel TDX enclaves with NVIDIA GPUs. Its encrypted route seals each request to one instance's key, so a request is only as private as the machine that holds that key. This package checks that machine first: it fetches the instance's attestation evidence (its TDX quote, its GPUs' reports and the enclave's signature over both) with a fresh nonce, runs seven checks against Intel's root certificate, Chutes' published measurements and NVIDIA's attestation service, and only then sends the request, sealed to the key it checked.

Not made or endorsed by Chutes.

## Install

    npm i @brainchain/chutes-attest

Node 22 or later. The package is ESM; CommonJS can `require()` it on Node 22.12 or later. Types work with TypeScript 5.4 or later from ESM, and 5.8 or later from CommonJS TypeScript.

## Usage

With the API key of a Chutes account:

```js
import { call, checkInstance, chuteOf, listInstances } from "@brainchain/chutes-attest";

const model = "Qwen/Qwen3.8-27B-TEE";
if (!process.env.CHUTES_API_KEY) throw new Error("Set CHUTES_API_KEY.");
const auth = { key: process.env.CHUTES_API_KEY };
const chute = await chuteOf(model);
const listing = await listInstances({ auth, chute });
const [first] = listing.instances;
if (!first) throw new Error(`Chutes lists no instance of ${model} now.`);
const checked = await checkInstance({ auth, instance: first.instance, e2eKey: first.e2eKey });
if (!checked.passed) {
  const failed = checked.checks.filter((check) => !check.passed);
  throw new Error(failed.map((check) => `${check.id}: ${check.detail}`).join("; "));
}
const bytes = await call({
  auth, chute, checked, listing,
  body: { model, messages: [{ role: "user", content: "Name a prime number." }], max_tokens: 256 },
});
console.log(JSON.parse(bytes.toString("utf8")).choices[0].message);
```

A reasoning model such as this one spends part of `max_tokens` reasoning before it answers, so too small a budget can come back with empty `content`.

To pay in Gamma instead, pass a Bittensor hotkey's 32-byte seed. Gamma is Bittensor's service credit: gamma a hotkey spends on chain at Chutes' service hotkey is credited to that hotkey, and Chutes charges the requests it signs against the credit. Every request is then signed with btauth/1, Bittensor's hotkey-signed HTTP requests ([bittensor.com/docs/guides/signed-requests](https://bittensor.com/docs/guides/signed-requests)), and no API key is sent:

```js
import { readFileSync } from "node:fs";
import { call, checkInstance, chuteOf, hotkey, listInstances } from "@brainchain/chutes-attest";

const [file] = process.argv.slice(2);
const text = readFileSync(file, "utf8").trim();
if (!/^0x[0-9a-fA-F]{64}$/.test(text)) throw new Error("The file must hold the hotkey's 32-byte seed in hex, 0x-prefixed.");
const auth = { hotkey: hotkey(Buffer.from(text.slice(2), "hex")) };
// From here on, the same calls as above.
```

The seed file holds the 32 bytes as `0x` followed by 64 hex digits; it is not a Bittensor keyfile. A Bittensor wallet keeps the seed as `secretSeed` in the hotkey's JSON file, `~/.bittensor/wallets/<wallet>/hotkeys/<hotkey>`. To get one from a mnemonic, `btcli wallet regen-hotkey` writes such a file.

`examples/api-key.mjs` and `examples/gamma.mjs` run these against Chutes and print every check. They ship in the repository, not the npm package: run them from a clone after `npm ci`, as `CHUTES_API_KEY=<key> node examples/api-key.mjs` and `node examples/gamma.mjs <seed file>`.

## API

- `auth`: `{ key: "<API key>" }`, or `{ hotkey, receiver? }` with a hotkey from `hotkey(seed)`; not both. `receiver` defaults to `CHUTES_SERVICE_HOTKEY`, Chutes' service hotkey. A receiver that is not an ss58 address is refused before any request; another valid address is sent, and Chutes refuses it with 401. Any other `auth` is refused before a request is made, and an API key or seed is never repeated in the error.
- `checkInstance({ auth, instance, e2eKey, measurements?, collateral?, fetch? })`: returns a frozen `Checked` (`{ instance, e2eKey, passed, checks, record, at }`). `measurements`, when given, replaces the list Chutes publishes: `Measurement` entries of `{ name, version, mrtd, rtmr0, rtmr1, rtmr2, rtmr3 }`, the hashes in hex. Its nonce, clock and quote verification cannot be overridden.
- `listInstances({ auth, chute, fetch?, now? })`: returns a `Listing`, `{ chute, instances: [{ instance, e2eKey, nonces }], until }`. `until` is when the nonces stop being used, in milliseconds since the epoch.
- `call({ auth, chute, checked, body, listing?, timeoutMs?, fetch? })`: returns the decrypted answer as a Buffer. `body` is a plain object as OpenAI's chat completions take it, with at least one message, each an object with a string `role`; anything else is refused before a request is made. `timeoutMs` is a positive number of milliseconds.
- `chuteOf(model, { fetch? })`: returns the chute id serving `model` on Chutes' model list. Throws when Chutes does not serve it from an enclave.
- `verifyQuote(quote, { collateral?, now? })`: returns the quote's fields (`Quote`), or a string saying why it does not verify. A quote that does not parse is reported as such before any collateral is fetched. `now` is a function returning milliseconds, as everywhere else.
- `seal(e2eKey, body)`: returns `{ blob, replyKey }`, the request as the encrypted route takes it. `open(blob, replyKey)`: returns the decrypted answer. `isE2eKey(text)`: whether a text is an ML-KEM-768 key that passes FIPS 203's check.
- `hotkey(seed)`: returns a `Hotkey`, `{ address, sign }`: `address` is the hotkey's ss58 address, the one that spends the gamma, and `sign(message)` returns its sr25519 signature. `signed(hotkey, request)`: returns the btauth/1 headers for one request, with sr25519 in Substrate's signing context. `payload(request, sender)`: returns the text that is signed. `isSs58(text)`: whether a text is a Bittensor (prefix 42) ss58 address with a valid checksum.
- `CHUTES_API` and `NVIDIA_ATTESTATION` are the services' base URLs; `CHUTES_MODELS` is the model list's URL. `CHUTES_SERVICE_HOTKEY` is Chutes' service hotkey, the default receiver.
- `fetch` carries the requests to Chutes and NVIDIA. Intel's collateral is fetched by `@phala/dcap-qvl` with the global `fetch`, from Intel's service and then Phala's cache, 30 seconds each; when both fail, the error holds both reasons.
- Types: `Auth`, `Check`, `Checked`, `CheckOptions`, `EvidenceRecord`, `Measurement`, `Quote`, `Hotkey`, `SignedRequest`, `CallOptions`, `ChuteOptions`, `Listing`, `ListOptions`, and `Collateral`, which is `@phala/dcap-qvl`'s.

## Checks

`checkInstance` fetches `https://api.chutes.ai/instances/<id>/evidence` with a fresh 32-byte random nonce. The instance passes only when all seven hold:

| Check | What has to hold |
| --- | --- |
| `quote` | The TDX quote verifies to Intel's root certificate. [`@phala/dcap-qvl`](https://www.npmjs.com/package/@phala/dcap-qvl) checks it against Intel's collateral (the signed revocation lists and TCB data a quote is judged by): the `collateral` passed in, else Intel's service, else Phala's cache of it. Intel signs the collateral wherever it comes from. |
| `tcb` | Intel rates the platform's firmware and microcode level (its TCB) `UpToDate`, with no advisory against it. Every other rating is refused. |
| `debug` | The enclave's debug bit is off. |
| `measurements` | MRTD and RTMR0 to RTMR3, the quote's hashes of the firmware, kernel and software the enclave booted, equal one entry of the measurements Chutes publishes at `https://api.chutes.ai/servers/tdx/measurements`. |
| `binding` | The first 32 bytes of the quote's report data are the SHA-256 of the nonce and the instance's key, so the quote was made now, for that key. |
| `sender` | The evidence is signed by a key whose hash is the second 32 bytes of the report data, and the signed body holds the same nonce, quote and GPU evidence. |
| `gpu` | NVIDIA's attestation service passes the GPU evidence, asked with the hash the `binding` check compares as its nonce. Its token is issued by that service, unexpired, ES384-signed by an EC P-384 key from NVIDIA's published key set, and covers every GPU the evidence names. Each GPU's result reports matching measurements, a matching nonce, secure boot on and debug off. |

The checks run in that order. A failed `quote` ends them, and any other failure leaves NVIDIA unasked, so `checks` holds 1, 6 or 7 entries. NVIDIA is asked only about evidence the enclave's key signed, and NVIDIA refusing that evidence fails `gpu`.

`checkInstance` throws when a check cannot be made: Chutes, Intel or NVIDIA did not answer, timed out, was busy, refused the request or sent something that is not JSON. The error names the service and keeps the cause. A throw says nothing about the instance; a failed check does.

`record` (an `EvidenceRecord`) holds what the verdict rests on, as Chutes and NVIDIA sent it: the nonce, instance, key, quote (base64; `verifyQuote(Buffer.from(record.quote, "base64"))` checks it again), GPU evidence, certificate, signature, signed body, NVIDIA's reply, the matched measurement, the TCB status, the verdict and `fetchedAt`.

A measurement names a server profile, such as `8xpro_6000`, and an instance may use only some of that server's GPUs: NVIDIA judges the ones the instance has.

Expired collateral fails the `quote` check. While Intel's service and Phala's cache can give only expired collateral, every instance is refused.

## Calling an instance

`listInstances` asks Chutes which instances serve a chute. Chutes lists a few, picked at random, each with its key and ten single-use nonces. Neither the listing nor an instance's evidence is billed, but Chutes answers both only for a funded account: an API key with a balance, or a hotkey that has spent gamma at Chutes' service hotkey. Without one, both are refused for lack of balance. Instances listed without a valid ML-KEM-768 key are left out. A listing's nonces are used until ten seconds before they expire: the earlier of `nonce_expires_in` (counted from the request) and `nonce_expires_at`. That time is `listing.until`.

`call` takes a nonce for the checked instance, seals the request (ML-KEM-768, HKDF-SHA256, ChaCha20-Poly1305), sends it to `https://api.chutes.ai/e2e/invoke` and decrypts the reply with the one-time key it sent inside the request. When the `listing` it is given has no nonce left for the instance, or has expired, it fetches a new listing and writes it into that object, so the calls after it use the new nonces too. It refuses:

- Anything but the object `checkInstance` returned: that object is frozen, and `call` reads what was checked from its own record of it, so a copy, an edited one or one that went through JSON is refused.
- An instance that did not pass its checks, or was checked more than an hour ago.
- An instance Chutes now lists under a key other than the one checked, since a new key is a new enclave under the old name.
- A listing of another chute, or an instance called with a chute other than the one it was listed for.
- `stream` with any value but `false`: the answer comes whole.

In practice: list, check an instance the listing names, and call it with that listing within the listing's minute. A check takes about 5 to 30 seconds. The check stands for an hour, but Chutes names a few instances at random in each listing, so a later call may find the checked instance missing. `call` then lists again, three listings in all (Chutes allows ten a minute), writing each into the `listing` it was given. When none of them names the instance, list again and check an instance that listing names.

Chutes bills a call once its instance has answered it. An answer that cannot be decrypted has been billed. A call that got no reply may have been billed if the request reached the instance, and the error says so. A call this package refuses is never sent.

When the instance refuses the request itself, for a body it cannot use, Chutes passes the refusal on still encrypted for its own channel to the instance, which nobody else can read. The error says the instance refused and to check the request body, and leaves the ciphertext out.

## What is not checked

- That the answer came from the instance by a signature over its bytes. It is tied to the instance by decryption: only the holder of the instance's key could read the request and the one-time key inside it, and only the holder of that one-time key can decrypt the answer. The caller knows this; a third party cannot check it afterwards from the bytes.
- That the measurements stand for a reviewed image. They are the list Chutes publishes, and nobody here has rebuilt the image.
- That the model ran on the GPUs NVIDIA passed. The enclave's key signs the GPU evidence, and using those GPUs is the measured software's doing.
- That NVIDIA's signing keys chain to a pinned root. They come from its key set over TLS.
- Which weights the instance loaded. The request names the model, and the instance's software decides what answers.

## Limits

- An instance key is accepted only if it passes FIPS 203's encapsulation key check: 1,184 bytes, every coefficient below the modulus. `@noble/post-quantum` makes this check itself only from 0.7, so the package makes it before sealing, whichever version is installed.
- An answer is unpacked to at most 32 MiB.
- Every request has a timeout: 15 seconds for the listing, 60 for evidence, 30 for every other read and two minutes for a call unless `timeoutMs` says otherwise. A refused reply's body that is not read is cancelled.
- Chute ids, instance ids and nonces must match `^[\w-]{1,64}$` before they go into a URL path or header. An API key that would put a space or a line break into a header is refused without being repeated.
- A btauth/1 nonce is the time in nanoseconds, new for every request and above the last one the process signed. Chutes takes one up to 10 seconds old and 2 seconds ahead, so the clock has to be right.

## Tests

    npm ci
    npm test
    npm run consumer

`npm run consumer` packs the package, installs the tarball into an empty project, imports it as ESM, requires it as CommonJS and type-checks a TypeScript consumer against it.

The tests make no request. They replay a quote with Intel's collateral, and one instance's evidence with NVIDIA's reply and key, as Chutes, Intel and NVIDIA served them on 27 and 28 Nov 2026, with the clock set to the recording time; stand-ins for Chutes, Intel and NVIDIA cover each check's failures. A btauth/1 signature made by the Bittensor SDK is verified against the payload of the specification's example.

## License

MIT

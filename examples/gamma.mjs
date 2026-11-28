// The same as api-key.mjs, paid in Gamma by a Bittensor hotkey: the file holds its 32-byte seed as 0x and 64 hex
// digits, the `secretSeed` of the hotkey's file in a Bittensor wallet.
// usage: node examples/gamma.mjs <seed file> [model]
import { readFileSync } from "node:fs";

import { call, checkInstance, chuteOf, hotkey, listInstances } from "@brainchain/chutes-attest";

const [file, model = "Qwen/Qwen3.8-27B-TEE"] = process.argv.slice(2);
if (!file) {
  console.error("usage: node examples/gamma.mjs <seed file> [model]");
  process.exit(2);
}

try {
  const text = readFileSync(file, "utf8").trim();
  if (!/^0x[0-9a-fA-F]{64}$/.test(text)) {
    const keyfile = text.startsWith("{") ? " A Bittensor hotkey file is JSON, and the seed is its secretSeed." : "";
    throw new Error(`The file must hold the hotkey's 32-byte seed in hex, 0x-prefixed.${keyfile}`);
  }
  const auth = { hotkey: hotkey(Buffer.from(text.slice(2), "hex")) };
  const chute = await chuteOf(model);
  const listing = await listInstances({ auth, chute });
  const [first] = listing.instances;
  if (!first) throw new Error(`Chutes lists no instance of ${model} now.`);
  const checked = await checkInstance({ auth, instance: first.instance, e2eKey: first.e2eKey });
  for (const { id, passed, detail } of checked.checks) {
    console.log(`${passed ? "pass" : "fail"} ${id.padEnd(12)} ${detail}`);
  }
  if (!checked.passed) process.exit(1);

  const bytes = await call({
    auth, chute, checked, listing,
    body: { model, messages: [{ role: "user", content: "Name a prime number." }], max_tokens: 256 },
  });
  const { choices, usage } = JSON.parse(bytes.toString("utf8"));
  const { content, reasoning_content: reasoning } = choices[0].message;
  console.log(`instance ${checked.instance} answered:`, JSON.stringify(content ?? reasoning), usage);
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exit(1);
}

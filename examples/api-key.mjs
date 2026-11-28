// Checks one instance of a Chutes model and asks it one question over the encrypted route, paid by an account's API
// key.
// usage: CHUTES_API_KEY=<key> node examples/api-key.mjs [model]
import { call, checkInstance, chuteOf, listInstances } from "@brainchain/chutes-attest";

const model = process.argv[2] ?? "Qwen/Qwen3.8-27B-TEE";
if (!process.env.CHUTES_API_KEY) {
  console.error("usage: CHUTES_API_KEY=<key> node examples/api-key.mjs [model]");
  process.exit(2);
}
const auth = { key: process.env.CHUTES_API_KEY };

try {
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

import { randomBytes } from "node:crypto";

import { base58 } from "@scure/base";
import { verify } from "@scure/sr25519";
import { describe, expect, it } from "vitest";

import { hotkey, isSs58, nonces, payload, signed, ss58 } from "./btauth.js";

// Substrate's development accounts //Alice and //Bob: their seeds are public, and the specification's example uses them.
const ALICE_SEED = Buffer.from("e5be9a5092b81bca64be81d212e7f2f9eba183bb7a90954f7b76361f6edb5c0a", "hex");
const BOB_SEED = Buffer.from("398f0c28f98885e046333d4a41c19cee4c37368a9832c6502f6cfd182e2aef89", "hex");
const ALICE = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY";
const BOB = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty";
const CHUTES = "5CS3g6nVJM6ouns8n9buN9CzFf2C1YDHVcVGRcxoirKs2xbV";
// The example in the signed-requests guide, byte for byte.
const REQUEST = { method: "POST", target: "/generate?stream=false", body: Buffer.from('{"prompt": "hello"}'), receiver: BOB, nonce: 1752076800000000000n };
const GOLDEN = ["btauth/1", "sr25519", "POST", "/generate?stream=false", "341c57448e531310fbbe83f44cea2a5e838bd9e8a6b82b269f01d0dbbc23c3cc", "1752076800000000000", ALICE, BOB].join("\n");

const publicKey = (address: string): Uint8Array => base58.decode(address).subarray(1, 33);
const signature = (headers: Record<string, string>): Buffer => Buffer.from(headers["x-bittensor-signature"]!.slice(2), "hex");

describe("btauth/1", () => {
  it("derives from a seed the address the Bittensor SDK derives", () => {
    expect(hotkey(ALICE_SEED).address).toBe(ALICE);
    expect(hotkey(BOB_SEED).address).toBe(BOB);
    expect(ss58(Buffer.from("d43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d", "hex"))).toBe(ALICE);
  });

  it("signs exactly the eight lines of the specification's example", () => {
    expect(REQUEST.body).toHaveLength(19);
    expect(payload(REQUEST, ALICE)).toBe(GOLDEN);
    expect(payload({ ...REQUEST, method: "post" }, ALICE)).toBe(GOLDEN);
    // An empty body is hashed as zero bytes, not left out.
    expect(payload({ ...REQUEST, method: "GET", body: new Uint8Array() }, ALICE).split("\n")[4]).toBe("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  });

  it("puts the sender, receiver, nonce and a signature over those lines into the headers, and nothing else", () => {
    const headers = signed(hotkey(ALICE_SEED), REQUEST);
    expect(headers).toEqual({ "x-bittensor-version": "1", "x-bittensor-hotkey": ALICE, "x-bittensor-receiver": BOB, "x-bittensor-nonce": "1752076800000000000", "x-bittensor-signature": expect.stringMatching(/^0x[0-9a-f]{128}$/) });
    expect(verify(Buffer.from(GOLDEN), signature(headers), publicKey(ALICE))).toBe(true);
    expect(verify(Buffer.from(GOLDEN), signature(headers), publicKey(BOB))).toBe(false);
  });

  it("verifies, with the library it signs with, a signature the Bittensor SDK made over the example", () => {
    // Made by the Bittensor SDK 11.3.7, `bittensor.sp_core.Keypair.create_from_seed`, from a seed of 32 bytes of 0x01 that
    // only tests use, over the specification's example sent from that key. sr25519 signs at random, so it cannot be made again here.
    const sender = "5CcyqxXnJucaCnQQvvUg5EPzj1uoNAxACZvzArHw5aVDvgNH";
    const made = Buffer.from("38ca66bece20966268176e5c76ef82196d493efa9a55082ceff0509aaf31e5481cfc4c8f82b62e9c569936f6da45a843df71e2f06281b6bddeb34852f8f46f8a", "hex");
    expect(hotkey(Buffer.alloc(32, 1)).address).toBe(sender);
    expect(verify(Buffer.from(payload(REQUEST, sender)), made, publicKey(sender))).toBe(true);
    expect(verify(Buffer.from(payload({ ...REQUEST, nonce: REQUEST.nonce + 1n }, sender)), made, publicKey(sender))).toBe(false);
  });

  it("signs anew each time, and no signature stands for another body, target, nonce or receiver", () => {
    const key = hotkey(randomBytes(32));
    const first = signed(key, REQUEST);
    expect(signed(key, REQUEST)["x-bittensor-signature"]).not.toBe(first["x-bittensor-signature"]);
    const others = [{ body: Buffer.from('{"prompt": "hullo"}') }, { target: "/generate?stream=true" }, { nonce: REQUEST.nonce + 1n }, { receiver: CHUTES }, { method: "PUT" }];
    for (const change of others) expect(verify(Buffer.from(payload({ ...REQUEST, ...change }, key.address)), signature(first), publicKey(key.address)), Object.keys(change)[0]).toBe(false);
    expect(verify(Buffer.from(payload(REQUEST, key.address)), signature(first), publicKey(key.address))).toBe(true);
  });

  it("counts nonces in nanoseconds, never gives one twice, and keeps two signers at one instant apart", () => {
    let clock = 1_795_816_800_123;
    const next = nonces(() => clock);
    const first = next();
    expect(first / 1_000_000n).toBe(BigInt(clock));
    expect(first > BigInt(Number.MAX_SAFE_INTEGER)).toBe(true);
    // Two thousand in one millisecond: each above the last, none two milliseconds on.
    let last = first;
    for (let i = 0; i < 2000; i += 1) {
      const nonce = next();
      expect(nonce > last).toBe(true);
      last = nonce;
    }
    expect(last - BigInt(clock) * 1_000_000n < 2_000_000n).toBe(true);
    clock += 10;
    expect(next() / 1_000_000n).toBe(BigInt(clock));
    // A clock set back does not bring a nonce back.
    last = next();
    clock -= 5_000;
    expect(next() > last).toBe(true);
    expect(new Set(Array.from({ length: 50 }, () => nonces(() => clock)())).size).toBeGreaterThan(40);
  });

  it("takes a seed only as its 32 bytes, says which usual mistake was made, and never repeats the seed", () => {
    // A seed for this test alone.
    const hex = "01".repeat(32);
    const mistakes: [unknown, string][] = [
      [Buffer.from(`0x${hex}`, "hex"), 'The seed passed to hotkey is 0 bytes, not 32. Buffer.from(text, "hex") gives no bytes for a text that starts with 0x: slice the 0x off first.'],
      [Buffer.from(`0x${hex}`), `The seed passed to hotkey is 66 bytes, not 32. These are the seed's hex digits as text: decode them with Buffer.from(text.replace(/^0x/, ""), "hex").`],
      [Buffer.from(hex), `The seed passed to hotkey is 64 bytes, not 32. These are the seed's hex digits as text: decode them with Buffer.from(text.replace(/^0x/, ""), "hex").`],
      [Buffer.from(JSON.stringify({ secretSeed: `0x${hex}`, ss58Address: ALICE })), `The seed passed to hotkey is 148 bytes, not 32. A Bittensor hotkey file is JSON, and the seed is its secretSeed.`],
      [Buffer.from("bottom drive obey lake curtain smoke basket hold race lonely fit walk"), "The seed passed to hotkey is 69 bytes, not 32."],
      [`0x${hex}`, 'The seed passed to hotkey is text, not its 32 bytes: for 0x and 64 hex digits, pass Buffer.from(text.trim().slice(2), "hex").'],
      [[1, 2, 3], "The seed passed to hotkey is not bytes: pass its 32 bytes as a Uint8Array."],
    ];
    for (const [seed, message] of mistakes) {
      let thrown: unknown;
      try {
        hotkey(seed as Uint8Array);
      } catch (error) {
        thrown = error;
      }
      expect((thrown as Error).message, message.slice(0, 40)).toBe(message);
      expect((thrown as Error).message).not.toContain(hex.slice(0, 16));
    }
    expect(hotkey(Buffer.from(hex, "hex")).address).toBe("5CcyqxXnJucaCnQQvvUg5EPzj1uoNAxACZvzArHw5aVDvgNH");
    // The advice, followed for the text with and without 0x, gives the seed.
    for (const text of [hex, `0x${hex}`]) expect(hotkey(Buffer.from(text.replace(/^0x/, ""), "hex")).address).toBe("5CcyqxXnJucaCnQQvvUg5EPzj1uoNAxACZvzArHw5aVDvgNH");
  });

  it("knows an ss58 address from a mistyped one", () => {
    for (const address of [ALICE, BOB, CHUTES]) expect(isSs58(address), address).toBe(true);
    // The last is //Alice on Polkadot, whose addresses carry another prefix.
    for (const text of [CHUTES.replace("ns8", "ns9"), CHUTES.slice(1), `${CHUTES}1`, "", "0OIl", "15oF4uVJwmo4TdGW7VfQxNLavjCXviqxT9S1MgbjMNHr6Sp5"]) expect(isSs58(text), text).toBe(false);
  });
});

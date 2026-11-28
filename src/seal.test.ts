import { randomBytes } from "node:crypto";

import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { describe, expect, it } from "vitest";

import { ANSWER, instance, sealReply, unseal } from "./fixtures/world.js";
import { isE2eKey, open, seal } from "./seal.js";

const ASKED = { model: "moonshotai/Kimi-K2.6-TEE", messages: [{ role: "user", content: "Reply with the single word: ok" }], max_tokens: 64 };

describe("the encrypted route", () => {
  it("seals a request only the instance's key opens, and opens the answer sealed to the key inside it", () => {
    const served = instance("inst-a");
    const { blob, replyKey } = seal(served.e2eKey, ASKED);
    const request = unseal(blob, served.secretKey);
    expect(request).toEqual({ ...ASKED, e2e_response_pk: expect.any(String) });
    const reply = sealReply(ANSWER, Buffer.from(request.e2e_response_pk as string, "base64"));
    expect(open(reply, replyKey).toString("utf8")).toBe(ANSWER);
    expect(() => unseal(blob, instance("inst-b").secretKey)).toThrow();
  });

  it("sends its own reply key whatever reply key the body names", () => {
    const served = instance("inst-a");
    const { blob } = seal(served.e2eKey, { ...ASKED, e2e_response_pk: "planted" });
    expect(unseal(blob, served.secretKey).e2e_response_pk).not.toBe("planted");
  });

  it("opens nothing that was changed, cut short, sealed for another use or sealed to another key", () => {
    const served = instance("inst-a");
    const { blob, replyKey } = seal(served.e2eKey, ASKED);
    const pk = Buffer.from(unseal(blob, served.secretKey).e2e_response_pk as string, "base64");
    const reply = sealReply(ANSWER, pk);
    const changed = Buffer.from(reply);
    changed[1200]! ^= 1;
    const unopenable = [changed, reply.subarray(0, reply.length - 1), reply.subarray(0, 1100), sealReply(ANSWER, pk, "e2e-stream-v1"), sealReply(ANSWER, ml_kem768.keygen().publicKey), randomBytes(1500)];
    for (const bad of unopenable) expect(() => open(bad, replyKey)).toThrow();
    expect(open(reply, replyKey).toString("utf8")).toBe(ANSWER);
  });

  it("opens no answer that unpacks past 32 MiB", () => {
    const served = instance("inst-a");
    const { blob, replyKey } = seal(served.e2eKey, ASKED);
    const pk = Buffer.from(unseal(blob, served.secretKey).e2e_response_pk as string, "base64");
    expect(() => open(sealReply(Buffer.alloc(32 * 1024 * 1024 + 1), pk), replyKey)).toThrow("Cannot create a Buffer larger than 33554432 bytes");
    expect(open(sealReply(Buffer.alloc(1024 * 1024), pk), replyKey)).toHaveLength(1024 * 1024);
  });
});

describe("an ML-KEM-768 key", () => {
  it("is taken only as FIPS 203 has it checked: 1,184 bytes, every coefficient below the modulus", () => {
    const real = Buffer.from(instance("inst-a").e2eKey, "base64");
    expect(isE2eKey(real.toString("base64"))).toBe(true);
    // A coefficient is 12 bits and has to be below 3329: 0xfff in the first one, and in the last.
    const high = [Buffer.from(real), Buffer.from(real)];
    high[0]!.fill(0xff, 0, 2);
    high[1]!.fill(0xff, 1150, 1152);
    for (const key of [real.subarray(0, 1183), Buffer.concat([real, Buffer.alloc(1)]), ...high, Buffer.alloc(1184, 0xff)]) expect(isE2eKey(key.toString("base64")), String(key.length)).toBe(false);
    expect(isE2eKey(1184)).toBe(false);
    expect(() => seal(high[0]!.toString("base64"), ASKED)).toThrow(TypeError);
  });
});

import { isSs58, nonces, signed, type Hotkey } from "./btauth.js";

/** Chutes' service hotkey on Bittensor subnet 64, as of 27 Nov 2026. Gamma is spent for it, and Gamma requests are signed for it. */
export const CHUTES_SERVICE_HOTKEY = "5CS3g6nVJM6ouns8n9buN9CzFf2C1YDHVcVGRcxoirKs2xbV";

/**
 * What authorizes a request to Chutes: the API key of a prepaid account, or a hotkey that pays in Gamma and signs each
 * request for Chutes' service hotkey, or for `receiver` where Chutes names another.
 */
export type Auth = { key: string } | { hotkey: Hotkey; receiver?: string };

// One count for the process, so every signature carries a nonce above the last.
const stamp = nonces();

/** The headers that authorize one request: the key, or a btauth/1 signature over this method, target and body, made anew for every attempt. */
export function authorize(auth: Auth, method: string, url: string, body: Uint8Array = new Uint8Array()): Record<string, string> {
  if ("key" in auth) {
    // A key read from an unset variable would otherwise go out as "Bearer undefined".
    if (typeof auth.key !== "string") throw new TypeError("auth.key must be the API key, as a string.");
    // fetch puts a header it refuses into its error, so a key with a line break would end up in logs.
    if (!/^[\x21-\x7e]+$/.test(auth.key)) throw new TypeError("The API key must be one token of printable ASCII characters, with no space or line break.");
    return { authorization: `Bearer ${auth.key}` };
  }
  const receiver = auth.receiver ?? CHUTES_SERVICE_HOTKEY;
  if (!isSs58(receiver)) throw new TypeError(`The receiver must be an ss58 address, not "${receiver}".`);
  const { pathname, search } = new URL(url);
  return signed(auth.hotkey, { method, target: pathname + search, body, receiver, nonce: stamp() });
}

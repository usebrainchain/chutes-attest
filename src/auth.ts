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

/**
 * Throws when `auth` is neither form. The words never repeat what was passed: an API key passed as `auth` itself would
 * otherwise land in the error, and from there in logs.
 */
export function checkAuth(auth: unknown): asserts auth is Auth {
  const forms = 'The auth option is neither form: pass { key: "<the API key>" }, or { hotkey } with a hotkey made by hotkey(seed).';
  if (typeof auth !== "object" || auth === null) throw new TypeError(forms);
  if ("key" in auth && "hotkey" in auth) throw new TypeError("The auth option holds both a key and a hotkey: pass one of them.");
  if ("key" in auth) {
    // A key read from an unset variable would otherwise go out as "Bearer undefined".
    if (typeof auth.key !== "string") throw new TypeError("The API key in auth.key is not a string: check that the variable holding it is set.");
    if (auth.key === "") throw new TypeError("The API key in auth.key is empty: check that the variable holding it is set.");
    return;
  }
  const { hotkey } = auth as { hotkey?: { address?: unknown; sign?: unknown } | null };
  if (typeof hotkey !== "object" || hotkey === null || typeof hotkey.address !== "string" || typeof hotkey.sign !== "function") throw new TypeError(forms);
}

/** What to check when Chutes answers 401: the key, or for a hotkey, the clock its nonces come from and the receiver it signs for. */
export const recheck = (auth: Auth): string => ("key" in auth ? "Check the API key." : "Check that this machine's clock is right and that the receiver is Chutes' service hotkey.");

/** The headers that authorize one request: the key, or a btauth/1 signature over this method, target and body, made anew for every attempt. */
export function authorize(auth: Auth, method: string, url: string, body: Uint8Array = new Uint8Array()): Record<string, string> {
  checkAuth(auth);
  if ("key" in auth) {
    // fetch puts a header it refuses into its error, so a key with a line break would end up in logs.
    if (!/^[\x21-\x7e]+$/.test(auth.key)) throw new TypeError("The API key in auth.key holds a space, a line break or a character outside printable ASCII: trim it.");
    return { authorization: `Bearer ${auth.key}` };
  }
  const receiver = auth.receiver ?? CHUTES_SERVICE_HOTKEY;
  if (!isSs58(receiver)) throw new TypeError("The receiver in auth is not a Bittensor ss58 address: leave it out to use CHUTES_SERVICE_HOTKEY.");
  const { pathname, search } = new URL(url);
  return signed(auth.hotkey, { method, target: pathname + search, body, receiver, nonce: stamp() });
}

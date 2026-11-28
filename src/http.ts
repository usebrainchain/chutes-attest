// What every request here keeps to: it runs under a timeout, a body it does not read is cancelled so the connection is
// let go, and an id that goes into a later path or header is one of the plain ones Chutes issues.

/** The form of chute ids, instance ids and nonces. Anything else is refused before it reaches a path or a header. */
export const ID = /^[\w-]{1,64}$/;

export const reason = (error: unknown): string => (error instanceof Error ? error.message : String(error));

/** Who a request asks, and for what: the subject and the object of the errors it can end in. */
export interface Asked {
  /** The service, such as Chutes or NVIDIA. */
  service: string;
  /** What is asked for, as it reads after "for", such as "the measurements". */
  resource: string;
}

const whose = (service: string): string => (service.endsWith("s") ? `${service}'` : `${service}'s`);
// A reason that ends a sentence of its own would end this one twice.
export const clause = (text: string): string => text.replace(/[.\s]+$/, "");

/** The reply to a request, or an error naming the service when none came: the network failed or the time ran out. */
export async function ask(get: typeof fetch, url: string, init: RequestInit, { service, resource }: Asked): Promise<Response> {
  try {
    return await get(url, init);
  } catch (error) {
    throw new Error(`${service} did not answer the request for ${resource}: ${clause(reason(error))}.`, { cause: error });
  }
}

/** A reply's body as a JSON object or list, or an error naming the service when it is not one. */
export async function json<T>(response: Response, { service, resource }: Asked): Promise<T> {
  let text: string;
  try {
    text = await response.text();
  } catch (error) {
    throw new Error(`${whose(service)} reply for ${resource} could not be read: ${clause(reason(error))}.`, { cause: error });
  }
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch (error) {
    throw new Error(`${whose(service)} reply for ${resource} is not JSON.`, { cause: error });
  }
  if (typeof value !== "object" || value === null) throw new Error(`${whose(service)} reply for ${resource} holds no JSON object.`);
  return value as T;
}

/** The JSON a service answered, or an error naming the service and the status. */
export async function read<T>(get: typeof fetch, url: string, init: RequestInit, asked: Asked, within: number): Promise<T> {
  const response = await ask(get, url, { ...init, signal: AbortSignal.timeout(within) }, asked);
  if (!response.ok) {
    await response.body?.cancel().catch(() => undefined);
    throw new Error(`${asked.service} answered ${response.status} for ${asked.resource}.`);
  }
  return json<T>(response, asked);
}

/** What Chutes says of a request it refused, as a sentence, and `next`, what to do: a stale signature, a spent nonce and a wrong key all come as one status. */
export async function refusal(response: Response, asked: Asked, next?: string): Promise<string> {
  return refusalOf(response.status, await response.text().catch(() => ""), asked, next);
}

/** A refusal's status and body as the sentence `refusal` gives. */
export function refusalOf(status: number, text: string, { service, resource }: Asked, next?: string): string {
  return `${service} answered ${status} for ${resource}${said(text)}.${next ? ` ${next}` : ""}`;
}

/** What a refusal's body says, as ": " and at most 160 characters, or nothing when it says nothing. */
export function said(text: string): string {
  let detail: unknown = text;
  try {
    ({ detail } = JSON.parse(text) as { detail?: unknown });
  } catch {
    // Not JSON, such as a proxy's error page: its first 160 characters say enough.
  }
  // FastAPI words a refusal of the request's shape as a list of objects, which is kept as its JSON.
  const words = typeof detail === "string" ? detail : typeof detail === "object" && detail !== null ? JSON.stringify(detail) : "";
  return words ? `: ${clause(words.slice(0, 160))}` : "";
}

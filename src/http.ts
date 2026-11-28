// What every request here keeps to: it runs under a timeout, a body it does not read is cancelled so the connection is
// let go, and an id that goes into a later path or header is one of the plain ones Chutes issues.

/** Chute ids, instance ids and nonces as Chutes issues them. Anything else is refused before it reaches a path or a header. */
export const ID = /^[\w-]{1,64}$/;

export const reason = (error: unknown): string => (error instanceof Error ? error.message : String(error));

/** The reply to a request, or an error naming the service when none came: the network failed or the time ran out. */
export async function ask(get: typeof fetch, url: string, init: RequestInit, what: string): Promise<Response> {
  try {
    return await get(url, init);
  } catch (error) {
    throw new Error(`${what} did not answer: ${reason(error)}`, { cause: error });
  }
}

/** A reply's body as a JSON object or list, or an error naming the service when it is not one. */
export async function json<T>(response: Response, what: string): Promise<T> {
  let text: string;
  try {
    text = await response.text();
  } catch (error) {
    throw new Error(`${what} could not be read`, { cause: error });
  }
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch (error) {
    throw new Error(`${what} was not JSON`, { cause: error });
  }
  if (typeof value !== "object" || value === null) throw new Error(`${what} held no JSON object`);
  return value as T;
}

/** The JSON a service answered, or an error naming the service and the status. */
export async function read<T>(get: typeof fetch, url: string, init: RequestInit, what: string, within: number): Promise<T> {
  const response = await ask(get, url, { ...init, signal: AbortSignal.timeout(within) }, what);
  if (!response.ok) {
    await response.body?.cancel().catch(() => undefined);
    throw new Error(`${what} answered ${response.status}`);
  }
  return json<T>(response, what);
}

/** What Chutes says of a request it refused: a stale signature, a spent nonce and a wrong key all come as one status. */
export async function refusal(response: Response): Promise<string> {
  return refusalOf(response.status, await response.text().catch(() => ""));
}

/** A refusal's status and body as the message `refusal` gives. */
export function refusalOf(status: number, text: string): string {
  let detail: unknown = text;
  try {
    ({ detail } = JSON.parse(text) as { detail?: unknown });
  } catch {
    // Not JSON, such as a proxy's error page: its first 160 characters say enough.
  }
  // FastAPI words a refusal of the request's shape as a list of objects, which is kept as its JSON.
  const said = typeof detail === "string" ? detail : typeof detail === "object" && detail !== null ? JSON.stringify(detail) : "";
  return `answered ${status}${said ? `: ${said.slice(0, 160)}` : ""}`;
}
